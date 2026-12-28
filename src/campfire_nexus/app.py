"""FastAPI application factory and routes for campfire-nexus."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import time
from collections import OrderedDict
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import Any, Protocol
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import create_engine, delete, event, func, inspect, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from campfire_nexus import __version__
from campfire_nexus.config import NexusSettings
from campfire_nexus.models import (
    AbuseReport,
    AdminContactInternal,
    Base,
    DirectoryListing,
    TelemetryReport,
    UnlistReplayNonce,
)
from campfire_nexus.pqc import (
    HYBRID_SIG_PUB_LEN,
    PQC_SUITE_VERSION,
    CardVerificationError,
    NexusCryptoError,
    decode_b64_exact,
    decrypt_admin_contact,
    encrypt_admin_contact,
    format_utc_iso,
    normalize_card_domain,
    verify_migration_certificate,
    verify_server_card_envelope,
    verify_unlist_proof,
)
from campfire_nexus.rate_limit import (
    DAILY_WINDOW_SECONDS,
    SlidingWindowRateLimiter,
    extract_client_key,
)
from campfire_nexus.schemas import (
    AbuseReportRequest,
    AbuseReportResponse,
    AdminContactResponse,
    AdminDelistRequest,
    AdminListingStatusResponse,
    AdminReportItem,
    AdminReportsResponse,
    CheckinRequest,
    CheckinResponse,
    DirectoryEdge,
    DirectoryResponse,
    MigrationRequest,
    MigrationResponse,
    TelemetryAckResponse,
    TelemetryPayload,
    TelemetrySummaryResponse,
    UnlistProofRequest,
    UnlistResponse,
)
from campfire_nexus.transport import (
    HttpNexusCallbackClient,
    NexusHttpClientProtocol,
    NexusTransportError,
)

logger = logging.getLogger("campfire_nexus")

_STATIC_DIR = Path(__file__).resolve().parent / "static"
_TELEMETRY_WINDOW_SECONDS = 30 * 86400
_ABUSE_REPORT_RETENTION_SECONDS = 90 * 86400
_MAX_SIGNED_BODY_BYTES = 128 * 1024
_BODY_LIMIT_PATHS = frozenset({"/api/v1/nexus/checkin", "/api/v1/nexus/migrate"})
_OCCUPANCY_BUCKETS = ("0", "1-5", "6-15", "16-50", "51+")
_HTML_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)
_API_CSP = "default-src 'none'; frame-ancestors 'none'"


class _PortalNode(Protocol):
    domain: str
    linked_portals_json: list[str] | tuple[str, ...] | None


@dataclass(frozen=True, slots=True)
class _DirectorySnapshotItem:
    domain: str
    tags_lower: frozenset[str]
    listed_rooms_json: tuple[dict[str, Any], ...]
    linked_portals_json: tuple[str, ...]
    card_envelope_json: dict[str, Any]
    search_haystack: str
    expires_at: int


@dataclass(frozen=True, slots=True)
class _DirectorySnapshot:
    items: tuple[_DirectorySnapshotItem, ...]
    all_edges: tuple[DirectoryEdge, ...]
    generated_at: str
    cached_at: int


@dataclass(frozen=True, slots=True)
class _TelemetrySnapshot:
    response: TelemetrySummaryResponse
    cached_at: int


class SnapshotCache:
    """Thread-safe short-TTL snapshot cache for directory and telemetry summary reads."""

    def __init__(self, *, ttl_seconds: float = 8.0) -> None:
        self._lock = Lock()
        self._ttl_seconds = ttl_seconds
        self._directory: _DirectorySnapshot | None = None
        self._telemetry: _TelemetrySnapshot | None = None

    def get_directory(self, now: int) -> _DirectorySnapshot | None:
        if self._ttl_seconds <= 0:
            return None
        with self._lock:
            snap = self._directory
            if snap is None:
                return None
            age = now - snap.cached_at
            if 0 <= age < self._ttl_seconds:
                return snap
            self._directory = None
            return None

    def set_directory(
        self,
        items: tuple[_DirectorySnapshotItem, ...],
        all_edges: tuple[DirectoryEdge, ...],
        generated_at: str,
        now: int,
    ) -> None:
        if self._ttl_seconds <= 0:
            return
        with self._lock:
            self._directory = _DirectorySnapshot(
                items=items,
                all_edges=all_edges,
                generated_at=generated_at,
                cached_at=now,
            )

    def get_telemetry(self, now: int) -> TelemetrySummaryResponse | None:
        if self._ttl_seconds <= 0:
            return None
        with self._lock:
            snap = self._telemetry
            if snap is None:
                return None
            age = now - snap.cached_at
            if 0 <= age < self._ttl_seconds:
                return snap.response
            self._telemetry = None
            return None

    def set_telemetry(self, response: TelemetrySummaryResponse, now: int) -> None:
        if self._ttl_seconds <= 0:
            return
        with self._lock:
            self._telemetry = _TelemetrySnapshot(response=response, cached_at=now)

    def invalidate_directory(self) -> None:
        with self._lock:
            self._directory = None

    def invalidate_telemetry(self) -> None:
        with self._lock:
            self._telemetry = None

    def invalidate_all(self) -> None:
        with self._lock:
            self._directory = None
            self._telemetry = None


@dataclass(frozen=True, slots=True)
class _OwnershipEntry:
    api_base_url: str
    server_sig_public_key: bytes
    verified_at: int


class OwnershipVerificationCache:
    """Thread-safe LRU-bounded cache for verified domain ownership callbacks."""

    def __init__(self, *, ttl_seconds: int = 12 * 3600, max_keys: int = 16_384) -> None:
        self._lock = Lock()
        self._ttl_seconds = ttl_seconds
        self._max_keys = max_keys
        self._entries: OrderedDict[str, _OwnershipEntry] = OrderedDict()

    def is_fresh(
        self,
        domain: str,
        api_base_url: str,
        server_sig_public_key: bytes,
        now: int,
    ) -> bool:
        if self._ttl_seconds <= 0:
            return False
        with self._lock:
            entry = self._entries.get(domain)
            if entry is None:
                return False
            if entry.api_base_url != api_base_url:
                return False
            if not hmac.compare_digest(entry.server_sig_public_key, server_sig_public_key):
                return False
            age = now - entry.verified_at
            if 0 <= age < self._ttl_seconds:
                self._entries.move_to_end(domain)
                return True
            self._entries.pop(domain, None)
            return False

    def set(
        self,
        domain: str,
        api_base_url: str,
        server_sig_public_key: bytes,
        now: int,
    ) -> None:
        if self._ttl_seconds <= 0:
            return
        with self._lock:
            if domain in self._entries:
                self._entries.move_to_end(domain)
            elif len(self._entries) >= self._max_keys:
                self._entries.popitem(last=False)
            self._entries[domain] = _OwnershipEntry(
                api_base_url=api_base_url,
                server_sig_public_key=bytes(server_sig_public_key),
                verified_at=now,
            )

    def invalidate(self, domain: str) -> None:
        with self._lock:
            self._entries.pop(domain, None)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


def prune_expired_records(
    session_factory: sessionmaker[Session],
    *,
    now: int,
) -> dict[str, int]:
    """Delete expired active listings, replay nonces, stale telemetry, and old abuse reports.

    Delisted ``DirectoryListing`` tombstones are intentionally preserved so operator
    delist bans cannot be bypassed by waiting out a card's 24h TTL.
    """
    telemetry_cutoff = now - _TELEMETRY_WINDOW_SECONDS
    abuse_cutoff = now - _ABUSE_REPORT_RETENTION_SECONDS
    with session_factory() as session:
        listings_res = session.execute(
            delete(DirectoryListing).where(
                DirectoryListing.status == "active",
                DirectoryListing.expires_at <= now,
            )
        )
        nonces_res = session.execute(
            delete(UnlistReplayNonce).where(UnlistReplayNonce.expires_at <= now)
        )
        telemetry_res = session.execute(
            delete(TelemetryReport).where(TelemetryReport.reported_at < telemetry_cutoff)
        )
        abuse_res = session.execute(
            delete(AbuseReport).where(AbuseReport.created_at < abuse_cutoff)
        )
        session.commit()
    return {
        "listings": int(listings_res.rowcount or 0),
        "nonces": int(nonces_res.rowcount or 0),
        "telemetry": int(telemetry_res.rowcount or 0),
        "abuse_reports": int(abuse_res.rowcount or 0),
    }


def _create_db_engine(database_url: str) -> Engine:
    is_sqlite = database_url.startswith("sqlite")
    if is_sqlite:
        engine = create_engine(
            database_url,
            connect_args={"check_same_thread": False},
        )

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_conn: Any, _record: Any) -> None:
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        return engine

    return create_engine(
        database_url,
        pool_size=15,
        max_overflow=20,
        pool_pre_ping=True,
    )


class _MaxBodySizeMiddleware:
    """Pure ASGI middleware capping request body size on pre-auth signed endpoints."""

    def __init__(self, app: Any, *, paths: frozenset[str], max_bytes: int) -> None:
        self.app = app
        self.paths = paths
        self.max_bytes = max_bytes

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if (
            scope.get("type") != "http"
            or scope.get("method") not in ("POST", "PUT", "PATCH")
            or scope.get("path", "").rstrip("/") not in self.paths
        ):
            await self.app(scope, receive, send)
            return

        for header_name, header_value in scope.get("headers", ()):
            if header_name.lower() == b"content-length":
                try:
                    content_length = int(header_value.decode("latin-1").strip())
                except ValueError:
                    resp = JSONResponse(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        content={"detail": "invalid_content_length"},
                    )
                    await resp(scope, receive, send)
                    return
                if content_length > self.max_bytes:
                    resp = JSONResponse(
                        status_code=413,
                        content={"detail": "request_body_too_large"},
                    )
                    await resp(scope, receive, send)
                    return

        chunks: list[bytes] = []
        total = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body = message.get("body", b"")
            total += len(body)
            if total > self.max_bytes:
                resp = JSONResponse(
                    status_code=413,
                    content={"detail": "request_body_too_large"},
                )
                await resp(scope, receive, send)
                return
            if body:
                chunks.append(body)
            if not message.get("more_body", False):
                break

        full_body = b"".join(chunks)
        replayed = False

        async def _replay_receive() -> dict[str, Any]:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": full_body, "more_body": False}
            return await receive()

        await self.app(scope, _replay_receive, send)


def _ensure_phase15_columns(engine: Engine) -> None:
    """Lightweight schema upgrade for existing SQLite/PostgreSQL databases."""
    inspector = inspect(engine)
    if not inspector.has_table("directory_listings"):
        return
    existing_cols = {col["name"] for col in inspector.get_columns("directory_listings")}
    existing_indexes = {idx["name"] for idx in inspector.get_indexes("directory_listings")}
    with engine.begin() as conn:
        if "community_id" not in existing_cols:
            conn.execute(text("ALTER TABLE directory_listings ADD COLUMN community_id VARCHAR(96)"))
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_directory_listings_community_id "
                    "ON directory_listings (community_id)"
                )
            )
        if "migration_seq" not in existing_cols:
            conn.execute(
                text(
                    "ALTER TABLE directory_listings "
                    "ADD COLUMN migration_seq INTEGER NOT NULL DEFAULT 0"
                )
            )
        if (
            engine.dialect.name in ("sqlite", "postgresql")
            and "uq_directory_listings_community_id" not in existing_indexes
        ):
            conn.execute(
                text(
                    "CREATE UNIQUE INDEX IF NOT EXISTS uq_directory_listings_community_id "
                    "ON directory_listings (community_id) "
                    "WHERE community_id IS NOT NULL"
                )
            )


def _room_theme(room: dict[str, Any]) -> str:
    raw = room.get("theme") or room.get("theme_tag") or room.get("scene_id") or ""
    return str(raw).strip().lower()


def _room_open_seats(room: dict[str, Any]) -> int:
    max_occ = room.get("max_occupants")
    occ = room.get("occupant_count")
    if (
        isinstance(max_occ, int)
        and not isinstance(max_occ, bool)
        and max_occ >= 0
        and isinstance(occ, int)
        and not isinstance(occ, bool)
        and occ >= 0
    ):
        return max(0, max_occ - occ)
    return 0


def _compute_mutual_edges(listings: Sequence[_PortalNode]) -> list[DirectoryEdge]:
    """Compute sorted mutual portal edges in O(N * degree + |E| log |E|) time."""
    portal_map: dict[str, set[str]] = {
        listing.domain: set(listing.linked_portals_json or ()) for listing in listings
    }
    edges: list[tuple[str, str]] = []
    for src, src_peers in portal_map.items():
        for dst in src_peers:
            if dst > src:
                dst_peers = portal_map.get(dst)
                if dst_peers is not None and src in dst_peers:
                    edges.append((src, dst))
    edges.sort()
    return [DirectoryEdge(source=src, target=dst) for src, dst in edges]


def _aggregate_feature_flags_sql(session: Session, cutoff: int) -> dict[str, int]:
    """Aggregate feature flag counts via dialect-native SQL GROUP BY."""
    dialect_name = session.bind.dialect.name if session.bind is not None else ""
    if dialect_name == "postgresql":
        stmt = text(
            "SELECT flag, COUNT(*) AS cnt "
            "FROM telemetry_reports, json_array_elements_text("
            "CASE WHEN json_typeof(feature_flags_json) = 'array' "
            "THEN feature_flags_json ELSE '[]'::json END"
            ") AS flag "
            "WHERE reported_at >= :cutoff "
            "AND flag != '' "
            "GROUP BY flag"
        )
    elif dialect_name == "sqlite":
        stmt = text(
            "SELECT j.value AS flag, COUNT(*) AS cnt "
            "FROM telemetry_reports, json_each(telemetry_reports.feature_flags_json) AS j "
            "WHERE telemetry_reports.reported_at >= :cutoff "
            "AND json_type(telemetry_reports.feature_flags_json) = 'array' "
            "AND j.type = 'text' "
            "AND j.value != '' "
            "GROUP BY j.value"
        )
    else:
        stmt = text(
            "SELECT j.value AS flag, COUNT(*) AS cnt "
            "FROM telemetry_reports, json_each(telemetry_reports.feature_flags_json) AS j "
            "WHERE telemetry_reports.reported_at >= :cutoff "
            "GROUP BY j.value"
        )
    rows = session.execute(stmt, {"cutoff": cutoff}).all()
    return {str(flag): int(count) for flag, count in sorted(rows, key=lambda r: str(r[0]))}


def create_app(
    settings: NexusSettings | None = None,
    *,
    http_client: NexusHttpClientProtocol | None = None,
    now_fn: Any | None = None,
) -> FastAPI:
    """Create and configure a Campfire Nexus FastAPI application."""
    cfg = settings if settings is not None else NexusSettings()
    callback_client: NexusHttpClientProtocol = (
        http_client if http_client is not None else HttpNexusCallbackClient()
    )
    clock = now_fn if now_fn is not None else (lambda: int(time.time()))
    rate_limiter = SlidingWindowRateLimiter()
    daily_rate_limiter = SlidingWindowRateLimiter(
        max_keys=65_536,
        now_fn=(lambda: float(clock())) if now_fn is not None else None,
    )
    snapshot_cache = SnapshotCache(ttl_seconds=cfg.NEXUS_SNAPSHOT_CACHE_TTL_SECONDS)
    ownership_cache = OwnershipVerificationCache(ttl_seconds=cfg.NEXUS_OWNERSHIP_CACHE_TTL_SECONDS)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = _create_db_engine(cfg.NEXUS_DATABASE_URL)
        session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
        if cfg.NEXUS_AUTO_CREATE_TABLES:
            Base.metadata.create_all(engine)
            _ensure_phase15_columns(engine)
        app.state.engine = engine
        app.state.session_factory = session_factory
        app.state.settings = cfg
        app.state.http_client = callback_client
        app.state.rate_limiter = rate_limiter
        app.state.daily_rate_limiter = daily_rate_limiter
        app.state.snapshot_cache = snapshot_cache
        app.state.ownership_cache = ownership_cache

        async def _reaper_loop() -> None:
            while True:
                try:
                    await asyncio.sleep(cfg.NEXUS_REAPER_INTERVAL_SECONDS)
                    pruned = await asyncio.to_thread(
                        prune_expired_records, session_factory, now=int(clock())
                    )
                    if pruned["listings"] or pruned["telemetry"]:
                        snapshot_cache.invalidate_all()
                    if any(pruned.values()):
                        logger.info("Reaper pruned expired records: %s", pruned)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning("Reaper iteration failed: %s", type(exc).__name__)

        reaper_task = asyncio.create_task(_reaper_loop())
        try:
            yield
        finally:
            reaper_task.cancel()
            with suppress(asyncio.CancelledError):
                await reaper_task
            engine.dispose()

    app = FastAPI(
        title=cfg.NEXUS_TITLE,
        version=__version__,
        lifespan=lifespan,
        docs_url="/api/docs" if cfg.debug else None,
        redoc_url="/api/redoc" if cfg.debug else None,
        openapi_url="/api/openapi.json" if cfg.debug else None,
    )

    app.add_middleware(
        _MaxBodySizeMiddleware,
        paths=_BODY_LIMIT_PATHS,
        max_bytes=_MAX_SIGNED_BODY_BYTES,
    )

    @app.middleware("http")
    async def _security_headers(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        content_type = response.headers.get("content-type", "")
        path = request.url.path
        if "text/html" in content_type and path == "/":
            response.headers["Content-Security-Policy"] = _HTML_CSP
        elif (path.startswith("/api/") or path == "/healthz") and not (
            cfg.debug and "text/html" in content_type and path in ("/api/docs", "/api/redoc")
        ):
            response.headers.setdefault("Content-Security-Policy", _API_CSP)
        return response

    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

    def _check_rate_limit(request: Request, bucket: str, limit: int) -> None:
        client_key = extract_client_key(
            request,
            trusted_proxy_cidrs=cfg.trusted_proxy_cidrs_tuple,
        )
        rate_limiter.check(f"{bucket}:{client_key}", limit=limit, window_seconds=60.0)

    def _check_daily_quota(request: Request, bucket: str, limit: int) -> None:
        client_key = extract_client_key(
            request,
            trusted_proxy_cidrs=cfg.trusted_proxy_cidrs_tuple,
        )
        daily_rate_limiter.check(
            f"{bucket}_daily:{client_key}",
            limit=limit,
            window_seconds=DAILY_WINDOW_SECONDS,
            detail="daily_quota_exceeded",
        )

    def _require_active_listing(session: Session, norm_domain: str, now: int) -> None:
        listing_id = session.scalar(
            select(DirectoryListing.id).where(
                DirectoryListing.domain == norm_domain,
                DirectoryListing.status == "active",
                DirectoryListing.expires_at > now,
            )
        )
        if listing_id is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="listing_not_found",
            )

    def _require_admin(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> None:
        _check_rate_limit(request, "admin", cfg.NEXUS_RATE_LIMIT_ADMIN_PER_MINUTE)
        expected = cfg.NEXUS_ADMIN_TOKEN.strip()
        if not expected:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="admin_token_unconfigured",
            )
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="missing_bearer_token",
                headers={"WWW-Authenticate": "Bearer"},
            )
        supplied = authorization[len("Bearer ") :].strip()
        if not supplied or not hmac.compare_digest(supplied, expected):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="invalid_admin_token",
                headers={"WWW-Authenticate": "Bearer"},
            )

    def _session_factory(request: Request) -> sessionmaker[Session]:
        return request.app.state.session_factory

    async def _verify_origin_ownership(
        *,
        domain: str,
        api_base_url: str,
        expected_sig_pub: bytes,
    ) -> None:
        """SSRF-hardened domain ownership callback to ``/api/v1/info``."""
        info_url = f"{api_base_url}/api/v1/info"
        try:
            resp = await callback_client.get(
                info_url,
                headers={"Accept": "application/json"},
                allowlist=cfg.allowlist_tuple,
                timeout=cfg.NEXUS_CALLBACK_TIMEOUT_SECONDS,
                max_bytes=cfg.NEXUS_CALLBACK_MAX_BYTES,
            )
        except NexusTransportError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"ownership_callback_failed: {exc}",
            ) from exc

        if resp.status_code != 200:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"ownership_callback_http_{resp.status_code}",
            )

        try:
            info = json.loads(resp.content.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="ownership_callback_invalid_json",
            ) from exc

        if not isinstance(info, dict):
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="ownership_callback_invalid_json",
            )

        if info.get("federation_enabled") is not True:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="federation_disabled_on_origin",
            )

        raw_home_domain = info.get("home_domain")
        if not isinstance(raw_home_domain, str) or not raw_home_domain.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="origin_missing_home_domain",
            )
        try:
            origin_home_domain = normalize_card_domain(raw_home_domain)
        except CardVerificationError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="origin_invalid_home_domain",
            ) from exc

        card_host_only = domain.split(":", 1)[0]
        if origin_home_domain != domain and origin_home_domain != card_host_only:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="origin_home_domain_mismatch",
            )

        try:
            origin_pub_bytes = decode_b64_exact(
                info.get("server_sig_public_key"),
                HYBRID_SIG_PUB_LEN,
                "origin.server_sig_public_key",
            )
        except CardVerificationError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="origin_invalid_sig_public_key",
            ) from exc

        if not hmac.compare_digest(origin_pub_bytes, expected_sig_pub):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="origin_sig_public_key_mismatch",
            )

    # ------------------------------------------------------------------
    # Public Health & Web Directory UI
    # ------------------------------------------------------------------

    @app.get("/healthz", tags=["ops"])
    def healthz(request: Request) -> dict[str, Any]:
        sf = _session_factory(request)
        try:
            with sf() as session:
                session.execute(select(1))
        except Exception as exc:
            logger.warning("Database health check failed: %s", type(exc).__name__)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="database_unavailable",
            ) from exc
        return {
            "status": "ok",
            "version": __version__,
            "pqc_suite_version": PQC_SUITE_VERSION,
        }

    @app.get("/", include_in_schema=False)
    def index_page() -> FileResponse:
        return FileResponse(
            _STATIC_DIR / "index.html",
            media_type="text/html; charset=utf-8",
            headers={"Content-Security-Policy": _HTML_CSP},
        )

    # ------------------------------------------------------------------
    # Server Check-In & Self-Unlist
    # ------------------------------------------------------------------

    @app.post("/api/v1/nexus/checkin", response_model=CheckinResponse, tags=["directory"])
    async def checkin_server_card(
        request: Request,
        body: CheckinRequest,
    ) -> CheckinResponse:
        _check_rate_limit(request, "checkin", cfg.NEXUS_RATE_LIMIT_CHECKIN_PER_MINUTE)
        now = int(clock())

        try:
            verified = await asyncio.to_thread(
                verify_server_card_envelope,
                body.card,
                body.signature,
                allowlist=cfg.allowlist_tuple,
                max_ttl_seconds=cfg.NEXUS_MAX_CARD_TTL_SECONDS,
                max_clock_skew_seconds=cfg.NEXUS_CLOCK_SKEW_SECONDS,
                now=now,
            )
        except CardVerificationError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"invalid_server_card: {exc}",
            ) from exc

        parsed_api = urlsplit(verified.api_base_url)
        if parsed_api.query:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="invalid_server_card: api_base_url must not contain query parameters",
            )

        if body.admin_contact and not cfg.NEXUS_SECRET_KEY.strip():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="contact_encryption_unavailable",
            )

        sf = _session_factory(request)

        def _check_preconditions() -> None:
            with sf() as session:
                existing = session.scalar(
                    select(DirectoryListing).where(DirectoryListing.domain == verified.domain)
                )
                if existing is not None:
                    if existing.status == "delisted":
                        raise HTTPException(
                            status_code=status.HTTP_403_FORBIDDEN,
                            detail="domain_delisted",
                        )
                    if verified.issued_at < existing.issued_at:
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail="stale_server_card",
                        )
                    if (
                        existing.community_id is not None
                        and existing.community_id != verified.community_id
                    ):
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail="community_id_mismatch",
                        )
                if verified.community_id is not None:
                    others = list(
                        session.scalars(
                            select(DirectoryListing)
                            .where(
                                DirectoryListing.community_id == verified.community_id,
                                DirectoryListing.domain != verified.domain,
                            )
                            .order_by(
                                DirectoryListing.created_at.asc(),
                                DirectoryListing.domain.asc(),
                            )
                        )
                    )
                    if others:
                        if any(other.status == "delisted" for other in others):
                            raise HTTPException(
                                status_code=status.HTTP_403_FORBIDDEN,
                                detail="community_delisted",
                            )
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail="community_id_already_registered",
                        )

        await asyncio.to_thread(_check_preconditions)

        # Skip callback if domain ownership was verified within the last 12h with
        # identical (domain, api_base_url, server_sig_public_key).
        callback_verified = ownership_cache.is_fresh(
            verified.domain,
            verified.api_base_url,
            verified.server_sig_public_key,
            now,
        )
        if not callback_verified:
            await _verify_origin_ownership(
                domain=verified.domain,
                api_base_url=verified.api_base_url,
                expected_sig_pub=verified.server_sig_public_key,
            )

        contact_stored = False
        encrypted_contact: tuple[bytes, bytes] | None = None
        clear_contact = body.admin_contact == ""
        if body.admin_contact:
            encrypted_contact = await asyncio.to_thread(
                encrypt_admin_contact,
                cfg.NEXUS_SECRET_KEY,
                verified.domain,
                body.admin_contact,
            )

        envelope_payload = {
            "card": verified.card,
            "signature": verified.signature_b64,
        }

        def _upsert_listing() -> bool:
            with sf() as session:
                listing = session.scalar(
                    select(DirectoryListing).where(DirectoryListing.domain == verified.domain)
                )
                if listing is not None:
                    if listing.status == "delisted":
                        raise HTTPException(
                            status_code=status.HTTP_403_FORBIDDEN,
                            detail="domain_delisted",
                        )
                    if verified.issued_at < listing.issued_at:
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail="stale_server_card",
                        )
                    if (
                        listing.community_id is not None
                        and listing.community_id != verified.community_id
                    ):
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail="community_id_mismatch",
                        )
                if verified.community_id is not None:
                    others = list(
                        session.scalars(
                            select(DirectoryListing)
                            .where(
                                DirectoryListing.community_id == verified.community_id,
                                DirectoryListing.domain != verified.domain,
                            )
                            .order_by(
                                DirectoryListing.created_at.asc(),
                                DirectoryListing.domain.asc(),
                            )
                        )
                    )
                    if others:
                        if any(other.status == "delisted" for other in others):
                            raise HTTPException(
                                status_code=status.HTTP_403_FORBIDDEN,
                                detail="community_delisted",
                            )
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail="community_id_already_registered",
                        )
                if listing is None:
                    listing = DirectoryListing(
                        domain=verified.domain,
                        api_base_url=verified.api_base_url,
                        community_name=verified.community_name,
                        description=verified.description,
                        tags_json=list(verified.tags),
                        public_link=verified.public_link,
                        require_invite=verified.require_invite,
                        server_sig_public_key=verified.server_sig_public_key,
                        server_sig_fingerprint_sha384=verified.server_sig_fingerprint_sha384,
                        listed_rooms_json=verified.listed_rooms,
                        linked_portals_json=list(verified.linked_portals),
                        card_envelope_json=envelope_payload,
                        community_id=verified.community_id,
                        migration_seq=0,
                        status="active",
                        delist_reason=None,
                        issued_at=verified.issued_at,
                        expires_at=verified.expires_at,
                        verified_at=now,
                        last_checkin_at=now,
                        created_at=now,
                        updated_at=now,
                    )
                    session.add(listing)
                    try:
                        session.flush()
                    except IntegrityError as exc:
                        session.rollback()
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail="community_id_already_registered"
                            if verified.community_id is not None
                            else "listing_conflict",
                        ) from exc
                else:
                    listing.api_base_url = verified.api_base_url
                    listing.community_name = verified.community_name
                    listing.description = verified.description
                    listing.tags_json = list(verified.tags)
                    listing.public_link = verified.public_link
                    listing.require_invite = verified.require_invite
                    listing.server_sig_public_key = verified.server_sig_public_key
                    listing.server_sig_fingerprint_sha384 = verified.server_sig_fingerprint_sha384
                    listing.listed_rooms_json = verified.listed_rooms
                    listing.linked_portals_json = list(verified.linked_portals)
                    listing.card_envelope_json = envelope_payload
                    if verified.community_id is not None:
                        listing.community_id = verified.community_id
                    listing.issued_at = verified.issued_at
                    listing.expires_at = verified.expires_at
                    listing.verified_at = now
                    listing.last_checkin_at = now
                    listing.updated_at = now

                stored = False
                if clear_contact:
                    session.execute(
                        delete(AdminContactInternal).where(
                            AdminContactInternal.domain == verified.domain
                        )
                    )
                    stored = False
                elif encrypted_contact is not None:
                    ct, nonce = encrypted_contact
                    contact_row = session.scalar(
                        select(AdminContactInternal).where(
                            AdminContactInternal.domain == verified.domain
                        )
                    )
                    if contact_row is None:
                        contact_row = AdminContactInternal(
                            domain=verified.domain,
                            contact_ciphertext=ct,
                            contact_nonce=nonce,
                            updated_at=now,
                        )
                        session.add(contact_row)
                    else:
                        contact_row.contact_ciphertext = ct
                        contact_row.contact_nonce = nonce
                        contact_row.updated_at = now
                    stored = True

                session.commit()
                return stored

        contact_stored = await asyncio.to_thread(_upsert_listing)
        if not callback_verified:
            ownership_cache.set(
                verified.domain,
                verified.api_base_url,
                verified.server_sig_public_key,
                now,
            )
        snapshot_cache.invalidate_all()
        return CheckinResponse(
            domain=verified.domain,
            expires_at=format_utc_iso(verified.expires_at),
            verified_at=now,
            admin_contact_stored=contact_stored,
            community_id=verified.community_id,
        )

    @app.post("/api/v1/nexus/migrate", response_model=MigrationResponse, tags=["directory"])
    async def migrate_community(
        request: Request,
        body: MigrationRequest,
    ) -> MigrationResponse:
        _check_rate_limit(request, "migrate", cfg.NEXUS_RATE_LIMIT_MIGRATE_PER_MINUTE)
        now = int(clock())

        try:
            verified = await asyncio.to_thread(
                verify_migration_certificate,
                body.cert_payload,
                body.stewards,
                body.quorum_sigs,
                allowlist=cfg.allowlist_tuple,
                max_clock_skew_seconds=cfg.NEXUS_CLOCK_SKEW_SECONDS,
                now=now,
            )
        except CardVerificationError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"invalid_migration_certificate: {exc}",
            ) from exc

        sf = _session_factory(request)

        def _validate_migration_state(
            session: Session,
            *,
            for_update: bool = False,
        ) -> DirectoryListing:
            stmt = (
                select(DirectoryListing)
                .where(DirectoryListing.community_id == verified.community_id)
                .order_by(
                    DirectoryListing.migration_seq.desc(),
                    DirectoryListing.updated_at.desc(),
                    DirectoryListing.domain.asc(),
                )
            )
            if for_update:
                stmt = stmt.with_for_update()
            matches = list(session.scalars(stmt))
            if not matches:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="community_not_found",
                )
            if any(row.status == "delisted" for row in matches):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="community_delisted",
                )
            if len(matches) > 1:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="community_id_conflict",
                )
            listing = matches[0]
            if listing.status != "active":
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="community_not_active",
                )
            if verified.monotonic_seq <= listing.migration_seq:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="stale_migration_seq",
                )
            if verified.old_domain != listing.domain:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="old_domain_mismatch",
                )
            if verified.new_domain != verified.old_domain:
                target = session.scalar(
                    select(DirectoryListing).where(
                        DirectoryListing.domain == verified.new_domain
                    )
                )
                if target is not None:
                    if target.status == "delisted":
                        raise HTTPException(
                            status_code=status.HTTP_403_FORBIDDEN,
                            detail="target_domain_delisted",
                        )
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="target_domain_already_occupied",
                    )
            return listing

        def _check_preconditions() -> None:
            with sf() as session:
                _validate_migration_state(session)
                if verified.new_domain != verified.old_domain and not cfg.NEXUS_SECRET_KEY.strip():
                    has_contact = (
                        session.scalar(
                            select(AdminContactInternal.id).where(
                                AdminContactInternal.domain == verified.old_domain
                            )
                        )
                        is not None
                    )
                    if has_contact:
                        logger.warning(
                            "NEXUS_SECRET_KEY is missing; preserving admin contact and "
                            "deferring migration %s -> %s",
                            verified.old_domain,
                            verified.new_domain,
                        )
                        raise HTTPException(
                            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                            detail="contact_reencryption_unavailable",
                        )

        await asyncio.to_thread(_check_preconditions)

        # Always actively probe the new origin to prove domain & key ownership.
        await _verify_origin_ownership(
            domain=verified.new_domain,
            api_base_url=verified.new_api_base_url,
            expected_sig_pub=verified.new_server_sig_public_key,
        )

        def _commit_migration() -> int:
            with sf() as session:
                listing = _validate_migration_state(session, for_update=True)
                domain_changed = verified.new_domain != verified.old_domain

                reencrypted_contact: tuple[bytes, bytes] | None = None
                if domain_changed:
                    contact_row = session.scalar(
                        select(AdminContactInternal).where(
                            AdminContactInternal.domain == verified.old_domain
                        )
                    )
                    if contact_row is not None:
                        if not cfg.NEXUS_SECRET_KEY.strip():
                            logger.warning(
                                "NEXUS_SECRET_KEY is missing; preserving admin contact and "
                                "deferring migration %s -> %s",
                                verified.old_domain,
                                verified.new_domain,
                            )
                            raise HTTPException(
                                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                                detail="contact_reencryption_unavailable",
                            )
                        try:
                            plain_contact = decrypt_admin_contact(
                                cfg.NEXUS_SECRET_KEY,
                                verified.old_domain,
                                contact_row.contact_ciphertext,
                                contact_row.contact_nonce,
                            )
                            reencrypted_contact = encrypt_admin_contact(
                                cfg.NEXUS_SECRET_KEY,
                                verified.new_domain,
                                plain_contact,
                            )
                        except NexusCryptoError as exc:
                            logger.warning(
                                "Could not re-encrypt admin contact during migration %s -> %s; "
                                "preserving existing contact row",
                                verified.old_domain,
                                verified.new_domain,
                            )
                            raise HTTPException(
                                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                                detail="contact_reencryption_unavailable",
                            ) from exc
                        # Remove FK child row before updating parent domain (SQLite FK safety).
                        session.delete(contact_row)
                        session.flush()

                old_envelope = dict(listing.card_envelope_json or {})
                migrated_card = dict(old_envelope.get("card") or {})
                migrated_card["domain"] = verified.new_domain
                migrated_card["api_base_url"] = verified.new_api_base_url
                migrated_card["server_sig_public_key"] = base64.b64encode(
                    verified.new_server_sig_public_key
                ).decode("ascii")
                migrated_card["server_sig_fingerprint_sha384"] = (
                    verified.new_server_sig_fingerprint_sha384
                )
                migrated_card["community_id"] = verified.community_id
                if domain_changed:
                    public_link = migrated_card.get("public_link")
                    if isinstance(public_link, str):
                        pl_host = (urlsplit(public_link).hostname or "").strip().lower().rstrip(".")
                        if pl_host == verified.old_domain or pl_host.endswith(
                            f".{verified.old_domain}"
                        ):
                            migrated_card["public_link"] = None
                            listing.public_link = None

                listing.domain = verified.new_domain
                listing.api_base_url = verified.new_api_base_url
                listing.server_sig_public_key = verified.new_server_sig_public_key
                listing.server_sig_fingerprint_sha384 = (
                    verified.new_server_sig_fingerprint_sha384
                )
                listing.card_envelope_json = {
                    "card": migrated_card,
                    "signature": None,
                    "migrated_from": verified.old_domain,
                    "awaiting_checkin": True,
                    "migration_seq": verified.monotonic_seq,
                }
                listing.migration_seq = verified.monotonic_seq
                listing.verified_at = now
                listing.updated_at = now

                try:
                    session.flush()
                except IntegrityError as exc:
                    session.rollback()
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="target_domain_already_occupied",
                    ) from exc

                if domain_changed and reencrypted_contact is not None:
                    ct, nonce = reencrypted_contact
                    session.add(
                        AdminContactInternal(
                            domain=verified.new_domain,
                            contact_ciphertext=ct,
                            contact_nonce=nonce,
                            updated_at=now,
                        )
                    )

                updated_portal_refs = 0
                if domain_changed:
                    other_active = session.scalars(
                        select(DirectoryListing).where(
                            DirectoryListing.status == "active",
                            DirectoryListing.id != listing.id,
                        )
                    ).all()
                    for other in other_active:
                        portals = list(other.linked_portals_json or ())
                        if verified.old_domain in portals:
                            new_portals: list[str] = []
                            seen_p: set[str] = set()
                            for peer in portals:
                                mapped = (
                                    verified.new_domain if peer == verified.old_domain else peer
                                )
                                if mapped not in seen_p:
                                    seen_p.add(mapped)
                                    new_portals.append(mapped)
                            other.linked_portals_json = new_portals
                            other.updated_at = now
                            updated_portal_refs += 1

                session.commit()
                return updated_portal_refs

        updated_portal_refs = await asyncio.to_thread(_commit_migration)
        ownership_cache.invalidate(verified.old_domain)
        ownership_cache.invalidate(verified.new_domain)
        snapshot_cache.invalidate_all()
        return MigrationResponse(
            community_id=verified.community_id,
            old_domain=verified.old_domain,
            new_domain=verified.new_domain,
            new_api_base_url=verified.new_api_base_url,
            migration_seq=verified.monotonic_seq,
            updated_portal_refs=updated_portal_refs,
        )

    @app.delete(
        "/api/v1/nexus/listings/{domain}",
        response_model=UnlistResponse,
        tags=["directory"],
    )
    async def unlist_server(
        domain: str,
        body: UnlistProofRequest,
        request: Request,
    ) -> UnlistResponse:
        _check_rate_limit(request, "unlist", cfg.NEXUS_RATE_LIMIT_UNLIST_PER_MINUTE)
        now = int(clock())
        try:
            norm_domain = normalize_card_domain(domain)
        except CardVerificationError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"invalid_domain: {exc}",
            ) from exc

        sf = _session_factory(request)

        def _load_listing_key() -> bytes:
            with sf() as session:
                listing = session.scalar(
                    select(DirectoryListing).where(DirectoryListing.domain == norm_domain)
                )
                if listing is None:
                    raise HTTPException(
                        status_code=status.HTTP_404_NOT_FOUND,
                        detail="listing_not_found",
                    )
                if listing.status == "delisted":
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="domain_delisted",
                    )
                return bytes(listing.server_sig_public_key)

        stored_sig_pub = await asyncio.to_thread(_load_listing_key)

        try:
            _, nonce, _ = await asyncio.to_thread(
                verify_unlist_proof,
                action=body.action,
                domain=body.domain,
                timestamp=body.timestamp,
                nonce=body.nonce,
                signature_b64=body.signature,
                expected_domain=norm_domain,
                stored_sig_pub=stored_sig_pub,
                max_clock_skew_seconds=cfg.NEXUS_CLOCK_SKEW_SECONDS,
                now=now,
            )
        except CardVerificationError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"invalid_unlist_proof: {exc}",
            ) from exc

        def _commit_unlist() -> None:
            with sf() as session:
                listing = session.scalar(
                    select(DirectoryListing).where(DirectoryListing.domain == norm_domain)
                )
                if listing is None:
                    raise HTTPException(
                        status_code=status.HTTP_404_NOT_FOUND,
                        detail="listing_not_found",
                    )
                if listing.status == "delisted":
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="domain_delisted",
                    )
                # Opportunistically purge expired replay nonces
                session.execute(
                    delete(UnlistReplayNonce).where(UnlistReplayNonce.expires_at <= now)
                )
                nonce_hash = hashlib.sha384(f"{norm_domain}|{nonce}".encode()).hexdigest()
                replay_entry = UnlistReplayNonce(
                    nonce_hash=nonce_hash,
                    domain=norm_domain,
                    expires_at=now + (cfg.NEXUS_CLOCK_SKEW_SECONDS * 2),
                    created_at=now,
                )
                session.add(replay_entry)
                try:
                    session.flush()
                except IntegrityError as exc:
                    session.rollback()
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="nonce_replayed",
                    ) from exc

                session.execute(
                    delete(AdminContactInternal).where(
                        AdminContactInternal.domain == norm_domain
                    )
                )
                session.delete(listing)
                session.commit()

        await asyncio.to_thread(_commit_unlist)
        ownership_cache.invalidate(norm_domain)
        snapshot_cache.invalidate_all()
        return UnlistResponse(domain=norm_domain)

    # ------------------------------------------------------------------
    # Public Directory & Campsite Relay
    # ------------------------------------------------------------------

    @app.get("/api/v1/nexus/directory", response_model=DirectoryResponse, tags=["directory"])
    def get_directory(
        request: Request,
        q: str | None = Query(default=None, max_length=128),
        tag: str | None = Query(default=None, max_length=32),
        theme: str | None = Query(default=None, max_length=64),
        min_open_seats: int | None = Query(default=None, ge=0, le=1024),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> DirectoryResponse:
        _check_rate_limit(request, "directory", cfg.NEXUS_RATE_LIMIT_DIRECTORY_PER_MINUTE)
        now = int(clock())
        snap = snapshot_cache.get_directory(now)
        if snap is None:
            sf = _session_factory(request)
            with sf() as session:
                rows = list(
                    session.scalars(
                        select(DirectoryListing)
                        .where(
                            DirectoryListing.status == "active",
                            DirectoryListing.expires_at > now,
                        )
                        .order_by(DirectoryListing.domain.asc())
                    )
                )
            items = tuple(
                _DirectorySnapshotItem(
                    domain=row.domain,
                    tags_lower=frozenset(t.lower() for t in (row.tags_json or ())),
                    listed_rooms_json=tuple(row.listed_rooms_json or ()),
                    linked_portals_json=tuple(row.linked_portals_json or ()),
                    card_envelope_json=row.card_envelope_json,
                    search_haystack=" ".join(
                        [
                            row.domain,
                            row.community_name,
                            row.description,
                            " ".join(row.tags_json or ()),
                        ]
                    ).lower(),
                    expires_at=row.expires_at,
                )
                for row in rows
            )
            all_edges = tuple(_compute_mutual_edges(items))
            generated_at = format_utc_iso(now)
            snapshot_cache.set_directory(items, all_edges, generated_at, now)
        else:
            items = snap.items
            all_edges = snap.all_edges
            generated_at = snap.generated_at

        q_norm = q.strip().lower() if q else ""
        tag_norm = tag.strip().lower() if tag else ""
        theme_norm = theme.strip().lower() if theme else ""
        has_filters = bool(q_norm or tag_norm or theme_norm or min_open_seats is not None)

        if not has_filters:
            filtered = items
            edges = list(all_edges)
        else:
            filtered_list: list[_DirectorySnapshotItem] = []
            for item in items:
                if q_norm and q_norm not in item.search_haystack:
                    continue
                if tag_norm and tag_norm not in item.tags_lower:
                    continue
                rooms = item.listed_rooms_json
                if theme_norm and not any(
                    theme_norm == _room_theme(r) or theme_norm in _room_theme(r)
                    for r in rooms
                    if isinstance(r, dict)
                ):
                    continue
                if min_open_seats is not None and not any(
                    _room_open_seats(r) >= min_open_seats for r in rooms if isinstance(r, dict)
                ):
                    continue
                filtered_list.append(item)
            filtered = tuple(filtered_list)
            edges = _compute_mutual_edges(filtered)

        total = len(filtered)
        page = filtered[offset : offset + limit]
        # Only return verified PQ-signed envelopes; zero private fields ever appear here.
        cards = [item.card_envelope_json for item in page]
        return DirectoryResponse(
            cards=cards,
            edges=edges,
            total=total,
            limit=limit,
            offset=offset,
            generated_at=generated_at,
        )

    # ------------------------------------------------------------------
    # Anonymous Zero-PII Telemetry
    # ------------------------------------------------------------------

    @app.post(
        "/api/v1/nexus/telemetry",
        response_model=TelemetryAckResponse,
        tags=["telemetry"],
    )
    def submit_telemetry(
        body: TelemetryPayload,
        request: Request,
        x_campfire_domain: str | None = Header(default=None, alias="X-Campfire-Domain"),
    ) -> TelemetryAckResponse:
        _check_rate_limit(request, "telemetry", cfg.NEXUS_RATE_LIMIT_TELEMETRY_PER_MINUTE)
        _check_daily_quota(request, "telemetry", cfg.telemetry_daily_quota_per_ip)
        now = int(clock())
        # Optional X-Campfire-Domain is an unauthenticated hint: never persisted in
        # telemetry_reports (zero-PII invariant) and checked under rate/daily quotas.
        norm_domain: str | None = None
        if x_campfire_domain is not None:
            try:
                norm_domain = normalize_card_domain(x_campfire_domain)
            except CardVerificationError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"invalid_domain: {exc}",
                ) from exc
        sf = _session_factory(request)
        with sf() as session:
            if norm_domain is not None:
                _require_active_listing(session, norm_domain, now)
            existing = session.scalar(
                select(TelemetryReport).where(
                    TelemetryReport.install_hash == body.install_hash
                )
            )
            if existing is None:
                session.add(
                    TelemetryReport(
                        install_hash=body.install_hash,
                        server_version=body.server_version,
                        os_name=body.os_name,
                        arch=body.arch,
                        active_campfire_rooms=body.active_campfire_rooms,
                        occupancy_bucket=body.occupancy_bucket,
                        feature_flags_json=list(body.feature_flags),
                        reported_at=now,
                    )
                )
            else:
                existing.server_version = body.server_version
                existing.os_name = body.os_name
                existing.arch = body.arch
                existing.active_campfire_rooms = body.active_campfire_rooms
                existing.occupancy_bucket = body.occupancy_bucket
                existing.feature_flags_json = list(body.feature_flags)
                existing.reported_at = now
            session.commit()
        snapshot_cache.invalidate_telemetry()
        return TelemetryAckResponse(reported_at=now)

    @app.get(
        "/api/v1/nexus/telemetry/summary",
        response_model=TelemetrySummaryResponse,
        tags=["telemetry"],
    )
    def telemetry_summary(request: Request) -> TelemetrySummaryResponse:
        _check_rate_limit(
            request, "telemetry_summary", cfg.NEXUS_RATE_LIMIT_TELEMETRY_SUMMARY_PER_MINUTE
        )
        now = int(clock())
        cached = snapshot_cache.get_telemetry(now)
        if cached is not None:
            return cached

        cutoff = now - _TELEMETRY_WINDOW_SECONDS
        sf = _session_factory(request)
        with sf() as session:
            total_installs_raw, total_rooms_raw = session.execute(
                select(
                    func.count(TelemetryReport.id),
                    func.coalesce(func.sum(TelemetryReport.active_campfire_rooms), 0),
                ).where(TelemetryReport.reported_at >= cutoff)
            ).one()
            active_listed = int(
                session.scalar(
                    select(func.count(DirectoryListing.id)).where(
                        DirectoryListing.status == "active",
                        DirectoryListing.expires_at > now,
                    )
                )
                or 0
            )
            version_rows = session.execute(
                select(TelemetryReport.server_version, func.count(TelemetryReport.id))
                .where(TelemetryReport.reported_at >= cutoff)
                .group_by(TelemetryReport.server_version)
            ).all()
            os_rows = session.execute(
                select(TelemetryReport.os_name, func.count(TelemetryReport.id))
                .where(TelemetryReport.reported_at >= cutoff)
                .group_by(TelemetryReport.os_name)
            ).all()
            arch_rows = session.execute(
                select(TelemetryReport.arch, func.count(TelemetryReport.id))
                .where(TelemetryReport.reported_at >= cutoff)
                .group_by(TelemetryReport.arch)
            ).all()
            bucket_rows = session.execute(
                select(TelemetryReport.occupancy_bucket, func.count(TelemetryReport.id))
                .where(TelemetryReport.reported_at >= cutoff)
                .group_by(TelemetryReport.occupancy_bucket)
            ).all()
            flags = _aggregate_feature_flags_sql(session, cutoff)

        buckets: dict[str, int] = {b: 0 for b in _OCCUPANCY_BUCKETS}
        for bucket_name, count in bucket_rows:
            if bucket_name in buckets:
                buckets[bucket_name] = int(count)

        response = TelemetrySummaryResponse(
            total_reporting_installs=int(total_installs_raw or 0),
            active_listed_servers=active_listed,
            total_active_campfire_rooms=int(total_rooms_raw or 0),
            server_versions={
                str(v): int(c) for v, c in sorted(version_rows, key=lambda r: str(r[0]))
            },
            os_names={str(v): int(c) for v, c in sorted(os_rows, key=lambda r: str(r[0]))},
            architectures={str(v): int(c) for v, c in sorted(arch_rows, key=lambda r: str(r[0]))},
            occupancy_buckets=buckets,
            feature_flags=flags,
            window_seconds=_TELEMETRY_WINDOW_SECONDS,
            generated_at=now,
        )
        snapshot_cache.set_telemetry(response, now)
        return response

    # ------------------------------------------------------------------
    # Public Abuse Reporting
    # ------------------------------------------------------------------

    @app.post(
        "/api/v1/nexus/reports",
        response_model=AbuseReportResponse,
        status_code=status.HTTP_201_CREATED,
        tags=["moderation"],
    )
    def create_abuse_report(
        body: AbuseReportRequest,
        request: Request,
    ) -> AbuseReportResponse:
        _check_rate_limit(request, "report", cfg.NEXUS_RATE_LIMIT_REPORT_PER_MINUTE)
        _check_daily_quota(request, "report", cfg.reports_daily_quota_per_ip)
        now = int(clock())
        try:
            norm_domain = normalize_card_domain(body.domain)
        except CardVerificationError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"invalid_domain: {exc}",
            ) from exc

        sf = _session_factory(request)
        with sf() as session:
            _require_active_listing(session, norm_domain, now)
            report = AbuseReport(
                domain=norm_domain,
                reason=body.reason.strip(),
                details=body.details.strip(),
                status="open",
                created_at=now,
            )
            session.add(report)
            session.commit()
            session.refresh(report)
        return AbuseReportResponse(
            id=str(report.id),
            domain=report.domain,
            status=report.status,
            created_at=report.created_at,
        )

    # ------------------------------------------------------------------
    # Admin Moderation (Bearer NEXUS_ADMIN_TOKEN, constant-time compare)
    # ------------------------------------------------------------------

    @app.get(
        "/api/v1/nexus/admin/reports",
        response_model=AdminReportsResponse,
        dependencies=[Depends(_require_admin)],
        tags=["admin"],
    )
    def admin_list_reports(
        request: Request,
        status_filter: str | None = Query(default=None, alias="status", max_length=24),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> AdminReportsResponse:
        sf = _session_factory(request)
        with sf() as session:
            stmt = select(AbuseReport).order_by(AbuseReport.created_at.desc())
            if status_filter:
                stmt = stmt.where(AbuseReport.status == status_filter.strip().lower())
            rows = list(session.scalars(stmt.limit(limit)))
        items = [
            AdminReportItem(
                id=str(row.id),
                domain=row.domain,
                reason=row.reason,
                details=row.details,
                status=row.status,
                created_at=row.created_at,
            )
            for row in rows
        ]
        return AdminReportsResponse(reports=items, total=len(items))

    @app.post(
        "/api/v1/nexus/admin/listings/{domain}/delist",
        response_model=AdminListingStatusResponse,
        dependencies=[Depends(_require_admin)],
        tags=["admin"],
    )
    def admin_delist_listing(
        domain: str,
        body: AdminDelistRequest,
        request: Request,
    ) -> AdminListingStatusResponse:
        now = int(clock())
        try:
            norm_domain = normalize_card_domain(domain)
        except CardVerificationError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"invalid_domain: {exc}",
            ) from exc

        sf = _session_factory(request)
        with sf() as session:
            listing = session.scalar(
                select(DirectoryListing).where(DirectoryListing.domain == norm_domain)
            )
            if listing is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="listing_not_found",
                )
            listing.status = "delisted"
            listing.delist_reason = body.reason.strip()
            listing.updated_at = now
            session.commit()
            reason = listing.delist_reason
        ownership_cache.invalidate(norm_domain)
        snapshot_cache.invalidate_all()
        return AdminListingStatusResponse(
            domain=norm_domain,
            status="delisted",
            reason=reason,
            updated_at=now,
        )

    @app.post(
        "/api/v1/nexus/admin/listings/{domain}/relist",
        response_model=AdminListingStatusResponse,
        dependencies=[Depends(_require_admin)],
        tags=["admin"],
    )
    def admin_relist_listing(
        domain: str,
        request: Request,
    ) -> AdminListingStatusResponse:
        now = int(clock())
        try:
            norm_domain = normalize_card_domain(domain)
        except CardVerificationError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"invalid_domain: {exc}",
            ) from exc

        sf = _session_factory(request)
        with sf() as session:
            listing = session.scalar(
                select(DirectoryListing).where(DirectoryListing.domain == norm_domain)
            )
            if listing is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="listing_not_found",
                )
            listing.status = "active"
            listing.delist_reason = None
            listing.updated_at = now
            session.commit()
        ownership_cache.invalidate(norm_domain)
        snapshot_cache.invalidate_all()
        return AdminListingStatusResponse(
            domain=norm_domain,
            status="active",
            reason=None,
            updated_at=now,
        )

    @app.get(
        "/api/v1/nexus/admin/listings/{domain}/contact",
        response_model=AdminContactResponse,
        dependencies=[Depends(_require_admin)],
        tags=["admin"],
    )
    def admin_get_contact(
        domain: str,
        request: Request,
    ) -> AdminContactResponse:
        try:
            norm_domain = normalize_card_domain(domain)
        except CardVerificationError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"invalid_domain: {exc}",
            ) from exc

        sf = _session_factory(request)
        with sf() as session:
            listing = session.scalar(
                select(DirectoryListing).where(DirectoryListing.domain == norm_domain)
            )
            if listing is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="listing_not_found",
                )
            contact_row = session.scalar(
                select(AdminContactInternal).where(
                    AdminContactInternal.domain == norm_domain
                )
            )
            if contact_row is None:
                return AdminContactResponse(
                    domain=norm_domain,
                    admin_contact=None,
                    updated_at=None,
                )
            try:
                contact = decrypt_admin_contact(
                    cfg.NEXUS_SECRET_KEY,
                    norm_domain,
                    contact_row.contact_ciphertext,
                    contact_row.contact_nonce,
                )
            except NexusCryptoError as exc:
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail="contact_decryption_failed",
                ) from exc
            return AdminContactResponse(
                domain=norm_domain,
                admin_contact=contact,
                updated_at=contact_row.updated_at,
            )

    return app


app = create_app()
