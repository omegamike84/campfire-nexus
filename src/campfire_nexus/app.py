"""FastAPI application factory and routes for campfire-nexus."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import time
from collections import Counter
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import create_engine, delete, event, func, select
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
    verify_server_card_envelope,
    verify_unlist_proof,
)
from campfire_nexus.rate_limit import SlidingWindowRateLimiter, extract_client_key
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


def _create_db_engine(database_url: str) -> Engine:
    is_sqlite = database_url.startswith("sqlite")
    connect_args = {"check_same_thread": False} if is_sqlite else {}
    engine = create_engine(database_url, connect_args=connect_args, pool_pre_ping=not is_sqlite)
    if is_sqlite:

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_conn: Any, _record: Any) -> None:
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return engine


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


def _compute_mutual_edges(listings: list[DirectoryListing]) -> list[DirectoryEdge]:
    portal_map: dict[str, set[str]] = {
        listing.domain: set(listing.linked_portals_json or ()) for listing in listings
    }
    edges: list[DirectoryEdge] = []
    domains = sorted(portal_map.keys())
    for idx, src in enumerate(domains):
        src_peers = portal_map[src]
        for dst in domains[idx + 1 :]:
            if dst in src_peers and src in portal_map[dst]:
                edges.append(DirectoryEdge(source=src, target=dst))
    return edges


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

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = _create_db_engine(cfg.NEXUS_DATABASE_URL)
        session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
        if cfg.NEXUS_AUTO_CREATE_TABLES:
            Base.metadata.create_all(engine)
        app.state.engine = engine
        app.state.session_factory = session_factory
        app.state.settings = cfg
        app.state.http_client = callback_client
        app.state.rate_limiter = rate_limiter
        try:
            yield
        finally:
            engine.dispose()

    app = FastAPI(
        title=cfg.NEXUS_TITLE,
        version=__version__,
        lifespan=lifespan,
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
        redoc_url=None,
    )

    @app.middleware("http")
    async def _security_headers(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        content_type = response.headers.get("content-type", "")
        if "text/html" in content_type and request.url.path == "/":
            response.headers["Content-Security-Policy"] = _HTML_CSP
        return response

    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

    def _require_admin(
        authorization: str | None = Header(default=None),
    ) -> None:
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

    def _check_rate_limit(request: Request, bucket: str, limit: int) -> None:
        client_key = extract_client_key(
            request, trust_proxy_headers=cfg.NEXUS_TRUST_PROXY_HEADERS
        )
        rate_limiter.check(f"{bucket}:{client_key}", limit=limit, window_seconds=60.0)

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

        await asyncio.to_thread(_check_preconditions)

        # SSRF-hardened domain ownership callback to /api/v1/info
        info_url = f"{verified.api_base_url}/api/v1/info"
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

        card_host_only = verified.domain.split(":", 1)[0]
        if origin_home_domain != verified.domain and origin_home_domain != card_host_only:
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

        if not hmac.compare_digest(origin_pub_bytes, verified.server_sig_public_key):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="origin_sig_public_key_mismatch",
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
                    session.flush()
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
        return CheckinResponse(
            domain=verified.domain,
            expires_at=format_utc_iso(verified.expires_at),
            verified_at=now,
            admin_contact_stored=contact_stored,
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
        limit: int = Query(default=100, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> DirectoryResponse:
        now = int(clock())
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

        q_norm = q.strip().lower() if q else ""
        tag_norm = tag.strip().lower() if tag else ""
        theme_norm = theme.strip().lower() if theme else ""

        filtered: list[DirectoryListing] = []
        for row in rows:
            if q_norm:
                haystack = " ".join(
                    [
                        row.domain,
                        row.community_name,
                        row.description,
                        " ".join(row.tags_json or ()),
                    ]
                ).lower()
                if q_norm not in haystack:
                    continue
            if tag_norm and tag_norm not in [t.lower() for t in (row.tags_json or ())]:
                continue
            rooms = row.listed_rooms_json or []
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
            filtered.append(row)

        total = len(filtered)
        page = filtered[offset : offset + limit]
        # Only return verified PQ-signed envelopes; zero private fields ever appear here.
        cards = [row.card_envelope_json for row in page]
        edges = _compute_mutual_edges(filtered)
        return DirectoryResponse(
            cards=cards,
            edges=edges,
            total=total,
            generated_at=format_utc_iso(now),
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
    ) -> TelemetryAckResponse:
        _check_rate_limit(request, "telemetry", cfg.NEXUS_RATE_LIMIT_TELEMETRY_PER_MINUTE)
        now = int(clock())
        sf = _session_factory(request)
        with sf() as session:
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
        return TelemetryAckResponse(reported_at=now)

    @app.get(
        "/api/v1/nexus/telemetry/summary",
        response_model=TelemetrySummaryResponse,
        tags=["telemetry"],
    )
    def telemetry_summary(request: Request) -> TelemetrySummaryResponse:
        now = int(clock())
        cutoff = now - _TELEMETRY_WINDOW_SECONDS
        sf = _session_factory(request)
        with sf() as session:
            reports = list(
                session.scalars(
                    select(TelemetryReport).where(TelemetryReport.reported_at >= cutoff)
                )
            )
            active_listed = int(
                session.scalar(
                    select(func.count(DirectoryListing.id)).where(
                        DirectoryListing.status == "active",
                        DirectoryListing.expires_at > now,
                    )
                )
                or 0
            )

        versions: Counter[str] = Counter()
        os_names: Counter[str] = Counter()
        archs: Counter[str] = Counter()
        buckets: dict[str, int] = {b: 0 for b in _OCCUPANCY_BUCKETS}
        flags: Counter[str] = Counter()
        total_rooms = 0

        for report in reports:
            versions[report.server_version] += 1
            os_names[report.os_name] += 1
            archs[report.arch] += 1
            total_rooms += report.active_campfire_rooms
            if report.occupancy_bucket in buckets:
                buckets[report.occupancy_bucket] += 1
            raw_flags = report.feature_flags_json or []
            if isinstance(raw_flags, list):
                for flag_name in raw_flags:
                    if isinstance(flag_name, str) and flag_name:
                        flags[flag_name] += 1
            elif isinstance(raw_flags, dict):
                for flag_name, enabled in raw_flags.items():
                    if enabled is True and isinstance(flag_name, str) and flag_name:
                        flags[flag_name] += 1

        return TelemetrySummaryResponse(
            total_reporting_installs=len(reports),
            active_listed_servers=active_listed,
            total_active_campfire_rooms=total_rooms,
            server_versions=dict(sorted(versions.items())),
            os_names=dict(sorted(os_names.items())),
            architectures=dict(sorted(archs.items())),
            occupancy_buckets=buckets,
            feature_flags=dict(sorted(flags.items())),
            window_seconds=_TELEMETRY_WINDOW_SECONDS,
            generated_at=now,
        )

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
