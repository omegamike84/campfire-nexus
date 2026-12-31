"""FastAPI application factory and routes for campfire-nexus."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
import uuid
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
from sqlalchemy import and_, create_engine, delete, event, func, inspect, or_, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session, aliased, sessionmaker

from campfire_nexus import __version__
from campfire_nexus.config import NexusSettings
from campfire_nexus.constellation import (
    sign_ban_tombstone,
    sign_constellation_voucher,
    sign_mesh_sync_payload,
    verify_locator_attestation,
    verify_mesh_sync_payload,
)
from campfire_nexus.mesh_service import (
    LoadedNexusIdentity,
    MeshStatusCache,
    SignedRosterCache,
    build_mesh_status_response,
    ensure_nexus_identity_and_peers,
    export_sync_records_page,
    get_or_build_signed_mesh_roster,
    is_domain_banned,
    merge_sync_records,
    prune_constellation_records,
    record_mesh_replay_nonce,
    sync_constellation_mesh_once,
)
from campfire_nexus.models import (
    AbuseReport,
    AdminContactInternal,
    Base,
    ConstellationApprovedDomain,
    ConstellationBanTombstone,
    ConstellationDomainMetadata,
    ConstellationInvite,
    ConstellationLocator,
    ConstellationPeerState,
    DirectoryListing,
    DirectoryMutualEdge,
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
    sig_fingerprint_sha384,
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
    AdminApprovedDomainItem,
    AdminApprovedDomainRequest,
    AdminApprovedDomainsResponse,
    AdminContactResponse,
    AdminDelistRequest,
    AdminInviteCreateRequest,
    AdminInviteCreateResponse,
    AdminInviteItem,
    AdminInvitesResponse,
    AdminListingItem,
    AdminListingsResponse,
    AdminListingStatusResponse,
    AdminReportItem,
    AdminReportsResponse,
    CheckinRequest,
    CheckinResponse,
    ConstellationResolveResponse,
    DirectoryEdge,
    DirectoryResponse,
    MeshStatusResponse,
    MeshSyncRequest,
    MeshSyncResponse,
    MigrationRequest,
    MigrationResponse,
    NexusInfoResponse,
    TelemetryAckResponse,
    TelemetryPayload,
    TelemetrySummaryResponse,
    UnlistProofRequest,
    UnlistResponse,
)
from campfire_nexus.ssrf import ip_to_subnet_prefix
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
_MAX_MESH_SYNC_BODY_BYTES = 512 * 1024
_BODY_LIMIT_MAP = {
    "/api/v1/nexus/checkin": _MAX_SIGNED_BODY_BYTES,
    "/api/v1/nexus/migrate": _MAX_SIGNED_BODY_BYTES,
    "/api/v1/nexus/mesh/sync": _MAX_MESH_SYNC_BODY_BYTES,
}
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


_DEFAULT_DIRECTORY_CACHE_KEY: tuple[Any, ...] = ("", "", "", None, None, 100, 0)
_MAX_DIRECTORY_CACHE_ENTRIES = 256
_FTS_TOKEN_RE = re.compile(r"\w+", re.UNICODE)


@dataclass(frozen=True, slots=True)
class _DirectoryCachedEntry:
    response: DirectoryResponse
    cached_at: int


@dataclass(frozen=True, slots=True)
class _TelemetrySnapshot:
    response: TelemetrySummaryResponse
    cached_at: int


class SnapshotCache:
    """Thread-safe short-TTL snapshot cache for directory and telemetry summary reads."""

    def __init__(
        self,
        *,
        ttl_seconds: float = 8.0,
        max_directory_entries: int = _MAX_DIRECTORY_CACHE_ENTRIES,
    ) -> None:
        self._lock = Lock()
        self._ttl_seconds = ttl_seconds
        self._max_directory_entries = max(1, max_directory_entries)
        self._directory_entries: OrderedDict[tuple[Any, ...], _DirectoryCachedEntry] = (
            OrderedDict()
        )
        self._telemetry: _TelemetrySnapshot | None = None

    def get_directory(
        self,
        now: int,
        key: tuple[Any, ...] = _DEFAULT_DIRECTORY_CACHE_KEY,
    ) -> DirectoryResponse | None:
        if self._ttl_seconds <= 0:
            return None
        with self._lock:
            entry = self._directory_entries.get(key)
            if entry is None:
                return None
            age = now - entry.cached_at
            if 0 <= age < self._ttl_seconds:
                self._directory_entries.move_to_end(key)
                return entry.response
            self._directory_entries.pop(key, None)
            return None

    def set_directory(
        self,
        response: DirectoryResponse,
        now: int,
        key: tuple[Any, ...] = _DEFAULT_DIRECTORY_CACHE_KEY,
    ) -> None:
        if self._ttl_seconds <= 0:
            return
        with self._lock:
            if key in self._directory_entries:
                self._directory_entries.move_to_end(key)
            elif len(self._directory_entries) >= self._max_directory_entries:
                self._directory_entries.popitem(last=False)
            self._directory_entries[key] = _DirectoryCachedEntry(
                response=response,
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
            self._directory_entries.clear()

    def invalidate_telemetry(self) -> None:
        with self._lock:
            self._telemetry = None

    def invalidate_all(self) -> None:
        with self._lock:
            self._directory_entries.clear()
            self._telemetry = None


@dataclass(frozen=True, slots=True)
class _OwnershipEntry:
    api_base_url: str
    server_sig_public_key: bytes
    verified_at: int
    callback_ip_prefix: str | None = None


class OwnershipVerificationCache:
    """Thread-safe LRU-bounded cache for verified domain ownership callbacks."""

    def __init__(self, *, ttl_seconds: int = 12 * 3600, max_keys: int = 16_384) -> None:
        self._lock = Lock()
        self._ttl_seconds = ttl_seconds
        self._max_keys = max_keys
        self._entries: OrderedDict[str, _OwnershipEntry] = OrderedDict()

    def get_fresh(
        self,
        domain: str,
        api_base_url: str,
        server_sig_public_key: bytes,
        now: int,
    ) -> _OwnershipEntry | None:
        if self._ttl_seconds <= 0:
            return None
        with self._lock:
            entry = self._entries.get(domain)
            if entry is None:
                return None
            if entry.api_base_url != api_base_url:
                return None
            if not hmac.compare_digest(entry.server_sig_public_key, server_sig_public_key):
                return None
            age = now - entry.verified_at
            if 0 <= age < self._ttl_seconds:
                self._entries.move_to_end(domain)
                return entry
            self._entries.pop(domain, None)
            return None

    def is_fresh(
        self,
        domain: str,
        api_base_url: str,
        server_sig_public_key: bytes,
        now: int,
    ) -> bool:
        return self.get_fresh(domain, api_base_url, server_sig_public_key, now) is not None

    def set(
        self,
        domain: str,
        api_base_url: str,
        server_sig_public_key: bytes,
        now: int,
        *,
        callback_ip_prefix: str | None = None,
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
                callback_ip_prefix=callback_ip_prefix,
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
        expired_domains_subq = select(DirectoryListing.domain).where(
            DirectoryListing.status == "active",
            DirectoryListing.expires_at <= now,
        )
        session.execute(
            delete(DirectoryMutualEdge).where(
                or_(
                    DirectoryMutualEdge.source_domain.in_(expired_domains_subq),
                    DirectoryMutualEdge.target_domain.in_(expired_domains_subq),
                )
            )
        )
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

    def __init__(
        self,
        app: Any,
        *,
        path_limits: dict[str, int],
    ) -> None:
        self.app = app
        self.path_limits = path_limits

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        max_bytes = (
            self.path_limits.get(scope.get("path", "").rstrip("/"))
            if scope.get("type") == "http" and scope.get("method") in ("POST", "PUT", "PATCH")
            else None
        )
        if max_bytes is None:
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
                if content_length > max_bytes:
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
            if total > max_bytes:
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


def _compute_listing_search_fields(
    *,
    domain: str,
    community_name: str,
    description: str,
    tags: Sequence[str],
    listed_rooms: Sequence[dict[str, Any]],
) -> tuple[int, int, str]:
    """Compute indexed (total_occupants, open_seats, search_text) for a listing."""
    total_occupants = 0
    open_seats = 0
    for room in listed_rooms:
        if not isinstance(room, dict):
            continue
        occ = room.get("occupant_count")
        if isinstance(occ, int) and not isinstance(occ, bool) and occ >= 0:
            total_occupants += occ
        open_seats += _room_open_seats(room)
    search_text = " ".join(
        [
            domain,
            community_name,
            description,
            " ".join(str(t) for t in tags),
        ]
    ).lower()
    return total_occupants, open_seats, search_text


def _remove_mutual_edges_for_domain(session: Session, domain: str) -> None:
    """Delete all canonical mutual edges referencing ``domain``."""
    session.execute(
        delete(DirectoryMutualEdge).where(
            or_(
                DirectoryMutualEdge.source_domain == domain,
                DirectoryMutualEdge.target_domain == domain,
            )
        )
    )


def _sync_mutual_edges_for_domain(session: Session, domain: str) -> None:
    """Incrementally reconcile ``directory_mutual_edges`` for a single ``domain``.

    Maintains the canonical ordered pair invariant ``source_domain < target_domain``
    and links pairs iff both endpoints are ``status == 'active'`` and mutually
    list one another in ``linked_portals_json``.
    """
    _remove_mutual_edges_for_domain(session, domain)

    listing = session.scalar(
        select(DirectoryListing).where(
            DirectoryListing.domain == domain,
            DirectoryListing.status == "active",
        )
    )
    if listing is None:
        return

    candidate_peers = {
        p for p in (listing.linked_portals_json or ()) if isinstance(p, str) and p and p != domain
    }
    if not candidate_peers:
        return

    peer_rows = session.execute(
        select(DirectoryListing.domain, DirectoryListing.linked_portals_json).where(
            DirectoryListing.domain.in_(candidate_peers),
            DirectoryListing.status == "active",
        )
    ).all()

    new_edges: list[DirectoryMutualEdge] = []
    for peer_domain, peer_portals in peer_rows:
        if peer_domain == domain:
            continue
        if domain in (peer_portals or ()):
            src, dst = (domain, peer_domain) if domain < peer_domain else (peer_domain, domain)
            new_edges.append(DirectoryMutualEdge(source_domain=src, target_domain=dst))
    if new_edges:
        session.add_all(new_edges)


def _escape_like(value: str) -> str:
    """Escape SQL LIKE wildcards so user-supplied filters match literally."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _build_fts5_search_query(raw_value: str) -> str | None:
    """Build an injection-safe SQLite FTS5 prefix query scoped to ``search_text``."""
    tokens = _FTS_TOKEN_RE.findall(raw_value.lower())
    if not tokens:
        return None
    parts = [f'"{tok.replace(chr(34), chr(34) * 2)}"*' for tok in tokens]
    return f"search_text : ({' '.join(parts)})"


def _build_fts5_tag_query(tag_norm: str) -> str | None:
    """Build an injection-safe SQLite FTS5 phrase query scoped to ``tags_text``."""
    tokens = _FTS_TOKEN_RE.findall(tag_norm.lower())
    if not tokens:
        return None
    if len(tokens) == 1:
        tok = tokens[0].replace('"', '""')
        return f'tags_text : "{tok}"'
    phrase = " ".join(t.replace('"', '""') for t in tokens)
    return f'tags_text : "{phrase}"'


def _build_pg_tsquery(raw_value: str) -> str | None:
    """Build an injection-safe PostgreSQL ``to_tsquery('simple', ...)`` prefix query."""
    tokens = _FTS_TOKEN_RE.findall(raw_value.lower())
    if not tokens:
        return None
    return " & ".join(f"{tok}:*" for tok in tokens)


def _sqlite_cross_join_execute(
    session: Session,
    *,
    select_expr: str,
    from_sql: str,
    conditions: Sequence[Any],
    order_by_sql: str = "",
    limit: int | None = None,
    offset: int | None = None,
) -> Any:
    """Execute a SQLite CROSS JOIN query with SQLAlchemy-compiled bound parameters."""
    assert session.bind is not None
    compiled = and_(*conditions).compile(dialect=session.bind.dialect)
    sql = f"SELECT {select_expr} FROM {from_sql} WHERE {compiled}"  # noqa: S608
    if order_by_sql:
        sql += f" ORDER BY {order_by_sql}"
    pos_params = [compiled.params[name] for name in (compiled.positiontup or ())]
    if limit is not None:
        sql += " LIMIT ?"
        pos_params.append(limit)
    if offset is not None:
        sql += " OFFSET ?"
        pos_params.append(offset)
    return session.connection().exec_driver_sql(sql, tuple(pos_params))


def _decode_json_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return parsed
    return {}


def _ensure_sqlite_fts5(engine: Engine) -> bool:
    """Create and sync SQLite FTS5 virtual table + triggers if supported."""
    if engine.dialect.name != "sqlite":
        return False
    try:
        with engine.begin() as conn:
            existed = (
                conn.execute(
                    text(
                        "SELECT 1 FROM sqlite_master "
                        "WHERE type='table' AND name='directory_listings_fts'"
                    )
                ).first()
                is not None
            )
            conn.execute(
                text(
                    "CREATE VIRTUAL TABLE IF NOT EXISTS directory_listings_fts "
                    "USING fts5(search_text, tags_text, tokenize='unicode61')"
                )
            )
            conn.execute(
                text(
                    "CREATE TRIGGER IF NOT EXISTS trg_directory_listings_fts_ai "
                    "AFTER INSERT ON directory_listings BEGIN "
                    "  INSERT INTO directory_listings_fts(rowid, search_text, tags_text) "
                    "  VALUES (new.rowid, coalesce(new.search_text, ''), "
                    "          lower(coalesce(CAST(new.tags_json AS TEXT), ''))); "
                    "END"
                )
            )
            conn.execute(
                text(
                    "CREATE TRIGGER IF NOT EXISTS trg_directory_listings_fts_ad "
                    "AFTER DELETE ON directory_listings BEGIN "
                    "  DELETE FROM directory_listings_fts WHERE rowid = old.rowid; "
                    "END"
                )
            )
            conn.execute(
                text(
                    "CREATE TRIGGER IF NOT EXISTS trg_directory_listings_fts_au "
                    "AFTER UPDATE OF search_text, tags_json ON directory_listings BEGIN "
                    "  DELETE FROM directory_listings_fts WHERE rowid = old.rowid; "
                    "  INSERT INTO directory_listings_fts(rowid, search_text, tags_text) "
                    "  VALUES (new.rowid, coalesce(new.search_text, ''), "
                    "          lower(coalesce(CAST(new.tags_json AS TEXT), ''))); "
                    "END"
                )
            )
            if not existed:
                conn.execute(text("DELETE FROM directory_listings_fts"))
                conn.execute(
                    text(
                        "INSERT INTO directory_listings_fts(rowid, search_text, tags_text) "
                        "SELECT rowid, coalesce(search_text, ''), "
                        "       lower(coalesce(CAST(tags_json AS TEXT), '')) "
                        "FROM directory_listings"
                    )
                )
        return True
    except OperationalError as exc:
        logger.warning("SQLite FTS5 unavailable, falling back to SQL LIKE: %s", exc)
        return False


def _sqlite_fts5_exists(engine: Engine) -> bool:
    if engine.dialect.name != "sqlite":
        return False
    with engine.connect() as conn:
        return (
            conn.execute(
                text(
                    "SELECT 1 FROM sqlite_master "
                    "WHERE type='table' AND name='directory_listings_fts'"
                )
            ).first()
            is not None
        )


def _ensure_phase16_scale_schema(engine: Engine) -> bool:
    """Idempotently add Phase 16 scale columns, mutual edges table, backfill & indexes.

    Returns True when SQLite FTS5 (``directory_listings_fts``) is ready for queries.
    """
    inspector = inspect(engine)
    if not inspector.has_table("directory_listings"):
        return False

    existing_cols = {col["name"] for col in inspector.get_columns("directory_listings")}
    existing_indexes = {idx["name"] for idx in inspector.get_indexes("directory_listings")}
    edges_existed = inspector.has_table("directory_mutual_edges")
    added_any_col = False

    with engine.begin() as conn:
        if "total_occupants" not in existing_cols:
            conn.execute(
                text(
                    "ALTER TABLE directory_listings "
                    "ADD COLUMN total_occupants INTEGER NOT NULL DEFAULT 0"
                )
            )
            added_any_col = True
        if "open_seats" not in existing_cols:
            conn.execute(
                text(
                    "ALTER TABLE directory_listings "
                    "ADD COLUMN open_seats INTEGER NOT NULL DEFAULT 0"
                )
            )
            added_any_col = True
        if "search_text" not in existing_cols:
            conn.execute(
                text(
                    "ALTER TABLE directory_listings "
                    "ADD COLUMN search_text TEXT NOT NULL DEFAULT ''"
                )
            )
            added_any_col = True

        if "ix_directory_listings_total_occupants" not in existing_indexes:
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_directory_listings_total_occupants "
                    "ON directory_listings (total_occupants)"
                )
            )
        if "ix_directory_listings_open_seats" not in existing_indexes:
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_directory_listings_open_seats "
                    "ON directory_listings (open_seats)"
                )
            )
        if "ix_directory_listings_status_expires_open_seats" not in existing_indexes:
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_directory_listings_status_expires_open_seats "
                    "ON directory_listings (status, expires_at, open_seats)"
                )
            )
        if "ix_directory_listings_status_expires_total_occ" not in existing_indexes:
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_directory_listings_status_expires_total_occ "
                    "ON directory_listings (status, expires_at, total_occupants)"
                )
            )

        if not edges_existed:
            DirectoryMutualEdge.__table__.create(bind=conn, checkfirst=True)

        if engine.dialect.name == "postgresql":
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_directory_listings_tags_gin "
                    "ON directory_listings USING gin ((tags_json::jsonb))"
                )
            )
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_directory_listings_search_fts "
                    "ON directory_listings "
                    "USING gin (to_tsvector('simple', coalesce(search_text, '')))"
                )
            )

    # Backfill denormalized search/occupancy fields for newly upgraded or unpopulated rows.
    sf = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    with sf() as session:
        backfill_stmt = select(DirectoryListing)
        if not added_any_col:
            backfill_stmt = backfill_stmt.where(
                DirectoryListing.search_text == "",
                DirectoryListing.domain != "",
            )
        rows_to_backfill = list(session.scalars(backfill_stmt))
        for row in rows_to_backfill:
            total_occ, open_seats, search_text = _compute_listing_search_fields(
                domain=row.domain,
                community_name=row.community_name,
                description=row.description,
                tags=row.tags_json or (),
                listed_rooms=row.listed_rooms_json or (),
            )
            row.total_occupants = total_occ
            row.open_seats = open_seats
            row.search_text = search_text

        should_backfill_edges = added_any_col or not edges_existed
        if not should_backfill_edges:
            has_any_edge = session.scalar(select(DirectoryMutualEdge.source_domain).limit(1))
            if has_any_edge is None:
                # Only backfill if there are active listings (handles fresh create_all upgrades).
                has_active = session.scalar(
                    select(DirectoryListing.domain)
                    .where(DirectoryListing.status == "active")
                    .limit(1)
                )
                should_backfill_edges = has_active is not None

        if should_backfill_edges:
            active_nodes = list(
                session.execute(
                    select(DirectoryListing.domain, DirectoryListing.linked_portals_json).where(
                        DirectoryListing.status == "active"
                    )
                ).all()
            )
            portal_map: dict[str, set[str]] = {
                dom: {p for p in (portals or ()) if isinstance(p, str) and p and p != dom}
                for dom, portals in active_nodes
            }
            existing_pairs = {
                (src, dst)
                for src, dst in session.execute(
                    select(DirectoryMutualEdge.source_domain, DirectoryMutualEdge.target_domain)
                ).all()
            }
            to_insert: list[DirectoryMutualEdge] = []
            for src, src_peers in portal_map.items():
                for dst in src_peers:
                    if dst > src and (src, dst) not in existing_pairs:
                        dst_peers = portal_map.get(dst)
                        if dst_peers is not None and src in dst_peers:
                            to_insert.append(
                                DirectoryMutualEdge(source_domain=src, target_domain=dst)
                            )
            if to_insert:
                session.add_all(to_insert)

        if rows_to_backfill or should_backfill_edges:
            session.commit()

    return _ensure_sqlite_fts5(engine)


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
    mesh_status_cache = MeshStatusCache(ttl_seconds=cfg.NEXUS_SNAPSHOT_CACHE_TTL_SECONDS)
    signed_roster_cache = SignedRosterCache(ttl_seconds=cfg.NEXUS_ROSTER_CACHE_TTL_SECONDS)
    ownership_cache = OwnershipVerificationCache(ttl_seconds=cfg.NEXUS_OWNERSHIP_CACHE_TTL_SECONDS)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = _create_db_engine(cfg.NEXUS_DATABASE_URL)
        session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
        if cfg.NEXUS_AUTO_CREATE_TABLES:
            Base.metadata.create_all(engine)
            _ensure_phase15_columns(engine)
            sqlite_fts5_enabled = _ensure_phase16_scale_schema(engine)
        else:
            sqlite_fts5_enabled = _sqlite_fts5_exists(engine)
        nexus_identity = await asyncio.to_thread(
            ensure_nexus_identity_and_peers, session_factory, cfg, now=int(clock())
        )
        app.state.engine = engine
        app.state.session_factory = session_factory
        app.state.sqlite_fts5_enabled = sqlite_fts5_enabled
        app.state.settings = cfg
        app.state.http_client = callback_client
        app.state.rate_limiter = rate_limiter
        app.state.daily_rate_limiter = daily_rate_limiter
        app.state.snapshot_cache = snapshot_cache
        app.state.mesh_status_cache = mesh_status_cache
        app.state.signed_roster_cache = signed_roster_cache
        app.state.ownership_cache = ownership_cache
        app.state.nexus_identity = nexus_identity
        if cfg.NEXUS_TRUST_PROXY_HEADERS and not cfg.trusted_proxy_cidrs_tuple:
            logger.warning(
                "NEXUS_TRUST_PROXY_HEADERS=true has no effect without NEXUS_TRUSTED_PROXY_CIDRS; "
                "all X-Forwarded-For headers will be ignored."
            )
        app.state.proxy_collapse_hits = {}
        app.state.proxy_collapse_warned = False

        async def _reaper_loop() -> None:
            while True:
                try:
                    await asyncio.sleep(cfg.NEXUS_REAPER_INTERVAL_SECONDS)
                    now_ts = int(clock())
                    pruned = await asyncio.to_thread(
                        prune_expired_records, session_factory, now=now_ts
                    )
                    def _prune_constellation(ts: int) -> None:
                        with session_factory() as session:
                            prune_constellation_records(session, now=ts)
                            session.commit()

                    await asyncio.to_thread(_prune_constellation, now_ts)
                    if pruned["listings"] or pruned["telemetry"]:
                        snapshot_cache.invalidate_all()
                    if any(pruned.values()):
                        logger.info("Reaper pruned expired records: %s", pruned)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning("Reaper iteration failed: %s", type(exc).__name__)

        async def _mesh_sync_loop() -> None:
            if not cfg.peers_tuple:
                return
            first_tick = True
            while True:
                if not first_tick:
                    await asyncio.sleep(cfg.NEXUS_MESH_SYNC_INTERVAL_SECONDS)
                first_tick = False
                try:
                    await sync_constellation_mesh_once(app.state, now=int(clock()))
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning("Mesh sync loop failed: %s", type(exc).__name__)

        reaper_task = asyncio.create_task(_reaper_loop())
        mesh_task = asyncio.create_task(_mesh_sync_loop())
        try:
            yield
        finally:
            mesh_task.cancel()
            reaper_task.cancel()
            with suppress(asyncio.CancelledError):
                await mesh_task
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
        path_limits=_BODY_LIMIT_MAP,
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
    pqc_verify_sem = asyncio.Semaphore(max(2, min(8, os.cpu_count() or 4)))

    def _check_rate_limit(request: Request, bucket: str, limit: int) -> None:
        client_key = extract_client_key(
            request,
            trusted_proxy_cidrs=cfg.trusted_proxy_cidrs_tuple,
        )
        # RM-11: Warn once if requests with X-Forwarded-For collapse onto one untrusted peer IP.
        if (
            not cfg.trusted_proxy_cidrs_tuple
            and not getattr(request.app.state, "proxy_collapse_warned", False)
            and request.headers.get("x-forwarded-for")
            and request.client
            and request.client.host
        ):
            hits: dict[str, int] = getattr(request.app.state, "proxy_collapse_hits", {})
            host = request.client.host
            hits[host] = hits.get(host, 0) + 1
            if hits[host] >= 20:
                request.app.state.proxy_collapse_warned = True
                logger.warning(
                    "Detected %d requests with X-Forwarded-For arriving from %s while "
                    "NEXUS_TRUSTED_PROXY_CIDRS is empty. Configure NEXUS_TRUSTED_PROXY_CIDRS "
                    "and FORWARDED_ALLOW_IPS to avoid collapsing all clients into one bucket.",
                    hits[host],
                    host,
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
        if listing_id is not None:
            return
        locator_dom = session.scalar(
            select(ConstellationLocator.domain).where(
                ConstellationLocator.domain == norm_domain,
                ConstellationLocator.allow_constellation_dms.is_(True),
                ConstellationLocator.expires_at > now,
            )
        )
        if locator_dom is None:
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
    ) -> str | None:
        """SSRF-hardened domain ownership callback to ``/api/v1/info``.

        Returns the canonical ``/24`` (IPv4) or ``/48`` (IPv6) callback subnet prefix
        when available for Sybil-quota enforcement.
        """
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
            logger.warning("Ownership callback failed: %s", type(exc).__name__)
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="ownership_callback_failed",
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

        resolved_ips = getattr(resp, "resolved_ips", ()) or ()
        if resolved_ips:
            return ip_to_subnet_prefix(str(resolved_ips[0]))
        parsed_host = urlsplit(api_base_url).hostname or ""
        return ip_to_subnet_prefix(parsed_host)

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

    @app.get("/api/v1/nexus/info", response_model=NexusInfoResponse, tags=["constellation"])
    def nexus_info(request: Request) -> NexusInfoResponse:
        _check_rate_limit(request, "info", cfg.NEXUS_RATE_LIMIT_INFO_PER_MINUTE)
        now = int(clock())
        identity: LoadedNexusIdentity = request.app.state.nexus_identity
        sf = _session_factory(request)
        with sf() as session:
            roster = get_or_build_signed_mesh_roster(
                session, identity, signed_roster_cache, now=now
            )
        return NexusInfoResponse(
            nexus_id=identity.nexus_id,
            nexus_url=identity.nexus_url,
            title=cfg.NEXUS_TITLE,
            nexus_sig_public_key=base64.b64encode(identity.sig_public_key).decode("ascii"),
            pqc_suite_version=PQC_SUITE_VERSION,
            max_voucher_ttl_seconds=cfg.NEXUS_CONSTELLATION_VOUCHER_TTL_SECONDS,
            checkin_policy=cfg.NEXUS_CHECKIN_POLICY,
            mesh_roster=roster,
        )

    @app.get("/api/v1/nexus/mesh/status", response_model=MeshStatusResponse, tags=["constellation"])
    def nexus_mesh_status(request: Request) -> MeshStatusResponse:
        now = int(clock())
        cached = mesh_status_cache.get(now)
        if cached is not None:
            return cached
        identity: LoadedNexusIdentity = request.app.state.nexus_identity
        sf = _session_factory(request)
        with sf() as session:
            resp = build_mesh_status_response(session, identity, cfg, now=now)
        mesh_status_cache.set(resp, now)
        return resp

    @app.get(
        "/api/v1/nexus/resolve/{target}",
        response_model=ConstellationResolveResponse,
        tags=["constellation"],
    )
    def resolve_constellation_locator(
        target: str,
        request: Request,
    ) -> ConstellationResolveResponse:
        _check_rate_limit(request, "resolve", cfg.NEXUS_RATE_LIMIT_RESOLVE_PER_MINUTE)
        norm = target.strip().lower()
        now = int(clock())
        sf = _session_factory(request)
        with sf() as session:
            row = session.scalar(
                select(ConstellationLocator).where(
                    or_(
                        ConstellationLocator.domain == norm,
                        ConstellationLocator.community_id == norm,
                    ),
                    ConstellationLocator.allow_constellation_dms.is_(True),
                    ConstellationLocator.expires_at > now,
                )
            )
            if row is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="locator_not_found",
                )
            if is_domain_banned(session, row.domain):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="domain_delisted",
                )
            identity: LoadedNexusIdentity = request.app.state.nexus_identity
            is_local = row.source_nexus_id == identity.nexus_id
            att_obj: dict[str, Any] | None = None
            attested = is_local
            fp_out: str | None = row.server_sig_fingerprint_sha384 if is_local else None
            if row.locator_attestation_json:
                with suppress(TypeError, json.JSONDecodeError, CardVerificationError):
                    parsed_att = json.loads(row.locator_attestation_json)
                    verified_att = verify_locator_attestation(
                        parsed_att,
                        now=now,
                        max_clock_skew_seconds=cfg.NEXUS_CLOCK_SKEW_SECONDS,
                    )
                    if (
                        verified_att["domain"].strip().lower() == row.domain
                        and verified_att["api_base_url"].strip().rstrip("/") == row.api_base_url
                        and verified_att["server_sig_fingerprint_sha384"].strip().lower()
                        == row.server_sig_fingerprint_sha384
                        and (verified_att.get("community_id") or None) == row.community_id
                        and int(verified_att["expires_at"]) == int(row.expires_at)
                    ):
                        att_obj = parsed_att
                        attested = True
                        fp_out = row.server_sig_fingerprint_sha384
            return ConstellationResolveResponse(
                domain=row.domain,
                community_id=row.community_id,
                api_base_url=row.api_base_url,
                server_sig_fingerprint_sha384=fp_out,
                attested=attested,
                locator_attestation=att_obj,
                expires_at=row.expires_at,
                source_nexus_id=row.source_nexus_id,
            )

    @app.post("/api/v1/nexus/mesh/sync", response_model=MeshSyncResponse, tags=["constellation"])
    async def mesh_sync(
        request: Request,
        body: MeshSyncRequest,
    ) -> MeshSyncResponse:
        import secrets

        _check_rate_limit(request, "mesh_sync", cfg.NEXUS_RATE_LIMIT_MESH_SYNC_PER_MINUTE)
        now = int(clock())
        sender_id = str(body.payload.get("sender_nexus_id", "")).strip().lower()
        sf = _session_factory(request)
        identity: LoadedNexusIdentity = request.app.state.nexus_identity

        def _load_peer() -> tuple[bytes | None, str]:
            with sf() as session:
                peer = session.get(ConstellationPeerState, sender_id)
                if peer is None:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="unknown_mesh_peer",
                    )
                pub = bytes(peer.nexus_sig_pub) if peer.nexus_sig_pub else None
                return pub, peer.url.rstrip("/")

        peer_pub, peer_url = await asyncio.to_thread(_load_peer)

        if peer_pub is None:
            try:
                info_resp = await callback_client.get(
                    f"{peer_url}/api/v1/nexus/info",
                    headers={"Accept": "application/json"},
                    allowlist=cfg.allowlist_tuple,
                    timeout=cfg.NEXUS_CALLBACK_TIMEOUT_SECONDS,
                    max_bytes=cfg.NEXUS_CALLBACK_MAX_BYTES,
                )
                if info_resp.status_code != 200:
                    raise NexusTransportError(f"HTTP {info_resp.status_code}")
                info_obj = json.loads(info_resp.content.decode("utf-8"))
                fetched = decode_b64_exact(
                    info_obj.get("nexus_sig_public_key"),
                    HYBRID_SIG_PUB_LEN,
                    "nexus_sig_public_key",
                )
                if sig_fingerprint_sha384(fetched).hex() != sender_id:
                    raise CardVerificationError("pubkey_mismatch")
                peer_pub = fetched
            except (NexusTransportError, CardVerificationError, ValueError, KeyError) as exc:
                logger.warning("Peer key bootstrap failed: %s", type(exc).__name__)
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="peer_key_bootstrap_failed",
                ) from exc

        try:
            async with pqc_verify_sem:
                verified = await asyncio.to_thread(
                    verify_mesh_sync_payload,
                    body.payload,
                    body.signature,
                    peer_pub,
                    now=now,
                    max_clock_skew_seconds=cfg.NEXUS_CLOCK_SKEW_SECONDS,
                )
        except CardVerificationError as exc:
            logger.warning("Invalid mesh sync payload: %s", type(exc).__name__)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="invalid_mesh_sync",
            ) from exc

        def _apply() -> tuple[
            int,
            int,
            list[dict[str, Any]],
            list[dict[str, Any]],
            str | None,
            str | None,
            bool,
            bool,
        ]:
            with sf() as session:
                try:
                    record_mesh_replay_nonce(
                        session,
                        sender_id,
                        verified["nonce"],
                        now,
                        skew_seconds=cfg.NEXUS_CLOCK_SKEW_SECONDS,
                    )
                    session.flush()
                except IntegrityError as exc:
                    session.rollback()
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="mesh_sync_nonce_replay",
                    ) from exc
                db_peer = session.get(ConstellationPeerState, sender_id)
                peer_trust_bans = bool(cfg.NEXUS_TRUST_PEER_BANS)
                if db_peer is not None:
                    db_peer.nexus_sig_pub = peer_pub
                    db_peer.status = "online"
                    db_peer.last_sync_at = now
                    db_peer.last_heartbeat_at = now
                    db_peer.consecutive_failures = 0
                    db_peer.last_error = None
                    peer_trust_bans = bool(getattr(db_peer, "trust_bans", peer_trust_bans))
                n_tombs, n_locs = merge_sync_records(
                    session,
                    sender_nexus_id=sender_id,
                    tombstones=verified["delisted_tombstones"],
                    locators=verified["locators"],
                    now=now,
                    require_https=(cfg.NEXUS_ENVIRONMENT == "production"),
                    local_nexus_id=identity.nexus_id,
                    skew_seconds=cfg.NEXUS_CLOCK_SKEW_SECONDS,
                    trust_peer_bans=peer_trust_bans,
                    sender_sig_pub=peer_pub,
                )
                req_t_cur = verified.get("since_tombstone_cursor")
                req_l_cur = verified.get("since_locator_cursor")
                out_tombs, out_locs, next_t, next_l, more_t, more_l = export_sync_records_page(
                    session,
                    now=now,
                    since_tombstone_cursor=req_t_cur if isinstance(req_t_cur, str) else None,
                    since_locator_cursor=req_l_cur if isinstance(req_l_cur, str) else None,
                )
                session.commit()
                return n_tombs, n_locs, out_tombs, out_locs, next_t, next_l, more_t, more_l

        n_tombs, n_locs, out_tombs, out_locs, next_t, next_l, more_t, more_l = (
            await asyncio.to_thread(_apply)
        )
        mesh_status_cache.invalidate()
        signed_roster_cache.invalidate()
        reply_env = await asyncio.to_thread(
            sign_mesh_sync_payload,
            sender_priv=identity.sig_private_key,
            sender_nexus_id=identity.nexus_id,
            sender_nexus_url=identity.nexus_url,
            timestamp=now,
            nonce=secrets.token_hex(16),
            delisted_tombstones=out_tombs,
            locators=out_locs,
            next_tombstone_cursor=next_t,
            next_locator_cursor=next_l,
            has_more_tombstones=more_t,
            has_more_locators=more_l,
        )
        return MeshSyncResponse(
            payload=reply_env["payload"],
            signature=reply_env["signature"],
            accepted_tombstones=n_tombs,
            accepted_locators=n_locs,
        )

    @app.post("/api/v1/nexus/checkin", response_model=CheckinResponse, tags=["directory"])
    async def checkin_server_card(
        request: Request,
        body: CheckinRequest,
    ) -> CheckinResponse:
        _check_rate_limit(request, "checkin", cfg.NEXUS_RATE_LIMIT_CHECKIN_PER_MINUTE)
        if not body.list_publicly and not body.allow_constellation_dms:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="at_least_one_of_list_publicly_or_allow_constellation_dms_required",
            )
        now = int(clock())

        try:
            async with pqc_verify_sem:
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
            logger.warning("Invalid server card: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="invalid_server_card",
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
                if is_domain_banned(session, verified.domain):
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="domain_delisted",
                    )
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

                # Fail-fast admission check before outbound ownership callback.
                approved_pre = session.get(ConstellationApprovedDomain, verified.domain)
                if approved_pre is None:
                    if cfg.NEXUS_CHECKIN_POLICY == "allowlist":
                        raise HTTPException(
                            status_code=status.HTTP_403_FORBIDDEN,
                            detail="domain_not_allowlisted",
                        )
                    if cfg.NEXUS_CHECKIN_POLICY == "invite_token":
                        raw_inv_pre = (body.invite_token or "").strip()
                        if not raw_inv_pre:
                            raise HTTPException(
                                status_code=status.HTTP_403_FORBIDDEN,
                                detail="invite_token_required",
                            )
                        tok_hash_pre = (
                            hashlib.sha384(raw_inv_pre.encode("utf-8")).hexdigest().lower()
                        )
                        inv_pre = session.scalar(
                            select(ConstellationInvite).where(
                                ConstellationInvite.token_hash == tok_hash_pre
                            )
                        )
                        if inv_pre is None:
                            raise HTTPException(
                                status_code=status.HTTP_403_FORBIDDEN,
                                detail="invalid_invite_token",
                            )
                        if inv_pre.revoked_at is not None:
                            raise HTTPException(
                                status_code=status.HTTP_403_FORBIDDEN,
                                detail="invite_token_revoked",
                            )
                        if inv_pre.expires_at is not None and inv_pre.expires_at <= now:
                            raise HTTPException(
                                status_code=status.HTTP_403_FORBIDDEN,
                                detail="invite_token_expired",
                            )
                        if inv_pre.uses_count >= inv_pre.max_uses:
                            raise HTTPException(
                                status_code=status.HTTP_403_FORBIDDEN,
                                detail="invite_token_exhausted",
                            )
                        if (
                            inv_pre.domain_lock
                            and inv_pre.domain_lock.strip().lower() != verified.domain
                        ):
                            raise HTTPException(
                                status_code=status.HTTP_403_FORBIDDEN,
                                detail="invite_token_domain_mismatch",
                            )

        await asyncio.to_thread(_check_preconditions)

        # Skip callback if domain ownership was verified within the last 12h with
        # identical (domain, api_base_url, server_sig_public_key).
        cached_ownership = ownership_cache.get_fresh(
            verified.domain,
            verified.api_base_url,
            verified.server_sig_public_key,
            now,
        )
        callback_verified = cached_ownership is not None
        callback_prefix: str | None = (
            cached_ownership.callback_ip_prefix if cached_ownership is not None else None
        )
        if not callback_verified:
            callback_prefix = await _verify_origin_ownership(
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

        locator_att_json: str | None = None
        if body.allow_constellation_dms and body.locator_attestation is not None:
            try:
                att = await asyncio.to_thread(
                    verify_locator_attestation,
                    body.locator_attestation,
                    now=now,
                    max_clock_skew_seconds=cfg.NEXUS_CLOCK_SKEW_SECONDS,
                )
            except CardVerificationError as exc:
                logger.warning("Invalid locator attestation: %s", type(exc).__name__)
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="invalid_locator_attestation",
                ) from exc
            if (
                att["domain"].strip().lower() != verified.domain
                or att["api_base_url"].strip().rstrip("/") != verified.api_base_url.rstrip("/")
                or att["server_sig_fingerprint_sha384"].strip().lower()
                != verified.server_sig_fingerprint_sha384.lower()
                or (att.get("community_id") or None) != (verified.community_id or None)
            ):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="invalid_locator_attestation: card mismatch",
                )
            locator_att_json = json.dumps(
                body.locator_attestation, sort_keys=True, separators=(",", ":")
            )

        def _upsert_listing() -> tuple[str, bool, dict[str, Any] | None, dict[str, Any] | None]:
            identity: LoadedNexusIdentity = request.app.state.nexus_identity
            with sf() as session:
                if is_domain_banned(session, verified.domain):
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="domain_delisted",
                    )

                # Phase 29 (CF-5): Curated admission gate.
                approved = session.get(ConstellationApprovedDomain, verified.domain)
                is_curated = False
                pending_review = False
                raw_invite = (body.invite_token or "").strip()
                if approved is not None:
                    if approved.server_sig_fingerprint_sha384:
                        if not hmac.compare_digest(
                            approved.server_sig_fingerprint_sha384.lower(),
                            verified.server_sig_fingerprint_sha384.lower(),
                        ):
                            raise HTTPException(
                                status_code=status.HTTP_403_FORBIDDEN,
                                detail="approved_domain_key_mismatch",
                            )
                    else:
                        approved.server_sig_fingerprint_sha384 = (
                            verified.server_sig_fingerprint_sha384.lower()
                        )
                        approved.updated_at = now
                    is_curated = True
                else:
                    policy = cfg.NEXUS_CHECKIN_POLICY
                    if policy == "allowlist":
                        raise HTTPException(
                            status_code=status.HTTP_403_FORBIDDEN,
                            detail="domain_not_allowlisted",
                        )
                    if policy == "invite_token" or (policy == "open" and raw_invite):
                        if policy == "invite_token" and not raw_invite:
                            raise HTTPException(
                                status_code=status.HTTP_403_FORBIDDEN,
                                detail="invite_token_required",
                            )
                        tok_hash = hashlib.sha384(raw_invite.encode("utf-8")).hexdigest().lower()
                        invite = session.scalar(
                            select(ConstellationInvite)
                            .where(ConstellationInvite.token_hash == tok_hash)
                            .with_for_update()
                        )
                        if invite is None:
                            raise HTTPException(
                                status_code=status.HTTP_403_FORBIDDEN,
                                detail="invalid_invite_token",
                            )
                        if invite.revoked_at is not None:
                            raise HTTPException(
                                status_code=status.HTTP_403_FORBIDDEN,
                                detail="invite_token_revoked",
                            )
                        if invite.expires_at is not None and invite.expires_at <= now:
                            raise HTTPException(
                                status_code=status.HTTP_403_FORBIDDEN,
                                detail="invite_token_expired",
                            )
                        if invite.uses_count >= invite.max_uses:
                            raise HTTPException(
                                status_code=status.HTTP_403_FORBIDDEN,
                                detail="invite_token_exhausted",
                            )
                        if (
                            invite.domain_lock
                            and invite.domain_lock.strip().lower() != verified.domain
                        ):
                            raise HTTPException(
                                status_code=status.HTTP_403_FORBIDDEN,
                                detail="invite_token_domain_mismatch",
                            )
                        invite.uses_count = int(invite.uses_count) + 1
                        approved = ConstellationApprovedDomain(
                            domain=verified.domain,
                            server_sig_fingerprint_sha384=(
                                verified.server_sig_fingerprint_sha384.lower()
                            ),
                            admission_method="invite_token",
                            bypass_subnet_quota=True,
                            note=invite.note,
                            approved_at=now,
                            updated_at=now,
                        )
                        session.add(approved)
                        is_curated = True
                    elif policy == "manual_approval":
                        pending_review = True

                # Phase 29 (CF-5): /24 IPv4 / /48 IPv6 subnet Sybil quota for non-exempt domains.
                effective_prefix = callback_prefix
                meta = session.get(ConstellationDomainMetadata, verified.domain)
                if effective_prefix is None and meta is not None:
                    effective_prefix = meta.callback_ip_prefix
                quota = int(getattr(cfg, "NEXUS_MAX_DOMAINS_PER_IP_PREFIX", 0) or 0)
                bypass_quota = bool(approved is not None and approved.bypass_subnet_quota)
                if not pending_review and quota > 0 and effective_prefix and not bypass_quota:
                    active_in_prefix = int(
                        session.scalar(
                            select(func.count(ConstellationDomainMetadata.domain)).where(
                                ConstellationDomainMetadata.callback_ip_prefix == effective_prefix,
                                ConstellationDomainMetadata.domain != verified.domain,
                                ConstellationDomainMetadata.status == "active",
                                ConstellationDomainMetadata.expires_at > now,
                            )
                        )
                        or 0
                    )
                    if active_in_prefix >= quota:
                        raise HTTPException(
                            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail="subnet_domain_quota_exceeded",
                        )

                existing_listing_any = session.scalar(
                    select(DirectoryListing).where(DirectoryListing.domain == verified.domain)
                )
                first_seen_at = (
                    int(meta.first_seen_at)
                    if meta is not None
                    else (
                        int(existing_listing_any.created_at)
                        if existing_listing_any is not None
                        else now
                    )
                )
                v_exp = now + cfg.NEXUS_CONSTELLATION_VOUCHER_TTL_SECONDS
                meta_expires = max(int(verified.expires_at), int(v_exp))
                meta_status = "pending_review" if pending_review else "active"
                if meta is None:
                    meta = ConstellationDomainMetadata(
                        domain=verified.domain,
                        first_seen_at=first_seen_at,
                        callback_ip_prefix=effective_prefix,
                        status=meta_status,
                        api_base_url=verified.api_base_url,
                        community_id=verified.community_id,
                        server_sig_fingerprint_sha384=verified.server_sig_fingerprint_sha384.lower(),
                        list_publicly=bool(body.list_publicly),
                        allow_constellation_dms=bool(body.allow_constellation_dms),
                        last_checkin_at=now,
                        expires_at=meta_expires,
                    )
                    session.add(meta)
                else:
                    meta.callback_ip_prefix = effective_prefix
                    meta.status = meta_status
                    meta.api_base_url = verified.api_base_url
                    meta.community_id = verified.community_id
                    meta.server_sig_fingerprint_sha384 = (
                        verified.server_sig_fingerprint_sha384.lower()
                    )
                    meta.list_publicly = bool(body.list_publicly)
                    meta.allow_constellation_dms = bool(body.allow_constellation_dms)
                    meta.last_checkin_at = now
                    meta.expires_at = meta_expires

                stored = False
                if body.list_publicly:
                    listing = existing_listing_any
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
                    total_occupants, open_seats, search_text = _compute_listing_search_fields(
                        domain=verified.domain,
                        community_name=verified.community_name,
                        description=verified.description,
                        tags=verified.tags,
                        listed_rooms=verified.listed_rooms,
                    )
                    listing_status = "pending_review" if pending_review else "active"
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
                            total_occupants=total_occupants,
                            open_seats=open_seats,
                            search_text=search_text,
                            status=listing_status,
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
                        listing.server_sig_fingerprint_sha384 = (
                            verified.server_sig_fingerprint_sha384
                        )
                        listing.listed_rooms_json = verified.listed_rooms
                        listing.linked_portals_json = list(verified.linked_portals)
                        listing.card_envelope_json = envelope_payload
                        if verified.community_id is not None:
                            listing.community_id = verified.community_id
                        listing.total_occupants = total_occupants
                        listing.open_seats = open_seats
                        listing.search_text = search_text
                        listing.status = listing_status
                        listing.issued_at = verified.issued_at
                        listing.expires_at = verified.expires_at
                        listing.verified_at = now
                        listing.last_checkin_at = now
                        listing.updated_at = now
                        session.flush()

                    if not pending_review:
                        _sync_mutual_edges_for_domain(session, verified.domain)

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
                else:
                    # Opted out of public listing: drop active DirectoryListing immediately.
                    existing_pub = existing_listing_any
                    if existing_pub is not None:
                        if existing_pub.status == "delisted":
                            raise HTTPException(
                                status_code=status.HTTP_403_FORBIDDEN,
                                detail="domain_delisted",
                            )
                        _remove_mutual_edges_for_domain(session, verified.domain)
                        session.delete(existing_pub)

                voucher_env: dict[str, Any] | None = None
                roster_env: dict[str, Any] | None = None
                if pending_review:
                    session.execute(
                        delete(ConstellationLocator).where(
                            ConstellationLocator.domain == verified.domain
                        )
                    )
                    session.commit()
                    return "pending_review", stored, None, None

                if body.allow_constellation_dms:
                    loc = session.get(ConstellationLocator, verified.domain)
                    if loc is None:
                        session.add(
                            ConstellationLocator(
                                domain=verified.domain,
                                community_id=verified.community_id,
                                api_base_url=verified.api_base_url,
                                server_sig_fingerprint_sha384=verified.server_sig_fingerprint_sha384,
                                server_sig_public_key=verified.server_sig_public_key,
                                list_publicly=bool(body.list_publicly),
                                allow_constellation_dms=True,
                                source_nexus_id=identity.nexus_id,
                                locator_attestation_json=locator_att_json,
                                expires_at=v_exp,
                                updated_at=now,
                            )
                        )
                    else:
                        loc.community_id = verified.community_id
                        loc.api_base_url = verified.api_base_url
                        loc.server_sig_fingerprint_sha384 = verified.server_sig_fingerprint_sha384
                        loc.server_sig_public_key = verified.server_sig_public_key
                        loc.list_publicly = bool(body.list_publicly)
                        loc.allow_constellation_dms = True
                        loc.source_nexus_id = identity.nexus_id
                        loc.locator_attestation_json = locator_att_json
                        loc.expires_at = v_exp
                        loc.updated_at = now
                    voucher_env = sign_constellation_voucher(
                        issuer_priv=identity.sig_private_key,
                        issuer_nexus_id=identity.nexus_id,
                        issuer_nexus_url=identity.nexus_url,
                        domain=verified.domain,
                        community_id=verified.community_id,
                        api_base_url=verified.api_base_url,
                        server_sig_fingerprint_sha384=verified.server_sig_fingerprint_sha384,
                        issued_at=now,
                        expires_at=v_exp,
                        domain_first_seen_at=first_seen_at,
                        admission_tier="curated" if is_curated else "automated",
                    )
                    roster_env = get_or_build_signed_mesh_roster(
                        session, identity, signed_roster_cache, now=now
                    )
                else:
                    # Revoke any previously cached locator when opting out of Constellation DMs.
                    session.execute(
                        delete(ConstellationLocator).where(
                            ConstellationLocator.domain == verified.domain
                        )
                    )

                session.commit()
                return (
                    "listed" if body.list_publicly else "vouched",
                    stored,
                    voucher_env,
                    roster_env,
                )

        resp_status, contact_stored, voucher_env, roster_env = await asyncio.to_thread(
            _upsert_listing
        )
        if not callback_verified:
            ownership_cache.set(
                verified.domain,
                verified.api_base_url,
                verified.server_sig_public_key,
                now,
                callback_ip_prefix=callback_prefix,
            )
        snapshot_cache.invalidate_all()
        return CheckinResponse(
            status=resp_status,  # type: ignore[arg-type]
            domain=verified.domain,
            expires_at=format_utc_iso(verified.expires_at),
            verified_at=now,
            admin_contact_stored=contact_stored,
            community_id=verified.community_id,
            voucher=voucher_env,
            mesh_roster=roster_env,
        )

    @app.post("/api/v1/nexus/migrate", response_model=MigrationResponse, tags=["directory"])
    async def migrate_community(
        request: Request,
        body: MigrationRequest,
    ) -> MigrationResponse:
        _check_rate_limit(request, "migrate", cfg.NEXUS_RATE_LIMIT_MIGRATE_PER_MINUTE)
        _check_daily_quota(request, "migrate", getattr(cfg, "migrate_daily_quota_per_ip", 20))
        now = int(clock())

        try:
            async with pqc_verify_sem:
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
                    # Remove mutual edge FK rows before updating parent domain (SQLite FK safety).
                    _remove_mutual_edges_for_domain(session, verified.old_domain)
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
                    "migration_cert": {
                        "cert_payload": body.cert_payload,
                        "stewards": body.stewards,
                        "quorum_sigs": body.quorum_sigs,
                    },
                }
                total_occ, open_seats, search_text = _compute_listing_search_fields(
                    domain=verified.new_domain,
                    community_name=listing.community_name,
                    description=listing.description,
                    tags=listing.tags_json or (),
                    listed_rooms=listing.listed_rooms_json or (),
                )
                listing.total_occupants = total_occ
                listing.open_seats = open_seats
                listing.search_text = search_text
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

                # Keep ConstellationLocator aligned with migrated domain/URL.
                if domain_changed:
                    session.execute(
                        delete(ConstellationLocator).where(
                            ConstellationLocator.domain == verified.old_domain
                        )
                    )
                if verified.community_id is not None:
                    loc_m = session.scalar(
                        select(ConstellationLocator).where(
                            ConstellationLocator.community_id == verified.community_id
                        )
                    )
                    if loc_m is not None:
                        loc_m.api_base_url = verified.new_api_base_url
                        loc_m.updated_at = now
                # Do not rewrite peer servers' signed linked_portals_json or synthesize
                # unverified mutual edges before those peers check in with a signed card
                # attesting to verified.new_domain.
                updated_portal_refs = 0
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
                detail="invalid_domain",
            ) from exc

        sf = _session_factory(request)

        def _load_listing_key() -> tuple[bytes | None, str | None, str | None]:
            with sf() as session:
                if is_domain_banned(session, norm_domain):
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="domain_delisted",
                    )
                listing = session.scalar(
                    select(DirectoryListing).where(DirectoryListing.domain == norm_domain)
                )
                loc = session.get(ConstellationLocator, norm_domain)
                if listing is None and loc is None:
                    raise HTTPException(
                        status_code=status.HTTP_404_NOT_FOUND,
                        detail="listing_not_found",
                    )
                if listing is not None and listing.status == "delisted":
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="domain_delisted",
                    )
                if listing is not None:
                    return bytes(listing.server_sig_public_key), None, None
                assert loc is not None
                if loc.server_sig_public_key is not None:
                    return bytes(loc.server_sig_public_key), None, None
                return None, str(loc.api_base_url), str(loc.server_sig_fingerprint_sha384)

        stored_sig_pub, loc_url, loc_fp = await asyncio.to_thread(_load_listing_key)
        if stored_sig_pub is None:
            assert loc_url and loc_fp
            try:
                info_resp = await callback_client.get(
                    f"{loc_url.rstrip('/')}/api/v1/info",
                    headers={"Accept": "application/json"},
                    allowlist=cfg.allowlist_tuple,
                    timeout=cfg.NEXUS_CALLBACK_TIMEOUT_SECONDS,
                    max_bytes=cfg.NEXUS_CALLBACK_MAX_BYTES,
                )
                if info_resp.status_code != 200:
                    raise NexusTransportError(f"info HTTP {info_resp.status_code}")
                info_obj = json.loads(info_resp.content.decode("utf-8"))
                fetched_pub = decode_b64_exact(
                    info_obj.get("server_sig_public_key"),
                    HYBRID_SIG_PUB_LEN,
                    "server_sig_public_key",
                )
                if sig_fingerprint_sha384(fetched_pub).hex() != loc_fp.lower():
                    raise CardVerificationError("pubkey_mismatch")
                stored_sig_pub = fetched_pub
            except (NexusTransportError, CardVerificationError, ValueError, KeyError) as exc:
                logger.warning("Unlist origin verify failed: %s", type(exc).__name__)
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail="unlist_origin_verify_failed",
                ) from exc

        try:
            async with pqc_verify_sem:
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
            logger.warning("Invalid unlist proof: %s", type(exc).__name__)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="invalid_unlist_proof",
            ) from exc

        def _commit_unlist() -> None:
            with sf() as session:
                if is_domain_banned(session, norm_domain):
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="domain_delisted",
                    )
                listing = session.scalar(
                    select(DirectoryListing).where(DirectoryListing.domain == norm_domain)
                )
                loc = session.get(ConstellationLocator, norm_domain)
                if listing is None and loc is None:
                    raise HTTPException(
                        status_code=status.HTTP_404_NOT_FOUND,
                        detail="listing_not_found",
                    )
                if listing is not None and listing.status == "delisted":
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
                _remove_mutual_edges_for_domain(session, norm_domain)
                session.execute(
                    delete(ConstellationLocator).where(ConstellationLocator.domain == norm_domain)
                )
                if listing is not None:
                    session.delete(listing)
                session.commit()

        await asyncio.to_thread(_commit_unlist)
        ownership_cache.invalidate(norm_domain)
        snapshot_cache.invalidate_all()
        return UnlistResponse(domain=norm_domain)

    # ------------------------------------------------------------------
    # Public Directory & Campsite Relay
    # ------------------------------------------------------------------

    def _build_directory_conditions(
        *,
        now: int,
        q_norm: str,
        tag_norm: str,
        theme_norm: str,
        min_open_seats: int | None,
        has_open_seats: bool | None,
        dialect_name: str,
        sqlite_fts5_enabled: bool,
        include_sqlite_fts_in_where: bool = True,
    ) -> tuple[list[Any], list[str]]:
        """Build strictly parameterized SQL filter predicates for ``directory_listings``."""
        conditions: list[Any] = [
            DirectoryListing.status == "active",
            DirectoryListing.expires_at > now,
        ]
        if has_open_seats is True:
            conditions.append(DirectoryListing.open_seats > 0)
        elif has_open_seats is False:
            conditions.append(DirectoryListing.open_seats == 0)

        fts_clauses: list[str] = []
        if q_norm:
            q_like = f"%{_escape_like(q_norm)}%"
            if dialect_name == "postgresql":
                pg_tsq = _build_pg_tsquery(q_norm)
                if pg_tsq is not None:
                    conditions.append(
                        text(
                            "to_tsvector('simple', coalesce(directory_listings.search_text, ''))"
                            " @@ to_tsquery('simple', :pg_tsq)"
                        ).bindparams(pg_tsq=pg_tsq)
                    )
            elif dialect_name == "sqlite" and sqlite_fts5_enabled:
                fts_q = _build_fts5_search_query(q_norm)
                if fts_q is not None:
                    fts_clauses.append(fts_q)
            conditions.append(
                text(
                    "lower(directory_listings.search_text) LIKE :q_like ESCAPE '\\'"
                ).bindparams(q_like=q_like)
            )

        if tag_norm:
            if dialect_name == "postgresql":
                conditions.append(
                    text(
                        "(directory_listings.tags_json::jsonb) @> "
                        "CAST(:tag_json_array AS jsonb)"
                    ).bindparams(tag_json_array=json.dumps([tag_norm]))
                )
            elif dialect_name == "sqlite":
                if sqlite_fts5_enabled:
                    fts_tag = _build_fts5_tag_query(tag_norm)
                    if fts_tag is not None:
                        fts_clauses.append(fts_tag)
                conditions.append(
                    text(
                        "EXISTS ("
                        "  SELECT 1 FROM json_each(directory_listings.tags_json) AS jt "
                        "  WHERE jt.type = 'text' AND lower(jt.value) = :tag_norm"
                        ")"
                    ).bindparams(tag_norm=tag_norm)
                )
            else:
                conditions.append(
                    text(
                        "EXISTS ("
                        "  SELECT 1 FROM json_each(directory_listings.tags_json) AS jt "
                        "  WHERE lower(jt.value) = :tag_norm"
                        ")"
                    ).bindparams(tag_norm=tag_norm)
                )

        if fts_clauses and include_sqlite_fts_in_where:
            conditions.append(
                text(
                    "directory_listings.rowid IN ("
                    "  SELECT rowid FROM directory_listings_fts "
                    "  WHERE directory_listings_fts MATCH :fts_query"
                    ")"
                ).bindparams(fts_query=" AND ".join(fts_clauses))
            )

        if theme_norm:
            theme_like = f"%{_escape_like(theme_norm)}%"
            if dialect_name == "postgresql":
                conditions.append(
                    text(
                        "EXISTS ("
                        "  SELECT 1 FROM json_array_elements("
                        "    CASE WHEN json_typeof(directory_listings.listed_rooms_json) = "
                        "         'array' THEN directory_listings.listed_rooms_json "
                        "         ELSE '[]'::json END"
                        "  ) AS jr "
                        "  WHERE json_typeof(jr) = 'object' "
                        "    AND lower(btrim(coalesce("
                        "      NULLIF(jr->>'theme', ''), "
                        "      NULLIF(jr->>'theme_tag', ''), "
                        "      NULLIF(jr->>'scene_id', ''), "
                        "      ''"
                        "    ))) LIKE :theme_like ESCAPE '\\'"
                        ")"
                    ).bindparams(theme_like=theme_like)
                )
            else:
                conditions.append(
                    text(
                        "EXISTS ("
                        "  SELECT 1 FROM json_each(directory_listings.listed_rooms_json) AS jr "
                        "  WHERE jr.type = 'object' "
                        "    AND lower(trim(coalesce("
                        "      NULLIF(json_extract(jr.value, '$.theme'), ''), "
                        "      NULLIF(json_extract(jr.value, '$.theme_tag'), ''), "
                        "      NULLIF(json_extract(jr.value, '$.scene_id'), ''), "
                        "      ''"
                        "    ))) LIKE :theme_like ESCAPE '\\'"
                        ")"
                    ).bindparams(theme_like=theme_like)
                )

        if min_open_seats is not None:
            # Indexed lower bound: no single room can exceed total open_seats.
            conditions.append(DirectoryListing.open_seats >= min_open_seats)
            if dialect_name == "postgresql":
                conditions.append(
                    text(
                        "EXISTS ("
                        "  SELECT 1 FROM json_array_elements("
                        "    CASE WHEN json_typeof(directory_listings.listed_rooms_json) = "
                        "         'array' THEN directory_listings.listed_rooms_json "
                        "         ELSE '[]'::json END"
                        "  ) AS jr "
                        "  WHERE json_typeof(jr) = 'object' "
                        "    AND CASE "
                        "      WHEN json_typeof(jr->'max_occupants') = 'number' "
                        "       AND json_typeof(jr->'occupant_count') = 'number' "
                        "       AND (jr->>'max_occupants') ~ '^[0-9]+$' "
                        "       AND (jr->>'occupant_count') ~ '^[0-9]+$' "
                        "      THEN GREATEST(0, (jr->>'max_occupants')::int "
                        "           - (jr->>'occupant_count')::int) "
                        "      ELSE 0 END >= :min_open_seats"
                        ")"
                    ).bindparams(min_open_seats=min_open_seats)
                )
            else:
                conditions.append(
                    text(
                        "EXISTS ("
                        "  SELECT 1 FROM json_each(directory_listings.listed_rooms_json) AS jr "
                        "  WHERE jr.type = 'object' "
                        "    AND CASE "
                        "      WHEN json_type(jr.value, '$.max_occupants') = 'integer' "
                        "       AND json_type(jr.value, '$.occupant_count') = 'integer' "
                        "       AND json_extract(jr.value, '$.max_occupants') >= 0 "
                        "       AND json_extract(jr.value, '$.occupant_count') >= 0 "
                        "      THEN max(0, json_extract(jr.value, '$.max_occupants') "
                        "           - json_extract(jr.value, '$.occupant_count')) "
                        "      ELSE 0 END >= :min_open_seats"
                        ")"
                    ).bindparams(min_open_seats=min_open_seats)
                )

        return conditions, fts_clauses

    @app.get("/api/v1/nexus/directory", response_model=DirectoryResponse, tags=["directory"])
    def get_directory(
        request: Request,
        q: str | None = Query(default=None, max_length=128),
        tag: str | None = Query(default=None, max_length=32),
        theme: str | None = Query(default=None, max_length=64),
        min_open_seats: int | None = Query(default=None, ge=0, le=1024),
        has_open_seats: bool | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> Response:
        _check_rate_limit(request, "directory", cfg.NEXUS_RATE_LIMIT_DIRECTORY_PER_MINUTE)
        now = int(clock())

        q_norm = q.strip().lower() if q else ""
        tag_norm = tag.strip().lower() if tag else ""
        theme_norm = theme.strip().lower() if theme else ""
        cache_key = (q_norm, tag_norm, theme_norm, min_open_seats, has_open_seats, limit, offset)

        cached = snapshot_cache.get_directory(now, cache_key)
        if cached is not None:
            return Response(content=cached.model_dump_json(), media_type="application/json")

        sf = _session_factory(request)
        sqlite_fts5_enabled = bool(getattr(request.app.state, "sqlite_fts5_enabled", False))
        has_filters = bool(
            q_norm
            or tag_norm
            or theme_norm
            or min_open_seats is not None
            or has_open_seats is not None
        )

        with sf() as session:
            dialect_name = session.bind.dialect.name if session.bind is not None else ""
            use_fts_driver = (
                dialect_name == "sqlite" and sqlite_fts5_enabled and bool(q_norm or tag_norm)
            )
            conditions, fts_clauses = _build_directory_conditions(
                now=now,
                q_norm=q_norm,
                tag_norm=tag_norm,
                theme_norm=theme_norm,
                min_open_seats=min_open_seats,
                has_open_seats=has_open_seats,
                dialect_name=dialect_name,
                sqlite_fts5_enabled=sqlite_fts5_enabled,
                include_sqlite_fts_in_where=not use_fts_driver,
            )

            fts_driver_sql: str | None = None
            if use_fts_driver and fts_clauses:
                fts_driver_sql = (
                    "directory_listings_fts "
                    "CROSS JOIN directory_listings "
                    "ON directory_listings.rowid = directory_listings_fts.rowid"
                )
                conditions.insert(
                    0,
                    text("directory_listings_fts MATCH :drv_fts_query").bindparams(
                        drv_fts_query=" AND ".join(fts_clauses)
                    ),
                )

            if fts_driver_sql is not None:
                total = int(
                    _sqlite_cross_join_execute(
                        session,
                        select_expr="COUNT(*)",
                        from_sql=fts_driver_sql,
                        conditions=conditions,
                    ).scalar()
                    or 0
                )
            else:
                total = int(
                    session.scalar(
                        select(func.count()).select_from(DirectoryListing).where(*conditions)
                    )
                    or 0
                )

            cards: list[dict[str, Any]] = []
            page_domains: list[str] = []
            if total > 0 and offset < total:
                # Only fetch verified PQ-signed envelopes for the requested page slice.
                if fts_driver_sql is not None:
                    page_rows = _sqlite_cross_join_execute(
                        session,
                        select_expr=(
                            "directory_listings.domain, "
                            "directory_listings.card_envelope_json"
                        ),
                        from_sql=fts_driver_sql,
                        conditions=conditions,
                        order_by_sql="directory_listings.domain ASC",
                        limit=limit,
                        offset=offset,
                    ).all()
                    page_domains = [str(dom) for dom, _ in page_rows]
                    cards = [_decode_json_dict(c) for _, c in page_rows]
                else:
                    page_rows = session.execute(
                        select(
                            DirectoryListing.domain,
                            DirectoryListing.card_envelope_json,
                        )
                        .where(*conditions)
                        .order_by(DirectoryListing.domain.asc())
                        .offset(offset)
                        .limit(limit)
                    ).all()
                    page_domains = [str(dom) for dom, _ in page_rows]
                    cards = [c for _, c in page_rows]

            edge_rows: Sequence[Any] = ()
            if total > 0:
                if total > 500:
                    # For high-scale directories (>500 matching servers), scope edges
                    # directly to the returned page slice to keep latency & payload bounded.
                    if page_domains:
                        page_domain_set = set(page_domains)
                        raw_edge_rows = session.execute(
                            select(
                                DirectoryMutualEdge.source_domain,
                                DirectoryMutualEdge.target_domain,
                            )
                            .where(DirectoryMutualEdge.source_domain.in_(page_domains))
                            .order_by(
                                DirectoryMutualEdge.source_domain.asc(),
                                DirectoryMutualEdge.target_domain.asc(),
                            )
                        ).all()
                        edge_rows = [
                            (src, dst) for src, dst in raw_edge_rows if dst in page_domain_set
                        ]
                elif not has_filters:
                    if dialect_name == "sqlite":
                        edge_rows = _sqlite_cross_join_execute(
                            session,
                            select_expr=(
                                "directory_mutual_edges.source_domain, "
                                "directory_mutual_edges.target_domain"
                            ),
                            from_sql=(
                                "directory_mutual_edges "
                                "CROSS JOIN directory_listings AS src_dl "
                                "  ON src_dl.domain = directory_mutual_edges.source_domain "
                                "CROSS JOIN directory_listings AS dst_dl "
                                "  ON dst_dl.domain = directory_mutual_edges.target_domain"
                            ),
                            conditions=[
                                text("src_dl.status = 'active' AND src_dl.expires_at > :s_now")
                                .bindparams(s_now=now),
                                text("dst_dl.status = 'active' AND dst_dl.expires_at > :d_now")
                                .bindparams(d_now=now),
                            ],
                            order_by_sql=(
                                "directory_mutual_edges.source_domain ASC, "
                                "directory_mutual_edges.target_domain ASC"
                            ),
                        ).all()
                    else:
                        src_listing = aliased(DirectoryListing)
                        dst_listing = aliased(DirectoryListing)
                        edge_rows = session.execute(
                            select(
                                DirectoryMutualEdge.source_domain,
                                DirectoryMutualEdge.target_domain,
                            )
                            .join(
                                src_listing,
                                src_listing.domain == DirectoryMutualEdge.source_domain,
                            )
                            .join(
                                dst_listing,
                                dst_listing.domain == DirectoryMutualEdge.target_domain,
                            )
                            .where(
                                src_listing.status == "active",
                                src_listing.expires_at > now,
                                dst_listing.status == "active",
                                dst_listing.expires_at > now,
                            )
                            .order_by(
                                DirectoryMutualEdge.source_domain.asc(),
                                DirectoryMutualEdge.target_domain.asc(),
                            )
                        ).all()
                else:
                    if fts_driver_sql is not None:
                        matched_domains = list(
                            _sqlite_cross_join_execute(
                                session,
                                select_expr="directory_listings.domain",
                                from_sql=fts_driver_sql,
                                conditions=conditions,
                            ).scalars()
                        )
                    else:
                        matched_domains = list(
                            session.scalars(
                                select(DirectoryListing.domain).where(*conditions)
                            )
                        )
                    if matched_domains:
                        matched_set = set(matched_domains)
                        raw_edge_rows = session.execute(
                            select(
                                DirectoryMutualEdge.source_domain,
                                DirectoryMutualEdge.target_domain,
                            )
                            .where(DirectoryMutualEdge.source_domain.in_(matched_domains))
                            .order_by(
                                DirectoryMutualEdge.source_domain.asc(),
                                DirectoryMutualEdge.target_domain.asc(),
                            )
                        ).all()
                        edge_rows = [
                            (src, dst) for src, dst in raw_edge_rows if dst in matched_set
                        ]

        generated_at = format_utc_iso(now)
        payload = {
            "cards": cards,
            "edges": [{"source": src, "target": dst} for src, dst in edge_rows],
            "total": total,
            "limit": limit,
            "offset": offset,
            "generated_at": generated_at,
        }
        if cfg.NEXUS_SNAPSHOT_CACHE_TTL_SECONDS > 0:
            edge_models = [
                DirectoryEdge.model_construct(source=src, target=dst) for src, dst in edge_rows
            ]
            response_model = DirectoryResponse.model_construct(
                cards=cards,
                edges=edge_models,
                total=total,
                limit=limit,
                offset=offset,
                generated_at=generated_at,
            )
            snapshot_cache.set_directory(response_model, now, cache_key)
        return Response(
            content=json.dumps(payload, separators=(",", ":")),
            media_type="application/json",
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
                    detail="invalid_domain",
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
                detail="invalid_domain",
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
                detail="invalid_domain",
            ) from exc

        sf = _session_factory(request)
        with sf() as session:
            listing = session.scalar(
                select(DirectoryListing).where(DirectoryListing.domain == norm_domain)
            )
            loc_row = session.get(ConstellationLocator, norm_domain)
            if listing is None and loc_row is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="listing_not_found",
                )
            reason = body.reason.strip()
            if listing is not None:
                listing.status = "delisted"
                listing.delist_reason = reason
                listing.updated_at = now
                _remove_mutual_edges_for_domain(session, norm_domain)
            identity: LoadedNexusIdentity = request.app.state.nexus_identity
            tomb = session.get(ConstellationBanTombstone, norm_domain)
            delisted_ts = now if tomb is None else max(now, int(tomb.relisted_at or 0) + 1)
            tomb_sig_env = sign_ban_tombstone(
                issuer_priv=identity.sig_private_key,
                issuer_nexus_id=identity.nexus_id,
                domain=norm_domain,
                reason=reason,
                delisted_at=delisted_ts,
                relisted_at=None,
            )
            tomb_sig_json = json.dumps(tomb_sig_env, sort_keys=True, separators=(",", ":"))
            if tomb is None:
                session.add(
                    ConstellationBanTombstone(
                        domain=norm_domain,
                        reason=reason,
                        source_nexus_id=identity.nexus_id,
                        delisted_at=delisted_ts,
                        relisted_at=None,
                        updated_at=delisted_ts,
                        tombstone_signature_json=tomb_sig_json,
                    )
                )
            else:
                tomb.reason = reason
                tomb.source_nexus_id = identity.nexus_id
                tomb.delisted_at = delisted_ts
                tomb.relisted_at = None
                tomb.updated_at = delisted_ts
                tomb.tombstone_signature_json = tomb_sig_json
            session.execute(
                delete(ConstellationLocator).where(ConstellationLocator.domain == norm_domain)
            )
            meta_row = session.get(ConstellationDomainMetadata, norm_domain)
            if meta_row is not None:
                meta_row.status = "delisted"
            session.execute(
                delete(ConstellationApprovedDomain).where(
                    ConstellationApprovedDomain.domain == norm_domain
                )
            )
            session.commit()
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
                detail="invalid_domain",
            ) from exc

        sf = _session_factory(request)
        with sf() as session:
            listing = session.scalar(
                select(DirectoryListing).where(DirectoryListing.domain == norm_domain)
            )
            tomb = session.get(ConstellationBanTombstone, norm_domain)
            if listing is None and tomb is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="listing_not_found",
                )
            if listing is not None:
                listing.status = "active"
                listing.delist_reason = None
                listing.updated_at = now
                session.flush()
                _sync_mutual_edges_for_domain(session, norm_domain)
            if tomb is not None:
                identity: LoadedNexusIdentity = request.app.state.nexus_identity
                relisted_ts = max(now, int(tomb.delisted_at) + 1)
                tomb_sig_env = sign_ban_tombstone(
                    issuer_priv=identity.sig_private_key,
                    issuer_nexus_id=identity.nexus_id,
                    domain=norm_domain,
                    reason=tomb.reason,
                    delisted_at=int(tomb.delisted_at),
                    relisted_at=relisted_ts,
                )
                tomb.relisted_at = relisted_ts
                tomb.source_nexus_id = identity.nexus_id
                tomb.updated_at = relisted_ts
                tomb.tombstone_signature_json = json.dumps(
                    tomb_sig_env, sort_keys=True, separators=(",", ":")
                )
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
                detail="invalid_domain",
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

    # ------------------------------------------------------------------
    # Phase 29 (CF-5): Curated Admission Invites, Approvals & Listings
    # ------------------------------------------------------------------

    @app.post(
        "/api/v1/nexus/admin/invites",
        response_model=AdminInviteCreateResponse,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(_require_admin)],
        tags=["admin"],
    )
    def admin_create_invite(
        body: AdminInviteCreateRequest,
        request: Request,
    ) -> AdminInviteCreateResponse:
        now = int(clock())
        norm_lock: str | None = None
        if body.domain_lock and body.domain_lock.strip():
            try:
                norm_lock = normalize_card_domain(body.domain_lock)
            except CardVerificationError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="invalid_domain_lock",
                ) from exc
        raw_token = f"cfnx_{secrets.token_urlsafe(24)}"
        tok_hash = hashlib.sha384(raw_token.encode("utf-8")).hexdigest().lower()
        expires_at = (
            now + int(body.expires_in_hours) * 3600
            if body.expires_in_hours is not None
            else None
        )
        invite = ConstellationInvite(
            id=uuid.uuid4(),
            token_hash=tok_hash,
            domain_lock=norm_lock,
            max_uses=int(body.max_uses),
            uses_count=0,
            note=body.note.strip(),
            expires_at=expires_at,
            revoked_at=None,
            created_at=now,
        )
        sf = _session_factory(request)
        with sf() as session:
            session.add(invite)
            session.commit()
        return AdminInviteCreateResponse(
            id=str(invite.id),
            token=raw_token,
            domain_lock=invite.domain_lock,
            max_uses=invite.max_uses,
            uses_count=invite.uses_count,
            note=invite.note,
            expires_at=invite.expires_at,
            created_at=invite.created_at,
        )

    @app.get(
        "/api/v1/nexus/admin/invites",
        response_model=AdminInvitesResponse,
        dependencies=[Depends(_require_admin)],
        tags=["admin"],
    )
    def admin_list_invites(request: Request) -> AdminInvitesResponse:
        sf = _session_factory(request)
        with sf() as session:
            rows = list(
                session.scalars(
                    select(ConstellationInvite).order_by(ConstellationInvite.created_at.desc())
                )
            )
        items = [
            AdminInviteItem(
                id=str(r.id),
                domain_lock=r.domain_lock,
                max_uses=r.max_uses,
                uses_count=r.uses_count,
                note=r.note,
                expires_at=r.expires_at,
                revoked_at=r.revoked_at,
                created_at=r.created_at,
            )
            for r in rows
        ]
        return AdminInvitesResponse(invites=items, total=len(items))

    @app.delete(
        "/api/v1/nexus/admin/invites/{invite_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        dependencies=[Depends(_require_admin)],
        tags=["admin"],
    )
    def admin_revoke_invite(invite_id: str, request: Request) -> Response:
        try:
            inv_uuid = uuid.UUID(invite_id.strip())
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="invalid_invite_id",
            ) from exc
        now = int(clock())
        sf = _session_factory(request)
        with sf() as session:
            row = session.get(ConstellationInvite, inv_uuid)
            if row is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="invite_not_found",
                )
            row.revoked_at = now
            session.commit()
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get(
        "/api/v1/nexus/admin/approved-domains",
        response_model=AdminApprovedDomainsResponse,
        dependencies=[Depends(_require_admin)],
        tags=["admin"],
    )
    def admin_list_approved_domains(request: Request) -> AdminApprovedDomainsResponse:
        sf = _session_factory(request)
        with sf() as session:
            rows = list(
                session.scalars(
                    select(ConstellationApprovedDomain).order_by(
                        ConstellationApprovedDomain.domain.asc()
                    )
                )
            )
        items = [
            AdminApprovedDomainItem(
                domain=r.domain,
                server_sig_fingerprint_sha384=r.server_sig_fingerprint_sha384,
                admission_method=r.admission_method,
                bypass_subnet_quota=bool(r.bypass_subnet_quota),
                note=r.note,
                approved_at=r.approved_at,
                updated_at=r.updated_at,
            )
            for r in rows
        ]
        return AdminApprovedDomainsResponse(domains=items, total=len(items))

    @app.put(
        "/api/v1/nexus/admin/approved-domains/{domain}",
        response_model=AdminApprovedDomainItem,
        dependencies=[Depends(_require_admin)],
        tags=["admin"],
    )
    def admin_upsert_approved_domain(
        domain: str,
        body: AdminApprovedDomainRequest,
        request: Request,
    ) -> AdminApprovedDomainItem:
        now = int(clock())
        try:
            norm_domain = normalize_card_domain(domain)
        except CardVerificationError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="invalid_domain",
            ) from exc
        norm_fp = (
            body.server_sig_fingerprint_sha384.strip().lower()
            if body.server_sig_fingerprint_sha384
            else None
        )
        sf = _session_factory(request)
        with sf() as session:
            row = session.get(ConstellationApprovedDomain, norm_domain)
            if row is None:
                row = ConstellationApprovedDomain(
                    domain=norm_domain,
                    server_sig_fingerprint_sha384=norm_fp,
                    admission_method="allowlist",
                    bypass_subnet_quota=bool(body.bypass_subnet_quota),
                    note=body.note.strip(),
                    approved_at=now,
                    updated_at=now,
                )
                session.add(row)
            else:
                if norm_fp is not None:
                    row.server_sig_fingerprint_sha384 = norm_fp
                row.bypass_subnet_quota = bool(body.bypass_subnet_quota)
                row.note = body.note.strip()
                row.updated_at = now
            session.commit()
            return AdminApprovedDomainItem(
                domain=row.domain,
                server_sig_fingerprint_sha384=row.server_sig_fingerprint_sha384,
                admission_method=row.admission_method,
                bypass_subnet_quota=bool(row.bypass_subnet_quota),
                note=row.note,
                approved_at=row.approved_at,
                updated_at=row.updated_at,
            )

    @app.delete(
        "/api/v1/nexus/admin/approved-domains/{domain}",
        status_code=status.HTTP_204_NO_CONTENT,
        dependencies=[Depends(_require_admin)],
        tags=["admin"],
    )
    def admin_delete_approved_domain(domain: str, request: Request) -> Response:
        try:
            norm_domain = normalize_card_domain(domain)
        except CardVerificationError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="invalid_domain",
            ) from exc
        sf = _session_factory(request)
        with sf() as session:
            row = session.get(ConstellationApprovedDomain, norm_domain)
            if row is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="approved_domain_not_found",
                )
            session.delete(row)
            session.commit()
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get(
        "/api/v1/nexus/admin/listings",
        response_model=AdminListingsResponse,
        dependencies=[Depends(_require_admin)],
        tags=["admin"],
    )
    def admin_list_listings(
        request: Request,
        status_filter: str | None = Query(default=None, alias="status", max_length=24),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> AdminListingsResponse:
        sf = _session_factory(request)
        with sf() as session:
            stmt = select(ConstellationDomainMetadata).order_by(
                ConstellationDomainMetadata.last_checkin_at.desc()
            )
            if status_filter:
                stmt = stmt.where(
                    ConstellationDomainMetadata.status == status_filter.strip().lower()
                )
            rows = list(session.scalars(stmt.limit(limit)))
        items = [
            AdminListingItem(
                domain=r.domain,
                api_base_url=r.api_base_url,
                status=r.status,
                list_publicly=bool(r.list_publicly),
                allow_constellation_dms=bool(r.allow_constellation_dms),
                callback_ip_prefix=r.callback_ip_prefix,
                first_seen_at=r.first_seen_at,
                last_checkin_at=r.last_checkin_at,
                expires_at=r.expires_at,
            )
            for r in rows
        ]
        return AdminListingsResponse(listings=items, total=len(items))

    @app.post(
        "/api/v1/nexus/admin/listings/{domain}/approve",
        response_model=AdminListingStatusResponse,
        dependencies=[Depends(_require_admin)],
        tags=["admin"],
    )
    def admin_approve_listing(
        domain: str,
        request: Request,
    ) -> AdminListingStatusResponse:
        now = int(clock())
        try:
            norm_domain = normalize_card_domain(domain)
        except CardVerificationError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="invalid_domain",
            ) from exc
        sf = _session_factory(request)
        with sf() as session:
            meta = session.get(ConstellationDomainMetadata, norm_domain)
            listing = session.scalar(
                select(DirectoryListing).where(DirectoryListing.domain == norm_domain)
            )
            if meta is None and listing is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="listing_not_found",
                )
            fp_bind = (
                meta.server_sig_fingerprint_sha384
                if (meta is not None and meta.server_sig_fingerprint_sha384)
                else (listing.server_sig_fingerprint_sha384 if listing is not None else None)
            )
            if meta is not None:
                meta.status = "active"
            if listing is not None:
                listing.status = "active"
                listing.delist_reason = None
                listing.updated_at = now
                session.flush()
                _sync_mutual_edges_for_domain(session, norm_domain)
            approved = session.get(ConstellationApprovedDomain, norm_domain)
            if approved is None:
                approved = ConstellationApprovedDomain(
                    domain=norm_domain,
                    server_sig_fingerprint_sha384=fp_bind.lower() if fp_bind else None,
                    admission_method="manual_approval",
                    bypass_subnet_quota=True,
                    note="approved_via_admin",
                    approved_at=now,
                    updated_at=now,
                )
                session.add(approved)
            else:
                if fp_bind:
                    approved.server_sig_fingerprint_sha384 = fp_bind.lower()
                approved.admission_method = "manual_approval"
                approved.updated_at = now
            session.commit()
        snapshot_cache.invalidate_all()
        return AdminListingStatusResponse(
            domain=norm_domain,
            status="active",
            reason=None,
            updated_at=now,
        )

    return app


app = create_app()
