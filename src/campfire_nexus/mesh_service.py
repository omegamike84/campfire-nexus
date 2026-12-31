"""Phase 19 Constellation supernode identity, peer seeding, and mesh sync service."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import logging
import re
import secrets
import time
from dataclasses import dataclass
from threading import Lock
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import and_, delete, or_, select
from sqlalchemy.orm import Session, sessionmaker

from campfire_nexus.config import NexusSettings
from campfire_nexus.constellation import (
    MAX_CONSTELLATION_VOUCHER_TTL_SECONDS,
    MAX_MESH_ROSTER_TTL_SECONDS,
    hash_sync_nonce,
    sign_constellation_mesh_roster,
    sign_mesh_sync_payload,
    verify_ban_tombstone,
    verify_locator_attestation,
    verify_mesh_sync_payload,
)
from campfire_nexus.models import (
    ConstellationBanTombstone,
    ConstellationLocator,
    ConstellationPeerState,
    MeshSyncReplayNonce,
    NexusIdentity,
)
from campfire_nexus.pqc import (
    HYBRID_SIG_PUB_LEN,
    CardVerificationError,
    NexusCryptoError,
    decode_b64_exact,
    decrypt_nexus_identity_key,
    encrypt_nexus_identity_key,
    generate_hybrid_sig_keypair,
    sig_fingerprint_sha384,
)
from campfire_nexus.schemas import (
    MeshPeerStatusItem,
    MeshSelfNodeInfo,
    MeshStatusResponse,
)
from campfire_nexus.transport import NexusHttpClientProtocol, NexusTransportError

logger = logging.getLogger("campfire_nexus.mesh")

_DEV_FALLBACK_KEY = "campfire-nexus-dev-ephemeral-identity-key-not-for-prod"
_MESH_SYNC_NONCE_TTL = 660
_HEX96_RE = re.compile(r"^[0-9a-f]{96}$")
_MAX_LOCATOR_SYNC_TTL = MAX_CONSTELLATION_VOUCHER_TTL_SECONDS


@dataclass(frozen=True, slots=True)
class LoadedNexusIdentity:
    nexus_id: str
    nexus_url: str
    sig_public_key: bytes
    sig_private_key: bytes


class MeshStatusCache:
    """Short-TTL snapshot cache for public GET /api/v1/nexus/mesh/status."""

    def __init__(self, ttl_seconds: float = 8.0) -> None:
        self._lock = Lock()
        self._ttl_seconds = ttl_seconds
        self._cached: tuple[MeshStatusResponse, int] | None = None

    def get(self, now: int) -> MeshStatusResponse | None:
        if self._ttl_seconds <= 0:
            return None
        with self._lock:
            if self._cached is None:
                return None
            resp, cached_at = self._cached
            if 0 <= now - cached_at < self._ttl_seconds:
                return resp
            self._cached = None
            return None

    def set(self, resp: MeshStatusResponse, now: int) -> None:
        if self._ttl_seconds <= 0:
            return
        with self._lock:
            self._cached = (resp, now)

    def invalidate(self) -> None:
        with self._lock:
            self._cached = None


class SignedRosterCache:
    """TTL cache for the PQ-signed 1-hop ConstellationMeshRoster."""

    def __init__(self, ttl_seconds: float = 300.0) -> None:
        self._lock = Lock()
        self._ttl_seconds = ttl_seconds
        self._cached: tuple[dict[str, Any], int] | None = None

    def get(self, now: int) -> dict[str, Any] | None:
        if self._ttl_seconds <= 0:
            return None
        with self._lock:
            if self._cached is None:
                return None
            roster, cached_at = self._cached
            if 0 <= now - cached_at < self._ttl_seconds:
                return roster
            self._cached = None
            return None

    def set(self, roster: dict[str, Any], now: int) -> None:
        if self._ttl_seconds <= 0:
            return
        with self._lock:
            self._cached = (roster, now)

    def invalidate(self) -> None:
        with self._lock:
            self._cached = None


def _identity_secret(cfg: NexusSettings) -> str:
    s = cfg.NEXUS_SECRET_KEY.strip()
    if s:
        return s
    if cfg.NEXUS_ENVIRONMENT == "production":
        raise RuntimeError("NEXUS_SECRET_KEY must be set in production")
    return _DEV_FALLBACK_KEY


def ensure_nexus_identity_and_peers(
    session_factory: sessionmaker[Session],
    cfg: NexusSettings,
    *,
    now: int,
) -> LoadedNexusIdentity:
    """Load or generate the singleton Nexus signing identity and seed NEXUS_PEERS."""
    secret = _identity_secret(cfg)
    nexus_url = cfg.NEXUS_PUBLIC_URL.strip().rstrip("/") or "https://localhost"
    with session_factory() as session:
        row = session.get(NexusIdentity, 1)
        if row is None:
            pub, priv = generate_hybrid_sig_keypair()
            nexus_id = sig_fingerprint_sha384(pub).hex()
            enc, nonce = encrypt_nexus_identity_key(secret, nexus_id, priv)
            row = NexusIdentity(
                id=1,
                nexus_id=nexus_id,
                sig_public_key=pub,
                sig_private_key_enc=enc,
                sig_private_key_nonce=nonce,
                created_at=now,
            )
            session.add(row)
            session.flush()
            loaded_pub, loaded_priv, loaded_id = pub, priv, nexus_id
        else:
            loaded_pub = bytes(row.sig_public_key)
            loaded_id = row.nexus_id
            try:
                loaded_priv = decrypt_nexus_identity_key(
                    secret,
                    loaded_id,
                    bytes(row.sig_private_key_enc),
                    bytes(row.sig_private_key_nonce),
                )
            except NexusCryptoError:
                if cfg.NEXUS_ENVIRONMENT == "production":
                    raise
                logger.warning(
                    "Unable to decrypt stored Nexus identity %s with current NEXUS_SECRET_KEY; "
                    "using ephemeral in-memory identity in %s mode without overwriting DB row.",
                    loaded_id[:12],
                    cfg.NEXUS_ENVIRONMENT,
                )
                loaded_pub, loaded_priv = generate_hybrid_sig_keypair()
                loaded_id = sig_fingerprint_sha384(loaded_pub).hex()

        # Reconcile configured NEXUS_PEERS (do not allow self-peering).
        configured = {
            str(p["nexus_id"]).strip().lower(): p
            for p in cfg.peers_tuple
            if str(p["nexus_id"]).strip().lower() != loaded_id
        }
        existing_rows = {
            r.nexus_id: r for r in session.scalars(select(ConstellationPeerState)).all()
        }
        for pid, peer_cfg in configured.items():
            url = str(peer_cfg["url"]).strip().rstrip("/")
            accept = bool(peer_cfg.get("accept_failover", True))
            trust_bans = bool(peer_cfg.get("trust_bans", cfg.NEXUS_TRUST_PEER_BANS))
            if pid in existing_rows:
                existing_rows[pid].url = url
                existing_rows[pid].accept_failover = accept
                existing_rows[pid].trust_bans = trust_bans
            else:
                session.add(
                    ConstellationPeerState(
                        nexus_id=pid,
                        url=url,
                        nexus_sig_pub=None,
                        accept_failover=accept,
                        trust_bans=trust_bans,
                        status="unreachable",
                        consecutive_failures=0,
                    )
                )
        for pid, old_row in existing_rows.items():
            if pid not in configured:
                session.delete(old_row)
        session.commit()

    return LoadedNexusIdentity(
        nexus_id=loaded_id,
        nexus_url=nexus_url,
        sig_public_key=loaded_pub,
        sig_private_key=loaded_priv,
    )


def build_signed_mesh_roster(
    session: Session,
    identity: LoadedNexusIdentity,
    *,
    now: int,
) -> dict[str, Any]:
    """Build a PQ-signed 1-hop ConstellationMeshRoster of verified sibling supernodes."""
    rows = session.scalars(
        select(ConstellationPeerState).order_by(ConstellationPeerState.nexus_id.asc())
    ).all()
    peers: list[dict[str, Any]] = []
    for row in rows:
        if not row.nexus_sig_pub or len(row.nexus_sig_pub) != HYBRID_SIG_PUB_LEN:
            continue
        if row.nexus_id == identity.nexus_id:
            continue
        peers.append(
            {
                "nexus_id": row.nexus_id,
                "url": row.url,
                "nexus_sig_pub": base64.b64encode(bytes(row.nexus_sig_pub)).decode("ascii"),
                "accept_failover": bool(row.accept_failover),
            }
        )
    return sign_constellation_mesh_roster(
        issuer_priv=identity.sig_private_key,
        nexus_id=identity.nexus_id,
        nexus_url=identity.nexus_url,
        peers=peers,
        issued_at=now,
        expires_at=now + min(86400, MAX_MESH_ROSTER_TTL_SECONDS),
    )


def get_or_build_signed_mesh_roster(
    session: Session,
    identity: LoadedNexusIdentity,
    cache: SignedRosterCache,
    *,
    now: int,
) -> dict[str, Any]:
    """Return a cached PQ-signed mesh roster or build and cache a fresh one."""
    cached = cache.get(now)
    if cached is not None:
        return cached
    roster = build_signed_mesh_roster(session, identity, now=now)
    cache.set(roster, now)
    return roster


def is_domain_banned(session: Session, domain: str) -> bool:
    """Return True iff the domain has an active (un-relisted) ban tombstone."""
    tomb = session.get(ConstellationBanTombstone, domain)
    if tomb is None:
        return False
    return tomb.relisted_at is None or int(tomb.delisted_at) > int(tomb.relisted_at)


DEFAULT_SYNC_TOMBSTONE_PAGE_SIZE = 25
DEFAULT_SYNC_LOCATOR_PAGE_SIZE = 40
_MAX_SYNC_PAGES_PER_ROUND = 250


def encode_sync_cursor(updated_at: int, domain: str) -> str:
    return f"{int(updated_at)}|{domain.strip().lower()}"


def decode_sync_cursor(cursor: str | None) -> tuple[int, str] | None:
    if not cursor or not isinstance(cursor, str) or len(cursor) > 320:
        return None
    parts = cursor.split("|", 1)
    if len(parts) != 2:
        return None
    raw_ts, raw_dom = parts[0].strip(), parts[1].strip().lower()
    if not raw_dom or not raw_ts.isdigit():
        return None
    return int(raw_ts), raw_dom


def _serialize_tombstone(t: ConstellationBanTombstone) -> dict[str, Any]:
    item: dict[str, Any] = {
        "domain": t.domain,
        "reason": t.reason,
        "delisted_at": int(t.delisted_at),
        "relisted_at": int(t.relisted_at) if t.relisted_at is not None else None,
        "updated_at": int(t.updated_at or max(int(t.delisted_at), int(t.relisted_at or 0))),
    }
    if t.tombstone_signature_json:
        with contextlib.suppress(TypeError, json.JSONDecodeError):
            item["tombstone_signature"] = json.loads(t.tombstone_signature_json)
    return item


def _serialize_locator(loc: ConstellationLocator) -> dict[str, Any]:
    item: dict[str, Any] = {
        "domain": loc.domain,
        "community_id": loc.community_id,
        "api_base_url": loc.api_base_url,
        "server_sig_fingerprint_sha384": loc.server_sig_fingerprint_sha384,
        "expires_at": int(loc.expires_at),
        "updated_at": int(loc.updated_at),
    }
    if loc.locator_attestation_json:
        with contextlib.suppress(TypeError, json.JSONDecodeError):
            item["locator_attestation"] = json.loads(loc.locator_attestation_json)
    return item


def export_sync_records_page(
    session: Session,
    *,
    now: int,
    since_tombstone_cursor: str | None = None,
    since_locator_cursor: str | None = None,
    tombstone_limit: int = DEFAULT_SYNC_TOMBSTONE_PAGE_SIZE,
    locator_limit: int = DEFAULT_SYNC_LOCATOR_PAGE_SIZE,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str | None, str | None, bool, bool]:
    """Export one keyset-paginated delta page of tombstones and active locators (RM-6)."""
    t_lim = max(1, min(int(tombstone_limit), 500))
    l_lim = max(1, min(int(locator_limit), 1000))

    tomb_stmt = select(ConstellationBanTombstone)
    t_cur = decode_sync_cursor(since_tombstone_cursor)
    if t_cur is not None:
        c_ts, c_dom = t_cur
        tomb_stmt = tomb_stmt.where(
            or_(
                ConstellationBanTombstone.updated_at > c_ts,
                and_(
                    ConstellationBanTombstone.updated_at == c_ts,
                    ConstellationBanTombstone.domain > c_dom,
                ),
            )
        )
    tomb_rows = list(
        session.scalars(
            tomb_stmt.order_by(
                ConstellationBanTombstone.updated_at.asc(),
                ConstellationBanTombstone.domain.asc(),
            ).limit(t_lim + 1)
        ).all()
    )
    has_more_tombs = len(tomb_rows) > t_lim
    tomb_page = tomb_rows[:t_lim]
    next_tomb_cursor = (
        encode_sync_cursor(
            int(
                tomb_page[-1].updated_at
                or max(int(tomb_page[-1].delisted_at), int(tomb_page[-1].relisted_at or 0))
            ),
            tomb_page[-1].domain,
        )
        if tomb_page
        else since_tombstone_cursor
    )

    loc_stmt = select(ConstellationLocator).where(
        ConstellationLocator.allow_constellation_dms.is_(True),
        ConstellationLocator.expires_at > now,
    )
    l_cur = decode_sync_cursor(since_locator_cursor)
    if l_cur is not None:
        c_ts, c_dom = l_cur
        loc_stmt = loc_stmt.where(
            or_(
                ConstellationLocator.updated_at > c_ts,
                and_(
                    ConstellationLocator.updated_at == c_ts,
                    ConstellationLocator.domain > c_dom,
                ),
            )
        )
    loc_rows = list(
        session.scalars(
            loc_stmt.order_by(
                ConstellationLocator.updated_at.asc(),
                ConstellationLocator.domain.asc(),
            ).limit(l_lim + 1)
        ).all()
    )
    has_more_locs = len(loc_rows) > l_lim
    loc_page = loc_rows[:l_lim]
    next_loc_cursor = (
        encode_sync_cursor(int(loc_page[-1].updated_at), loc_page[-1].domain)
        if loc_page
        else since_locator_cursor
    )

    return (
        [_serialize_tombstone(t) for t in tomb_page],
        [_serialize_locator(loc) for loc in loc_page],
        next_tomb_cursor,
        next_loc_cursor,
        has_more_tombs,
        has_more_locs,
    )


def export_sync_records(
    session: Session,
    *,
    now: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Export tombstones (incl. LWW relisted_at) and active locators for mesh sync."""
    tomb_rows = session.scalars(
        select(ConstellationBanTombstone)
        .order_by(ConstellationBanTombstone.delisted_at.desc())
        .limit(500)
    ).all()
    loc_rows = session.scalars(
        select(ConstellationLocator)
        .where(
            ConstellationLocator.allow_constellation_dms.is_(True),
            ConstellationLocator.expires_at > now,
        )
        .order_by(ConstellationLocator.updated_at.desc())
        .limit(1000)
    ).all()
    return (
        [_serialize_tombstone(t) for t in tomb_rows],
        [_serialize_locator(loc) for loc in loc_rows],
    )


def merge_sync_records(
    session: Session,
    *,
    sender_nexus_id: str,
    tombstones: list[dict[str, Any]],
    locators: list[dict[str, Any]],
    now: int,
    require_https: bool = False,
    local_nexus_id: str | None = None,
    skew_seconds: int = 300,
    trust_peer_bans: bool = True,
    sender_sig_pub: bytes | None = None,
) -> tuple[int, int]:
    """Bulk-merge tombstones and active non-banned locators received from a peered supernode."""
    accepted_tombs = 0
    max_delisted_at = now + max(0, int(skew_seconds))
    parsed_tombs: list[tuple[str, str, int, int | None, int, str | None]] = []
    tomb_domains: set[str] = set()
    for item in tombstones if trust_peer_bans else ():
        if not isinstance(item, dict):
            continue
        domain = str(item.get("domain", "")).strip().lower()
        reason = str(item.get("reason", "delisted_by_peer")).strip()[:512] or "delisted_by_peer"
        delisted_at = item.get("delisted_at")
        relisted_at = item.get("relisted_at")
        if (
            not domain
            or not isinstance(delisted_at, int)
            or isinstance(delisted_at, bool)
            or delisted_at > max_delisted_at
        ):
            continue
        if relisted_at is not None and (
            not isinstance(relisted_at, int)
            or isinstance(relisted_at, bool)
            or relisted_at > max_delisted_at
        ):
            continue
        sig_env = item.get("tombstone_signature")
        sig_json: str | None = None
        if sig_env is not None:
            if sender_sig_pub is not None:
                try:
                    vt = verify_ban_tombstone(
                        sig_env,
                        sender_sig_pub,
                        expected_issuer_nexus_id=sender_nexus_id,
                        max_timestamp=max_delisted_at,
                    )
                except CardVerificationError:
                    continue
                if (
                    vt["domain"].strip().lower() != domain
                    or int(vt["delisted_at"]) != delisted_at
                    or vt.get("relisted_at") != relisted_at
                    or str(vt.get("reason", "")).strip()[:512] != reason
                ):
                    continue
            sig_json = json.dumps(sig_env, sort_keys=True, separators=(",", ":"))
        incoming_latest = max(delisted_at, relisted_at if relisted_at is not None else 0)
        parsed_tombs.append((domain, reason, delisted_at, relisted_at, incoming_latest, sig_json))
        tomb_domains.add(domain)

    # Also collect locator domains up front for bulk lookups.
    parsed_locs: list[tuple[str, str | None, str, str, int, str | None]] = []
    loc_domains: set[str] = set()
    for item in locators:
        if not isinstance(item, dict):
            continue
        domain = str(item.get("domain", "")).strip().lower()
        api_url = str(item.get("api_base_url", "")).strip().rstrip("/")
        fp = str(item.get("server_sig_fingerprint_sha384", "")).strip().lower()
        cid = item.get("community_id")
        exp = item.get("expires_at")
        cid_clean: str | None = None
        if cid is not None:
            cand = str(cid).strip().lower()
            if not _HEX96_RE.fullmatch(cand):
                continue
            cid_clean = cand
        scheme_ok = (
            api_url.startswith("https://")
            if require_https
            else (api_url.startswith("https://") or api_url.startswith("http://"))
        )
        api_host = (urlsplit(api_url).hostname or "").strip().lower().rstrip(".")
        host_ok = bool(api_host) and (
            api_host == domain or api_host.endswith(f".{domain}")
        )
        if (
            not domain
            or not api_url
            or not scheme_ok
            or not host_ok
            or not _HEX96_RE.fullmatch(fp)
            or not isinstance(exp, int)
            or isinstance(exp, bool)
            or exp <= now
            or exp - now > _MAX_LOCATOR_SYNC_TTL
        ):
            continue
        att_env = item.get("locator_attestation")
        att_json: str | None = None
        if att_env is not None:
            try:
                att = verify_locator_attestation(
                    att_env,
                    now=now,
                    max_clock_skew_seconds=skew_seconds,
                )
            except CardVerificationError:
                continue
            if (
                att["domain"].strip().lower() != domain
                or att["api_base_url"].strip().rstrip("/") != api_url
                or att["server_sig_fingerprint_sha384"].strip().lower() != fp
                or (att.get("community_id") or None) != cid_clean
                or int(att["expires_at"]) != exp
            ):
                continue
            att_json = json.dumps(att_env, sort_keys=True, separators=(",", ":"))
        parsed_locs.append((domain, cid_clean, api_url, fp, exp, att_json))
        loc_domains.add(domain)

    all_tomb_lookup = tomb_domains | loc_domains
    existing_tombs: dict[str, ConstellationBanTombstone] = {}
    if all_tomb_lookup:
        existing_tombs = {
            row.domain: row
            for row in session.scalars(
                select(ConstellationBanTombstone).where(
                    ConstellationBanTombstone.domain.in_(all_tomb_lookup)
                )
            ).all()
        }

    new_tombs: list[ConstellationBanTombstone] = []
    banned_domains_to_delete: set[str] = set()
    for domain, reason, delisted_at, relisted_at, incoming_latest, sig_json in parsed_tombs:
        existing = existing_tombs.get(domain)
        if existing is None:
            obj = ConstellationBanTombstone(
                domain=domain,
                reason=reason,
                source_nexus_id=sender_nexus_id,
                delisted_at=delisted_at,
                relisted_at=relisted_at,
                updated_at=incoming_latest,
                tombstone_signature_json=sig_json,
            )
            new_tombs.append(obj)
            existing_tombs[domain] = obj
            accepted_tombs += 1
        else:
            # Local tombstone sovereignty: remote peers can NEVER override or relist a
            # tombstone issued by this Nexus node.
            if local_nexus_id and existing.source_nexus_id == local_nexus_id:
                continue
            # Never let an unsigned record overwrite a PQ-signed tombstone.
            if existing.tombstone_signature_json and sig_json is None:
                continue
            # Cross-peer relist guard: only the issuing peer may propagate a relist
            # for its own tombstone.
            if relisted_at is not None and existing.source_nexus_id != sender_nexus_id:
                continue
            existing_latest = max(
                int(existing.delisted_at),
                int(existing.relisted_at) if existing.relisted_at is not None else 0,
            )
            if incoming_latest > existing_latest or (
                incoming_latest == existing_latest
                and relisted_at is None
                and existing.relisted_at is not None
            ):
                existing.reason = reason
                existing.source_nexus_id = sender_nexus_id
                existing.delisted_at = delisted_at
                existing.relisted_at = relisted_at
                existing.updated_at = incoming_latest
                existing.tombstone_signature_json = sig_json or existing.tombstone_signature_json
                accepted_tombs += 1

        cur = existing_tombs[domain]
        if cur.relisted_at is None or int(cur.delisted_at) > int(cur.relisted_at):
            banned_domains_to_delete.add(domain)

    if new_tombs:
        session.add_all(new_tombs)
    if banned_domains_to_delete:
        session.execute(
            delete(ConstellationLocator).where(
                ConstellationLocator.domain.in_(banned_domains_to_delete)
            )
        )

    existing_locs: dict[str, ConstellationLocator] = {}
    if loc_domains:
        existing_locs = {
            row.domain: row
            for row in session.scalars(
                select(ConstellationLocator).where(ConstellationLocator.domain.in_(loc_domains))
            ).all()
        }

    accepted_locs = 0
    new_locs: list[ConstellationLocator] = []
    for domain, cid_clean, api_url, fp, exp, att_json in parsed_locs:
        tomb = existing_tombs.get(domain)
        if tomb is not None and (
            tomb.relisted_at is None or int(tomb.delisted_at) > int(tomb.relisted_at)
        ):
            continue
        existing_loc = existing_locs.get(domain)
        if existing_loc is None:
            loc_obj = ConstellationLocator(
                domain=domain,
                community_id=cid_clean,
                api_base_url=api_url,
                server_sig_fingerprint_sha384=fp,
                list_publicly=False,
                allow_constellation_dms=True,
                source_nexus_id=sender_nexus_id,
                locator_attestation_json=att_json,
                expires_at=exp,
                updated_at=now,
            )
            new_locs.append(loc_obj)
            existing_locs[domain] = loc_obj
            accepted_locs += 1
        elif (
            local_nexus_id
            and existing_loc.source_nexus_id == local_nexus_id
            and existing_loc.expires_at > now
            and sender_nexus_id != local_nexus_id
            and (
                existing_loc.server_sig_fingerprint_sha384 != fp
                or existing_loc.api_base_url != api_url
            )
        ) or (existing_loc.locator_attestation_json and att_json is None):
            continue
        elif exp > existing_loc.expires_at or (
            att_json is not None and not existing_loc.locator_attestation_json
        ):
            existing_loc.api_base_url = api_url
            existing_loc.server_sig_fingerprint_sha384 = fp
            existing_loc.community_id = cid_clean or existing_loc.community_id
            existing_loc.source_nexus_id = sender_nexus_id
            existing_loc.locator_attestation_json = (
                att_json or existing_loc.locator_attestation_json
            )
            existing_loc.expires_at = exp
            existing_loc.updated_at = now
            accepted_locs += 1

    if new_locs:
        session.add_all(new_locs)
    session.flush()
    return accepted_tombs, accepted_locs


async def sync_constellation_mesh_once(
    app_state: Any,
    *,
    now: int | None = None,
) -> dict[str, int]:
    """Probe and exchange signed paginated tombstones & locators with all NEXUS_PEERS."""
    # Serialize concurrent mesh sync runs on the same event loop to prevent cursor races.
    loop = asyncio.get_running_loop()
    sync_locks: dict[int, asyncio.Lock] = getattr(app_state, "_mesh_sync_locks", None) or {}
    app_state._mesh_sync_locks = sync_locks
    loop_key = id(loop)
    sync_lock = sync_locks.get(loop_key)
    if sync_lock is None:
        sync_lock = asyncio.Lock()
        sync_locks[loop_key] = sync_lock
    async with sync_lock:
        return await _sync_constellation_mesh_once_locked(app_state, now=now)


async def _sync_constellation_mesh_once_locked(
    app_state: Any,
    *,
    now: int | None = None,
) -> dict[str, int]:
    """Internal locked implementation of ``sync_constellation_mesh_once``."""
    cfg: NexusSettings = app_state.settings
    sf: sessionmaker[Session] = app_state.session_factory
    client: NexusHttpClientProtocol = app_state.http_client
    identity: LoadedNexusIdentity = app_state.nexus_identity
    mesh_cache: MeshStatusCache = app_state.mesh_status_cache
    ts = int(time.time()) if now is None else int(now)

    def _load_peers() -> list[tuple[str, str, bytes | None, bool, str | None, str | None]]:
        with sf() as session:
            peer_rows = list(session.scalars(select(ConstellationPeerState)).all())
            return [
                (
                    str(p.nexus_id),
                    str(p.url).rstrip("/"),
                    bytes(p.nexus_sig_pub) if p.nexus_sig_pub else None,
                    bool(getattr(p, "trust_bans", True)),
                    getattr(p, "last_tombstone_cursor", None),
                    getattr(p, "last_locator_cursor", None),
                )
                for p in peer_rows
            ]

    peer_items = await asyncio.to_thread(_load_peers)

    ok_count = 0
    fail_count = 0
    for peer_id, peer_url, peer_pub, peer_trust_bans, tomb_cur, loc_cur in peer_items:
        t0 = time.monotonic()
        try:
            if peer_pub is None:
                info_resp = await client.get(
                    f"{peer_url}/api/v1/nexus/info",
                    headers={"Accept": "application/json"},
                    allowlist=cfg.allowlist_tuple,
                    timeout=cfg.NEXUS_CALLBACK_TIMEOUT_SECONDS,
                    max_bytes=cfg.NEXUS_CALLBACK_MAX_BYTES,
                )
                if info_resp.status_code != 200:
                    raise NexusTransportError(f"info HTTP {info_resp.status_code}")
                info = json.loads(info_resp.content.decode("utf-8"))
                fetched_pub = decode_b64_exact(
                    info.get("nexus_sig_public_key"),
                    HYBRID_SIG_PUB_LEN,
                    "nexus_sig_public_key",
                )
                if sig_fingerprint_sha384(fetched_pub).hex() != peer_id:
                    raise CardVerificationError("peer pubkey fingerprint mismatch")
                peer_pub = fetched_pub

            cur_t = tomb_cur
            cur_l = loc_cur
            for _page_idx in range(_MAX_SYNC_PAGES_PER_ROUND):

                def _export_page(
                    _ct: str | None = cur_t,
                    _cl: str | None = cur_l,
                ) -> tuple[
                    list[dict[str, Any]],
                    list[dict[str, Any]],
                    str | None,
                    str | None,
                    bool,
                    bool,
                ]:
                    with sf() as session:
                        return export_sync_records_page(
                            session,
                            now=ts,
                            since_tombstone_cursor=_ct,
                            since_locator_cursor=_cl,
                        )

                out_tombs, out_locs, out_nt, out_nl, out_more_t, out_more_l = (
                    await asyncio.to_thread(_export_page)
                )
                nonce = secrets.token_hex(16)
                envelope = await asyncio.to_thread(
                    sign_mesh_sync_payload,
                    sender_priv=identity.sig_private_key,
                    sender_nexus_id=identity.nexus_id,
                    sender_nexus_url=identity.nexus_url,
                    timestamp=ts,
                    nonce=nonce,
                    delisted_tombstones=out_tombs,
                    locators=out_locs,
                    since_tombstone_cursor=cur_t,
                    since_locator_cursor=cur_l,
                    next_tombstone_cursor=out_nt,
                    next_locator_cursor=out_nl,
                    has_more_tombstones=out_more_t,
                    has_more_locators=out_more_l,
                )
                sync_resp = await client.post(
                    f"{peer_url}/api/v1/nexus/mesh/sync",
                    headers={"Content-Type": "application/json", "Accept": "application/json"},
                    content=json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode(
                        "utf-8"
                    ),
                    allowlist=cfg.allowlist_tuple,
                    timeout=cfg.NEXUS_CALLBACK_TIMEOUT_SECONDS,
                    max_bytes=cfg.NEXUS_CALLBACK_MAX_BYTES,
                )
                if sync_resp.status_code != 200:
                    raise NexusTransportError(f"sync HTTP {sync_resp.status_code}")
                reply = json.loads(sync_resp.content.decode("utf-8"))
                verified = await asyncio.to_thread(
                    verify_mesh_sync_payload,
                    reply.get("payload", {}),
                    str(reply.get("signature", "")),
                    peer_pub,
                    now=ts,
                    max_clock_skew_seconds=cfg.NEXUS_CLOCK_SKEW_SECONDS,
                )
                latency_ms = max(0, int((time.monotonic() - t0) * 1000))
                rep_nt = verified.get("next_tombstone_cursor")
                rep_nl = verified.get("next_locator_cursor")
                if isinstance(rep_nt, str):
                    cur_t = rep_nt
                if isinstance(rep_nl, str):
                    cur_l = rep_nl

                def _commit_sync_page(
                    _peer_id: str = peer_id,
                    _peer_pub: bytes = peer_pub,
                    _latency_ms: int = latency_ms,
                    _verified: dict[str, Any] = verified,
                    _ct: str | None = cur_t,
                    _cl: str | None = cur_l,
                    _trust_bans: bool = peer_trust_bans,
                ) -> None:
                    with sf() as session:
                        db_peer = session.get(ConstellationPeerState, _peer_id)
                        if db_peer is not None:
                            db_peer.nexus_sig_pub = _peer_pub
                            db_peer.status = "online"
                            db_peer.last_sync_at = ts
                            db_peer.last_heartbeat_at = ts
                            db_peer.latency_ms = _latency_ms
                            db_peer.consecutive_failures = 0
                            db_peer.last_error = None
                            db_peer.last_tombstone_cursor = _ct
                            db_peer.last_locator_cursor = _cl
                        merge_sync_records(
                            session,
                            sender_nexus_id=_peer_id,
                            tombstones=_verified["delisted_tombstones"],
                            locators=_verified["locators"],
                            now=ts,
                            require_https=(cfg.NEXUS_ENVIRONMENT == "production"),
                            local_nexus_id=identity.nexus_id,
                            skew_seconds=cfg.NEXUS_CLOCK_SKEW_SECONDS,
                            trust_peer_bans=_trust_bans,
                            sender_sig_pub=_peer_pub,
                        )
                        session.commit()

                await asyncio.to_thread(_commit_sync_page)
                rep_more_t = bool(verified.get("has_more_tombstones", False))
                rep_more_l = bool(verified.get("has_more_locators", False))
                if not rep_more_t and not rep_more_l:
                    break
            ok_count += 1
        except (NexusTransportError, CardVerificationError, ValueError, KeyError) as exc:
            logger.warning("Mesh sync failed for peer %s: %s", peer_id[:12], exc)
            err_msg = str(exc)[:250]

            def _commit_sync_fail(
                _peer_id: str = peer_id,
                _err_msg: str = err_msg,
            ) -> None:
                with sf() as session:
                    db_peer = session.get(ConstellationPeerState, _peer_id)
                    if db_peer is not None:
                        db_peer.consecutive_failures = int(db_peer.consecutive_failures or 0) + 1
                        db_peer.status = (
                            "unreachable" if db_peer.consecutive_failures >= 3 else "degraded"
                        )
                        db_peer.last_heartbeat_at = ts
                        db_peer.last_error = _err_msg
                    session.commit()

            await asyncio.to_thread(_commit_sync_fail)
            fail_count += 1

    mesh_cache.invalidate()
    roster_cache: SignedRosterCache | None = getattr(app_state, "signed_roster_cache", None)
    if roster_cache is not None:
        roster_cache.invalidate()
    return {"synced": ok_count, "failed": fail_count}


def prune_constellation_records(session: Session, *, now: int) -> dict[str, int]:
    """Delete expired locators and mesh sync replay nonces."""
    loc_res = session.execute(
        delete(ConstellationLocator).where(ConstellationLocator.expires_at <= now)
    )
    nonce_res = session.execute(
        delete(MeshSyncReplayNonce).where(MeshSyncReplayNonce.expires_at <= now)
    )
    return {
        "locators": int(loc_res.rowcount or 0),
        "mesh_nonces": int(nonce_res.rowcount or 0),
    }


def record_mesh_replay_nonce(
    session: Session,
    sender_nexus_id: str,
    nonce: str,
    now: int,
    *,
    skew_seconds: int = 300,
) -> None:
    ttl = max(_MESH_SYNC_NONCE_TTL, 2 * max(0, int(skew_seconds)) + 60)
    session.add(
        MeshSyncReplayNonce(
            nonce_hash=hash_sync_nonce(sender_nexus_id, nonce),
            sender_nexus_id=sender_nexus_id,
            expires_at=now + ttl,
            created_at=now,
        )
    )


def build_mesh_status_response(
    session: Session,
    identity: LoadedNexusIdentity,
    cfg: NexusSettings,
    *,
    now: int,
) -> MeshStatusResponse:
    """Build public snapshot-cached mesh status with zero unlisted server disclosure."""
    rows = session.scalars(
        select(ConstellationPeerState).order_by(ConstellationPeerState.url.asc())
    ).all()
    peers: list[MeshPeerStatusItem] = []
    for row in rows:
        st = row.status if row.status in ("online", "degraded", "unreachable") else "unreachable"
        peers.append(
            MeshPeerStatusItem(
                nexus_id=row.nexus_id,
                url=row.url,
                status=st,  # type: ignore[arg-type]
                last_sync_at=row.last_sync_at,
                latency_ms=row.latency_ms,
                accept_failover=bool(row.accept_failover),
            )
        )
    return MeshStatusResponse(
        self_node=MeshSelfNodeInfo(
            nexus_id=identity.nexus_id,
            url=identity.nexus_url,
            title=cfg.NEXUS_TITLE,
            pqc_suite_version="mlkem768-mldsa65-aes256gcm-v1",
        ),
        peers=peers,
        generated_at=now,
    )
