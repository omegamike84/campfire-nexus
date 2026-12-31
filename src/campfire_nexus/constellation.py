"""Phase 19 Constellation Supernode Mesh crypto envelopes & verification helpers."""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Any, Final

from campfire_nexus.pqc import (
    CONSTELLATION_BAN_TOMBSTONE_SIG_DOMAIN,
    CONSTELLATION_LOCATOR_ATTESTATION_SIG_DOMAIN,
    CONSTELLATION_MESH_SYNC_SIG_DOMAIN,
    CONSTELLATION_ROSTER_SIG_DOMAIN,
    CONSTELLATION_VOUCHER_SIG_DOMAIN,
    HYBRID_SIG_LEN,
    HYBRID_SIG_PUB_LEN,
    CardVerificationError,
    canonical_json_compact,
    decode_b64_exact,
    hybrid_sign,
    sig_fingerprint_sha384,
    sig_verify,
)

MAX_CONSTELLATION_VOUCHER_TTL_SECONDS: Final[int] = 43200  # 12h hard cap
DEFAULT_CONSTELLATION_VOUCHER_TTL_SECONDS: Final[int] = 21600  # 6h default
MAX_MESH_ROSTER_TTL_SECONDS: Final[int] = 7 * 86400  # 7d hard cap
MAX_MESH_ROSTER_PEERS: Final[int] = 16
MAX_SYNC_TOMBSTONES: Final[int] = 500
MAX_SYNC_LOCATORS: Final[int] = 1000
_HEX96_RE = re.compile(r"^[0-9a-f]{96}$")


def _norm_url(raw: str, field_name: str) -> str:
    if not isinstance(raw, str):
        raise CardVerificationError(f"{field_name} must be a string")
    cleaned = raw.strip().rstrip("/")
    if not cleaned or not (cleaned.startswith("https://") or cleaned.startswith("http://")):
        raise CardVerificationError(f"{field_name} must be a valid http(s) URL")
    return cleaned


def sign_constellation_voucher(
    *,
    issuer_priv: bytes,
    issuer_nexus_id: str,
    issuer_nexus_url: str,
    domain: str,
    community_id: str | None,
    api_base_url: str,
    server_sig_fingerprint_sha384: str,
    issued_at: int,
    expires_at: int,
) -> dict[str, Any]:
    """Create a PQ-signed ConstellationVoucher envelope."""
    voucher: dict[str, Any] = {
        "v": 1,
        "issuer_nexus_id": issuer_nexus_id.strip().lower(),
        "issuer_nexus_url": issuer_nexus_url.strip().rstrip("/"),
        "domain": domain.strip().lower(),
        "community_id": community_id.strip().lower() if community_id else None,
        "api_base_url": api_base_url.strip().rstrip("/"),
        "server_sig_fingerprint_sha384": server_sig_fingerprint_sha384.strip().lower(),
        "issued_at": int(issued_at),
        "expires_at": int(expires_at),
    }
    sig = hybrid_sign(
        issuer_priv,
        canonical_json_compact(voucher),
        CONSTELLATION_VOUCHER_SIG_DOMAIN,
    )
    return {
        "voucher": voucher,
        "signature": base64.b64encode(sig).decode("ascii"),
    }


def verify_constellation_voucher(
    envelope: dict[str, Any],
    issuer_sig_pub: bytes,
    *,
    now: int,
    max_clock_skew_seconds: int = 300,
) -> dict[str, Any]:
    """Verify a ConstellationVoucher envelope against the issuer's hybrid pubkey."""
    if not isinstance(envelope, dict):
        raise CardVerificationError("Voucher envelope must be an object")
    voucher = envelope.get("voucher")
    sig_b64 = envelope.get("signature")
    if not isinstance(voucher, dict):
        raise CardVerificationError("Voucher payload must be an object")
    if voucher.get("v") != 1:
        raise CardVerificationError("Unsupported voucher version")
    issuer_id = voucher.get("issuer_nexus_id")
    if not isinstance(issuer_id, str) or not _HEX96_RE.fullmatch(issuer_id):
        raise CardVerificationError("Invalid issuer_nexus_id")
    expected_id = sig_fingerprint_sha384(issuer_sig_pub).hex()
    if issuer_id != expected_id:
        raise CardVerificationError("issuer_nexus_id does not match issuer public key")
    _norm_url(voucher.get("issuer_nexus_url", ""), "issuer_nexus_url")
    _norm_url(voucher.get("api_base_url", ""), "api_base_url")
    domain = voucher.get("domain")
    if not isinstance(domain, str) or not domain.strip():
        raise CardVerificationError("Voucher domain must be non-empty")
    fp = voucher.get("server_sig_fingerprint_sha384")
    if not isinstance(fp, str) or not _HEX96_RE.fullmatch(fp):
        raise CardVerificationError("Invalid server_sig_fingerprint_sha384")
    cid = voucher.get("community_id")
    if cid is not None and (not isinstance(cid, str) or not _HEX96_RE.fullmatch(cid)):
        raise CardVerificationError("Invalid community_id")
    issued_at = voucher.get("issued_at")
    expires_at = voucher.get("expires_at")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool):
        raise CardVerificationError("issued_at must be an integer")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        raise CardVerificationError("expires_at must be an integer")
    if expires_at <= issued_at:
        raise CardVerificationError("Voucher expires_at must be > issued_at")
    if expires_at - issued_at > MAX_CONSTELLATION_VOUCHER_TTL_SECONDS:
        raise CardVerificationError("Voucher TTL exceeds 12-hour maximum")
    if issued_at > now + max_clock_skew_seconds:
        raise CardVerificationError("Voucher issued_at is too far in the future")
    if expires_at < now - max_clock_skew_seconds:
        raise CardVerificationError("Voucher has expired")
    sig_bytes = decode_b64_exact(sig_b64, HYBRID_SIG_LEN, "voucher.signature")
    if not sig_verify(
        issuer_sig_pub,
        canonical_json_compact(voucher),
        sig_bytes,
        domain_prefix=CONSTELLATION_VOUCHER_SIG_DOMAIN,
    ):
        raise CardVerificationError("Invalid ConstellationVoucher hybrid signature")
    return voucher


def sign_constellation_mesh_roster(
    *,
    issuer_priv: bytes,
    nexus_id: str,
    nexus_url: str,
    peers: list[dict[str, Any]],
    issued_at: int,
    expires_at: int,
) -> dict[str, Any]:
    """Create a PQ-signed 1-hop ConstellationMeshRoster envelope."""
    roster: dict[str, Any] = {
        "v": 1,
        "nexus_id": nexus_id.strip().lower(),
        "nexus_url": nexus_url.strip().rstrip("/"),
        "issued_at": int(issued_at),
        "expires_at": int(expires_at),
        "peers": [
            {
                "nexus_id": str(p["nexus_id"]).strip().lower(),
                "url": str(p["url"]).strip().rstrip("/"),
                "nexus_sig_pub": str(p["nexus_sig_pub"]),
                "accept_failover": bool(p.get("accept_failover", True)),
            }
            for p in peers[:MAX_MESH_ROSTER_PEERS]
        ],
    }
    sig = hybrid_sign(issuer_priv, canonical_json_compact(roster), CONSTELLATION_ROSTER_SIG_DOMAIN)
    return {
        "roster": roster,
        "signature": base64.b64encode(sig).decode("ascii"),
    }


def verify_constellation_mesh_roster(
    envelope: dict[str, Any],
    issuer_sig_pub: bytes,
    *,
    now: int,
    max_clock_skew_seconds: int = 300,
) -> dict[str, Any]:
    """Verify a PQ-signed 1-hop ConstellationMeshRoster envelope."""
    if not isinstance(envelope, dict):
        raise CardVerificationError("Roster envelope must be an object")
    roster = envelope.get("roster")
    sig_b64 = envelope.get("signature")
    if not isinstance(roster, dict):
        raise CardVerificationError("Roster payload must be an object")
    if roster.get("v") != 1:
        raise CardVerificationError("Unsupported roster version")
    nexus_id = roster.get("nexus_id")
    if not isinstance(nexus_id, str) or not _HEX96_RE.fullmatch(nexus_id):
        raise CardVerificationError("Invalid roster nexus_id")
    if nexus_id != sig_fingerprint_sha384(issuer_sig_pub).hex():
        raise CardVerificationError("Roster nexus_id does not match issuer key")
    _norm_url(roster.get("nexus_url", ""), "roster.nexus_url")
    issued_at = roster.get("issued_at")
    expires_at = roster.get("expires_at")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool):
        raise CardVerificationError("roster.issued_at must be an integer")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        raise CardVerificationError("roster.expires_at must be an integer")
    if expires_at <= issued_at or expires_at - issued_at > MAX_MESH_ROSTER_TTL_SECONDS:
        raise CardVerificationError("Invalid roster TTL bounds")
    if issued_at > now + max_clock_skew_seconds:
        raise CardVerificationError("Roster issued_at is too far in the future")
    if expires_at < now - max_clock_skew_seconds:
        raise CardVerificationError("Roster has expired")
    peers = roster.get("peers")
    if not isinstance(peers, list) or len(peers) > MAX_MESH_ROSTER_PEERS:
        raise CardVerificationError("Invalid roster peers list")
    seen: set[str] = set()
    for p in peers:
        if not isinstance(p, dict):
            raise CardVerificationError("Each roster peer must be an object")
        pid = p.get("nexus_id")
        if not isinstance(pid, str) or not _HEX96_RE.fullmatch(pid):
            raise CardVerificationError("Invalid peer nexus_id in roster")
        if pid == nexus_id or pid in seen:
            raise CardVerificationError("Duplicate or self-referencing peer in roster")
        seen.add(pid)
        _norm_url(p.get("url", ""), "peer.url")
        pub_raw = decode_b64_exact(p.get("nexus_sig_pub"), HYBRID_SIG_PUB_LEN, "peer.nexus_sig_pub")
        if sig_fingerprint_sha384(pub_raw).hex() != pid:
            raise CardVerificationError("Roster peer nexus_id does not match peer pubkey")
        if not isinstance(p.get("accept_failover"), bool):
            raise CardVerificationError("peer.accept_failover must be boolean")
    sig_bytes = decode_b64_exact(sig_b64, HYBRID_SIG_LEN, "roster.signature")
    if not sig_verify(
        issuer_sig_pub,
        canonical_json_compact(roster),
        sig_bytes,
        domain_prefix=CONSTELLATION_ROSTER_SIG_DOMAIN,
    ):
        raise CardVerificationError("Invalid ConstellationMeshRoster hybrid signature")
    return roster


def sign_mesh_sync_payload(
    *,
    sender_priv: bytes,
    sender_nexus_id: str,
    sender_nexus_url: str,
    timestamp: int,
    nonce: str,
    delisted_tombstones: list[dict[str, Any]],
    locators: list[dict[str, Any]],
    since_tombstone_cursor: str | None = None,
    since_locator_cursor: str | None = None,
    next_tombstone_cursor: str | None = None,
    next_locator_cursor: str | None = None,
    has_more_tombstones: bool | None = None,
    has_more_locators: bool | None = None,
) -> dict[str, Any]:
    """Create a PQ-signed Nexus-to-Nexus mesh sync payload."""
    payload: dict[str, Any] = {
        "v": 1,
        "sender_nexus_id": sender_nexus_id.strip().lower(),
        "sender_nexus_url": sender_nexus_url.strip().rstrip("/"),
        "timestamp": int(timestamp),
        "nonce": nonce.strip(),
        "delisted_tombstones": delisted_tombstones[:MAX_SYNC_TOMBSTONES],
        "locators": locators[:MAX_SYNC_LOCATORS],
    }
    if since_tombstone_cursor is not None:
        payload["since_tombstone_cursor"] = since_tombstone_cursor
    if since_locator_cursor is not None:
        payload["since_locator_cursor"] = since_locator_cursor
    if next_tombstone_cursor is not None:
        payload["next_tombstone_cursor"] = next_tombstone_cursor
    if next_locator_cursor is not None:
        payload["next_locator_cursor"] = next_locator_cursor
    if has_more_tombstones is not None:
        payload["has_more_tombstones"] = bool(has_more_tombstones)
    if has_more_locators is not None:
        payload["has_more_locators"] = bool(has_more_locators)
    sig = hybrid_sign(
        sender_priv, canonical_json_compact(payload), CONSTELLATION_MESH_SYNC_SIG_DOMAIN
    )
    return {
        "payload": payload,
        "signature": base64.b64encode(sig).decode("ascii"),
    }


def verify_mesh_sync_payload(
    payload: dict[str, Any],
    sig_b64: str,
    sender_sig_pub: bytes,
    *,
    now: int,
    max_clock_skew_seconds: int = 300,
) -> dict[str, Any]:
    """Verify a PQ-signed Nexus-to-Nexus mesh sync payload."""
    if not isinstance(payload, dict):
        raise CardVerificationError("Sync payload must be an object")
    if payload.get("v") != 1:
        raise CardVerificationError("Unsupported sync payload version")
    sender_id = payload.get("sender_nexus_id")
    if not isinstance(sender_id, str) or not _HEX96_RE.fullmatch(sender_id):
        raise CardVerificationError("Invalid sender_nexus_id")
    if sender_id != sig_fingerprint_sha384(sender_sig_pub).hex():
        raise CardVerificationError("sender_nexus_id does not match sender key")
    _norm_url(payload.get("sender_nexus_url", ""), "sender_nexus_url")
    ts = payload.get("timestamp")
    if not isinstance(ts, int) or isinstance(ts, bool):
        raise CardVerificationError("Sync timestamp must be an integer")
    if abs(now - ts) > max_clock_skew_seconds:
        raise CardVerificationError("Sync payload timestamp outside clock skew window")
    nonce = payload.get("nonce")
    if not isinstance(nonce, str) or len(nonce) < 8 or len(nonce) > 128:
        raise CardVerificationError("Invalid sync nonce")
    tombstones = payload.get("delisted_tombstones")
    locators = payload.get("locators")
    if not isinstance(tombstones, list) or len(tombstones) > MAX_SYNC_TOMBSTONES:
        raise CardVerificationError("Invalid delisted_tombstones list")
    if not isinstance(locators, list) or len(locators) > MAX_SYNC_LOCATORS:
        raise CardVerificationError("Invalid locators list")
    for cur_field in (
        "since_tombstone_cursor",
        "since_locator_cursor",
        "next_tombstone_cursor",
        "next_locator_cursor",
    ):
        if cur_field in payload and payload[cur_field] is not None:
            cv = payload[cur_field]
            if not isinstance(cv, str) or len(cv) > 320:
                raise CardVerificationError(f"Invalid {cur_field}")
    for flag_field in ("has_more_tombstones", "has_more_locators"):
        if (
            flag_field in payload
            and payload[flag_field] is not None
            and not isinstance(payload[flag_field], bool)
        ):
            raise CardVerificationError(f"Invalid {flag_field}")
    sig_bytes = decode_b64_exact(sig_b64, HYBRID_SIG_LEN, "sync.signature")
    if not sig_verify(
        sender_sig_pub,
        canonical_json_compact(payload),
        sig_bytes,
        domain_prefix=CONSTELLATION_MESH_SYNC_SIG_DOMAIN,
    ):
        raise CardVerificationError("Invalid ConstellationMeshSyncPayload hybrid signature")
    return payload


def hash_sync_nonce(sender_nexus_id: str, nonce: str) -> str:
    return hashlib.sha384(f"{sender_nexus_id}|{nonce}".encode()).hexdigest()


def sign_locator_attestation(
    *,
    server_priv: bytes,
    server_sig_pub: bytes,
    domain: str,
    community_id: str | None,
    api_base_url: str,
    issued_at: int,
    expires_at: int,
) -> dict[str, Any]:
    """Create a compact PQ-signed server locator attestation for Nexus mesh sync."""
    fp = sig_fingerprint_sha384(server_sig_pub).hex()
    att: dict[str, Any] = {
        "v": 1,
        "domain": domain.strip().lower(),
        "community_id": community_id.strip().lower() if community_id else None,
        "api_base_url": api_base_url.strip().rstrip("/"),
        "server_sig_pub": base64.b64encode(server_sig_pub).decode("ascii"),
        "server_sig_fingerprint_sha384": fp,
        "issued_at": int(issued_at),
        "expires_at": int(expires_at),
    }
    sig = hybrid_sign(
        server_priv,
        canonical_json_compact(att),
        CONSTELLATION_LOCATOR_ATTESTATION_SIG_DOMAIN,
    )
    return {
        "attestation": att,
        "signature": base64.b64encode(sig).decode("ascii"),
    }


def verify_locator_attestation(
    envelope: dict[str, Any],
    *,
    now: int,
    max_clock_skew_seconds: int = 300,
) -> dict[str, Any]:
    """Verify a PQ-signed server locator attestation."""
    from urllib.parse import urlsplit

    if not isinstance(envelope, dict):
        raise CardVerificationError("Locator attestation envelope must be an object")
    att = envelope.get("attestation")
    sig_b64 = envelope.get("signature")
    if not isinstance(att, dict):
        raise CardVerificationError("Locator attestation payload must be an object")
    if att.get("v") != 1:
        raise CardVerificationError("Unsupported locator attestation version")
    domain = att.get("domain")
    if not isinstance(domain, str) or not domain.strip():
        raise CardVerificationError("Locator attestation domain must be non-empty")
    norm_domain = domain.strip().lower().rstrip(".")
    api_url = _norm_url(att.get("api_base_url", ""), "attestation.api_base_url")
    api_host = (urlsplit(api_url).hostname or "").strip().lower().rstrip(".")
    if not api_host or (api_host != norm_domain and not api_host.endswith(f".{norm_domain}")):
        raise CardVerificationError("Locator attestation api_base_url host mismatch")
    cid = att.get("community_id")
    if cid is not None and (not isinstance(cid, str) or not _HEX96_RE.fullmatch(cid)):
        raise CardVerificationError("Invalid locator attestation community_id")
    pub_raw = decode_b64_exact(
        att.get("server_sig_pub"), HYBRID_SIG_PUB_LEN, "attestation.server_sig_pub"
    )
    fp = att.get("server_sig_fingerprint_sha384")
    if not isinstance(fp, str) or not _HEX96_RE.fullmatch(fp):
        raise CardVerificationError("Invalid locator attestation fingerprint")
    if sig_fingerprint_sha384(pub_raw).hex() != fp:
        raise CardVerificationError("Locator attestation pubkey does not match fingerprint")
    issued_at = att.get("issued_at")
    expires_at = att.get("expires_at")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool):
        raise CardVerificationError("attestation.issued_at must be an integer")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        raise CardVerificationError("attestation.expires_at must be an integer")
    if expires_at <= issued_at or expires_at - issued_at > MAX_CONSTELLATION_VOUCHER_TTL_SECONDS:
        raise CardVerificationError("Invalid locator attestation TTL bounds")
    if issued_at > now + max_clock_skew_seconds:
        raise CardVerificationError("Locator attestation issued_at is too far in the future")
    if expires_at < now - max_clock_skew_seconds:
        raise CardVerificationError("Locator attestation has expired")
    sig_bytes = decode_b64_exact(sig_b64, HYBRID_SIG_LEN, "attestation.signature")
    if not sig_verify(
        pub_raw,
        canonical_json_compact(att),
        sig_bytes,
        domain_prefix=CONSTELLATION_LOCATOR_ATTESTATION_SIG_DOMAIN,
    ):
        raise CardVerificationError("Invalid locator attestation hybrid signature")
    return att


def sign_ban_tombstone(
    *,
    issuer_priv: bytes,
    issuer_nexus_id: str,
    domain: str,
    reason: str,
    delisted_at: int,
    relisted_at: int | None,
) -> dict[str, Any]:
    """Create a PQ-signed Constellation ban/relist tombstone envelope (RM-6)."""
    tombstone: dict[str, Any] = {
        "v": 1,
        "domain": domain.strip().lower(),
        "reason": str(reason).strip()[:512] or "delisted_by_operator",
        "issuer_nexus_id": issuer_nexus_id.strip().lower(),
        "delisted_at": int(delisted_at),
        "relisted_at": int(relisted_at) if relisted_at is not None else None,
    }
    sig = hybrid_sign(
        issuer_priv,
        canonical_json_compact(tombstone),
        CONSTELLATION_BAN_TOMBSTONE_SIG_DOMAIN,
    )
    return {
        "tombstone": tombstone,
        "signature": base64.b64encode(sig).decode("ascii"),
    }


def verify_ban_tombstone(
    envelope: dict[str, Any],
    issuer_sig_pub: bytes,
    *,
    expected_issuer_nexus_id: str | None = None,
    max_timestamp: int | None = None,
) -> dict[str, Any]:
    """Verify a PQ-signed Constellation ban/relist tombstone envelope (RM-6)."""
    if not isinstance(envelope, dict):
        raise CardVerificationError("Tombstone signature envelope must be an object")
    tomb = envelope.get("tombstone")
    sig_b64 = envelope.get("signature")
    if not isinstance(tomb, dict):
        raise CardVerificationError("Tombstone payload must be an object")
    if tomb.get("v") != 1:
        raise CardVerificationError("Unsupported tombstone version")
    issuer_id = tomb.get("issuer_nexus_id")
    if not isinstance(issuer_id, str) or not _HEX96_RE.fullmatch(issuer_id):
        raise CardVerificationError("Invalid tombstone issuer_nexus_id")
    if issuer_id != sig_fingerprint_sha384(issuer_sig_pub).hex():
        raise CardVerificationError("Tombstone issuer_nexus_id does not match issuer key")
    if expected_issuer_nexus_id and issuer_id != expected_issuer_nexus_id.strip().lower():
        raise CardVerificationError("Tombstone issuer_nexus_id does not match expected issuer")
    domain = tomb.get("domain")
    if not isinstance(domain, str) or not domain.strip():
        raise CardVerificationError("Tombstone domain must be non-empty")
    delisted_at = tomb.get("delisted_at")
    relisted_at = tomb.get("relisted_at")
    if not isinstance(delisted_at, int) or isinstance(delisted_at, bool):
        raise CardVerificationError("Tombstone delisted_at must be an integer")
    if relisted_at is not None and (
        not isinstance(relisted_at, int) or isinstance(relisted_at, bool)
    ):
        raise CardVerificationError("Tombstone relisted_at must be an integer or null")
    if max_timestamp is not None:
        if delisted_at > max_timestamp:
            raise CardVerificationError("Tombstone delisted_at exceeds clock skew window")
        if relisted_at is not None and relisted_at > max_timestamp:
            raise CardVerificationError("Tombstone relisted_at exceeds clock skew window")
    sig_bytes = decode_b64_exact(sig_b64, HYBRID_SIG_LEN, "tombstone.signature")
    if not sig_verify(
        issuer_sig_pub,
        canonical_json_compact(tomb),
        sig_bytes,
        domain_prefix=CONSTELLATION_BAN_TOMBSTONE_SIG_DOMAIN,
    ):
        raise CardVerificationError("Invalid tombstone hybrid signature")
    return tomb
