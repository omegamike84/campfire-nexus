"""Comprehensive integration & security test suite for campfire-nexus."""

from __future__ import annotations

import asyncio
import base64
import json
import secrets
import sqlite3
import sys
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session as SyncSession

from campfire_nexus.app import create_app
from campfire_nexus.config import NexusSettings
from campfire_nexus.pqc import (
    SERVER_CARD_SIG_DOMAIN,
    UNLIST_PROOF_SIG_DOMAIN,
    canonical_json_compact,
    format_utc_iso,
)
from campfire_nexus.ssrf import SsrfValidationError, validate_and_resolve_callback_url
from campfire_nexus.transport import NexusHttpResponse

# Live cross-check against campfire-server's pqc.py & Phase 9 discovery implementation
_SERVER_ROOT = Path(__file__).resolve().parents[2] / "campfire-server"
_SERVER_SRC = _SERVER_ROOT / "src"
if str(_SERVER_SRC) not in sys.path:
    sys.path.insert(0, str(_SERVER_SRC))
if str(_SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(_SERVER_ROOT))

from campfire_server import pqc as server_pqc  # noqa: E402
from campfire_server.config import Settings as ServerSettingsCfg  # noqa: E402
from campfire_server.db.models import Base as ServerBase  # noqa: E402
from campfire_server.db.models import Channel as ServerChannel  # noqa: E402
from campfire_server.db.models import ServerSettings as ServerSettingsRow  # noqa: E402
from campfire_server.federation.discovery import checkin_to_nexus  # noqa: E402
from campfire_server.federation.transport import (  # noqa: E402
    FederationHttpResponse,
    FederationTransportError,
)
from campfire_server.main import create_app as create_server_app  # noqa: E402

TEST_SECRET_KEY = "nexus-test-secret-key-at-least-32-bytes-long!"
TEST_ADMIN_TOKEN = "nexus-test-admin-token-at-least-24-bytes!"


def _make_server_identity() -> tuple[bytes, bytes, str, str]:
    kp = server_pqc.sig_keygen()
    pub_b64 = base64.b64encode(kp.public_key).decode("ascii")
    fp_hex = server_pqc.sig_fingerprint_sha384(kp.public_key).hex()
    return kp.public_key, kp.private_key, pub_b64, fp_hex


def _make_room(
    *,
    channel_id: str = "01950000-0000-7000-8000-000000000001",
    name: str = "Main Fire",
    room_type: str = "campfire",
    scene_id: str | None = "forest_camp_v1",
    theme_tag: str | None = "forest_camp_v1",
    federation_access: str = "federated_public",
    occupant_count: int = 4,
    max_occupants: int = 12,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    room: dict[str, Any] = {
        "channel_id": channel_id,
        "name": name,
        "type": room_type,
        "scene_id": scene_id,
        "theme_tag": theme_tag,
        "federation_access": federation_access,
        "occupant_count": occupant_count,
        "max_occupants": max_occupants,
    }
    if extra:
        room.update(extra)
    return room


def _build_signed_card(
    *,
    domain: str,
    priv_key: bytes,
    pub_b64: str,
    fp_hex: str,
    now: int,
    ttl: int = 3600,
    community_name: str = "Cozy Pine",
    description: str = "A warm post-quantum campfire.",
    tags: list[str] | None = None,
    public_link: str | None = "https://pine.example/about",
    require_invite: bool = True,
    listed_rooms: list[dict[str, Any]] | None = None,
    linked_portals: list[Any] | None = None,
    api_base_url: str | None = None,
    schema_version: int = 1,
    issued_at: int | str | None = None,
    expires_at: int | str | None = None,
) -> tuple[dict[str, Any], str]:
    ts = now if issued_at is None else issued_at
    if isinstance(ts, int):
        issued_str: Any = format_utc_iso(ts)
        exp_val: Any = format_utc_iso(ts + ttl) if expires_at is None else (
            format_utc_iso(expires_at) if isinstance(expires_at, int) else expires_at
        )
    else:
        issued_str = ts
        exp_val = (
            format_utc_iso(now + ttl)
            if expires_at is None
            else (format_utc_iso(expires_at) if isinstance(expires_at, int) else expires_at)
        )
    card: dict[str, Any] = {
        "schema_version": schema_version,
        "domain": domain,
        "api_base_url": api_base_url or f"https://{domain}",
        "community_name": community_name,
        "description": description,
        "tags": tags if tags is not None else ["cozy", "music"],
        "public_link": public_link,
        "require_invite": require_invite,
        "server_sig_public_key": pub_b64,
        "server_sig_fingerprint_sha384": fp_hex,
        "listed_rooms": listed_rooms if listed_rooms is not None else [_make_room()],
        "linked_portals": linked_portals if linked_portals is not None else [],
        "issued_at": issued_str,
        "expires_at": exp_val,
    }
    raw_bytes = canonical_json_compact(card)
    sig_bytes = server_pqc.sig_sign(priv_key, raw_bytes, domain_prefix=SERVER_CARD_SIG_DOMAIN)
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
    return card, sig_b64


def _build_unlist_proof(
    *,
    domain: str,
    priv_key: bytes,
    timestamp: int,
    nonce: str,
    domain_prefix: bytes = UNLIST_PROOF_SIG_DOMAIN,
) -> dict[str, Any]:
    payload = {
        "action": "unlist",
        "domain": domain,
        "timestamp": timestamp,
        "nonce": nonce,
    }
    sig_bytes = server_pqc.sig_sign(
        priv_key,
        canonical_json_compact(payload),
        domain_prefix=domain_prefix,
    )
    return {
        **payload,
        "signature": base64.b64encode(sig_bytes).decode("ascii"),
    }


class _AsgiOriginClient:
    """Routes Nexus ownership callbacks through live httpx.ASGITransport mock origins."""

    def __init__(self, origins: dict[str, FastAPI]) -> None:
        self._origins = origins
        self.requested_urls: list[str] = []

    async def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        allowlist: tuple[str, ...] = (),
        timeout: float = 8.0,
        max_bytes: int = 512 * 1024,
    ) -> NexusHttpResponse:
        self.requested_urls.append(url)
        parsed = httpx.URL(url)
        host = parsed.host.lower()
        app = self._origins.get(host)
        if app is None:
            return NexusHttpResponse(status_code=404, headers={}, content=b"{}")
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=f"https://{host}") as client:
            resp = await client.get(parsed.path, headers=headers)
            return NexusHttpResponse(
                status_code=resp.status_code,
                headers={k.lower(): v for k, v in resp.headers.items()},
                content=resp.content[:max_bytes],
            )


def _make_origin_app(
    *,
    home_domain: str,
    pub_b64: str,
    fp_hex: str,
    federation_enabled: bool = True,
) -> FastAPI:
    origin = FastAPI()

    @origin.get("/api/v1/info")
    def info() -> dict[str, Any]:
        return {
            "home_domain": home_domain,
            "federation_enabled": federation_enabled,
            "pqc_suite_version": "mlkem768-mldsa65-aes256gcm-v1",
            "server_sig_public_key": pub_b64,
            "server_sig_fingerprint_sha384": fp_hex,
        }

    return origin


class _MutableClock:
    def __init__(self, start: int) -> None:
        self.now = start

    def __call__(self) -> int:
        return self.now


@pytest.fixture
def nexus_env(tmp_path: Path):
    db_path = tmp_path / "nexus_test.db"
    clock = _MutableClock(int(time.time()))
    origins: dict[str, FastAPI] = {}
    origin_client = _AsgiOriginClient(origins)
    settings = NexusSettings(
        NEXUS_ENVIRONMENT="test",
        NEXUS_DATABASE_URL=f"sqlite:///{db_path}",
        NEXUS_SECRET_KEY=TEST_SECRET_KEY,
        NEXUS_ADMIN_TOKEN=TEST_ADMIN_TOKEN,
        NEXUS_AUTO_CREATE_TABLES=True,
        NEXUS_RATE_LIMIT_CHECKIN_PER_MINUTE=100,
        NEXUS_RATE_LIMIT_TELEMETRY_PER_MINUTE=100,
        NEXUS_RATE_LIMIT_REPORT_PER_MINUTE=100,
        NEXUS_RATE_LIMIT_UNLIST_PER_MINUTE=100,
    )
    app = create_app(settings=settings, http_client=origin_client, now_fn=clock)
    with TestClient(app) as client:
        yield {
            "client": client,
            "db_path": db_path,
            "clock": clock,
            "origins": origins,
            "origin_client": origin_client,
            "admin_headers": {"Authorization": f"Bearer {TEST_ADMIN_TOKEN}"},
        }


def test_checkin_verify_directory_and_private_contact_isolation(nexus_env):
    client: TestClient = nexus_env["client"]
    clock: _MutableClock = nexus_env["clock"]
    origins: dict[str, FastAPI] = nexus_env["origins"]
    db_path: Path = nexus_env["db_path"]
    admin_headers: dict[str, str] = nexus_env["admin_headers"]

    _, priv, pub_b64, fp_hex = _make_server_identity()
    domain = "pine.example"
    secret_contact = "ops-private-secret@pine.example"
    origins[domain] = _make_origin_app(home_domain=domain, pub_b64=pub_b64, fp_hex=fp_hex)

    card, sig_b64 = _build_signed_card(
        domain=domain,
        priv_key=priv,
        pub_b64=pub_b64,
        fp_hex=fp_hex,
        now=clock.now,
    )
    resp = client.post(
        "/api/v1/nexus/checkin",
        json={"card": card, "signature": sig_b64, "admin_contact": secret_contact},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["domain"] == domain
    assert body["admin_contact_stored"] is True
    assert isinstance(body["expires_at"], str) and body["expires_at"].endswith("Z")
    assert secret_contact not in resp.text

    # Confirm private contact is encrypted at rest (no plaintext in SQLite file/rows)
    conn = sqlite3.connect(db_path)
    try:
        rows = conn.execute(
            "SELECT contact_ciphertext, contact_nonce FROM admin_contacts_internal"
        ).fetchall()
        assert len(rows) == 1
        assert secret_contact.encode("utf-8") not in rows[0][0]
        assert len(rows[0][1]) == 12
        dir_rows = conn.execute("SELECT * FROM directory_listings").fetchall()
        dir_dump = json.dumps(dir_rows, default=str)
        assert secret_contact not in dir_dump
    finally:
        conn.close()

    # Confirm zero leakage across ALL public JSON and HTML/static endpoints
    for public_path in (
        "/healthz",
        "/api/v1/nexus/directory",
        "/api/v1/nexus/telemetry/summary",
        "/",
        "/static/app.js",
        "/static/styles.css",
    ):
        r = client.get(public_path)
        assert r.status_code == 200
        assert secret_contact not in r.text

    # Confirm admin endpoint returns decrypted contact ONLY with valid Bearer token
    assert client.get(f"/api/v1/nexus/admin/listings/{domain}/contact").status_code == 401
    assert (
        client.get(
            f"/api/v1/nexus/admin/listings/{domain}/contact",
            headers={"Authorization": "Bearer wrong-token"},
        ).status_code
        == 401
    )
    ok_contact = client.get(
        f"/api/v1/nexus/admin/listings/{domain}/contact",
        headers=admin_headers,
    )
    assert ok_contact.status_code == 200
    assert ok_contact.json()["admin_contact"] == secret_contact

    # Verify exact callback URL was called over HTTPS
    assert nexus_env["origin_client"].requested_urls == [f"https://{domain}/api/v1/info"]


def test_server_card_tamper_and_validation_rejections(nexus_env):
    client: TestClient = nexus_env["client"]
    clock: _MutableClock = nexus_env["clock"]
    _, priv, pub_b64, fp_hex = _make_server_identity()
    domain = "tamper.example"
    nexus_env["origins"][domain] = _make_origin_app(
        home_domain=domain, pub_b64=pub_b64, fp_hex=fp_hex
    )

    card, sig_b64 = _build_signed_card(
        domain=domain, priv_key=priv, pub_b64=pub_b64, fp_hex=fp_hex, now=clock.now
    )

    # Tampered payload
    tampered_card = {**card, "community_name": "Evil Spoof"}
    assert (
        client.post(
            "/api/v1/nexus/checkin",
            json={"card": tampered_card, "signature": sig_b64},
        ).status_code
        == 400
    )

    # Tampered Ed25519 portion of signature (byte 0)
    sig_raw = bytearray(base64.b64decode(sig_b64))
    sig_raw[0] ^= 0xFF
    assert (
        client.post(
            "/api/v1/nexus/checkin",
            json={"card": card, "signature": base64.b64encode(bytes(sig_raw)).decode("ascii")},
        ).status_code
        == 400
    )

    # Tampered ML-DSA-65 portion of signature (byte 100)
    sig_raw_ml = bytearray(base64.b64decode(sig_b64))
    sig_raw_ml[100] ^= 0xFF
    assert (
        client.post(
            "/api/v1/nexus/checkin",
            json={"card": card, "signature": base64.b64encode(bytes(sig_raw_ml)).decode("ascii")},
        ).status_code
        == 400
    )

    # TTL > 86400 rejected
    long_card, long_sig = _build_signed_card(
        domain=domain,
        priv_key=priv,
        pub_b64=pub_b64,
        fp_hex=fp_hex,
        now=clock.now,
        ttl=86401,
    )
    assert (
        client.post(
            "/api/v1/nexus/checkin", json={"card": long_card, "signature": long_sig}
        ).status_code
        == 400
    )

    # Expired card rejected
    exp_card, exp_sig = _build_signed_card(
        domain=domain,
        priv_key=priv,
        pub_b64=pub_b64,
        fp_hex=fp_hex,
        now=clock.now,
        issued_at=clock.now - 7200,
        ttl=3600,
    )
    assert (
        client.post(
            "/api/v1/nexus/checkin", json={"card": exp_card, "signature": exp_sig}
        ).status_code
        == 400
    )

    # Future issued_at beyond +300s rejected
    fut_card, fut_sig = _build_signed_card(
        domain=domain,
        priv_key=priv,
        pub_b64=pub_b64,
        fp_hex=fp_hex,
        now=clock.now,
        issued_at=clock.now + 301,
        ttl=3600,
    )
    assert (
        client.post(
            "/api/v1/nexus/checkin", json={"card": fut_card, "signature": fut_sig}
        ).status_code
        == 400
    )

    # Non-HTTPS public_link rejected
    http_link_card, http_link_sig = _build_signed_card(
        domain=domain,
        priv_key=priv,
        pub_b64=pub_b64,
        fp_hex=fp_hex,
        now=clock.now,
        public_link="http://tamper.example/info",
    )
    assert (
        client.post(
            "/api/v1/nexus/checkin", json={"card": http_link_card, "signature": http_link_sig}
        ).status_code
        == 400
    )

    # Mismatched api_base_url host rejected
    mismatch_card, mismatch_sig = _build_signed_card(
        domain=domain,
        priv_key=priv,
        pub_b64=pub_b64,
        fp_hex=fp_hex,
        now=clock.now,
        api_base_url="https://other.example",
    )
    assert (
        client.post(
            "/api/v1/nexus/checkin", json={"card": mismatch_card, "signature": mismatch_sig}
        ).status_code
        == 400
    )


def test_ownership_callback_mismatches_rejected(nexus_env):
    client: TestClient = nexus_env["client"]
    clock: _MutableClock = nexus_env["clock"]
    origins: dict[str, FastAPI] = nexus_env["origins"]

    _, priv, pub_b64, fp_hex = _make_server_identity()
    _, _, other_pub_b64, other_fp_hex = _make_server_identity()
    domain = "verify.example"
    card, sig_b64 = _build_signed_card(
        domain=domain, priv_key=priv, pub_b64=pub_b64, fp_hex=fp_hex, now=clock.now
    )

    # home_domain mismatch
    origins[domain] = _make_origin_app(
        home_domain="impostor.example", pub_b64=pub_b64, fp_hex=fp_hex
    )
    assert (
        client.post("/api/v1/nexus/checkin", json={"card": card, "signature": sig_b64}).status_code
        == 400
    )

    # server_sig_public_key mismatch
    origins[domain] = _make_origin_app(
        home_domain=domain, pub_b64=other_pub_b64, fp_hex=other_fp_hex
    )
    assert (
        client.post("/api/v1/nexus/checkin", json={"card": card, "signature": sig_b64}).status_code
        == 400
    )

    # federation_enabled = false
    origins[domain] = _make_origin_app(
        home_domain=domain, pub_b64=pub_b64, fp_hex=fp_hex, federation_enabled=False
    )
    assert (
        client.post("/api/v1/nexus/checkin", json={"card": card, "signature": sig_b64}).status_code
        == 403
    )


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://public.example/api/v1/info",
        "https://127.0.0.1/api/v1/info",
        "https://localhost/api/v1/info",
        "https://10.0.0.1/api/v1/info",
        "https://172.16.0.5/api/v1/info",
        "https://192.168.1.10/api/v1/info",
        "https://100.64.0.1/api/v1/info",
        "https://169.254.169.254/latest/meta-data",
        "https://[fd00:ec2::254]/api/v1/info",
        "https://[::1]/api/v1/info",
        "https://[::ffff:127.0.0.1]/api/v1/info",
        "https://[2002:7f00:0001::]/api/v1/info",
        "https://[64:ff9b::127.0.0.1]/api/v1/info",
        "https://[64:ff9b::8.8.8.8]/api/v1/info",
        "https://[64:ff9b:1::10.0.0.1]/api/v1/info",
        "https://[64:ff9b:1::1]/api/v1/info",
        "https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/api/v1/info",
        "https://public.example/api/v1/info?foo=bar",
        "https://2130706433/api/v1/info",
        "https://0x7f000001/api/v1/info",
        "https://0177.0.0.1/api/v1/info",
        "https://[fe80::1%25eth0]/api/v1/info",
        "https://user:pass@public.example/api/v1/info",
        "ftp://public.example/api/v1/info",
    ],
)
def test_ssrf_blocks_dangerous_urls(bad_url: str):
    with pytest.raises(SsrfValidationError):
        validate_and_resolve_callback_url(bad_url, allowlist=(), resolve_dns=False)


def test_ssrf_metadata_blocked_even_when_allowlisted():
    with pytest.raises(SsrfValidationError):
        validate_and_resolve_callback_url(
            "http://169.254.169.254/latest/meta-data",
            allowlist=("169.254.169.254",),
            resolve_dns=False,
        )


def test_self_unlist_proof_and_replay_guard(nexus_env):
    client: TestClient = nexus_env["client"]
    clock: _MutableClock = nexus_env["clock"]
    _, priv, pub_b64, fp_hex = _make_server_identity()
    _, other_priv, _, _ = _make_server_identity()
    domain = "unlist.example"
    nexus_env["origins"][domain] = _make_origin_app(
        home_domain=domain, pub_b64=pub_b64, fp_hex=fp_hex
    )

    card, sig_b64 = _build_signed_card(
        domain=domain, priv_key=priv, pub_b64=pub_b64, fp_hex=fp_hex, now=clock.now
    )
    assert (
        client.post(
            "/api/v1/nexus/checkin",
            json={"card": card, "signature": sig_b64, "admin_contact": "bye@unlist.example"},
        ).status_code
        == 200
    )

    # Wrong signing key rejected
    bad_proof = _build_unlist_proof(
        domain=domain, priv_key=other_priv, timestamp=clock.now, nonce="nonce-wrong-key-1"
    )
    assert (
        client.request("DELETE", f"/api/v1/nexus/listings/{domain}", json=bad_proof).status_code
        == 401
    )

    # Stale timestamp rejected
    stale_proof = _build_unlist_proof(
        domain=domain, priv_key=priv, timestamp=clock.now - 301, nonce="nonce-stale-ts-1"
    )
    assert (
        client.request("DELETE", f"/api/v1/nexus/listings/{domain}", json=stale_proof).status_code
        == 401
    )

    # Wrong domain separator (card domain instead of unlist domain) rejected
    wrong_domain_proof = _build_unlist_proof(
        domain=domain,
        priv_key=priv,
        timestamp=clock.now,
        nonce="nonce-wrong-domain-1",
        domain_prefix=SERVER_CARD_SIG_DOMAIN,
    )
    assert (
        client.request(
            "DELETE", f"/api/v1/nexus/listings/{domain}", json=wrong_domain_proof
        ).status_code
        == 401
    )

    # Valid proof removes listing
    valid_proof = _build_unlist_proof(
        domain=domain, priv_key=priv, timestamp=clock.now, nonce="nonce-valid-unlist-1"
    )
    del_resp = client.request("DELETE", f"/api/v1/nexus/listings/{domain}", json=valid_proof)
    assert del_resp.status_code == 200
    assert client.get("/api/v1/nexus/directory").json()["total"] == 0

    # Re-checkin with same key and try replaying the exact same nonce -> 409 Conflict
    assert (
        client.post("/api/v1/nexus/checkin", json={"card": card, "signature": sig_b64}).status_code
        == 200
    )
    replay_resp = client.request("DELETE", f"/api/v1/nexus/listings/{domain}", json=valid_proof)
    assert replay_resp.status_code == 409


def test_ttl_expiry_mutual_edges_filters_and_delisting(nexus_env):
    client: TestClient = nexus_env["client"]
    clock: _MutableClock = nexus_env["clock"]
    origins: dict[str, FastAPI] = nexus_env["origins"]
    admin_headers: dict[str, str] = nexus_env["admin_headers"]

    _, priv_a, pub_a, fp_a = _make_server_identity()
    _, priv_b, pub_b, fp_b = _make_server_identity()
    _, priv_c, pub_c, fp_c = _make_server_identity()

    for dom, pub, fp in (
        ("alpha.example", pub_a, fp_a),
        ("beta.example", pub_b, fp_b),
        ("gamma.example", pub_c, fp_c),
    ):
        origins[dom] = _make_origin_app(home_domain=dom, pub_b64=pub, fp_hex=fp)

    # alpha <-> beta mutual; beta -> gamma one-way only
    card_a, sig_a = _build_signed_card(
        domain="alpha.example",
        priv_key=priv_a,
        pub_b64=pub_a,
        fp_hex=fp_a,
        now=clock.now,
        ttl=1200,
        community_name="Alpha Hearth",
        tags=["cozy", "indie"],
        listed_rooms=[
            _make_room(
                channel_id="01950000-0000-7000-8000-0000000000a1",
                name="Fire",
                theme_tag="forest_camp_v1",
                occupant_count=2,
                max_occupants=10,
            )
        ],
        linked_portals=["beta.example"],
    )
    card_b, sig_b = _build_signed_card(
        domain="beta.example",
        priv_key=priv_b,
        pub_b64=pub_b,
        fp_hex=fp_b,
        now=clock.now,
        ttl=3600,
        community_name="Beta Harbor",
        tags=["music", "art"],
        listed_rooms=[
            _make_room(
                channel_id="01950000-0000-7000-8000-0000000000b1",
                name="Pier",
                theme_tag="ocean_dock_v1",
                occupant_count=7,
                max_occupants=8,
            )
        ],
        linked_portals=["alpha.example", "gamma.example"],
    )
    card_c, sig_c = _build_signed_card(
        domain="gamma.example",
        priv_key=priv_c,
        pub_b64=pub_c,
        fp_hex=fp_c,
        now=clock.now,
        ttl=3600,
        community_name="Gamma Ridge",
        tags=["cozy"],
        listed_rooms=[
            _make_room(
                channel_id="01950000-0000-7000-8000-0000000000c1",
                name="Summit",
                theme_tag="snow_cabin_v1",
                occupant_count=1,
                max_occupants=6,
            )
        ],
        linked_portals=[],
    )

    for c, s in ((card_a, sig_a), (card_b, sig_b), (card_c, sig_c)):
        assert (
            client.post("/api/v1/nexus/checkin", json={"card": c, "signature": s}).status_code
            == 200
        )

    dir_all = client.get("/api/v1/nexus/directory").json()
    assert dir_all["total"] == 3
    assert isinstance(dir_all["generated_at"], str) and dir_all["generated_at"].endswith("Z")
    # Only alpha <-> beta is mutual!
    assert dir_all["edges"] == [{"source": "alpha.example", "target": "beta.example"}]

    # Filter tests
    assert client.get("/api/v1/nexus/directory?tag=cozy").json()["total"] == 2
    assert client.get("/api/v1/nexus/directory?theme=ocean_dock_v1").json()["total"] == 1
    assert client.get("/api/v1/nexus/directory?min_open_seats=6").json()["total"] == 1
    assert client.get("/api/v1/nexus/directory?q=harbor").json()["total"] == 1
    paged = client.get("/api/v1/nexus/directory?limit=2&offset=1").json()
    assert paged["total"] == 3
    assert len(paged["cards"]) == 2
    # Mutual edge alpha <-> beta MUST remain visible even when alpha is outside this page slice
    assert paged["edges"] == [{"source": "alpha.example", "target": "beta.example"}]

    # Abuse report + admin moderation
    rep = client.post(
        "/api/v1/nexus/reports",
        json={"domain": "gamma.example", "reason": "spam", "details": "repeat spam"},
    )
    assert rep.status_code == 201
    assert client.get("/api/v1/nexus/admin/reports").status_code == 401
    reports = client.get("/api/v1/nexus/admin/reports", headers=admin_headers).json()
    assert reports["total"] == 1
    assert reports["reports"][0]["domain"] == "gamma.example"

    delist = client.post(
        "/api/v1/nexus/admin/listings/gamma.example/delist",
        headers=admin_headers,
        json={"reason": "confirmed spam"},
    )
    assert delist.status_code == 200
    assert client.get("/api/v1/nexus/directory").json()["total"] == 2
    # Delisted domain cannot re-check-in
    assert (
        client.post("/api/v1/nexus/checkin", json={"card": card_c, "signature": sig_c}).status_code
        == 403
    )

    # Relist allows check-in again
    assert (
        client.post(
            "/api/v1/nexus/admin/listings/gamma.example/relist", headers=admin_headers
        ).status_code
        == 200
    )
    assert client.get("/api/v1/nexus/directory").json()["total"] == 3

    # Advance clock past alpha's TTL (1200s): alpha auto-expires and mutual edge disappears
    clock.now += 1500
    dir_after = client.get("/api/v1/nexus/directory").json()
    assert dir_after["total"] == 2
    assert dir_after["edges"] == []
    assert client.get("/api/v1/nexus/telemetry/summary").json()["active_listed_servers"] == 2


def test_telemetry_zero_pii_extra_forbid_and_summary(nexus_env):
    client: TestClient = nexus_env["client"]

    valid = {
        "schema_version": 1,
        "install_hash": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
        "server_version": "0.10.0",
        "os_name": "linux",
        "arch": "x86_64",
        "active_campfire_rooms": 3,
        "occupancy_bucket": "6-15",
        "feature_flags": ["federation_enabled", "require_invite", "federation_enabled"],
    }
    assert client.post("/api/v1/nexus/telemetry", json=valid).status_code == 200

    # Extra PII fields MUST be rejected with 422
    for bad_key, bad_val in (
        ("ip", "203.0.113.1"),
        ("domain", "leak.example"),
        ("username", "alice"),
        ("email", "alice@example.org"),
        ("channel_name", "secret-room"),
    ):
        assert (
            client.post("/api/v1/nexus/telemetry", json={**valid, bad_key: bad_val}).status_code
            == 422
        )

    # Legacy dict feature_flags rejected
    assert (
        client.post(
            "/api/v1/nexus/telemetry",
            json={**valid, "feature_flags": {"federation_enabled": True}},
        ).status_code
        == 422
    )

    # Invalid bucket or install_hash rejected
    assert (
        client.post("/api/v1/nexus/telemetry", json={**valid, "occupancy_bucket": "99"}).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/nexus/telemetry", json={**valid, "install_hash": "not-hex"}
        ).status_code
        == 422
    )

    # Upsert same install_hash updates rather than double-counting
    updated = {**valid, "active_campfire_rooms": 5, "server_version": "0.11.0"}
    assert client.post("/api/v1/nexus/telemetry", json=updated).status_code == 200

    second = {
        **valid,
        "install_hash": "00112233445566778899aabbccddeeff",
        "os_name": "linux",
        "arch": "arm64",
        "active_campfire_rooms": 1,
        "occupancy_bucket": "1-5",
        "feature_flags": ["federation_enabled", "workshop"],
    }
    assert client.post("/api/v1/nexus/telemetry", json=second).status_code == 200

    summary = client.get("/api/v1/nexus/telemetry/summary").json()
    assert summary["total_reporting_installs"] == 2
    assert summary["total_active_campfire_rooms"] == 6
    assert summary["server_versions"] == {"0.11.0": 1, "0.10.0": 1}
    assert summary["architectures"] == {"arm64": 1, "x86_64": 1}
    assert summary["occupancy_buckets"]["6-15"] == 1
    assert summary["occupancy_buckets"]["1-5"] == 1
    assert summary["feature_flags"] == {
        "federation_enabled": 2,
        "require_invite": 1,
        "workshop": 1,
    }


def test_web_ui_strict_csp_and_no_external_cdns(nexus_env):
    client: TestClient = nexus_env["client"]
    html_resp = client.get("/")
    assert html_resp.status_code == 200
    csp = html_resp.headers.get("content-security-policy", "")
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert html_resp.headers.get("x-content-type-options") == "nosniff"
    assert html_resp.headers.get("x-frame-options") == "DENY"
    assert html_resp.headers.get("referrer-policy") == "no-referrer"

    html = html_resp.text
    assert "http://" not in html
    assert "https://" not in html
    assert "<script src=\"/static/app.js\"" in html
    assert "<link rel=\"stylesheet\" href=\"/static/styles.css\"" in html

    js = client.get("/static/app.js").text
    assert "innerHTML" not in js
    assert "outerHTML" not in js
    assert "document.write" not in js
    assert "style.width" not in js
    assert "occupant_count" in js
    assert "submitBtn.disabled = true" in js
    assert "http://" not in js
    assert "https://" in js  # only protocol prefix check inside isSafeHttpsUrl
    assert "cdn" not in js.lower()

    css = client.get("/static/styles.css").text
    assert "http://" not in css
    assert "https://" not in css
    assert "--bg:" in css
    assert "--ember:" in css


def test_production_config_guardrails():
    with pytest.raises(ValueError, match="NEXUS_SECRET_KEY"):
        NexusSettings(
            NEXUS_ENVIRONMENT="production",
            NEXUS_SECRET_KEY="short",
            NEXUS_ADMIN_TOKEN=TEST_ADMIN_TOKEN,
        )
    with pytest.raises(ValueError, match="NEXUS_ADMIN_TOKEN"):
        NexusSettings(
            NEXUS_ENVIRONMENT="production",
            NEXUS_SECRET_KEY=TEST_SECRET_KEY,
            NEXUS_ADMIN_TOKEN="short",
        )
    with pytest.raises(ValueError, match="NEXUS_ALLOWLIST"):
        NexusSettings(
            NEXUS_ENVIRONMENT="production",
            NEXUS_SECRET_KEY=TEST_SECRET_KEY,
            NEXUS_ADMIN_TOKEN=TEST_ADMIN_TOKEN,
            NEXUS_ALLOWLIST="localhost",
        )
    ok = NexusSettings(
        NEXUS_ENVIRONMENT="production",
        NEXUS_SECRET_KEY=TEST_SECRET_KEY,
        NEXUS_ADMIN_TOKEN=TEST_ADMIN_TOKEN,
        NEXUS_ALLOWLIST="",
    )
    assert ok.NEXUS_ENVIRONMENT == "production"


def test_delist_tombstone_blocks_self_unlist_and_recheckin(nexus_env):
    client: TestClient = nexus_env["client"]
    clock: _MutableClock = nexus_env["clock"]
    admin_headers: dict[str, str] = nexus_env["admin_headers"]

    _, priv, pub_b64, fp_hex = _make_server_identity()
    domain = "tombstone.example"
    nexus_env["origins"][domain] = _make_origin_app(
        home_domain=domain, pub_b64=pub_b64, fp_hex=fp_hex
    )

    card, sig_b64 = _build_signed_card(
        domain=domain, priv_key=priv, pub_b64=pub_b64, fp_hex=fp_hex, now=clock.now
    )
    assert (
        client.post("/api/v1/nexus/checkin", json={"card": card, "signature": sig_b64}).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/nexus/admin/listings/{domain}/delist",
            headers=admin_headers,
            json={"reason": "abuse"},
        ).status_code
        == 200
    )

    # Self-unlist MUST NOT delete the delisted tombstone -> 403 domain_delisted
    unlist_proof = _build_unlist_proof(
        domain=domain, priv_key=priv, timestamp=clock.now, nonce="nonce-tombstone-1"
    )
    unlist_resp = client.request("DELETE", f"/api/v1/nexus/listings/{domain}", json=unlist_proof)
    assert unlist_resp.status_code == 403
    assert unlist_resp.json()["detail"] == "domain_delisted"

    # Subsequent re-checkin MUST still be blocked by the tombstone -> 403 domain_delisted
    recheckin_resp = client.post("/api/v1/nexus/checkin", json={"card": card, "signature": sig_b64})
    assert recheckin_resp.status_code == 403
    assert recheckin_resp.json()["detail"] == "domain_delisted"


def test_stale_issued_at_recheckin_rejected(nexus_env):
    client: TestClient = nexus_env["client"]
    clock: _MutableClock = nexus_env["clock"]

    _, priv, pub_b64, fp_hex = _make_server_identity()
    domain = "monotonic.example"
    nexus_env["origins"][domain] = _make_origin_app(
        home_domain=domain, pub_b64=pub_b64, fp_hex=fp_hex
    )

    newer_card, newer_sig = _build_signed_card(
        domain=domain,
        priv_key=priv,
        pub_b64=pub_b64,
        fp_hex=fp_hex,
        now=clock.now,
        issued_at=clock.now,
    )
    older_card, older_sig = _build_signed_card(
        domain=domain,
        priv_key=priv,
        pub_b64=pub_b64,
        fp_hex=fp_hex,
        now=clock.now,
        issued_at=clock.now - 30,
    )
    assert (
        client.post(
            "/api/v1/nexus/checkin", json={"card": newer_card, "signature": newer_sig}
        ).status_code
        == 200
    )
    # Older issued_at MUST be rejected with 409 stale_server_card
    stale_resp = client.post(
        "/api/v1/nexus/checkin", json={"card": older_card, "signature": older_sig}
    )
    assert stale_resp.status_code == 409
    assert stale_resp.json()["detail"] == "stale_server_card"

    # Equal issued_at (idempotent retry) stays accepted
    assert (
        client.post(
            "/api/v1/nexus/checkin", json={"card": newer_card, "signature": newer_sig}
        ).status_code
        == 200
    )


def test_protocol_v011_strict_card_validation(nexus_env):
    client: TestClient = nexus_env["client"]
    clock: _MutableClock = nexus_env["clock"]

    _, priv, pub_b64, fp_hex = _make_server_identity()
    domain = "strict.example"
    nexus_env["origins"][domain] = _make_origin_app(
        home_domain=domain, pub_b64=pub_b64, fp_hex=fp_hex
    )

    invalid_cases = [
        # listed_rooms rejecting dm, local_only, is_private: true
        {"listed_rooms": [_make_room(room_type="dm")]},
        {"listed_rooms": [_make_room(federation_access="local_only")]},
        {"listed_rooms": [_make_room(extra={"is_private": True})]},
        {"listed_rooms": [_make_room(occupant_count=-1)]},
        {"listed_rooms": [_make_room(occupant_count=True)]},  # type: ignore[arg-type]
        {"listed_rooms": [_make_room(max_occupants=17)]},
        {"listed_rooms": [_make_room(max_occupants=1)]},
        # linked_portals rejecting dicts
        {"linked_portals": [{"domain": "peer.example"}]},
        # bounds matching PROTOCOL.md v0.11
        {"community_name": "A" * 121},
        {"description": "D" * 501},
        # non-ISO integer timestamps rejected
        {"issued_at": clock.now, "expires_at": clock.now + 3600},
        # query parameter on api_base_url rejected
        {"api_base_url": f"https://{domain}?x=1"},
        # domain with port rejected
        {"domain": f"{domain}:8443", "api_base_url": f"https://{domain}:8443"},
    ]

    for overrides in invalid_cases:
        kw: dict[str, Any] = {
            "domain": domain,
            "priv_key": priv,
            "pub_b64": pub_b64,
            "fp_hex": fp_hex,
            "now": clock.now,
        }
        kw.update(overrides)
        if isinstance(overrides.get("issued_at"), int):
            card, sig = _build_signed_card(
                domain=domain,
                priv_key=priv,
                pub_b64=pub_b64,
                fp_hex=fp_hex,
                now=clock.now,
            )
            card["issued_at"] = overrides["issued_at"]
            card["expires_at"] = overrides["expires_at"]
            sig = base64.b64encode(
                server_pqc.sig_sign(
                    priv, canonical_json_compact(card), domain_prefix=SERVER_CARD_SIG_DOMAIN
                )
            ).decode("ascii")
        else:
            card, sig = _build_signed_card(**kw)
        resp = client.post("/api/v1/nexus/checkin", json={"card": card, "signature": sig})
        assert resp.status_code == 400, f"Expected 400 for {overrides!r}, got {resp.status_code}"


def test_admin_contact_clear_on_empty_string(nexus_env):
    client: TestClient = nexus_env["client"]
    clock: _MutableClock = nexus_env["clock"]
    admin_headers: dict[str, str] = nexus_env["admin_headers"]

    _, priv, pub_b64, fp_hex = _make_server_identity()
    domain = "contact-clear.example"
    nexus_env["origins"][domain] = _make_origin_app(
        home_domain=domain, pub_b64=pub_b64, fp_hex=fp_hex
    )
    card, sig = _build_signed_card(
        domain=domain, priv_key=priv, pub_b64=pub_b64, fp_hex=fp_hex, now=clock.now
    )

    # Save contact
    r1 = client.post(
        "/api/v1/nexus/checkin",
        json={"card": card, "signature": sig, "admin_contact": "ops@contact-clear.example"},
    )
    assert r1.status_code == 200
    assert r1.json()["admin_contact_stored"] is True

    # Omitting admin_contact preserves existing contact
    r2 = client.post("/api/v1/nexus/checkin", json={"card": card, "signature": sig})
    assert r2.status_code == 200
    assert (
        client.get(
            f"/api/v1/nexus/admin/listings/{domain}/contact", headers=admin_headers
        ).json()["admin_contact"]
        == "ops@contact-clear.example"
    )

    # Explicit empty string clears existing contact
    r3 = client.post(
        "/api/v1/nexus/checkin",
        json={"card": card, "signature": sig, "admin_contact": ""},
    )
    assert r3.status_code == 200
    assert r3.json()["admin_contact_stored"] is False
    assert (
        client.get(
            f"/api/v1/nexus/admin/listings/{domain}/contact", headers=admin_headers
        ).json()["admin_contact"]
        is None
    )


def test_min_open_seats_uses_occupant_count_strictly(nexus_env):
    client: TestClient = nexus_env["client"]
    clock: _MutableClock = nexus_env["clock"]

    _, priv, pub_b64, fp_hex = _make_server_identity()
    domain = "seats.example"
    nexus_env["origins"][domain] = _make_origin_app(
        home_domain=domain, pub_b64=pub_b64, fp_hex=fp_hex
    )
    # 10 max - 7 occupant_count = 3 open seats (even if spoofed legacy fields are present)
    card, sig = _build_signed_card(
        domain=domain,
        priv_key=priv,
        pub_b64=pub_b64,
        fp_hex=fp_hex,
        now=clock.now,
        listed_rooms=[
            _make_room(
                occupant_count=7,
                max_occupants=10,
                extra={"occupancy": 0, "open_seats": 10},
            )
        ],
    )
    assert (
        client.post("/api/v1/nexus/checkin", json={"card": card, "signature": sig}).status_code
        == 200
    )
    assert client.get("/api/v1/nexus/directory?min_open_seats=3").json()["total"] == 1
    assert client.get("/api/v1/nexus/directory?min_open_seats=4").json()["total"] == 0


def test_live_campfire_server_to_nexus_e2e_checkin_and_telemetry(tmp_path: Path):
    """Full round-trip E2E: real campfire-server signs card & sends telemetry to real Nexus."""
    from tests.test_phase2_rbac_admin import (
        TEST_LK_KEY,
        TEST_LK_SECRET,
        _AsyncSessionAdapter,
        _FakeLiveKitService,
    )

    server_domain = "alpha.example"
    nexus_domain = "nexus.example"
    server_db_path = tmp_path / "server_e2e.db"
    nexus_db_path = tmp_path / "nexus_e2e.db"
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir(parents=True, exist_ok=True)

    server_engine = create_engine(
        f"sqlite:///{server_db_path}", connect_args={"check_same_thread": False}
    )

    @event.listens_for(server_engine, "connect")
    def _enable_fks(dbapi_conn: Any, _rec: Any) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    ServerBase.metadata.create_all(server_engine)

    @asynccontextmanager
    async def server_session_factory():
        raw = SyncSession(bind=server_engine, expire_on_commit=False)
        try:
            yield _AsyncSessionAdapter(raw)
        finally:
            raw.close()

    server_secret_hex = secrets.token_hex(32)
    server_cfg = ServerSettingsCfg(
        community_name="Alpha Real Server",
        home_domain=server_domain,
        public_base_url=f"http://{server_domain}",
        federation_allowlist=f"{server_domain},{nexus_domain}",
        secret_key=server_secret_hex,
        dev_mode=False,
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
        livekit_public_url=f"wss://{server_domain}/livekit",
        uploads_dir=uploads_dir,
        require_invite=True,
    )

    # Wire real server app <-> real nexus app via ASGI transports
    apps: dict[str, FastAPI] = {}

    class _ServerToNexusClient:
        async def request(
            self,
            method: str,
            url: str,
            *,
            headers: dict[str, str] | None = None,
            content: bytes | None = None,
            allowlist: tuple[str, ...] = (),
            timeout: float = 10.0,
            max_bytes: int = 2 * 1024 * 1024,
        ) -> FederationHttpResponse:
            del allowlist, timeout
            parsed = urlsplit(url)
            target_app = apps[parsed.hostname.lower()]
            transport = httpx.ASGITransport(app=target_app)
            async with httpx.AsyncClient(
                transport=transport, base_url=f"http://{parsed.hostname}"
            ) as ac:
                resp = await ac.request(
                    method.upper(),
                    parsed.path,
                    headers=headers or {},
                    content=content,
                )
            if len(resp.content) > max_bytes:
                raise FederationTransportError("Response exceeded max_bytes")
            return FederationHttpResponse(
                status_code=resp.status_code,
                headers={k.lower(): v for k, v in resp.headers.items()},
                content=resp.content,
            )

    class _NexusToServerClient:
        async def get(
            self,
            url: str,
            *,
            headers: dict[str, str] | None = None,
            allowlist: tuple[str, ...] = (),
            timeout: float = 8.0,
            max_bytes: int = 512 * 1024,
        ) -> NexusHttpResponse:
            del allowlist, timeout
            parsed = urlsplit(url)
            target_app = apps[parsed.hostname.lower()]
            transport = httpx.ASGITransport(app=target_app)
            async with httpx.AsyncClient(
                transport=transport, base_url=f"http://{parsed.hostname}"
            ) as ac:
                resp = await ac.get(parsed.path, headers=headers)
            return NexusHttpResponse(
                status_code=resp.status_code,
                headers={k.lower(): v for k, v in resp.headers.items()},
                content=resp.content[:max_bytes],
            )

    nexus_settings = NexusSettings(
        NEXUS_ENVIRONMENT="test",
        NEXUS_DATABASE_URL=f"sqlite:///{nexus_db_path}",
        NEXUS_SECRET_KEY=TEST_SECRET_KEY,
        NEXUS_ADMIN_TOKEN=TEST_ADMIN_TOKEN,
        NEXUS_ALLOWLIST=f"{server_domain},{nexus_domain}",
        NEXUS_AUTO_CREATE_TABLES=True,
    )
    server_app = create_server_app(
        server_cfg,
        session_factory=server_session_factory,
        livekit_service=_FakeLiveKitService(),
        federation_client=_ServerToNexusClient(),
    )
    nexus_app = create_app(
        settings=nexus_settings,
        http_client=_NexusToServerClient(),
        now_fn=lambda: int(datetime.now(UTC).timestamp()),
    )
    apps[server_domain] = server_app
    apps[nexus_domain] = nexus_app

    with TestClient(server_app), TestClient(nexus_app) as nexus_client:
        # Configure real ServerSettings + a real publicly listed campfire channel
        with SyncSession(bind=server_engine, expire_on_commit=False) as s:
            cfg_row = s.get(ServerSettingsRow, 1)
            assert cfg_row is not None
            cfg_row.federation_enabled = True
            cfg_row.nexus_url = f"http://{nexus_domain}"
            cfg_row.nexus_list_publicly = True
            cfg_row.telemetry_opt_in = True
            cfg_row.discovery_description = "Real E2EE campfire node"
            cfg_row.discovery_tags_json = ["e2e", "pqc"]
            cfg_row.nexus_admin_contact_enc = server_pqc.encrypt_server_secret(
                server_cfg.secret_key_bytes,
                "nexus_admin_contact",
                b"admin@alpha.example",
            )
            s.add(
                ServerChannel(
                    name="public-hearth",
                    type="campfire",
                    scene_id="forest_camp_v1",
                    theme_tag="forest",
                    max_occupants=12,
                    is_private=False,
                    federation_access="federated_public",
                    is_listed=True,
                    current_key_epoch=1,
                )
            )
            s.commit()

        result = asyncio.run(
            checkin_to_nexus(
                server_app.state,
                server_session_factory,
                nexus_client=_ServerToNexusClient(),
            )
        )
        assert result["listed"] is True, result
        assert result["telemetry_sent"] is True, result
        assert result["listing_status_code"] == 200
        assert result["telemetry_status_code"] == 200
        assert result["errors"] == []

        # Verify directory listing & strict ISO-8601 + occupant_count wire format
        directory = nexus_client.get("/api/v1/nexus/directory").json()
        assert directory["total"] == 1
        assert directory["generated_at"].endswith("Z")
        card = directory["cards"][0]["card"]
        assert card["domain"] == server_domain
        assert card["issued_at"].endswith("Z")
        assert card["expires_at"].endswith("Z")
        assert len(card["listed_rooms"]) == 1
        assert card["listed_rooms"][0]["occupant_count"] == 0
        assert card["listed_rooms"][0]["name"] == "public-hearth"
        assert "admin@alpha.example" not in json.dumps(directory)

        # Verify telemetry summary includes real list[str] feature flags from campfire-server
        summary = nexus_client.get("/api/v1/nexus/telemetry/summary").json()
        assert summary["total_reporting_installs"] == 1
        assert summary["active_listed_servers"] == 1
        assert summary["feature_flags"]["federation_enabled"] == 1
        assert summary["feature_flags"]["nexus_list_publicly"] == 1

        # Verify encrypted admin contact decrypted strictly with admin bearer token
        contact_resp = nexus_client.get(
            f"/api/v1/nexus/admin/listings/{server_domain}/contact",
            headers={"Authorization": f"Bearer {TEST_ADMIN_TOKEN}"},
        )
        assert contact_resp.status_code == 200
        assert contact_resp.json()["admin_contact"] == "admin@alpha.example"

    server_engine.dispose()
