"""Phase 19 tests: Constellation Supernode Mesh, unlisted vouchers, sync, failover & UI."""

from __future__ import annotations

import base64
import json
import secrets
from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select

from campfire_nexus.app import create_app
from campfire_nexus.config import NexusSettings
from campfire_nexus.constellation import (
    sign_mesh_sync_payload,
    verify_constellation_mesh_roster,
    verify_constellation_voucher,
)
from campfire_nexus.mesh_service import (
    sync_constellation_mesh_once,
)
from campfire_nexus.models import (
    ConstellationBanTombstone,
    ConstellationLocator,
    ConstellationPeerState,
    DirectoryListing,
)
from campfire_nexus.pqc import (
    SERVER_CARD_SIG_DOMAIN,
    canonical_json_compact,
    format_utc_iso,
    generate_hybrid_sig_keypair,
    hybrid_sign,
    sig_fingerprint_sha384,
)
from campfire_nexus.transport import NexusHttpResponse

TEST_SECRET = "nexus-phase19-test-secret-key-at-least-32-bytes!"
TEST_ADMIN = "nexus-phase19-admin-token-at-least-24-bytes!"


def _make_signed_card(
    *,
    domain: str,
    api_base_url: str,
    now: int,
    server_pub: bytes,
    server_priv: bytes,
    community_id: str | None = None,
) -> tuple[dict[str, Any], str]:
    pub_b64 = base64.b64encode(server_pub).decode("ascii")
    fp_hex = sig_fingerprint_sha384(server_pub).hex()
    card: dict[str, Any] = {
        "schema_version": 1,
        "domain": domain,
        "api_base_url": api_base_url,
        "community_name": f"Community {domain}",
        "description": "Phase 19 test community",
        "tags": ["test"],
        "public_link": None,
        "require_invite": True,
        "server_sig_public_key": pub_b64,
        "server_sig_fingerprint_sha384": fp_hex,
        "pqc_suite_version": "mlkem768-mldsa65-aes256gcm-v1",
        "issued_at": format_utc_iso(now),
        "expires_at": format_utc_iso(now + 3600),
        "listed_rooms": [],
        "linked_portals": [],
    }
    if community_id:
        card["community_id"] = community_id
    sig = hybrid_sign(server_priv, canonical_json_compact(card), SERVER_CARD_SIG_DOMAIN)
    return card, base64.b64encode(sig).decode("ascii")


class _MockMeshClient:
    """In-memory Nexus callback client serving .well-known, /info, and /mesh/sync."""

    def __init__(self) -> None:
        self.well_known: dict[str, dict[str, Any]] = {}
        self.infos: dict[str, dict[str, Any]] = {}
        self.sync_handler: Any = None
        self.fail_urls: set[str] = set()

    async def get(self, url: str, **kwargs: Any) -> NexusHttpResponse:
        if any(url.startswith(u) for u in self.fail_urls):
            from campfire_nexus.transport import NexusTransportError

            raise NexusTransportError("simulated_unreachable")
        if url in self.well_known:
            return NexusHttpResponse(
                status_code=200,
                headers={"content-type": "application/json"},
                content=json.dumps(self.well_known[url]).encode("utf-8"),
            )
        if url in self.infos:
            return NexusHttpResponse(
                status_code=200,
                headers={"content-type": "application/json"},
                content=json.dumps(self.infos[url]).encode("utf-8"),
            )
        return NexusHttpResponse(status_code=404, headers={}, content=b"{}")

    async def post(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        content: bytes | None = None,
        **kwargs: Any,
    ) -> NexusHttpResponse:
        if any(url.startswith(u) for u in self.fail_urls):
            from campfire_nexus.transport import NexusTransportError

            raise NexusTransportError("simulated_unreachable")
        if self.sync_handler is not None and url.endswith("/api/v1/nexus/mesh/sync"):
            json_body = json.loads((content or b"{}").decode("utf-8"))
            status_code, body = self.sync_handler(url, json_body)
            return NexusHttpResponse(
                status_code=status_code,
                headers={"content-type": "application/json"},
                content=json.dumps(body).encode("utf-8"),
            )
        return NexusHttpResponse(status_code=404, headers={}, content=b"{}")


def test_alembic_0004_upgrade_and_downgrade(tmp_path: Path) -> None:
    db_file = tmp_path / "alembic_p19.db"
    db_url = f"sqlite:///{db_file}"
    nexus_root = Path(__file__).resolve().parents[1]
    alembic_cfg = Config(str(nexus_root / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(nexus_root / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(alembic_cfg, "head")
    eng = create_engine(db_url)
    tables = set(inspect(eng).get_table_names())
    assert {
        "nexus_identity",
        "constellation_peer_states",
        "constellation_locators",
        "constellation_ban_tombstones",
        "mesh_sync_replay_nonces",
    }.issubset(tables)
    eng.dispose()

    command.downgrade(alembic_cfg, "0003_phase16_nexus_scale_indexes")
    eng2 = create_engine(db_url)
    tables2 = set(inspect(eng2).get_table_names())
    assert "constellation_locators" not in tables2
    assert "nexus_identity" not in tables2
    eng2.dispose()

    command.upgrade(alembic_cfg, "head")


def test_constellation_unlisted_checkin_voucher_resolve_and_zero_leak(tmp_path: Path) -> None:
    now = 1_798_500_000
    client_http = _MockMeshClient()
    srv_pub, srv_priv = generate_hybrid_sig_keypair()
    srv_fp = sig_fingerprint_sha384(srv_pub).hex()
    domain = "secret.campfire.test"
    cid = "aa" * 48
    client_http.well_known[f"https://{domain}/api/v1/info"] = {
        "home_domain": domain,
        "federation_enabled": True,
        "server_sig_public_key": base64.b64encode(srv_pub).decode("ascii"),
        "server_sig_fingerprint_sha384": srv_fp,
        "pqc_suite_version": "mlkem768-mldsa65-aes256gcm-v1",
    }

    cfg = NexusSettings(
        NEXUS_DATABASE_URL=f"sqlite:///{tmp_path / 'n1.db'}",
        NEXUS_SECRET_KEY=TEST_SECRET,
        NEXUS_ADMIN_TOKEN=TEST_ADMIN,
        NEXUS_ENVIRONMENT="development",
        NEXUS_AUTO_CREATE_TABLES=True,
        NEXUS_PUBLIC_URL="https://nexus-1.example.org",
        NEXUS_DOMAIN_ALLOWLIST=f"{domain},nexus-2.example.org",
        NEXUS_ALLOW_INSECURE_HTTP=False,
        NEXUS_MESH_SYNC_INTERVAL_SECONDS=3600,
    )
    app = create_app(settings=cfg, http_client=client_http, now_fn=lambda: now)
    with TestClient(app) as tc:
        # Both flags false -> 400
        card, sig = _make_signed_card(
            domain=domain,
            api_base_url=f"https://{domain}",
            now=now,
            server_pub=srv_pub,
            server_priv=srv_priv,
            community_id=cid,
        )
        r_bad = tc.post(
            "/api/v1/nexus/checkin",
            json={
                "card": card,
                "signature": sig,
                "list_publicly": False,
                "allow_constellation_dms": False,
            },
        )
        assert r_bad.status_code == 400

        # Unlisted constellation check-in -> status=vouched, signed voucher + roster
        r_ok = tc.post(
            "/api/v1/nexus/checkin",
            json={
                "card": card,
                "signature": sig,
                "list_publicly": False,
                "allow_constellation_dms": True,
            },
        )
        assert r_ok.status_code == 200, r_ok.text
        data = r_ok.json()
        assert data["status"] == "vouched"
        assert data["voucher"] is not None
        assert data["mesh_roster"] is not None

        info = tc.get("/api/v1/nexus/info").json()
        issuer_pub = base64.b64decode(info["nexus_sig_public_key"])
        v = verify_constellation_voucher(data["voucher"], issuer_pub, now=now)
        assert v["domain"] == domain
        assert v["server_sig_fingerprint_sha384"] == srv_fp
        verify_constellation_mesh_roster(data["mesh_roster"], issuer_pub, now=now)

        # Must NOT appear in public directory OR mesh status!
        dir_raw = tc.get("/api/v1/nexus/directory")
        assert dir_raw.status_code == 200
        assert domain not in dir_raw.text
        status_resp = tc.get("/api/v1/nexus/mesh/status")
        assert status_resp.status_code == 200
        assert domain not in status_resp.text

        # Resolve by domain & by community_id works
        res_dom = tc.get(f"/api/v1/nexus/resolve/{domain}")
        assert res_dom.status_code == 200
        assert res_dom.json()["api_base_url"] == f"https://{domain}"
        res_cid = tc.get(f"/api/v1/nexus/resolve/{cid}")
        assert res_cid.status_code == 200
        assert res_cid.json()["domain"] == domain

        # Verify no DirectoryListing row was inserted for unlisted server
        with app.state.session_factory() as s:
            existing = s.scalar(
                select(DirectoryListing).where(DirectoryListing.domain == domain)
            )
            assert existing is None


def test_mesh_sync_replay_unknown_peer_tombstone_and_health_states(tmp_path: Path) -> None:
    now = 1_798_500_000
    peer_pub, peer_priv = generate_hybrid_sig_keypair()
    peer_id = sig_fingerprint_sha384(peer_pub).hex()
    peer_url = "https://nexus-2.example.org"
    stranger_pub, stranger_priv = generate_hybrid_sig_keypair()
    stranger_id = sig_fingerprint_sha384(stranger_pub).hex()

    mock_http = _MockMeshClient()
    mock_http.infos[f"{peer_url}/api/v1/nexus/info"] = {
        "nexus_id": peer_id,
        "nexus_url": peer_url,
        "nexus_sig_public_key": base64.b64encode(peer_pub).decode("ascii"),
    }

    peers_json = json.dumps(
        [{"nexus_id": peer_id, "url": peer_url, "accept_failover": True}]
    )
    cfg = NexusSettings(
        NEXUS_DATABASE_URL=f"sqlite:///{tmp_path / 'mesh.db'}",
        NEXUS_SECRET_KEY=TEST_SECRET,
        NEXUS_ADMIN_TOKEN=TEST_ADMIN,
        NEXUS_ENVIRONMENT="development",
        NEXUS_AUTO_CREATE_TABLES=True,
        NEXUS_PUBLIC_URL="https://nexus-1.example.org",
        NEXUS_PEERS=peers_json,
        NEXUS_DOMAIN_ALLOWLIST="nexus-2.example.org,banned.campfire.test,remote.campfire.test",
        NEXUS_MESH_SYNC_INTERVAL_SECONDS=3600,
    )
    app = create_app(settings=cfg, http_client=mock_http, now_fn=lambda: now)
    with TestClient(app) as tc:
        # Unknown peer -> 403
        bad_env = sign_mesh_sync_payload(
            sender_priv=stranger_priv,
            sender_nexus_id=stranger_id,
            sender_nexus_url="https://stranger.example.org",
            timestamp=now,
            nonce=secrets.token_hex(16),
            delisted_tombstones=[],
            locators=[],
        )
        assert tc.post("/api/v1/nexus/mesh/sync", json=bad_env).status_code == 403

        # Valid peer sync containing 1 ban tombstone + 1 locator
        remote_pub, _ = generate_hybrid_sig_keypair()
        remote_fp = sig_fingerprint_sha384(remote_pub).hex()
        banned_pub, banned_priv = generate_hybrid_sig_keypair()
        banned_fp = sig_fingerprint_sha384(banned_pub).hex()
        sync_env = sign_mesh_sync_payload(
            sender_priv=peer_priv,
            sender_nexus_id=peer_id,
            sender_nexus_url=peer_url,
            timestamp=now,
            nonce="11223344556677889900aabbccddeeff",
            delisted_tombstones=[
                {
                    "domain": "banned.campfire.test",
                    "server_sig_fingerprint_sha384": banned_fp,
                    "community_id": None,
                    "reason": "spam",
                    "delisted_at": now - 10,
                    "origin_nexus_id": peer_id,
                }
            ],
            locators=[
                {
                    "domain": "remote.campfire.test",
                    "community_id": "bb" * 48,
                    "api_base_url": "https://remote.campfire.test",
                    "server_sig_fingerprint_sha384": remote_fp,
                    "origin_nexus_id": peer_id,
                    "issued_at": now - 10,
                    "expires_at": now + 3600,
                }
            ],
        )
        r_sync = tc.post("/api/v1/nexus/mesh/sync", json=sync_env)
        assert r_sync.status_code == 200, r_sync.text
        assert r_sync.json()["accepted_tombstones"] == 1
        assert r_sync.json()["accepted_locators"] == 1

        # Nonce replay -> 401
        r_replay = tc.post("/api/v1/nexus/mesh/sync", json=sync_env)
        assert r_replay.status_code == 401

        # Synced locator resolves cleanly
        r_loc = tc.get("/api/v1/nexus/resolve/remote.campfire.test")
        assert r_loc.status_code == 200
        assert r_loc.json()["source_nexus_id"] == peer_id

        # Synced tombstone blocks check-in with 403
        banned_card, banned_sig = _make_signed_card(
            domain="banned.campfire.test",
            api_base_url="https://banned.campfire.test",
            now=now,
            server_pub=banned_pub,
            server_priv=banned_priv,
        )
        r_ban = tc.post(
            "/api/v1/nexus/checkin",
            json={
                "card": banned_card,
                "signature": banned_sig,
                "list_publicly": False,
                "allow_constellation_dms": True,
            },
        )
        assert r_ban.status_code == 403

        # Mesh status reflects online peer with zero unlisted server leak
        st = tc.get("/api/v1/nexus/mesh/status")
        assert st.status_code == 200
        st_json = st.json()
        assert len(st_json["peers"]) == 1
        assert st_json["peers"][0]["status"] == "online"
        assert "remote.campfire.test" not in st.text

        # Test sync_constellation_mesh_once health transition -> degraded -> unreachable
        import asyncio

        mock_http.fail_urls.add(peer_url)
        res1 = asyncio.run(sync_constellation_mesh_once(app.state, now=now + 60))
        assert res1["failed"] == 1
        with app.state.session_factory() as s:
            assert s.get(ConstellationPeerState, peer_id).status == "degraded"
            assert s.get(ConstellationBanTombstone, "banned.campfire.test") is not None
            assert s.get(ConstellationLocator, "remote.campfire.test") is not None

        for i in range(2, 4):
            asyncio.run(sync_constellation_mesh_once(app.state, now=now + 60 * i))
        with app.state.session_factory() as s:
            assert s.get(ConstellationPeerState, peer_id).status == "unreachable"

        # HTML webpage exposes #constellation panel with CSP and zero innerHTML
        html_resp = tc.get("/")
        assert html_resp.status_code == 200
        assert "default-src 'self'" in html_resp.headers.get("content-security-policy", "")
        assert 'id="constellation"' in html_resp.text
        assert "Constellation Supernode Mesh" in html_resp.text


def test_nexus_static_has_zero_innerhtml() -> None:
    static_dir = Path(__file__).resolve().parents[1] / "src" / "campfire_nexus" / "static"
    for p in static_dir.iterdir():
        if p.is_file() and p.suffix in {".js", ".html"}:
            text = p.read_text(encoding="utf-8")
            assert "innerHTML" not in text, f"Found innerHTML in {p.name}"
