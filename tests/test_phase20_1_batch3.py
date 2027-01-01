"""Phase 20.1 Batch 3 tests: roster cache, tombstone sovereignty, SSL reuse & locator pubkey."""

from __future__ import annotations

import base64
import importlib.util
from pathlib import Path
from typing import Any
from unittest.mock import patch

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from campfire_nexus import transport as nexus_transport
from campfire_nexus.app import create_app
from campfire_nexus.config import NexusSettings
from campfire_nexus.mesh_service import build_signed_mesh_roster, merge_sync_records
from campfire_nexus.models import Base, ConstellationBanTombstone, ConstellationLocator
from campfire_nexus.pqc import (
    UNLIST_PROOF_SIG_DOMAIN,
    canonical_json_compact,
    generate_hybrid_sig_keypair,
    hybrid_sign,
    sig_fingerprint_sha384,
)
from campfire_nexus.transport import NexusHttpResponse

_P19_SPEC = importlib.util.spec_from_file_location(
    "_nexus_test_phase19_constellation",
    Path(__file__).with_name("test_phase19_constellation.py"),
)
assert _P19_SPEC is not None and _P19_SPEC.loader is not None
_P19_MOD = importlib.util.module_from_spec(_P19_SPEC)
_P19_SPEC.loader.exec_module(_P19_MOD)
TEST_ADMIN = _P19_MOD.TEST_ADMIN
TEST_SECRET = _P19_MOD.TEST_SECRET
_make_signed_card = _P19_MOD._make_signed_card
_MockMeshClient = _P19_MOD._MockMeshClient


def _make_settings(tmp_path: Path, **overrides: Any) -> NexusSettings:
    db_file = tmp_path / "nexus_b3.db"
    defaults: dict[str, Any] = {
        "NEXUS_ENVIRONMENT": "test",
        "NEXUS_DATABASE_URL": f"sqlite:///{db_file}",
        "NEXUS_SECRET_KEY": TEST_SECRET,
        "NEXUS_ADMIN_TOKEN": TEST_ADMIN,
        "NEXUS_AUTO_CREATE_TABLES": True,
        "NEXUS_PUBLIC_URL": "https://nexus-b3.example",
        "NEXUS_RATE_LIMIT_INFO_PER_MINUTE": 60,
        "NEXUS_ROSTER_CACHE_TTL_SECONDS": 300,
        "NEXUS_MESH_SYNC_INTERVAL_SECONDS": 3600,
    }
    defaults.update(overrides)
    return NexusSettings(**defaults)


def test_hf5_signed_roster_cached_across_info_and_checkin_and_rate_limited(
    tmp_path: Path,
) -> None:
    now = 1_800_000_000
    cfg = _make_settings(tmp_path, NEXUS_RATE_LIMIT_INFO_PER_MINUTE=5)
    mock_client = _MockMeshClient()
    app = create_app(cfg, http_client=mock_client, now_fn=lambda: now)

    sign_calls = 0

    def _counting_build(*args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal sign_calls
        sign_calls += 1
        return build_signed_mesh_roster(*args, **kwargs)

    with (
        patch("campfire_nexus.mesh_service.build_signed_mesh_roster", side_effect=_counting_build),
        TestClient(app) as client,
    ):
        for _ in range(4):
            r = client.get("/api/v1/nexus/info")
            assert r.status_code == 200, r.text
            assert "mesh_roster" in r.json()
        assert sign_calls == 1

        # Check-in also reuses cached roster within TTL.
        srv_pub, srv_priv = generate_hybrid_sig_keypair()
        srv_fp = sig_fingerprint_sha384(srv_pub).hex()
        mock_client.well_known["https://cached.example/api/v1/info"] = {
            "home_domain": "cached.example",
            "federation_enabled": True,
            "server_sig_public_key": base64.b64encode(srv_pub).decode("ascii"),
            "server_sig_fingerprint_sha384": srv_fp,
            "pqc_suite_version": "mlkem768-mldsa65-aes256gcm-v1",
        }
        card, sig = _make_signed_card(
            domain="cached.example",
            api_base_url="https://cached.example",
            now=now,
            server_pub=srv_pub,
            server_priv=srv_priv,
        )
        r_chk = client.post(
            "/api/v1/nexus/checkin",
            json={
                "card": card,
                "signature": sig,
                "list_publicly": False,
                "allow_constellation_dms": True,
            },
        )
        assert r_chk.status_code == 200, r_chk.text
        assert sign_calls == 1

        # Invalidating cache triggers a single re-sign on the next /info call.
        app.state.signed_roster_cache.invalidate()
        r5 = client.get("/api/v1/nexus/info")
        assert r5.status_code == 200
        assert sign_calls == 2

        # 6th /info request in the same window exceeds NEXUS_RATE_LIMIT_INFO_PER_MINUTE=5.
        r6 = client.get("/api/v1/nexus/info")
        assert r6.status_code == 429


def test_hf6_local_tombstone_protected_from_peer_relist_and_trust_peer_bans_flag() -> None:
    now = 1_800_000_000
    local_id = "1" * 96
    peer_a = "a" * 96
    peer_b = "b" * 96

    eng = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(eng)
    sf = sessionmaker(bind=eng)
    try:
        with sf() as s:
            # 1. Local ban cannot be overwritten or relisted by any remote peer.
            s.add(
                ConstellationBanTombstone(
                    domain="localban.example",
                    reason="admin_ban",
                    source_nexus_id=local_id,
                    delisted_at=now,
                    relisted_at=None,
                )
            )
            # 2. Peer A ban cannot be relisted by Peer B.
            s.add(
                ConstellationBanTombstone(
                    domain="peera.example",
                    reason="peer_a_ban",
                    source_nexus_id=peer_a,
                    delisted_at=now,
                    relisted_at=None,
                )
            )
            s.commit()

            n_tombs, _ = merge_sync_records(
                s,
                sender_nexus_id=peer_b,
                tombstones=[
                    {
                        "domain": "localban.example",
                        "reason": "forged_relist",
                        "delisted_at": now,
                        "relisted_at": now + 60,
                    },
                    {
                        "domain": "peera.example",
                        "reason": "cross_peer_relist",
                        "delisted_at": now,
                        "relisted_at": now + 60,
                    },
                ],
                locators=[],
                now=now + 60,
                local_nexus_id=local_id,
                trust_peer_bans=True,
            )
            s.commit()
            assert n_tombs == 0
            local_t = s.get(ConstellationBanTombstone, "localban.example")
            peer_a_t = s.get(ConstellationBanTombstone, "peera.example")
            assert local_t is not None and local_t.relisted_at is None
            assert local_t.source_nexus_id == local_id
            assert peer_a_t is not None and peer_a_t.relisted_at is None
            assert peer_a_t.source_nexus_id == peer_a

            # 3. With trust_peer_bans=False, new peer tombstones are skipped.
            n_ignored, _ = merge_sync_records(
                s,
                sender_nexus_id=peer_b,
                tombstones=[
                    {
                        "domain": "newpeerban.example",
                        "reason": "peer_b_ban",
                        "delisted_at": now + 10,
                        "relisted_at": None,
                    }
                ],
                locators=[],
                now=now + 60,
                local_nexus_id=local_id,
                trust_peer_bans=False,
            )
            s.commit()
            assert n_ignored == 0
            assert s.get(ConstellationBanTombstone, "newpeerban.example") is None
    finally:
        eng.dispose()


async def test_hf9_nexus_transport_reuses_shared_ssl_context() -> None:
    t1 = nexus_transport._PinnedAsyncTransport("a.example", ("93.184.216.34",))
    t2 = nexus_transport._PinnedAsyncTransport("b.example", ("93.184.216.34",))
    try:
        assert t1._pool._ssl_context is t2._pool._ssl_context
        assert t1._pool._ssl_context is nexus_transport._get_shared_ssl_context()
    finally:
        await t1.aclose()
        await t2.aclose()


def test_low9_locator_only_unlist_verifies_locally_and_alembic_0006(tmp_path: Path) -> None:
    # 1. Alembic 0006 upgrade / downgrade round-trip.
    mig_file = tmp_path / "mig_0006.db"
    alembic_cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    alembic_cfg.set_main_option("sqlalchemy.url", f"sqlite:///{mig_file}")
    alembic_cfg.set_main_option(
        "script_location", str(Path(__file__).resolve().parents[1] / "alembic")
    )
    command.upgrade(alembic_cfg, "head")
    eng = create_engine(f"sqlite:///{mig_file}")
    assert "server_sig_public_key" in {
        c["name"] for c in inspect(eng).get_columns("constellation_locators")
    }
    command.downgrade(alembic_cfg, "0005_phase20_mesh_r2")
    assert "server_sig_public_key" not in {
        c["name"] for c in inspect(eng).get_columns("constellation_locators")
    }
    command.upgrade(alembic_cfg, "head")
    eng.dispose()

    # 2. Locator-only check-in pins server_sig_public_key; unlist performs 0 outbound calls.
    now = 1_800_000_000
    cfg = _make_settings(tmp_path)
    outbound_gets: list[str] = []

    class _TrackingClient(_MockMeshClient):
        async def get(self, url: str, **kwargs: Any) -> NexusHttpResponse:
            outbound_gets.append(url)
            return await super().get(url, **kwargs)

    mock_client = _TrackingClient()
    srv_pub, srv_priv = generate_hybrid_sig_keypair()
    srv_fp = sig_fingerprint_sha384(srv_pub).hex()
    mock_client.well_known["https://unlisted.example/api/v1/info"] = {
        "home_domain": "unlisted.example",
        "federation_enabled": True,
        "server_sig_public_key": base64.b64encode(srv_pub).decode("ascii"),
        "server_sig_fingerprint_sha384": srv_fp,
        "pqc_suite_version": "mlkem768-mldsa65-aes256gcm-v1",
    }
    card, sig = _make_signed_card(
        domain="unlisted.example",
        api_base_url="https://unlisted.example",
        now=now,
        server_pub=srv_pub,
        server_priv=srv_priv,
    )

    app = create_app(cfg, http_client=mock_client, now_fn=lambda: now)
    with TestClient(app) as client:
        r_chk = client.post(
            "/api/v1/nexus/checkin",
            json={
                "card": card,
                "signature": sig,
                "list_publicly": False,
                "allow_constellation_dms": True,
            },
        )
        assert r_chk.status_code == 200, r_chk.text
        with app.state.session_factory() as s:
            loc = s.get(ConstellationLocator, "unlisted.example")
            assert loc is not None
            assert bytes(loc.server_sig_public_key or b"") == srv_pub

        outbound_gets.clear()
        nonce = "unlist-local-nonce-1"
        unlist_msg = canonical_json_compact(
            {
                "action": "unlist",
                "domain": "unlisted.example",
                "timestamp": now,
                "nonce": nonce,
            }
        )
        unlist_sig = hybrid_sign(srv_priv, unlist_msg, domain_prefix=UNLIST_PROOF_SIG_DOMAIN)
        r_del = client.request(
            "DELETE",
            "/api/v1/nexus/listings/unlisted.example",
            json={
                "action": "unlist",
                "domain": "unlisted.example",
                "timestamp": now,
                "nonce": nonce,
                "signature": base64.b64encode(unlist_sig).decode("ascii"),
            },
        )
        assert r_del.status_code == 200, r_del.text
        assert outbound_gets == []


def test_low5_error_details_use_fixed_codes(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    app = create_app(cfg, http_client=_MockMeshClient())
    with TestClient(app) as client:
        r_card = client.post(
            "/api/v1/nexus/checkin",
            json={"card": {"bad": True}, "signature": "AAAA"},
        )
        assert r_card.status_code == 400
        assert r_card.json()["detail"] == "invalid_server_card"

        r_dom = client.request(
            "DELETE",
            "/api/v1/nexus/listings/not_a_valid..domain",
            json={
                "action": "unlist",
                "domain": "not_a_valid..domain",
                "timestamp": 1_800_000_000,
                "nonce": "nonce-1234",
                "signature": "AAAA",
            },
        )
        assert r_dom.status_code == 400
        assert r_dom.json()["detail"] == "invalid_domain"
