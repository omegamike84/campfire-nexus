"""Phase 22 Wave 22.2 tests: RM-5 attested resolve, RM-6 paginated signed sync, RM-11 proxy."""

from __future__ import annotations

import base64
import json
import secrets
from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config as AlembicConfig
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, inspect, select
from sqlalchemy.orm import Session, sessionmaker

from campfire_nexus.app import create_app
from campfire_nexus.config import NexusSettings
from campfire_nexus.constellation import (
    sign_ban_tombstone,
    sign_locator_attestation,
    sign_mesh_sync_payload,
    verify_ban_tombstone,
    verify_mesh_sync_payload,
)
from campfire_nexus.mesh_service import (
    export_sync_records_page,
    merge_sync_records,
    sync_constellation_mesh_once,
)
from campfire_nexus.models import (
    Base,
    ConstellationBanTombstone,
    ConstellationLocator,
    ConstellationPeerState,
)
from campfire_nexus.pqc import (
    CardVerificationError,
    generate_hybrid_sig_keypair,
    sig_fingerprint_sha384,
)
from campfire_nexus.transport import NexusHttpResponse

_NEXUS_ROOT = Path(__file__).resolve().parents[1]


def test_alembic_0007_upgrade_downgrade_roundtrip(tmp_path: Path) -> None:
    db_file = tmp_path / "mig_0007.db"
    cfg = AlembicConfig(str(_NEXUS_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(_NEXUS_ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")

    command.upgrade(cfg, "head")
    eng = create_engine(f"sqlite:///{db_file}")
    insp = inspect(eng)
    peer_cols = {c["name"] for c in insp.get_columns("constellation_peer_states")}
    assert {"trust_bans", "last_tombstone_cursor", "last_locator_cursor"} <= peer_cols
    tomb_cols = {c["name"] for c in insp.get_columns("constellation_ban_tombstones")}
    assert {"updated_at", "tombstone_signature_json"} <= tomb_cols
    loc_idxs = {i["name"] for i in insp.get_indexes("constellation_locators")}
    assert "ix_constellation_locators_updated_domain" in loc_idxs
    tomb_idxs = {i["name"] for i in insp.get_indexes("constellation_ban_tombstones")}
    assert "ix_constellation_ban_tombstones_updated_domain" in tomb_idxs

    command.downgrade(cfg, "0006_phase20_1_locator_pubkey")
    insp2 = inspect(eng)
    peer_cols2 = {c["name"] for c in insp2.get_columns("constellation_peer_states")}
    assert "trust_bans" not in peer_cols2
    assert "last_tombstone_cursor" not in peer_cols2
    assert "last_locator_cursor" not in peer_cols2
    tomb_cols2 = {c["name"] for c in insp2.get_columns("constellation_ban_tombstones")}
    assert "tombstone_signature_json" not in tomb_cols2
    command.upgrade(cfg, "head")
    eng.dispose()


def test_rm5_resolve_suppresses_unattested_gossip_fingerprint(tmp_path: Path) -> None:
    now = 1_800_000_000
    cfg = NexusSettings(
        NEXUS_DATABASE_URL=f"sqlite:///{tmp_path / 'rm5.db'}",
        NEXUS_SECRET_KEY="nexus-rm5-test-secret-key-at-least-32-bytes!",
        NEXUS_ADMIN_TOKEN="nexus-rm5-admin-token-at-least-24-bytes!",
        NEXUS_ENVIRONMENT="development",
        NEXUS_AUTO_CREATE_TABLES=True,
        NEXUS_PUBLIC_URL="https://local-rm5.example",
        NEXUS_MESH_SYNC_INTERVAL_SECONDS=3600,
    )
    app = create_app(settings=cfg, now_fn=lambda: now)
    srv_pub, srv_priv = generate_hybrid_sig_keypair()
    srv_fp = sig_fingerprint_sha384(srv_pub).hex()
    peer_id = "cc" * 48
    with TestClient(app) as tc:
        local_id = app.state.nexus_identity.nexus_id
        att_env = sign_locator_attestation(
            server_priv=srv_priv,
            server_sig_pub=srv_pub,
            domain="attested.example",
            community_id=None,
            api_base_url="https://attested.example",
            issued_at=now - 10,
            expires_at=now + 3600,
        )
        with app.state.session_factory() as db:
            db.add(
                ConstellationLocator(
                    domain="local.example",
                    community_id=None,
                    api_base_url="https://local.example",
                    server_sig_fingerprint_sha384=srv_fp,
                    list_publicly=False,
                    allow_constellation_dms=True,
                    source_nexus_id=local_id,
                    locator_attestation_json=None,
                    expires_at=now + 3600,
                    updated_at=now,
                )
            )
            db.add(
                ConstellationLocator(
                    domain="unsigned-gossip.example",
                    community_id=None,
                    api_base_url="https://unsigned-gossip.example",
                    server_sig_fingerprint_sha384="dd" * 48,
                    list_publicly=False,
                    allow_constellation_dms=True,
                    source_nexus_id=peer_id,
                    locator_attestation_json=None,
                    expires_at=now + 3600,
                    updated_at=now,
                )
            )
            db.add(
                ConstellationLocator(
                    domain="attested.example",
                    community_id=None,
                    api_base_url="https://attested.example",
                    server_sig_fingerprint_sha384=srv_fp,
                    list_publicly=False,
                    allow_constellation_dms=True,
                    source_nexus_id=peer_id,
                    locator_attestation_json=json.dumps(att_env),
                    expires_at=now + 3600,
                    updated_at=now,
                )
            )
            db.commit()

        r_local = tc.get("/api/v1/nexus/resolve/local.example").json()
        assert r_local["attested"] is True
        assert r_local["server_sig_fingerprint_sha384"] == srv_fp

        r_uns = tc.get("/api/v1/nexus/resolve/unsigned-gossip.example").json()
        assert r_uns["attested"] is False
        assert r_uns["server_sig_fingerprint_sha384"] is None
        assert r_uns["locator_attestation"] is None

        r_att = tc.get("/api/v1/nexus/resolve/attested.example").json()
        assert r_att["attested"] is True
        assert r_att["server_sig_fingerprint_sha384"] == srv_fp
        assert r_att["locator_attestation"] is not None


def test_rm6_signed_tombstones_and_bulk_query_budget(tmp_path: Path) -> None:
    now = 1_800_000_000
    eng = create_engine(f"sqlite:///{tmp_path / 'rm6_bulk.db'}")
    Base.metadata.create_all(eng)
    sf = sessionmaker(bind=eng, autoflush=False, expire_on_commit=False)
    peer_pub, peer_priv = generate_hybrid_sig_keypair()
    peer_id = sig_fingerprint_sha384(peer_pub).hex()
    wrong_pub, _wrong_priv = generate_hybrid_sig_keypair()

    good_env = sign_ban_tombstone(
        issuer_priv=peer_priv,
        issuer_nexus_id=peer_id,
        domain="bad.example",
        reason="spam",
        delisted_at=now - 5,
        relisted_at=None,
    )
    assert verify_ban_tombstone(good_env, peer_pub, expected_issuer_nexus_id=peer_id)["domain"] == (
        "bad.example"
    )
    try:
        verify_ban_tombstone(good_env, wrong_pub)
        raise AssertionError("Expected signature failure")
    except CardVerificationError:
        pass

    loc_batch = [
        {
            "domain": f"node-{i:03d}.example",
            "community_id": None,
            "api_base_url": f"https://node-{i:03d}.example",
            "server_sig_fingerprint_sha384": f"{i:02x}" * 48,
            "expires_at": now + 3600,
        }
        for i in range(40)
    ]
    tomb_batch = [
        {
            "domain": "bad.example",
            "reason": "spam",
            "delisted_at": now - 5,
            "relisted_at": None,
            "tombstone_signature": good_env,
        }
    ]
    query_count = 0

    def _count_queries(*_args: Any) -> None:
        nonlocal query_count
        query_count += 1

    event.listen(eng, "before_cursor_execute", _count_queries)
    with sf() as db:
        nt, nl = merge_sync_records(
            db,
            sender_nexus_id=peer_id,
            tombstones=tomb_batch,
            locators=loc_batch,
            now=now,
            sender_sig_pub=peer_pub,
        )
        db.commit()
    event.remove(eng, "before_cursor_execute", _count_queries)
    assert nt == 1
    assert nl == 40
    assert query_count < 15, f"Expected < 15 SQL statements per page, got {query_count}"
    eng.dispose()


def test_rm6_5000_locator_paginated_mesh_convergence(tmp_path: Path) -> None:
    now = 1_800_000_000
    eng_src = create_engine(f"sqlite:///{tmp_path / 'src5k.db'}")
    Base.metadata.create_all(eng_src)
    sf_src = sessionmaker(bind=eng_src, autoflush=False, expire_on_commit=False)
    peer_pub, peer_priv = generate_hybrid_sig_keypair()
    peer_id = sig_fingerprint_sha384(peer_pub).hex()
    peer_url = "https://src5k.example"
    total = 5000
    with sf_src() as db:
        db.add_all(
            [
                ConstellationLocator(
                    domain=f"s{i:04d}.example",
                    community_id=None,
                    api_base_url=f"https://s{i:04d}.example",
                    server_sig_fingerprint_sha384="ab" * 48,
                    list_publicly=False,
                    allow_constellation_dms=True,
                    source_nexus_id=peer_id,
                    locator_attestation_json=None,
                    expires_at=now + 7200,
                    updated_at=now - (total - i),
                )
                for i in range(total)
            ]
        )
        db.commit()

    class _PaginatedPeerClient:
        def __init__(self) -> None:
            self.pages_served = 0

        async def get(self, url: str, **kwargs: Any) -> NexusHttpResponse:
            del url, kwargs
            body = json.dumps(
                {
                    "nexus_id": peer_id,
                    "nexus_url": peer_url,
                    "nexus_sig_public_key": base64.b64encode(peer_pub).decode("ascii"),
                }
            ).encode("utf-8")
            return NexusHttpResponse(status_code=200, headers={}, content=body)

        async def post(self, url: str, *, content: bytes, **kwargs: Any) -> NexusHttpResponse:
            del url, kwargs
            req = json.loads(content.decode("utf-8"))
            req_p = req["payload"]
            with sf_src() as db:
                t_out, l_out, nt, nl, mt, ml = export_sync_records_page(
                    db,
                    now=now,
                    since_tombstone_cursor=req_p.get("since_tombstone_cursor"),
                    since_locator_cursor=req_p.get("since_locator_cursor"),
                    tombstone_limit=25,
                    locator_limit=40,
                )
            self.pages_served += 1
            rep = sign_mesh_sync_payload(
                sender_priv=peer_priv,
                sender_nexus_id=peer_id,
                sender_nexus_url=peer_url,
                timestamp=now,
                nonce=secrets.token_hex(16),
                delisted_tombstones=t_out,
                locators=l_out,
                next_tombstone_cursor=nt,
                next_locator_cursor=nl,
                has_more_tombstones=mt,
                has_more_locators=ml,
            )
            # Confirm optional cursor fields preserve valid signature verification.
            verify_mesh_sync_payload(rep["payload"], rep["signature"], peer_pub, now=now)
            return NexusHttpResponse(
                status_code=200,
                headers={},
                content=json.dumps(rep).encode("utf-8"),
            )

    cfg = NexusSettings(
        NEXUS_DATABASE_URL=f"sqlite:///{tmp_path / 'dst5k.db'}",
        NEXUS_SECRET_KEY="nexus-dst5k-test-secret-key-at-least-32-bytes!",
        NEXUS_ADMIN_TOKEN="nexus-dst5k-admin-token-at-least-24-bytes!",
        NEXUS_ENVIRONMENT="development",
        NEXUS_AUTO_CREATE_TABLES=True,
        NEXUS_PUBLIC_URL="https://dst5k.example",
        NEXUS_PEERS=json.dumps(
            [{"url": peer_url, "nexus_id": peer_id, "trust_bans": False}]
        ),
        NEXUS_MESH_SYNC_INTERVAL_SECONDS=3600,
    )
    mock_client = _PaginatedPeerClient()
    app = create_app(settings=cfg, http_client=mock_client, now_fn=lambda: now)
    with TestClient(app) as tc:
        from functools import partial

        res = tc.portal.call(partial(sync_constellation_mesh_once, app.state, now=now))
        assert res == {"synced": 1, "failed": 0}
        assert mock_client.pages_served in (125, 126)  # 5000 / 40 = 125 pages (+1 startup check)
        with Session(app.state.engine) as db:
            count = len(db.scalars(select(ConstellationLocator.domain)).all())
            assert count == total
            peer_row = db.get(ConstellationPeerState, peer_id)
            assert peer_row is not None
            assert peer_row.trust_bans is False
            assert peer_row.last_locator_cursor is not None
            assert peer_row.last_locator_cursor.endswith("|s4999.example")
    eng_src.dispose()


def test_rm6_admin_delist_and_relist_sign_tombstone(tmp_path: Path) -> None:
    now = 1_800_000_000
    admin_tok = "nexus-rm6-admin-token-at-least-24-bytes!"
    cfg = NexusSettings(
        NEXUS_DATABASE_URL=f"sqlite:///{tmp_path / 'rm6_admin.db'}",
        NEXUS_SECRET_KEY="nexus-rm6-test-secret-key-at-least-32-bytes!",
        NEXUS_ADMIN_TOKEN=admin_tok,
        NEXUS_ENVIRONMENT="development",
        NEXUS_AUTO_CREATE_TABLES=True,
        NEXUS_PUBLIC_URL="https://local-rm6.example",
        NEXUS_MESH_SYNC_INTERVAL_SECONDS=3600,
    )
    app = create_app(settings=cfg, now_fn=lambda: now)
    with TestClient(app) as tc:
        ident = app.state.nexus_identity
        with app.state.session_factory() as db:
            db.add(
                ConstellationLocator(
                    domain="todelist.example",
                    community_id=None,
                    api_base_url="https://todelist.example",
                    server_sig_fingerprint_sha384="ee" * 48,
                    list_publicly=False,
                    allow_constellation_dms=True,
                    source_nexus_id=ident.nexus_id,
                    locator_attestation_json=None,
                    expires_at=now + 3600,
                    updated_at=now,
                )
            )
            db.commit()

        r_del = tc.post(
            "/api/v1/nexus/admin/listings/todelist.example/delist",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"reason": "abuse"},
        )
        assert r_del.status_code == 200
        with app.state.session_factory() as db:
            tomb = db.get(ConstellationBanTombstone, "todelist.example")
            assert tomb is not None
            assert tomb.tombstone_signature_json is not None
            env = json.loads(tomb.tombstone_signature_json)
            vt = verify_ban_tombstone(
                env, ident.sig_public_key, expected_issuer_nexus_id=ident.nexus_id
            )
            assert vt["relisted_at"] is None
            assert tomb.updated_at == now

        r_rel = tc.post(
            "/api/v1/nexus/admin/listings/todelist.example/relist",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert r_rel.status_code == 200
        with app.state.session_factory() as db:
            tomb2 = db.get(ConstellationBanTombstone, "todelist.example")
            assert tomb2 is not None
            env2 = json.loads(tomb2.tombstone_signature_json or "{}")
            vt2 = verify_ban_tombstone(
                env2, ident.sig_public_key, expected_issuer_nexus_id=ident.nexus_id
            )
            assert vt2["relisted_at"] == now + 1
            assert tomb2.updated_at == now + 1
