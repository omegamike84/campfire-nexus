"""Phase 16 Wave 16.2 tests: SQL/GIN/FTS scale, incremental mutual edges & 10k benchmark."""

from __future__ import annotations

import base64
import json
import sqlite3
import statistics
import sys
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from campfire_nexus.app import (
    _compute_listing_search_fields,
    _compute_mutual_edges,
    _ensure_phase15_columns,
    _ensure_phase16_scale_schema,
    create_app,
    prune_expired_records,
)
from campfire_nexus.config import NexusSettings
from campfire_nexus.models import DirectoryListing, DirectoryMutualEdge
from campfire_nexus.pqc import (
    COMMUNITY_MIGRATION_SIG_DOMAIN,
    SERVER_CARD_SIG_DOMAIN,
    UNLIST_PROOF_SIG_DOMAIN,
    canonical_json_compact,
    canonical_json_utf8,
    compute_community_id,
    format_utc_iso,
)
from campfire_nexus.transport import NexusHttpResponse

_NEXUS_ROOT = Path(__file__).resolve().parents[1]
_SERVER_SRC = Path(__file__).resolve().parents[2] / "campfire-server" / "src"
if str(_SERVER_SRC) not in sys.path:
    sys.path.insert(0, str(_SERVER_SRC))

from campfire_server import pqc as server_pqc  # noqa: E402

TEST_SECRET_KEY = "nexus-test-secret-key-at-least-32-bytes-long!"
TEST_ADMIN_TOKEN = "nexus-test-admin-token-at-least-24-bytes!"


class _MutableClock:
    def __init__(self, start: int) -> None:
        self.now = start

    def __call__(self) -> int:
        return self.now


class _StubInfoClient:
    def __init__(self) -> None:
        self.responses: dict[str, NexusHttpResponse] = {}

    def register_origin(
        self,
        api_base_url: str,
        *,
        home_domain: str,
        server_sig_pub_b64: str,
    ) -> None:
        url = f"{api_base_url.rstrip('/')}/api/v1/info"
        payload = {
            "home_domain": home_domain,
            "federation_enabled": True,
            "server_sig_public_key": server_sig_pub_b64,
        }
        self.responses[url] = NexusHttpResponse(
            status_code=200,
            headers={"content-type": "application/json"},
            content=json.dumps(payload).encode("utf-8"),
        )

    async def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        allowlist: tuple[str, ...] = (),
        timeout: float = 8.0,
        max_bytes: int = 512 * 1024,
    ) -> NexusHttpResponse:
        del headers, allowlist, timeout, max_bytes
        resp = self.responses.get(url)
        if resp is not None:
            return resp
        parsed = urlsplit(url)
        return NexusHttpResponse(
            status_code=404,
            headers={},
            content=json.dumps({"error": f"unknown origin {parsed.netloc}"}).encode("utf-8"),
        )


def _make_identity() -> dict[str, Any]:
    kp = server_pqc.sig_keygen()
    return {
        "pub": kp.public_key,
        "priv": kp.private_key,
        "pub_b64": base64.b64encode(kp.public_key).decode("ascii"),
        "fp": server_pqc.sig_fingerprint_sha384(kp.public_key).hex(),
    }


def _make_room(
    *,
    channel_id: str = "01950000-0000-7000-8000-000000000001",
    name: str = "Firepit",
    theme_tag: str = "forest_camp_v1",
    occupant_count: int = 2,
    max_occupants: int = 8,
) -> dict[str, Any]:
    return {
        "channel_id": channel_id,
        "name": name,
        "type": "campfire",
        "scene_id": theme_tag,
        "theme_tag": theme_tag,
        "federation_access": "federated_public",
        "occupant_count": occupant_count,
        "max_occupants": max_occupants,
    }


def _sign_card(
    *,
    domain: str,
    identity: dict[str, Any],
    now: int,
    community_name: str = "Camp",
    description: str = "Cozy test campfire",
    tags: list[str] | None = None,
    listed_rooms: list[dict[str, Any]] | None = None,
    linked_portals: list[str] | None = None,
    community_id: str | None = None,
    ttl_seconds: int = 3600,
) -> tuple[dict[str, Any], str]:
    card: dict[str, Any] = {
        "schema_version": 1,
        "domain": domain,
        "api_base_url": f"https://{domain}",
        "community_name": community_name,
        "description": description,
        "tags": tags if tags is not None else ["cozy"],
        "public_link": None,
        "require_invite": True,
        "server_sig_public_key": identity["pub_b64"],
        "server_sig_fingerprint_sha384": identity["fp"],
        "listed_rooms": listed_rooms if listed_rooms is not None else [_make_room()],
        "linked_portals": linked_portals if linked_portals is not None else [],
        "issued_at": format_utc_iso(now),
        "expires_at": format_utc_iso(now + ttl_seconds),
    }
    if community_id is not None:
        card["community_id"] = community_id
    sig = server_pqc.sig_sign(
        identity["priv"],
        canonical_json_compact(card),
        domain_prefix=SERVER_CARD_SIG_DOMAIN,
    )
    return card, base64.b64encode(sig).decode("ascii")


def _sign_unlist(domain: str, identity: dict[str, Any], now: int, nonce: str) -> dict[str, Any]:
    payload = {
        "action": "unlist",
        "domain": domain,
        "timestamp": now,
        "nonce": nonce,
    }
    sig = server_pqc.sig_sign(
        identity["priv"],
        canonical_json_compact(payload),
        domain_prefix=UNLIST_PROOF_SIG_DOMAIN,
    )
    return {
        **payload,
        "signature": base64.b64encode(sig).decode("ascii"),
    }


def _sign_migration(
    *,
    community_id: str,
    old_domain: str,
    new_domain: str,
    new_identity: dict[str, Any],
    steward_identities: list[dict[str, Any]],
    seq: int,
    now: int,
) -> dict[str, Any]:
    stewards = [
        {"steward_sig_fp": s["fp"], "steward_sig_pub": s["pub_b64"]}
        for s in steward_identities
    ]
    cert_payload = {
        "community_id": community_id,
        "issued_at": format_utc_iso(now),
        "monotonic_seq": seq,
        "new_api_base_url": f"https://{new_domain}",
        "new_domain": new_domain,
        "new_server_sig_fp": new_identity["fp"],
        "new_server_sig_pub": new_identity["pub_b64"],
        "old_domain": old_domain,
        "reason": "Phase 16 test migration",
        "threshold": 2,
    }
    payload_bytes = canonical_json_utf8(cert_payload)
    quorum_sigs = [
        {
            "steward_fp": s["fp"],
            "signature": base64.b64encode(
                server_pqc.sig_sign(
                    s["priv"],
                    payload_bytes,
                    domain_prefix=COMMUNITY_MIGRATION_SIG_DOMAIN,
                )
            ).decode("ascii"),
        }
        for s in steward_identities[:2]
    ]
    return {
        "cert_payload": cert_payload,
        "stewards": stewards,
        "quorum_sigs": quorum_sigs,
    }


def _db_edges(sf: sessionmaker) -> list[tuple[str, str]]:
    with sf() as session:
        rows = session.execute(
            select(
                DirectoryMutualEdge.source_domain,
                DirectoryMutualEdge.target_domain,
            ).order_by(
                DirectoryMutualEdge.source_domain.asc(),
                DirectoryMutualEdge.target_domain.asc(),
            )
        ).all()
        return [(src, dst) for src, dst in rows]


def _recomputed_active_edges(sf: sessionmaker) -> list[tuple[str, str]]:
    with sf() as session:
        active = list(
            session.scalars(select(DirectoryListing).where(DirectoryListing.status == "active"))
        )
        return [(e.source, e.target) for e in _compute_mutual_edges(active)]


def test_incremental_mutual_edges_lifecycle_matches_full_recompute(tmp_path: Path) -> None:
    db_path = tmp_path / "edges.db"
    clock = _MutableClock(int(time.time()))
    stub = _StubInfoClient()
    app = create_app(
        settings=NexusSettings(
            NEXUS_ENVIRONMENT="test",
            NEXUS_DATABASE_URL=f"sqlite:///{db_path}",
            NEXUS_SECRET_KEY=TEST_SECRET_KEY,
            NEXUS_ADMIN_TOKEN=TEST_ADMIN_TOKEN,
            NEXUS_AUTO_CREATE_TABLES=True,
            NEXUS_SNAPSHOT_CACHE_TTL_SECONDS=0.0,
            NEXUS_RATE_LIMIT_CHECKIN_PER_MINUTE=500,
            NEXUS_RATE_LIMIT_MIGRATE_PER_MINUTE=500,
            NEXUS_RATE_LIMIT_UNLIST_PER_MINUTE=500,
            NEXUS_RATE_LIMIT_DIRECTORY_PER_MINUTE=500,
            NEXUS_RATE_LIMIT_ADMIN_PER_MINUTE=500,
        ),
        http_client=stub,
        now_fn=clock,
    )
    admin_headers = {"Authorization": f"Bearer {TEST_ADMIN_TOKEN}"}

    with TestClient(app) as client:
        sf: sessionmaker = app.state.session_factory
        id_a = _make_identity()
        id_b = _make_identity()
        id_c = _make_identity()
        id_z = _make_identity()
        stewards = [_make_identity(), _make_identity()]
        cid_a = compute_community_id(2, [s["fp"] for s in stewards])
        for dom, ident in (
            ("a.example", id_a),
            ("b.example", id_b),
            ("c.example", id_c),
            ("z.example", id_z),
        ):
            stub.register_origin(
                f"https://{dom}",
                home_domain=dom,
                server_sig_pub_b64=ident["pub_b64"],
            )

        # 1. One-way link A -> B produces NO mutual edge.
        card_a, sig_a = _sign_card(
            domain="a.example",
            identity=id_a,
            now=clock.now,
            community_id=cid_a,
            linked_portals=["b.example", "c.example"],
            listed_rooms=[_make_room(occupant_count=3, max_occupants=10)],
        )
        assert (
            client.post("/api/v1/nexus/checkin", json={"card": card_a, "signature": sig_a})
            .status_code
            == 200
        )
        assert _db_edges(sf) == []
        assert _db_edges(sf) == _recomputed_active_edges(sf)

        # Check denormalized occupancy/search fields populated on checkin.
        with sf() as session:
            row_a = session.scalar(
                select(DirectoryListing).where(DirectoryListing.domain == "a.example")
            )
            assert row_a is not None
            assert row_a.total_occupants == 3
            assert row_a.open_seats == 7
            assert "a.example" in row_a.search_text

        # 2. B links back to A -> mutual edge (a.example, b.example).
        card_b, sig_b = _sign_card(
            domain="b.example",
            identity=id_b,
            now=clock.now,
            linked_portals=["a.example", "c.example"],
        )
        assert (
            client.post("/api/v1/nexus/checkin", json={"card": card_b, "signature": sig_b})
            .status_code
            == 200
        )
        assert _db_edges(sf) == [("a.example", "b.example")]
        assert _db_edges(sf) == _recomputed_active_edges(sf)

        # 3. C links back to A and B with shorter TTL -> triangle of 3 mutual edges.
        card_c, sig_c = _sign_card(
            domain="c.example",
            identity=id_c,
            now=clock.now,
            linked_portals=["a.example", "b.example"],
            ttl_seconds=600,
        )
        assert (
            client.post("/api/v1/nexus/checkin", json={"card": card_c, "signature": sig_c})
            .status_code
            == 200
        )
        assert _db_edges(sf) == [
            ("a.example", "b.example"),
            ("a.example", "c.example"),
            ("b.example", "c.example"),
        ]
        assert _db_edges(sf) == _recomputed_active_edges(sf)

        # 4. Migrate a.example -> z.example: edges re-canonicalize to (b, z) and (c, z)!
        mig = _sign_migration(
            community_id=cid_a,
            old_domain="a.example",
            new_domain="z.example",
            new_identity=id_z,
            steward_identities=stewards,
            seq=1,
            now=clock.now,
        )
        r_mig = client.post("/api/v1/nexus/migrate", json=mig)
        assert r_mig.status_code == 200, r_mig.text
        # Before peers re-sign cards attesting to z.example, only (b, c) remains verified.
        assert _db_edges(sf) == [("b.example", "c.example")]
        assert _db_edges(sf) == _recomputed_active_edges(sf)

        # Once b and c check in with signed cards linking z.example, mutual edges restore.
        clock.now += 5
        card_b2, sig_b2 = _sign_card(
            domain="b.example",
            identity=id_b,
            now=clock.now,
            linked_portals=["z.example", "c.example"],
        )
        assert (
            client.post("/api/v1/nexus/checkin", json={"card": card_b2, "signature": sig_b2})
            .status_code
            == 200
        )
        card_c2, sig_c2 = _sign_card(
            domain="c.example",
            identity=id_c,
            now=clock.now,
            linked_portals=["z.example", "b.example"],
            ttl_seconds=600,
        )
        assert (
            client.post("/api/v1/nexus/checkin", json={"card": card_c2, "signature": sig_c2})
            .status_code
            == 200
        )
        assert _db_edges(sf) == [
            ("b.example", "c.example"),
            ("b.example", "z.example"),
            ("c.example", "z.example"),
        ]
        assert _db_edges(sf) == _recomputed_active_edges(sf)

        # 5. Admin delist b.example -> removes edges touching b; relist restores them!
        r_delist = client.post(
            "/api/v1/nexus/admin/listings/b.example/delist",
            headers=admin_headers,
            json={"reason": "test-delist"},
        )
        assert r_delist.status_code == 200
        assert _db_edges(sf) == [("c.example", "z.example")]
        assert _db_edges(sf) == _recomputed_active_edges(sf)

        r_relist = client.post(
            "/api/v1/nexus/admin/listings/b.example/relist",
            headers=admin_headers,
        )
        assert r_relist.status_code == 200
        assert _db_edges(sf) == [
            ("b.example", "c.example"),
            ("b.example", "z.example"),
            ("c.example", "z.example"),
        ]
        assert _db_edges(sf) == _recomputed_active_edges(sf)

        # 6. Expiry before reaper hides expired edges from API; prune_expired_records deletes them.
        clock.now += 700
        d_after_expiry = client.get("/api/v1/nexus/directory").json()
        assert d_after_expiry["total"] == 2
        assert d_after_expiry["edges"] == [{"source": "b.example", "target": "z.example"}]
        pruned = prune_expired_records(sf, now=clock.now)
        assert pruned["listings"] == 1
        assert _db_edges(sf) == [("b.example", "z.example")]
        assert _db_edges(sf) == _recomputed_active_edges(sf)

        # 7. Self-unlist b.example removes remaining edge.
        proof = _sign_unlist("b.example", id_b, clock.now, "nonce-phase16-unlist-1")
        r_unlist = client.request("DELETE", "/api/v1/nexus/listings/b.example", json=proof)
        assert r_unlist.status_code == 200
        assert _db_edges(sf) == []
        assert _db_edges(sf) == _recomputed_active_edges(sf)


def test_mutual_edge_ordering_check_constraint(tmp_path: Path) -> None:
    db_path = tmp_path / "constraint.db"
    clock = _MutableClock(int(time.time()))
    app = create_app(
        settings=NexusSettings(
            NEXUS_ENVIRONMENT="test",
            NEXUS_DATABASE_URL=f"sqlite:///{db_path}",
            NEXUS_SECRET_KEY=TEST_SECRET_KEY,
            NEXUS_ADMIN_TOKEN=TEST_ADMIN_TOKEN,
            NEXUS_AUTO_CREATE_TABLES=True,
        ),
        http_client=_StubInfoClient(),
        now_fn=clock,
    )
    with TestClient(app):
        sf: sessionmaker = app.state.session_factory
        with sf() as session:
            for dom in ("a.example", "b.example"):
                session.add(
                    DirectoryListing(
                        domain=dom,
                        api_base_url=f"https://{dom}",
                        community_name=dom,
                        description="",
                        tags_json=[],
                        require_invite=True,
                        server_sig_public_key=b"\x01" * 32,
                        server_sig_fingerprint_sha384="a" * 96,
                        listed_rooms_json=[],
                        linked_portals_json=[],
                        card_envelope_json={"card": {"domain": dom}, "signature": "sig"},
                        status="active",
                        issued_at=clock.now,
                        expires_at=clock.now + 3600,
                        verified_at=clock.now,
                        last_checkin_at=clock.now,
                        created_at=clock.now,
                        updated_at=clock.now,
                    )
                )
            session.commit()

        with sf() as session:
            session.add(DirectoryMutualEdge(source_domain="b.example", target_domain="a.example"))
            with pytest.raises(IntegrityError):
                session.commit()
            session.rollback()

        with sf() as session:
            session.add(DirectoryMutualEdge(source_domain="a.example", target_domain="a.example"))
            with pytest.raises(IntegrityError):
                session.commit()
            session.rollback()


def test_sql_pushed_filters_and_fts5_injection_safety(tmp_path: Path) -> None:
    db_path = tmp_path / "fts_safety.db"
    clock = _MutableClock(int(time.time()))
    app = create_app(
        settings=NexusSettings(
            NEXUS_ENVIRONMENT="test",
            NEXUS_DATABASE_URL=f"sqlite:///{db_path}",
            NEXUS_SECRET_KEY=TEST_SECRET_KEY,
            NEXUS_ADMIN_TOKEN=TEST_ADMIN_TOKEN,
            NEXUS_AUTO_CREATE_TABLES=True,
            NEXUS_SNAPSHOT_CACHE_TTL_SECONDS=0.0,
            NEXUS_RATE_LIMIT_DIRECTORY_PER_MINUTE=500,
        ),
        http_client=_StubInfoClient(),
        now_fn=clock,
    )
    with TestClient(app) as client:
        assert app.state.sqlite_fts5_enabled is True
        sf: sessionmaker = app.state.session_factory
        samples = [
            (
                "alpha.example",
                "Harbor Lantern",
                "Late night jazz by the ocean dock",
                ["cozy", "sci-fi", "music"],
                [_make_room(occupant_count=2, max_occupants=10, theme_tag="ocean_dock_v1")],
                ["beta.example"],
            ),
            (
                "beta.example",
                "Summit Cabin",
                "Snowy mountain lodge with hot cocoa",
                ["cozy", "chill"],
                [_make_room(occupant_count=6, max_occupants=6, theme_tag="snow_cabin_v1")],
                ["alpha.example"],
            ),
            (
                "gamma.example",
                "Binary Forest",
                "100% pure acoustic guitar nights",
                ["music", "guitar"],
                [
                    _make_room(occupant_count=3, max_occupants=6, theme_tag="forest_camp_v1"),
                    _make_room(
                        channel_id="01950000-0000-7000-8000-000000000002",
                        occupant_count=4,
                        max_occupants=6,
                        theme_tag="forest_camp_v1",
                    ),
                ],
                [],
            ),
        ]
        with sf() as session:
            for dom, name, desc, tags, rooms, portals in samples:
                total_occ, open_seats, search_text = _compute_listing_search_fields(
                    domain=dom,
                    community_name=name,
                    description=desc,
                    tags=tags,
                    listed_rooms=rooms,
                )
                session.add(
                    DirectoryListing(
                        domain=dom,
                        api_base_url=f"https://{dom}",
                        community_name=name,
                        description=desc,
                        tags_json=tags,
                        require_invite=True,
                        server_sig_public_key=b"\x01" * 32,
                        server_sig_fingerprint_sha384="a" * 96,
                        listed_rooms_json=rooms,
                        linked_portals_json=portals,
                        card_envelope_json={"card": {"domain": dom}, "signature": "sig"},
                        total_occupants=total_occ,
                        open_seats=open_seats,
                        search_text=search_text,
                        status="active",
                        issued_at=clock.now - 30,
                        expires_at=clock.now + 3600,
                        verified_at=clock.now - 30,
                        last_checkin_at=clock.now - 30,
                        created_at=clock.now - 30,
                        updated_at=clock.now - 30,
                    )
                )
            session.flush()
            session.add(
                DirectoryMutualEdge(source_domain="alpha.example", target_domain="beta.example")
            )
            session.commit()

        # has_open_seats=true excludes full beta.example; false returns only beta.example
        r_open = client.get("/api/v1/nexus/directory?has_open_seats=true").json()
        assert [c["card"]["domain"] for c in r_open["cards"]] == ["alpha.example", "gamma.example"]
        assert r_open["edges"] == []

        r_full = client.get("/api/v1/nexus/directory?has_open_seats=false").json()
        assert [c["card"]["domain"] for c in r_full["cards"]] == ["beta.example"]

        # gamma has 3 + 2 = 5 total open seats, but NO single room has >= 4 open seats!
        r_min4 = client.get("/api/v1/nexus/directory?min_open_seats=4").json()
        assert [c["card"]["domain"] for c in r_min4["cards"]] == ["alpha.example"]

        # Hyphenated tag exact match
        r_scifi = client.get("/api/v1/nexus/directory?tag=sci-fi").json()
        assert [c["card"]["domain"] for c in r_scifi["cards"]] == ["alpha.example"]

        # Filtering by cozy keeps both alpha and beta, so mutual edge remains visible
        r_cozy = client.get("/api/v1/nexus/directory?tag=cozy").json()
        assert r_cozy["total"] == 2
        assert r_cozy["edges"] == [{"source": "alpha.example", "target": "beta.example"}]

        # FTS5 operator / SQL injection / wildcard payloads MUST return 200 safely with 0 matches
        hostile_queries = [
            'harbor OR cabin',
            'harbor" OR "cabin',
            'NOT cozy',
            'NEAR(harbor dock)',
            'search_text:harbor',
            'harbor*',
            'alpha" AND "1=1',
            "' OR '1'='1' --",
            '();:^*+-',
            '%_%',
            '100%',
        ]
        for hostile in hostile_queries:
            resp = client.get("/api/v1/nexus/directory", params={"q": hostile})
            assert resp.status_code == 200, f"failed on {hostile!r}: {resp.text}"
            if hostile == "100%":
                assert resp.json()["total"] == 1
            else:
                assert resp.json()["total"] == 0, f"unexpected match for {hostile!r}"


def test_alembic_0003_upgrade_backfill_and_downgrade(tmp_path: Path) -> None:
    db_path = tmp_path / "alembic_0003.db"
    db_url = f"sqlite:///{db_path}"
    alembic_cfg = Config(str(_NEXUS_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(_NEXUS_ROOT / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(alembic_cfg, "0002_phase15_community_migration")

    now = int(time.time())
    conn = sqlite3.connect(db_path)
    try:
        for dom, peer, occ, max_occ in (
            ("one.example", "two.example", 2, 10),
            ("two.example", "one.example", 5, 6),
        ):
            conn.execute(
                "INSERT INTO directory_listings ("
                "id, domain, api_base_url, community_name, description, tags_json, "
                "public_link, require_invite, server_sig_public_key, "
                "server_sig_fingerprint_sha384, listed_rooms_json, linked_portals_json, "
                "card_envelope_json, community_id, migration_seq, status, delist_reason, "
                "issued_at, expires_at, verified_at, last_checkin_at, created_at, updated_at"
                ") VALUES (?, ?, ?, ?, ?, ?, NULL, 1, ?, ?, ?, ?, ?, NULL, 0, 'active', NULL, "
                "?, ?, ?, ?, ?, ?)",
                (
                    uuid.uuid4().hex,
                    dom,
                    f"https://{dom}",
                    f"Name {dom}",
                    "Legacy row",
                    json.dumps(["cozy"]),
                    b"\x01" * 32,
                    "a" * 96,
                    json.dumps([_make_room(occupant_count=occ, max_occupants=max_occ)]),
                    json.dumps([peer]),
                    json.dumps({"card": {"domain": dom}, "signature": "sig"}),
                    now,
                    now + 3600,
                    now,
                    now,
                    now,
                    now,
                ),
            )
        conn.commit()
    finally:
        conn.close()

    command.upgrade(alembic_cfg, "head")

    engine = create_engine(db_url)
    try:
        insp = inspect(engine)
        cols = {c["name"] for c in insp.get_columns("directory_listings")}
        assert {"total_occupants", "open_seats", "search_text"} <= cols
        assert insp.has_table("directory_mutual_edges")
        idxs = {i["name"] for i in insp.get_indexes("directory_listings")}
        assert "ix_directory_listings_status_expires_open_seats" in idxs
        assert "ix_directory_listings_status_expires_total_occ" in idxs

        with engine.connect() as c:
            row_one = c.execute(
                text(
                    "SELECT total_occupants, open_seats, search_text "
                    "FROM directory_listings WHERE domain = 'one.example'"
                )
            ).one()
            assert row_one[0] == 2
            assert row_one[1] == 8
            assert "one.example" in row_one[2]

            edges = c.execute(
                text("SELECT source_domain, target_domain FROM directory_mutual_edges")
            ).all()
            assert [(r[0], r[1]) for r in edges] == [("one.example", "two.example")]

            fts_hits = c.execute(
                text(
                    "SELECT rowid FROM directory_listings_fts "
                    "WHERE directory_listings_fts MATCH :q"
                ),
                {"q": 'search_text : "legacy"'},
            ).all()
            assert len(fts_hits) == 2

        # Ensure _ensure_phase15_columns + _ensure_phase16_scale_schema are idempotent.
        _ensure_phase15_columns(engine)
        assert _ensure_phase16_scale_schema(engine) is True
    finally:
        engine.dispose()

    command.downgrade(alembic_cfg, "0002_phase15_community_migration")
    engine2 = create_engine(db_url)
    try:
        insp2 = inspect(engine2)
        cols2 = {c["name"] for c in insp2.get_columns("directory_listings")}
        assert "total_occupants" not in cols2
        assert "open_seats" not in cols2
        assert "search_text" not in cols2
        assert not insp2.has_table("directory_mutual_edges")
    finally:
        engine2.dispose()


def test_benchmark_10000_active_listings_under_25ms_p95(tmp_path: Path) -> None:
    """Benchmark filtered SQL/FTS5 directory queries across 10,000 active SQLite listings."""
    db_path = tmp_path / "bench_10k.db"
    clock = _MutableClock(int(time.time()))
    app = create_app(
        settings=NexusSettings(
            NEXUS_ENVIRONMENT="test",
            NEXUS_DATABASE_URL=f"sqlite:///{db_path}",
            NEXUS_SECRET_KEY=TEST_SECRET_KEY,
            NEXUS_ADMIN_TOKEN=TEST_ADMIN_TOKEN,
            NEXUS_AUTO_CREATE_TABLES=True,
            NEXUS_SNAPSHOT_CACHE_TTL_SECONDS=0.0,  # Force uncached SQL execution every query!
            NEXUS_RATE_LIMIT_DIRECTORY_PER_MINUTE=10_000,
        ),
        http_client=_StubInfoClient(),
        now_fn=clock,
    )

    total_rows = 10_000
    tag_pool = ["cozy", "music", "gaming", "art", "coding", "books", "sci-fi", "jazz"]
    keywords = [
        "nebula",
        "starlight",
        "redwood",
        "lantern",
        "zephyr",
        "fjord",
        "solstice",
        "aurora",
    ]
    now = clock.now

    with TestClient(app) as client:
        assert app.state.sqlite_fts5_enabled is True
        engine = app.state.engine

        # Bulk-insert 10,000 synthetic active listings directly via SQLAlchemy Core
        # (triggers automatically populate directory_listings_fts).
        listing_rows: list[dict[str, Any]] = []
        edge_rows: list[dict[str, str]] = []
        for i in range(total_rows):
            dom = f"s{i:05d}.camp.example"
            kw = keywords[i % len(keywords)]
            # Rare keyword every 500th row for selective FTS queries
            rare = " quasarforge" if i % 500 == 0 else ""
            tags = [tag_pool[i % len(tag_pool)], "community"]
            if i % 50 == 0:
                tags.append("raretag")
            occ = i % 10
            max_occ = 10 if i % 4 != 0 else occ  # 25% full (open_seats == 0)
            room = _make_room(
                channel_id=f"01950000-0000-7000-8000-{i:012d}",
                name=f"{kw.title()} Camp {i:05d}",
                theme_tag="ocean_dock_v1" if i % 5 == 0 else "forest_camp_v1",
                occupant_count=occ,
                max_occupants=max_occ,
            )
            portals: list[str] = []
            if i % 2 == 1:
                peer = f"s{i - 1:05d}.camp.example"
                portals.append(peer)
                edge_rows.append({"source_domain": peer, "target_domain": dom})
            elif i + 1 < total_rows:
                portals.append(f"s{i + 1:05d}.camp.example")

            total_occ, open_seats, search_text = _compute_listing_search_fields(
                domain=dom,
                community_name=f"{kw.title()} Camp {i:05d}",
                description=f"A welcoming {kw}{rare} gathering spot",
                tags=tags,
                listed_rooms=[room],
            )
            listing_rows.append(
                {
                    "id": uuid.uuid4(),
                    "domain": dom,
                    "api_base_url": f"https://{dom}",
                    "community_name": f"{kw.title()} Camp {i:05d}",
                    "description": f"A welcoming {kw}{rare} gathering spot",
                    "tags_json": tags,
                    "public_link": None,
                    "require_invite": True,
                    "server_sig_public_key": b"\x01" * 32,
                    "server_sig_fingerprint_sha384": "a" * 96,
                    "listed_rooms_json": [room],
                    "linked_portals_json": portals,
                    "card_envelope_json": {"card": {"domain": dom}, "signature": "sig"},
                    "community_id": None,
                    "migration_seq": 0,
                    "total_occupants": total_occ,
                    "open_seats": open_seats,
                    "search_text": search_text,
                    "status": "active",
                    "delist_reason": None,
                    "issued_at": now - 60,
                    "expires_at": now + 3600,
                    "verified_at": now - 60,
                    "last_checkin_at": now - 60,
                    "created_at": now - 60,
                    "updated_at": now - 60,
                }
            )

        with engine.begin() as conn:
            conn.execute(DirectoryListing.__table__.insert(), listing_rows)
            conn.execute(DirectoryMutualEdge.__table__.insert(), edge_rows)

        # Warm up SQLite page cache once
        assert client.get("/api/v1/nexus/directory?q=quasarforge&limit=50").json()["total"] == 20
        assert client.get("/api/v1/nexus/directory?tag=raretag&limit=50").json()["total"] == 200
        assert (
            client.get("/api/v1/nexus/directory?has_open_seats=true&limit=50").json()["total"]
            == 7500
        )

        queries = [
            "/api/v1/nexus/directory?q=quasarforge&limit=50",
            "/api/v1/nexus/directory?tag=raretag&limit=50",
            "/api/v1/nexus/directory?q=quasarforge&tag=cozy&has_open_seats=true&limit=50",
            "/api/v1/nexus/directory?has_open_seats=true&limit=50",
        ]
        latencies_ms: list[float] = []
        per_query_p95: dict[str, float] = {}
        for url in queries:
            q_times: list[float] = []
            for _ in range(20):
                t0 = time.perf_counter()
                resp = client.get(url)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                assert resp.status_code == 200
                data = resp.json()
                assert len(data["cards"]) <= 50
                q_times.append(elapsed_ms)
                latencies_ms.append(elapsed_ms)
            q_times.sort()
            per_query_p95[url] = q_times[int(len(q_times) * 0.95) - 1]

        latencies_ms.sort()
        overall_p95 = latencies_ms[int(len(latencies_ms) * 0.95) - 1]
        median_ms = statistics.median(latencies_ms)
        print(
            f"\n[10k benchmark] overall median={median_ms:.2f}ms p95={overall_p95:.2f}ms "
            f"per_query_p95={per_query_p95}"
        )
        assert overall_p95 < 25.0, (
            f"Expected <25ms p95 across 10k listings, got {overall_p95:.2f}ms: {per_query_p95}"
        )
