"""Phase 9.1 Wave 1B regression tests: scalability, pooling, reaper, XFF & CSP hardening."""

from __future__ import annotations

import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import event, select
from sqlalchemy.orm import sessionmaker
from starlette.datastructures import Headers
from starlette.requests import Request

from campfire_nexus.app import (
    _aggregate_feature_flags_sql,
    _compute_mutual_edges,
    _create_db_engine,
    create_app,
    prune_expired_records,
)
from campfire_nexus.config import NexusSettings, parse_trusted_proxy_cidrs
from campfire_nexus.models import (
    AbuseReport,
    DirectoryListing,
    TelemetryReport,
    UnlistReplayNonce,
)
from campfire_nexus.rate_limit import extract_client_key

_TESTS_DIR = str(Path(__file__).resolve().parent)
if _TESTS_DIR not in sys.path:
    sys.path.insert(0, _TESTS_DIR)

from test_nexus import (  # noqa: E402
    TEST_ADMIN_TOKEN,
    TEST_SECRET_KEY,
    _AsgiOriginClient,
    _build_signed_card,
    _build_unlist_proof,
    _make_origin_app,
    _make_server_identity,
    _MutableClock,
)


@dataclass(frozen=True)
class _FakeNode:
    domain: str
    linked_portals_json: list[str]


def _make_fake_request(
    *,
    client_host: str | None,
    xff_values: list[str] | None = None,
) -> Request:
    raw_headers: list[tuple[bytes, bytes]] = []
    for val in xff_values or ():
        raw_headers.append((b"x-forwarded-for", val.encode("latin-1")))
    scope: dict[str, Any] = {
        "type": "http",
        "method": "GET",
        "path": "/api/v1/nexus/directory",
        "headers": raw_headers,
        "client": (client_host, 12345) if client_host is not None else None,
        "scheme": "https",
        "server": ("nexus.example", 443),
        "query_string": b"",
    }
    req = Request(scope)
    assert isinstance(req.headers, Headers)
    return req


def _make_nexus(
    tmp_path: Path,
    **setting_overrides: Any,
) -> tuple[FastAPI, _MutableClock, dict[str, FastAPI], _AsgiOriginClient]:
    db_path = tmp_path / "phase91.db"
    clock = _MutableClock(int(time.time()))
    origins: dict[str, FastAPI] = {}
    origin_client = _AsgiOriginClient(origins)
    defaults: dict[str, Any] = {
        "NEXUS_ENVIRONMENT": "test",
        "NEXUS_DATABASE_URL": f"sqlite:///{db_path}",
        "NEXUS_SECRET_KEY": TEST_SECRET_KEY,
        "NEXUS_ADMIN_TOKEN": TEST_ADMIN_TOKEN,
        "NEXUS_AUTO_CREATE_TABLES": True,
        "NEXUS_RATE_LIMIT_CHECKIN_PER_MINUTE": 100,
        "NEXUS_RATE_LIMIT_TELEMETRY_PER_MINUTE": 100,
        "NEXUS_RATE_LIMIT_DIRECTORY_PER_MINUTE": 100,
        "NEXUS_RATE_LIMIT_TELEMETRY_SUMMARY_PER_MINUTE": 100,
        "NEXUS_RATE_LIMIT_REPORT_PER_MINUTE": 100,
        "NEXUS_RATE_LIMIT_UNLIST_PER_MINUTE": 100,
        "NEXUS_RATE_LIMIT_ADMIN_PER_MINUTE": 5,
    }
    defaults.update(setting_overrides)
    settings = NexusSettings(**defaults)
    app = create_app(settings=settings, http_client=origin_client, now_fn=clock)
    return app, clock, origins, origin_client


# ---------------------------------------------------------------------------
# Item 6: O(N * degree) mutual edges
# ---------------------------------------------------------------------------


def test_mutual_edges_adjacency_set_correctness_and_scale():
    nodes = [
        _FakeNode("c.example", ["a.example", "c.example", "missing.example"]),
        _FakeNode("a.example", ["b.example", "c.example", "a.example"]),
        _FakeNode("b.example", ["d.example"]),  # one-way from a -> b
        _FakeNode("d.example", ["b.example"]),  # mutual b <-> d
    ]
    edges = _compute_mutual_edges(nodes)
    assert [(e.source, e.target) for e in edges] == [
        ("a.example", "c.example"),
        ("b.example", "d.example"),
    ]

    # Sparse graph of 1,000 nodes with degree 2 completes quickly and accurately
    ring = [
        _FakeNode(
            f"n{i:04d}.example",
            [f"n{(i - 1) % 1000:04d}.example", f"n{(i + 1) % 1000:04d}.example"],
        )
        for i in range(1000)
    ]
    start = time.monotonic()
    ring_edges = _compute_mutual_edges(ring)
    elapsed = time.monotonic() - start
    assert len(ring_edges) == 1000
    assert elapsed < 0.5


# ---------------------------------------------------------------------------
# Item 6: Snapshot caching, invalidation, and per-IP rate limits
# ---------------------------------------------------------------------------


def test_directory_and_telemetry_snapshot_cache_hit_and_invalidation(tmp_path: Path):
    app, clock, origins, _ = _make_nexus(
        tmp_path,
        NEXUS_SNAPSHOT_CACHE_TTL_SECONDS=8.0,
    )
    admin_headers = {"Authorization": f"Bearer {TEST_ADMIN_TOKEN}"}

    with TestClient(app) as client:
        select_count = 0

        def _count_selects(_conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
            nonlocal select_count
            if statement.lstrip().upper().startswith("SELECT"):
                select_count += 1

        event.listen(app.state.engine, "before_cursor_execute", _count_selects)

        _, priv, pub_b64, fp_hex = _make_server_identity()
        domain = "cache.example"
        origins[domain] = _make_origin_app(home_domain=domain, pub_b64=pub_b64, fp_hex=fp_hex)
        card, sig = _build_signed_card(
            domain=domain, priv_key=priv, pub_b64=pub_b64, fp_hex=fp_hex, now=clock.now
        )

        # Prime caches (empty)
        select_count = 0
        d1 = client.get("/api/v1/nexus/directory")
        t1 = client.get("/api/v1/nexus/telemetry/summary")
        assert d1.status_code == 200 and d1.json()["total"] == 0
        assert t1.status_code == 200 and t1.json()["active_listed_servers"] == 0
        assert select_count > 0

        # Subsequent reads within 8s TTL MUST hit cache (zero SQL SELECTs!)
        select_count = 0
        d2 = client.get("/api/v1/nexus/directory")
        t2 = client.get("/api/v1/nexus/telemetry/summary")
        assert d2.status_code == 200 and d2.json()["generated_at"] == d1.json()["generated_at"]
        assert t2.status_code == 200 and t2.json()["generated_at"] == t1.json()["generated_at"]
        assert select_count == 0

        # Check-in invalidates BOTH directory and telemetry caches
        assert (
            client.post("/api/v1/nexus/checkin", json={"card": card, "signature": sig}).status_code
            == 200
        )
        assert client.get("/api/v1/nexus/directory").json()["total"] == 1
        assert client.get("/api/v1/nexus/telemetry/summary").json()["active_listed_servers"] == 1

        # Admin delist invalidates BOTH caches
        assert (
            client.post(
                f"/api/v1/nexus/admin/listings/{domain}/delist",
                headers=admin_headers,
                json={"reason": "cache-invalidation-test"},
            ).status_code
            == 200
        )
        assert client.get("/api/v1/nexus/directory").json()["total"] == 0
        assert client.get("/api/v1/nexus/telemetry/summary").json()["active_listed_servers"] == 0

        # Admin relist invalidates BOTH caches
        assert (
            client.post(
                f"/api/v1/nexus/admin/listings/{domain}/relist", headers=admin_headers
            ).status_code
            == 200
        )
        assert client.get("/api/v1/nexus/directory").json()["total"] == 1
        assert client.get("/api/v1/nexus/telemetry/summary").json()["active_listed_servers"] == 1

        # Self-unlist invalidates BOTH caches
        unlist_proof = _build_unlist_proof(
            domain=domain, priv_key=priv, timestamp=clock.now, nonce="nonce-cache-unlist-1"
        )
        assert (
            client.request("DELETE", f"/api/v1/nexus/listings/{domain}", json=unlist_proof)
            .status_code
            == 200
        )
        assert client.get("/api/v1/nexus/directory").json()["total"] == 0
        assert client.get("/api/v1/nexus/telemetry/summary").json()["active_listed_servers"] == 0

        # Advancing past TTL forces DB reload
        select_count = 0
        clock.now += 9
        assert client.get("/api/v1/nexus/directory").status_code == 200
        assert client.get("/api/v1/nexus/telemetry/summary").status_code == 200
        assert select_count > 0

        event.remove(app.state.engine, "before_cursor_execute", _count_selects)


def test_directory_and_telemetry_summary_per_ip_rate_limits(tmp_path: Path):
    app, _, _, _ = _make_nexus(
        tmp_path,
        NEXUS_RATE_LIMIT_DIRECTORY_PER_MINUTE=2,
        NEXUS_RATE_LIMIT_TELEMETRY_SUMMARY_PER_MINUTE=2,
    )
    with TestClient(app) as client:
        assert client.get("/api/v1/nexus/directory").status_code == 200
        assert client.get("/api/v1/nexus/directory").status_code == 200
        r_dir = client.get("/api/v1/nexus/directory")
        assert r_dir.status_code == 429
        assert "retry-after" in r_dir.headers

        assert client.get("/api/v1/nexus/telemetry/summary").status_code == 200
        assert client.get("/api/v1/nexus/telemetry/summary").status_code == 200
        r_tel = client.get("/api/v1/nexus/telemetry/summary")
        assert r_tel.status_code == 429
        assert "retry-after" in r_tel.headers


# ---------------------------------------------------------------------------
# Item 6: SQL GROUP BY telemetry summary
# ---------------------------------------------------------------------------


def test_telemetry_summary_sql_group_by_correctness(tmp_path: Path):
    app, clock, _, _ = _make_nexus(tmp_path)
    with TestClient(app) as client:
        sf: sessionmaker = app.state.session_factory
        now = clock.now
        with sf() as session:
            session.add_all(
                [
                    TelemetryReport(
                        install_hash="1" * 32,
                        server_version="1.0.0",
                        os_name="linux",
                        arch="x86_64",
                        active_campfire_rooms=4,
                        occupancy_bucket="1-5",
                        feature_flags_json=["federation_enabled", "workshop"],
                        reported_at=now - 100,
                    ),
                    TelemetryReport(
                        install_hash="2" * 32,
                        server_version="1.0.0",
                        os_name="linux",
                        arch="arm64",
                        active_campfire_rooms=2,
                        occupancy_bucket="0",
                        feature_flags_json=["federation_enabled"],
                        reported_at=now - 200,
                    ),
                    TelemetryReport(
                        install_hash="3" * 32,
                        server_version="1.1.0",
                        os_name="darwin",
                        arch="arm64",
                        active_campfire_rooms=7,
                        occupancy_bucket="6-15",
                        feature_flags_json=["workshop", "require_invite"],
                        reported_at=now - 300,
                    ),
                    # Stale > 30d report must be excluded from SQL GROUP BY
                    TelemetryReport(
                        install_hash="4" * 32,
                        server_version="0.1.0",
                        os_name="windows",
                        arch="x86_64",
                        active_campfire_rooms=99,
                        occupancy_bucket="51+",
                        feature_flags_json=["legacy_flag"],
                        reported_at=now - (30 * 86400) - 10,
                    ),
                ]
            )
            session.commit()

        executed_sql: list[str] = []

        def _capture(_conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
            executed_sql.append(statement)

        event.listen(app.state.engine, "before_cursor_execute", _capture)
        resp = client.get("/api/v1/nexus/telemetry/summary")
        event.remove(app.state.engine, "before_cursor_execute", _capture)

        assert resp.status_code == 200
        body = resp.json()
        assert body["total_reporting_installs"] == 3
        assert body["total_active_campfire_rooms"] == 13
        assert body["server_versions"] == {"1.0.0": 2, "1.1.0": 1}
        assert body["os_names"] == {"darwin": 1, "linux": 2}
        assert body["architectures"] == {"arm64": 2, "x86_64": 1}
        assert body["occupancy_buckets"] == {
            "0": 1,
            "1-5": 1,
            "6-15": 1,
            "16-50": 0,
            "51+": 0,
        }
        assert body["feature_flags"] == {
            "federation_enabled": 2,
            "require_invite": 1,
            "workshop": 2,
        }
        # Confirm GROUP BY was used in SQL rather than fetching raw rows into Python
        assert any("GROUP BY" in sql.upper() for sql in executed_sql)
        assert not any(
            "SELECT telemetry_reports.id, telemetry_reports.install_hash" in sql
            for sql in executed_sql
        )


def test_aggregate_feature_flags_sql_dialect_guards(tmp_path: Path):
    cutoff = 1_700_000_000

    # PostgreSQL: CASE guard wraps json_array_elements_text argument so non-array JSON never crashes
    pg_session = MagicMock()
    pg_session.bind.dialect.name = "postgresql"
    pg_session.execute.return_value.all.return_value = [("workshop", 2), ("federation", 1)]
    pg_result = _aggregate_feature_flags_sql(pg_session, cutoff)
    assert pg_result == {"federation": 1, "workshop": 2}
    pg_stmt, pg_params = pg_session.execute.call_args.args
    pg_sql = str(pg_stmt)
    assert "CASE WHEN json_typeof(feature_flags_json) = 'array'" in pg_sql
    assert "THEN feature_flags_json ELSE '[]'::json END" in pg_sql
    assert "json_array_elements_text(CASE WHEN json_typeof(feature_flags_json) = 'array'" in pg_sql
    assert "reported_at >= :cutoff" in pg_sql
    assert pg_params == {"cutoff": cutoff}

    # Fallback (non-PG / non-SQLite) branch: filters by retention window cutoff
    other_session = MagicMock()
    other_session.bind.dialect.name = "other"
    other_session.execute.return_value.all.return_value = [("alpha", 3)]
    other_result = _aggregate_feature_flags_sql(other_session, cutoff)
    assert other_result == {"alpha": 3}
    other_stmt, other_params = other_session.execute.call_args.args
    other_sql = str(other_stmt)
    assert "reported_at >=" in other_sql
    assert "reported_at >= :cutoff" in other_sql
    assert other_params == {"cutoff": cutoff}

    # SQLite: non-array JSON rows and empty/non-text elements are safely skipped
    app, clock, _, _ = _make_nexus(tmp_path)
    with TestClient(app):
        sf: sessionmaker = app.state.session_factory
        now = clock.now
        with sf() as session:
            session.add_all(
                [
                    TelemetryReport(
                        install_hash="a" * 32,
                        server_version="1.0.0",
                        os_name="linux",
                        arch="x86_64",
                        active_campfire_rooms=1,
                        occupancy_bucket="0",
                        feature_flags_json={"not": "an array"},  # type: ignore[arg-type]
                        reported_at=now - 10,
                    ),
                    TelemetryReport(
                        install_hash="b" * 32,
                        server_version="1.0.0",
                        os_name="linux",
                        arch="x86_64",
                        active_campfire_rooms=1,
                        occupancy_bucket="0",
                        feature_flags_json="scalar-string",  # type: ignore[arg-type]
                        reported_at=now - 10,
                    ),
                    TelemetryReport(
                        install_hash="c" * 32,
                        server_version="1.0.0",
                        os_name="linux",
                        arch="x86_64",
                        active_campfire_rooms=1,
                        occupancy_bucket="0",
                        feature_flags_json=["ok_flag", "", 42, None],  # type: ignore[list-item]
                        reported_at=now - 10,
                    ),
                ]
            )
            session.commit()
        with sf() as session:
            assert _aggregate_feature_flags_sql(session, now - 60) == {"ok_flag": 1}


# ---------------------------------------------------------------------------
# Item 6: Reaper pruning & DB pool sizing
# ---------------------------------------------------------------------------


def test_reaper_prunes_expired_and_preserves_fresh_and_delisted_tombstones(tmp_path: Path):
    app, clock, _, _ = _make_nexus(tmp_path)
    with TestClient(app):
        sf: sessionmaker = app.state.session_factory
        now = clock.now
        with sf() as session:
            session.add_all(
                [
                    DirectoryListing(
                        domain="expired-active.example",
                        api_base_url="https://expired-active.example",
                        community_name="Expired Active",
                        description="",
                        tags_json=[],
                        public_link=None,
                        require_invite=True,
                        server_sig_public_key=b"\x01" * 32,
                        server_sig_fingerprint_sha384="a" * 96,
                        listed_rooms_json=[],
                        linked_portals_json=[],
                        card_envelope_json={"card": {}, "signature": ""},
                        status="active",
                        delist_reason=None,
                        issued_at=now - 7200,
                        expires_at=now - 10,
                        verified_at=now - 7200,
                        last_checkin_at=now - 7200,
                        created_at=now - 7200,
                        updated_at=now - 7200,
                    ),
                    DirectoryListing(
                        domain="expired-delisted.example",
                        api_base_url="https://expired-delisted.example",
                        community_name="Expired Delisted",
                        description="",
                        tags_json=[],
                        public_link=None,
                        require_invite=True,
                        server_sig_public_key=b"\x02" * 32,
                        server_sig_fingerprint_sha384="b" * 96,
                        listed_rooms_json=[],
                        linked_portals_json=[],
                        card_envelope_json={"card": {}, "signature": ""},
                        status="delisted",
                        delist_reason="spam",
                        issued_at=now - 7200,
                        expires_at=now - 10,
                        verified_at=now - 7200,
                        last_checkin_at=now - 7200,
                        created_at=now - 7200,
                        updated_at=now - 7200,
                    ),
                    DirectoryListing(
                        domain="fresh-active.example",
                        api_base_url="https://fresh-active.example",
                        community_name="Fresh Active",
                        description="",
                        tags_json=[],
                        public_link=None,
                        require_invite=True,
                        server_sig_public_key=b"\x03" * 32,
                        server_sig_fingerprint_sha384="c" * 96,
                        listed_rooms_json=[],
                        linked_portals_json=[],
                        card_envelope_json={"card": {}, "signature": ""},
                        status="active",
                        delist_reason=None,
                        issued_at=now - 60,
                        expires_at=now + 3600,
                        verified_at=now - 60,
                        last_checkin_at=now - 60,
                        created_at=now - 60,
                        updated_at=now - 60,
                    ),
                    UnlistReplayNonce(
                        nonce_hash="1" * 96,
                        domain="expired-active.example",
                        expires_at=now - 1,
                        created_at=now - 600,
                    ),
                    UnlistReplayNonce(
                        nonce_hash="2" * 96,
                        domain="fresh-active.example",
                        expires_at=now + 600,
                        created_at=now,
                    ),
                    TelemetryReport(
                        install_hash="a" * 32,
                        server_version="0.9.0",
                        os_name="linux",
                        arch="x86_64",
                        active_campfire_rooms=1,
                        occupancy_bucket="0",
                        feature_flags_json=[],
                        reported_at=now - (30 * 86400) - 1,
                    ),
                    TelemetryReport(
                        install_hash="b" * 32,
                        server_version="1.0.0",
                        os_name="linux",
                        arch="x86_64",
                        active_campfire_rooms=1,
                        occupancy_bucket="0",
                        feature_flags_json=[],
                        reported_at=now - 100,
                    ),
                    AbuseReport(
                        domain="old.example",
                        reason="spam",
                        details="old",
                        status="open",
                        created_at=now - (90 * 86400) - 1,
                    ),
                    AbuseReport(
                        domain="new.example",
                        reason="spam",
                        details="new",
                        status="open",
                        created_at=now - (89 * 86400),
                    ),
                ]
            )
            session.commit()

        pruned = prune_expired_records(sf, now=now)
        assert pruned == {
            "listings": 1,
            "nonces": 1,
            "telemetry": 1,
            "abuse_reports": 1,
        }

        with sf() as session:
            remaining_domains = sorted(session.scalars(select(DirectoryListing.domain)))
            assert remaining_domains == ["expired-delisted.example", "fresh-active.example"]
            assert list(session.scalars(select(UnlistReplayNonce.nonce_hash))) == ["2" * 96]
            assert list(session.scalars(select(TelemetryReport.install_hash))) == ["b" * 32]
            assert list(session.scalars(select(AbuseReport.domain))) == ["new.example"]


def test_db_engine_pool_sizing_non_sqlite_vs_sqlite(tmp_path: Path):
    sqlite_engine = _create_db_engine(f"sqlite:///{tmp_path / 'pool.db'}")
    sqlite_engine.dispose()

    with patch("campfire_nexus.app.create_engine") as mock_create:
        _create_db_engine("postgresql+psycopg://user:pass@localhost:5432/nexus")
        mock_create.assert_called_once_with(
            "postgresql+psycopg://user:pass@localhost:5432/nexus",
            pool_size=15,
            max_overflow=20,
            pool_pre_ping=True,
        )

    with (
        patch("campfire_nexus.app.create_engine") as mock_create_sqlite,
        patch("campfire_nexus.app.event.listens_for"),
    ):
        _create_db_engine("sqlite:///:memory:")
        _, kwargs = mock_create_sqlite.call_args
        assert "pool_size" not in kwargs
        assert "max_overflow" not in kwargs
        assert kwargs.get("connect_args") == {"check_same_thread": False}


# ---------------------------------------------------------------------------
# Item 6: 12h domain ownership verification cache
# ---------------------------------------------------------------------------


def test_domain_ownership_cache_hit_and_invalidation_on_change(tmp_path: Path):
    app, clock, origins, origin_client = _make_nexus(tmp_path)
    with TestClient(app) as client:
        _, priv1, pub1_b64, fp1_hex = _make_server_identity()
        _, priv2, pub2_b64, fp2_hex = _make_server_identity()
        domain = "owner-cache.example"
        origins[domain] = _make_origin_app(home_domain=domain, pub_b64=pub1_b64, fp_hex=fp1_hex)

        card1, sig1 = _build_signed_card(
            domain=domain, priv_key=priv1, pub_b64=pub1_b64, fp_hex=fp1_hex, now=clock.now
        )
        assert (
            client.post(
                "/api/v1/nexus/checkin", json={"card": card1, "signature": sig1}
            ).status_code
            == 200
        )
        assert len(origin_client.requested_urls) == 1

        # Second check-in within 12h with identical (domain, api_base_url, key) skips callback
        clock.now += 600
        card2, sig2 = _build_signed_card(
            domain=domain, priv_key=priv1, pub_b64=pub1_b64, fp_hex=fp1_hex, now=clock.now
        )
        assert (
            client.post(
                "/api/v1/nexus/checkin", json={"card": card2, "signature": sig2}
            ).status_code
            == 200
        )
        assert len(origin_client.requested_urls) == 1

        # Changing api_base_url immediately triggers re-verification
        clock.now += 10
        card3, sig3 = _build_signed_card(
            domain=domain,
            priv_key=priv1,
            pub_b64=pub1_b64,
            fp_hex=fp1_hex,
            now=clock.now,
            api_base_url=f"https://{domain}:8443",
        )
        assert (
            client.post(
                "/api/v1/nexus/checkin", json={"card": card3, "signature": sig3}
            ).status_code
            == 200
        )
        assert len(origin_client.requested_urls) == 2
        assert origin_client.requested_urls[-1] == f"https://{domain}:8443/api/v1/info"

        # Changing server_sig_public_key immediately triggers re-verification
        clock.now += 10
        origins[domain] = _make_origin_app(home_domain=domain, pub_b64=pub2_b64, fp_hex=fp2_hex)
        card4, sig4 = _build_signed_card(
            domain=domain, priv_key=priv2, pub_b64=pub2_b64, fp_hex=fp2_hex, now=clock.now
        )
        assert (
            client.post(
                "/api/v1/nexus/checkin", json={"card": card4, "signature": sig4}
            ).status_code
            == 200
        )
        assert len(origin_client.requested_urls) == 3

        # Advancing past 12h TTL triggers re-verification even when unchanged
        clock.now += 12 * 3600 + 1
        card5, sig5 = _build_signed_card(
            domain=domain, priv_key=priv2, pub_b64=pub2_b64, fp_hex=fp2_hex, now=clock.now
        )
        assert (
            client.post(
                "/api/v1/nexus/checkin", json={"card": card5, "signature": sig5}
            ).status_code
            == 200
        )
        assert len(origin_client.requested_urls) == 4


# ---------------------------------------------------------------------------
# Item 7: XFF spoofing rejection & trusted_proxy_cidrs rightmost hop
# ---------------------------------------------------------------------------


def test_xff_spoofing_rejected_and_trusted_proxy_uses_rightmost_untrusted_hop():
    # Default empty trusted_proxy_cidrs MUST ignore XFF completely (even with legacy flag)
    req_spoof = _make_fake_request(
        client_host="198.51.100.77",
        xff_values=["1.2.3.4, 5.6.7.8"],
    )
    assert extract_client_key(req_spoof, trusted_proxy_cidrs=()) == "198.51.100.77"
    assert (
        extract_client_key(req_spoof, trusted_proxy_cidrs=(), trust_proxy_headers=True)
        == "198.51.100.77"
    )

    trusted = parse_trusted_proxy_cidrs("10.0.0.0/8, 172.16.0.0/12")

    # Untrusted peer cannot spoof XFF even when trusted_proxy_cidrs is configured
    assert extract_client_key(req_spoof, trusted_proxy_cidrs=trusted) == "198.51.100.77"

    # Trusted proxy walks right-to-left skipping trusted hops and ignoring spoofed leftmost IP
    req_chain = _make_fake_request(
        client_host="10.0.0.5",
        xff_values=["9.9.9.9, 203.0.113.42, 172.16.0.9"],
    )
    assert extract_client_key(req_chain, trusted_proxy_cidrs=trusted) == "203.0.113.42"

    # Multiple XFF header lines are joined in order before right-to-left walk
    req_multi = _make_fake_request(
        client_host="10.0.0.5",
        xff_values=["9.9.9.9", "203.0.113.99, 10.1.2.3"],
    )
    assert extract_client_key(req_multi, trusted_proxy_cidrs=trusted) == "203.0.113.99"

    # IPv4-mapped IPv6 peer matches IPv4 CIDR
    req_v4_mapped = _make_fake_request(
        client_host="::ffff:10.0.0.5",
        xff_values=["203.0.113.7, 172.16.1.1"],
    )
    assert extract_client_key(req_v4_mapped, trusted_proxy_cidrs=trusted) == "203.0.113.7"

    # Malformed hop stops rightward walk and falls back to peer IP
    req_bad = _make_fake_request(
        client_host="10.0.0.5",
        xff_values=["203.0.113.7, garbage, 172.16.1.1"],
    )
    assert extract_client_key(req_bad, trusted_proxy_cidrs=trusted) == "10.0.0.5"

    # Invalid CIDR rejected by config validation
    with pytest.raises(ValueError):
        NexusSettings(NEXUS_TRUSTED_PROXY_CIDRS="not-a-cidr")


# ---------------------------------------------------------------------------
# Item 7: Admin 5/min/IP rate limit, docs disabled when debug=False, API CSP
# ---------------------------------------------------------------------------


def test_admin_rate_limit_5_per_minute_per_ip(tmp_path: Path):
    app, _, _, _ = _make_nexus(tmp_path)
    admin_headers = {"Authorization": f"Bearer {TEST_ADMIN_TOKEN}"}
    with TestClient(app) as client:
        for _ in range(5):
            r = client.get("/api/v1/nexus/admin/reports", headers=admin_headers)
            assert r.status_code == 200
        # 6th call across ANY admin endpoint returns 429
        r6 = client.get("/api/v1/nexus/admin/reports", headers=admin_headers)
        assert r6.status_code == 429
        assert "retry-after" in r6.headers
        # Unauthenticated brute-force is also blocked by the same 5/min/IP bucket
        r7 = client.post(
            "/api/v1/nexus/admin/listings/foo.example/delist",
            json={"reason": "brute"},
        )
        assert r7.status_code == 429


def test_docs_disabled_when_not_debug_and_enabled_when_debug(tmp_path: Path):
    prod_dir = tmp_path / "prod"
    dbg_dir = tmp_path / "dbg"
    prod_dir.mkdir()
    dbg_dir.mkdir()
    app_prod, _, _, _ = _make_nexus(prod_dir, debug=False)
    with TestClient(app_prod) as client:
        for path in ("/api/docs", "/api/redoc", "/api/openapi.json"):
            resp = client.get(path)
            assert resp.status_code == 404
            assert (
                resp.headers.get("content-security-policy")
                == "default-src 'none'; frame-ancestors 'none'"
            )

    app_dbg, _, _, _ = _make_nexus(dbg_dir, debug=True)
    with TestClient(app_dbg) as client:
        assert client.get("/api/docs").status_code == 200
        assert client.get("/api/redoc").status_code == 200
        assert client.get("/api/openapi.json").status_code == 200


def test_api_csp_header_emitted_on_all_api_responses(tmp_path: Path):
    app, _, _, _ = _make_nexus(tmp_path)
    expected_csp = "default-src 'none'; frame-ancestors 'none'"
    with TestClient(app) as client:
        for method, path, kwargs in (
            ("GET", "/healthz", {}),
            ("GET", "/api/v1/nexus/directory", {}),
            ("GET", "/api/v1/nexus/telemetry/summary", {}),
            ("GET", "/api/v1/nexus/admin/reports", {}),  # 401
            ("POST", "/api/v1/nexus/telemetry", {"json": {"bad": 1}}),  # 422
            ("GET", "/api/v1/nexus/does-not-exist", {}),  # 404
        ):
            resp = client.request(method, path, **kwargs)
            assert resp.headers.get("content-security-policy") == expected_csp, (
                f"Missing/wrong CSP on {method} {path} ({resp.status_code})"
            )
