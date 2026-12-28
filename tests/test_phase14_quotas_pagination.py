"""Phase 14 Wave 14.1 tests: daily Sybil quotas, listed-domain checks & directory pagination."""

from __future__ import annotations

import base64
import ipaddress
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from campfire_nexus.app import create_app
from campfire_nexus.config import NexusSettings
from campfire_nexus.models import DirectoryListing, TelemetryReport
from campfire_nexus.pqc import (
    SERVER_CARD_SIG_DOMAIN,
    CardVerificationError,
    canonical_json_compact,
    format_utc_iso,
    verify_server_card_envelope,
)
from campfire_nexus.rate_limit import extract_client_key
from campfire_nexus.transport import NexusHttpResponse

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


class _StubOriginClient:
    async def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        allowlist: tuple[str, ...] = (),
        timeout: float = 8.0,
        max_bytes: int = 512 * 1024,
    ) -> NexusHttpResponse:
        del url, headers, allowlist, timeout, max_bytes
        return NexusHttpResponse(status_code=404, headers={}, content=b"{}")


def _make_nexus(
    tmp_path: Path,
    **setting_overrides: Any,
) -> tuple[FastAPI, _MutableClock]:
    db_path = tmp_path / "phase14.db"
    clock = _MutableClock(int(time.time()))
    defaults: dict[str, Any] = {
        "NEXUS_ENVIRONMENT": "test",
        "NEXUS_DATABASE_URL": f"sqlite:///{db_path}",
        "NEXUS_SECRET_KEY": TEST_SECRET_KEY,
        "NEXUS_ADMIN_TOKEN": TEST_ADMIN_TOKEN,
        "NEXUS_AUTO_CREATE_TABLES": True,
        "NEXUS_RATE_LIMIT_CHECKIN_PER_MINUTE": 1000,
        "NEXUS_RATE_LIMIT_TELEMETRY_PER_MINUTE": 1000,
        "NEXUS_RATE_LIMIT_DIRECTORY_PER_MINUTE": 1000,
        "NEXUS_RATE_LIMIT_TELEMETRY_SUMMARY_PER_MINUTE": 1000,
        "NEXUS_RATE_LIMIT_REPORT_PER_MINUTE": 1000,
        "NEXUS_RATE_LIMIT_UNLIST_PER_MINUTE": 1000,
        "NEXUS_RATE_LIMIT_ADMIN_PER_MINUTE": 100,
    }
    defaults.update(setting_overrides)
    app = create_app(
        settings=NexusSettings(**defaults),
        http_client=_StubOriginClient(),
        now_fn=clock,
    )
    return app, clock


def _insert_listing(
    session_factory: sessionmaker,
    *,
    domain: str,
    now: int,
    status: str = "active",
    expires_offset: int = 3600,
    tags: list[str] | None = None,
) -> None:
    with session_factory() as session:
        session.add(
            DirectoryListing(
                domain=domain,
                api_base_url=f"https://{domain}",
                community_name=f"Camp {domain}",
                description="Phase 14 test listing",
                tags_json=tags if tags is not None else ["cozy"],
                public_link=None,
                require_invite=True,
                server_sig_public_key=b"\x01" * 32,
                server_sig_fingerprint_sha384="a" * 96,
                listed_rooms_json=[],
                linked_portals_json=[],
                card_envelope_json={"card": {"domain": domain}, "signature": "sig"},
                status=status,
                delist_reason="spam" if status == "delisted" else None,
                issued_at=now - 60,
                expires_at=now + expires_offset,
                verified_at=now - 60,
                last_checkin_at=now - 60,
                created_at=now - 60,
                updated_at=now - 60,
            )
        )
        session.commit()


def _telemetry_payload(idx: int = 0) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "install_hash": f"{idx:032x}",
        "server_version": "0.14.0",
        "os_name": "linux",
        "arch": "x86_64",
        "active_campfire_rooms": 2,
        "occupancy_bucket": "1-5",
        "feature_flags": ["federation_enabled"],
    }


def test_daily_quota_config_defaults_and_env_overrides(monkeypatch: pytest.MonkeyPatch):
    defaults = NexusSettings(NEXUS_ENVIRONMENT="test")
    assert defaults.telemetry_daily_quota_per_ip == 24
    assert defaults.reports_daily_quota_per_ip == 10

    monkeypatch.setenv("NEXUS_TELEMETRY_DAILY_QUOTA_PER_IP", "7")
    monkeypatch.setenv("NEXUS_REPORTS_DAILY_QUOTA_PER_IP", "3")
    from_nexus_env = NexusSettings(NEXUS_ENVIRONMENT="test")
    assert from_nexus_env.telemetry_daily_quota_per_ip == 7
    assert from_nexus_env.reports_daily_quota_per_ip == 3

    monkeypatch.delenv("NEXUS_TELEMETRY_DAILY_QUOTA_PER_IP")
    monkeypatch.delenv("NEXUS_REPORTS_DAILY_QUOTA_PER_IP")
    monkeypatch.setenv("telemetry_daily_quota_per_ip", "12")
    monkeypatch.setenv("reports_daily_quota_per_ip", "5")
    from_lower_env = NexusSettings(NEXUS_ENVIRONMENT="test")
    assert from_lower_env.telemetry_daily_quota_per_ip == 12
    assert from_lower_env.reports_daily_quota_per_ip == 5


def test_telemetry_daily_quota_per_ip_and_rollover(tmp_path: Path):
    app, clock = _make_nexus(tmp_path)
    with TestClient(app) as client:
        for i in range(24):
            resp = client.post(
                "/api/v1/nexus/telemetry",
                json=_telemetry_payload(i),
            )
            assert resp.status_code == 200, f"request {i} failed: {resp.text}"

        # 25th submission within 24h from same IP is rejected with 429 + Retry-After
        r25 = client.post("/api/v1/nexus/telemetry", json=_telemetry_payload(24))
        assert r25.status_code == 429
        assert r25.json()["detail"] == "daily_quota_exceeded"
        assert int(r25.headers["retry-after"]) >= 1

        # After 24h sliding window elapses, submissions succeed again
        clock.now += 86_401
        r_after = client.post("/api/v1/nexus/telemetry", json=_telemetry_payload(25))
        assert r_after.status_code == 200


def test_telemetry_daily_quota_isolated_per_client_ip(tmp_path: Path):
    app, _ = _make_nexus(
        tmp_path,
        telemetry_daily_quota_per_ip=2,
        NEXUS_TRUSTED_PROXY_CIDRS="10.0.0.0/8",
    )
    with (
        TestClient(app, client=("10.0.0.2", 50000)) as client,
    ):
        headers_a = {"X-Forwarded-For": "198.51.100.10"}
        headers_b = {"X-Forwarded-For": "198.51.100.20"}

        assert (
            client.post("/api/v1/nexus/telemetry", json=_telemetry_payload(1), headers=headers_a)
            .status_code
            == 200
        )
        assert (
            client.post("/api/v1/nexus/telemetry", json=_telemetry_payload(2), headers=headers_a)
            .status_code
            == 200
        )
        r_blocked = client.post(
            "/api/v1/nexus/telemetry", json=_telemetry_payload(3), headers=headers_a
        )
        assert r_blocked.status_code == 429
        assert "retry-after" in r_blocked.headers

        # Independent IP still has its own full daily quota
        r_other = client.post(
            "/api/v1/nexus/telemetry", json=_telemetry_payload(4), headers=headers_b
        )
        assert r_other.status_code == 200


def test_telemetry_listed_domain_header_check_and_zero_pii_body(tmp_path: Path):
    app, clock = _make_nexus(tmp_path)
    with TestClient(app) as client:
        sf: sessionmaker = app.state.session_factory
        _insert_listing(sf, domain="active.example", now=clock.now)
        _insert_listing(sf, domain="expired.example", now=clock.now, expires_offset=-10)
        _insert_listing(sf, domain="delisted.example", now=clock.now, status="delisted")

        # JSON body domain field MUST still be rejected with 422 (zero-PII invariant)
        r_body_domain = client.post(
            "/api/v1/nexus/telemetry",
            json={**_telemetry_payload(1), "domain": "active.example"},
        )
        assert r_body_domain.status_code == 422

        # Active listed domain header succeeds (case/trailing-dot normalized)
        r_ok = client.post(
            "/api/v1/nexus/telemetry",
            json=_telemetry_payload(1),
            headers={"X-Campfire-Domain": "Active.Example."},
        )
        assert r_ok.status_code == 200

        # Ensure domain header was not persisted in telemetry_reports
        with sf() as session:
            rows = list(session.scalars(select(TelemetryReport)))
            assert len(rows) == 1
            assert not hasattr(rows[0], "domain")

        # Unknown, expired, and delisted domains rejected with 404
        for bad_domain in ("unknown.example", "expired.example", "delisted.example"):
            r_miss = client.post(
                "/api/v1/nexus/telemetry",
                json=_telemetry_payload(2),
                headers={"X-Campfire-Domain": bad_domain},
            )
            assert r_miss.status_code == 404
            assert r_miss.json()["detail"] == "listing_not_found"

        # Malformed header rejected with 400
        r_bad = client.post(
            "/api/v1/nexus/telemetry",
            json=_telemetry_payload(3),
            headers={"X-Campfire-Domain": "not a valid domain!"},
        )
        assert r_bad.status_code == 400


def test_reports_daily_quota_per_ip_and_listed_domain_check(tmp_path: Path):
    app, clock = _make_nexus(tmp_path, NEXUS_TRUSTED_PROXY_CIDRS="10.0.0.0/8")
    with TestClient(app, client=("10.0.0.3", 50001)) as client:
        sf: sessionmaker = app.state.session_factory
        _insert_listing(sf, domain="listed.example", now=clock.now)
        _insert_listing(sf, domain="gone.example", now=clock.now, expires_offset=-5)
        _insert_listing(sf, domain="banned.example", now=clock.now, status="delisted")

        # Unknown, expired, and delisted domains rejected with 404
        for bad_domain in ("unlisted.example", "gone.example", "banned.example"):
            r_miss = client.post(
                "/api/v1/nexus/reports",
                json={"domain": bad_domain, "reason": "spam", "details": "nope"},
                headers={"X-Forwarded-For": "203.0.113.5"},
            )
            assert r_miss.status_code == 404
            assert r_miss.json()["detail"] == "listing_not_found"

        # Enforce default 10/24h/IP quota on active listed domain
        headers_a = {"X-Forwarded-For": "203.0.113.10"}
        headers_b = {"X-Forwarded-For": "203.0.113.20"}
        for i in range(10):
            r_ok = client.post(
                "/api/v1/nexus/reports",
                json={"domain": "listed.example", "reason": "spam", "details": f"rep {i}"},
                headers=headers_a,
            )
            assert r_ok.status_code == 201, f"report {i} failed: {r_ok.text}"

        r11 = client.post(
            "/api/v1/nexus/reports",
            json={"domain": "listed.example", "reason": "spam", "details": "over quota"},
            headers=headers_a,
        )
        assert r11.status_code == 429
        assert r11.json()["detail"] == "daily_quota_exceeded"
        assert int(r11.headers["retry-after"]) >= 1

        # Distinct IP is unaffected
        r_other = client.post(
            "/api/v1/nexus/reports",
            json={"domain": "listed.example", "reason": "spam", "details": "other ip"},
            headers=headers_b,
        )
        assert r_other.status_code == 201

        # Advancing clock past 24h resets the quota for IP A
        clock.now += 86_401
        _insert_listing(sf, domain="listed2.example", now=clock.now)
        r_reset = client.post(
            "/api/v1/nexus/reports",
            json={"domain": "listed2.example", "reason": "spam", "details": "after 24h"},
            headers=headers_a,
        )
        assert r_reset.status_code == 201


def test_directory_pagination_500_plus_nodes(tmp_path: Path):
    app, clock = _make_nexus(tmp_path)
    total_nodes = 520
    expected_domains = [f"node-{i:04d}.example" for i in range(total_nodes)]

    with TestClient(app) as client:
        sf: sessionmaker = app.state.session_factory
        with sf() as session:
            for i, dom in enumerate(expected_domains):
                session.add(
                    DirectoryListing(
                        domain=dom,
                        api_base_url=f"https://{dom}",
                        community_name=f"Node {i:04d}",
                        description="Constellation node",
                        tags_json=["music"] if i % 4 == 0 else ["cozy"],
                        public_link=None,
                        require_invite=True,
                        server_sig_public_key=b"\x01" * 32,
                        server_sig_fingerprint_sha384="a" * 96,
                        listed_rooms_json=[],
                        linked_portals_json=[],
                        card_envelope_json={"card": {"domain": dom}, "signature": "sig"},
                        status="active",
                        delist_reason=None,
                        issued_at=clock.now - 60,
                        expires_at=clock.now + 3600,
                        verified_at=clock.now - 60,
                        last_checkin_at=clock.now - 60,
                        created_at=clock.now - 60,
                        updated_at=clock.now - 60,
                    )
                )
            session.commit()

        # Default pagination: limit=100, offset=0, total=520
        d_default = client.get("/api/v1/nexus/directory")
        assert d_default.status_code == 200
        body = d_default.json()
        assert body["total"] == total_nodes
        assert body["limit"] == 100
        assert body["offset"] == 0
        assert len(body["cards"]) == 100
        assert body["generated_at"].endswith("Z")
        assert isinstance(body["edges"], list)

        # Max page size limit=500 works
        d_p1 = client.get("/api/v1/nexus/directory?limit=500&offset=0").json()
        d_p2 = client.get("/api/v1/nexus/directory?limit=500&offset=500").json()
        assert d_p1["total"] == total_nodes and d_p1["limit"] == 500 and d_p1["offset"] == 0
        assert len(d_p1["cards"]) == 500
        assert d_p2["total"] == total_nodes and d_p2["limit"] == 500 and d_p2["offset"] == 500
        assert len(d_p2["cards"]) == 20

        # Multi-page slicing reconstructs full ordered set without gaps/duplicates
        seen: list[str] = []
        for offset in range(0, total_nodes, 150):
            page = client.get(f"/api/v1/nexus/directory?limit=150&offset={offset}").json()
            assert page["total"] == total_nodes
            assert page["limit"] == 150
            assert page["offset"] == offset
            seen.extend(c["card"]["domain"] for c in page["cards"])
        assert seen == expected_domains

        # Offset beyond total returns empty slice with accurate total
        d_empty = client.get("/api/v1/nexus/directory?limit=50&offset=999").json()
        assert d_empty["cards"] == []
        assert d_empty["total"] == total_nodes

        # Filtered pagination reports filtered total
        d_music = client.get("/api/v1/nexus/directory?tag=music&limit=50&offset=100").json()
        assert d_music["total"] == 130
        assert len(d_music["cards"]) == 30
        assert d_music["limit"] == 50
        assert d_music["offset"] == 100

        # Out-of-bounds pagination parameters rejected with 422
        assert client.get("/api/v1/nexus/directory?limit=0").status_code == 422
        assert client.get("/api/v1/nexus/directory?limit=501").status_code == 422
        assert client.get("/api/v1/nexus/directory?offset=-1").status_code == 422


def _sign_card(
    *,
    domain: str,
    api_base_url: str,
    federation_access: str,
    now: int,
) -> tuple[dict[str, Any], str]:
    kp = server_pqc.sig_keygen()
    pub_b64 = base64.b64encode(kp.public_key).decode("ascii")
    fp_hex = server_pqc.sig_fingerprint_sha384(kp.public_key).hex()
    card: dict[str, Any] = {
        "schema_version": 1,
        "domain": domain,
        "api_base_url": api_base_url,
        "community_name": "Phase 14 Camp",
        "description": "Audit remediation test card.",
        "tags": ["cozy"],
        "public_link": None,
        "require_invite": True,
        "server_sig_public_key": pub_b64,
        "server_sig_fingerprint_sha384": fp_hex,
        "listed_rooms": [
            {
                "channel_id": "01950000-0000-7000-8000-000000000099",
                "name": "Firepit",
                "type": "campfire",
                "scene_id": "forest_camp_v1",
                "theme_tag": "forest_camp_v1",
                "federation_access": federation_access,
                "occupant_count": 2,
                "max_occupants": 12,
            }
        ],
        "linked_portals": [],
        "issued_at": format_utc_iso(now),
        "expires_at": format_utc_iso(now + 3600),
    }
    sig_bytes = server_pqc.sig_sign(
        kp.private_key,
        canonical_json_compact(card),
        domain_prefix=SERVER_CARD_SIG_DOMAIN,
    )
    return card, base64.b64encode(sig_bytes).decode("ascii")


def test_ipv6_slash64_bucketing_and_daily_quota(tmp_path: Path):
    class _FakeHeaders:
        def __init__(self, xff: list[str] | None = None) -> None:
            self._xff = xff or []

        def getlist(self, name: str) -> list[str]:
            return self._xff if name.lower() == "x-forwarded-for" else []

    def _req(peer: str, xff: list[str] | None = None) -> Any:
        return SimpleNamespace(client=SimpleNamespace(host=peer), headers=_FakeHeaders(xff))

    trusted = (ipaddress.ip_network("10.0.0.0/8"),)
    # Direct IPv6 peer bucketed by /64
    assert extract_client_key(_req("2001:db8:abcd:0012::1")) == "2001:db8:abcd:12::/64"
    assert extract_client_key(_req("2001:db8:abcd:0012:ffff::99")) == "2001:db8:abcd:12::/64"
    assert extract_client_key(_req("2001:db8:abcd:0013::1")) == "2001:db8:abcd:13::/64"
    # Trusted proxy X-Forwarded-For IPv6 also bucketed by /64
    assert (
        extract_client_key(
            _req("10.0.0.2", ["2001:db8:1111:2222::abcd"]),
            trusted_proxy_cidrs=trusted,
        )
        == "2001:db8:1111:2222::/64"
    )
    # IPv4-mapped IPv6 still unwraps to IPv4 (not bucketed as /64)
    assert extract_client_key(_req("::ffff:203.0.113.7")) == "203.0.113.7"

    # End-to-end daily quota shares bucket across /64 interface-ID rotation
    app, _ = _make_nexus(
        tmp_path,
        telemetry_daily_quota_per_ip=2,
        NEXUS_TRUSTED_PROXY_CIDRS="10.0.0.0/8",
    )
    with TestClient(app, client=("10.0.0.2", 50000)) as client:
        assert app.state.daily_rate_limiter is not app.state.rate_limiter
        assert app.state.daily_rate_limiter._max_keys == 65_536

        r1 = client.post(
            "/api/v1/nexus/telemetry",
            json=_telemetry_payload(1),
            headers={"X-Forwarded-For": "2001:db8:cafe:0001::1"},
        )
        r2 = client.post(
            "/api/v1/nexus/telemetry",
            json=_telemetry_payload(2),
            headers={"X-Forwarded-For": "2001:db8:cafe:0001:aaaa:bbbb::2"},
        )
        r3 = client.post(
            "/api/v1/nexus/telemetry",
            json=_telemetry_payload(3),
            headers={"X-Forwarded-For": "2001:db8:cafe:0001:dead:beef::3"},
        )
        assert r1.status_code == 200
        assert r2.status_code == 200
        assert r3.status_code == 429
        assert r3.json()["detail"] == "daily_quota_exceeded"

        # Different /64 prefix gets an independent quota bucket
        r_other = client.post(
            "/api/v1/nexus/telemetry",
            json=_telemetry_payload(4),
            headers={"X-Forwarded-For": "2001:db8:cafe:0002::1"},
        )
        assert r_other.status_code == 200


@pytest.mark.parametrize("fed_access", ["peered_only", "open_guests"])
def test_server_card_allows_peered_only_and_open_guests(fed_access: str):
    now = int(time.time())
    card, sig = _sign_card(
        domain="camp.example",
        api_base_url="https://camp.example",
        federation_access=fed_access,
        now=now,
    )
    verified = verify_server_card_envelope(card, sig, now=now)
    assert verified.listed_rooms[0]["federation_access"] == fed_access


def test_server_card_rejects_local_only_federation_access():
    now = int(time.time())
    card, sig = _sign_card(
        domain="camp.example",
        api_base_url="https://camp.example",
        federation_access="local_only",
        now=now,
    )
    with pytest.raises(CardVerificationError, match="federation_access"):
        verify_server_card_envelope(card, sig, now=now)


@pytest.mark.parametrize(
    "api_base_url",
    [
        "https://api.camp.example",
        "https://node1.eu.camp.example",
    ],
)
def test_server_card_allows_delegated_subdomain_api_base_url(api_base_url: str):
    now = int(time.time())
    card, sig = _sign_card(
        domain="camp.example",
        api_base_url=api_base_url,
        federation_access="federated_public",
        now=now,
    )
    verified = verify_server_card_envelope(card, sig, now=now)
    assert verified.api_base_url == api_base_url


@pytest.mark.parametrize(
    "bad_api_base_url",
    [
        "https://evil-camp.example",
        "https://other.example",
    ],
)
def test_server_card_rejects_unrelated_or_lookalike_api_base_url(bad_api_base_url: str):
    now = int(time.time())
    card, sig = _sign_card(
        domain="camp.example",
        api_base_url=bad_api_base_url,
        federation_access="federated_public",
        now=now,
    )
    with pytest.raises(CardVerificationError, match="api_base_url host"):
        verify_server_card_envelope(card, sig, now=now)
