"""Phase 29 (CF-5) tests: curated Nexus admission modes, subnet Sybil quotas & voucher maturity."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select

from campfire_nexus.app import create_app
from campfire_nexus.config import NexusSettings
from campfire_nexus.constellation import (
    decode_constellation_voucher_header,
    encode_constellation_voucher_v2,
    verify_constellation_voucher,
)
from campfire_nexus.models import (
    ConstellationApprovedDomain,
    ConstellationInvite,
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

TEST_SECRET = "nexus-phase29-test-secret-key-at-least-32-bytes!"
TEST_ADMIN = "nexus-phase29-admin-token-at-least-24-bytes!"


def _make_signed_card(
    *,
    domain: str,
    api_base_url: str,
    now: int,
    server_pub: bytes,
    server_priv: bytes,
) -> tuple[dict[str, Any], str]:
    pub_b64 = base64.b64encode(server_pub).decode("ascii")
    fp_hex = sig_fingerprint_sha384(server_pub).hex()
    card: dict[str, Any] = {
        "schema_version": 1,
        "domain": domain,
        "api_base_url": api_base_url,
        "community_name": f"Community {domain}",
        "description": "Phase 29 test server",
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
    sig = hybrid_sign(server_priv, canonical_json_compact(card), SERVER_CARD_SIG_DOMAIN)
    return card, base64.b64encode(sig).decode("ascii")


class _MockCallbackClient:
    def __init__(self, origins: dict[str, tuple[bytes, str, tuple[str, ...]]]) -> None:
        self._origins = origins
        self.calls: list[str] = []

    async def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        allowlist: tuple[str, ...] = (),
        timeout: float = 8.0,
        max_bytes: int = 512 * 1024,
    ) -> NexusHttpResponse:
        self.calls.append(url)
        for base, (pub, domain, ips) in self._origins.items():
            if url == f"{base}/api/v1/info":
                payload = {
                    "federation_enabled": True,
                    "home_domain": domain,
                    "server_sig_public_key": base64.b64encode(pub).decode("ascii"),
                }
                return NexusHttpResponse(
                    status_code=200,
                    headers={"content-type": "application/json"},
                    content=json.dumps(payload).encode("utf-8"),
                    resolved_ips=ips,
                )
        return NexusHttpResponse(status_code=404, headers={}, content=b"{}")

    async def post(
        self,
        url: str,
        *,
        content: bytes = b"",
        headers: dict[str, str] | None = None,
        allowlist: tuple[str, ...] = (),
        timeout: float = 8.0,
        max_bytes: int = 512 * 1024,
    ) -> NexusHttpResponse:
        return NexusHttpResponse(status_code=404, headers={}, content=b"{}")


def _admin_headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {TEST_ADMIN}"}


def test_nexus_alembic_0008_upgrade_and_downgrade(tmp_path: Path) -> None:
    db_file = tmp_path / "mig29.db"
    nexus_root = Path(__file__).resolve().parents[1]
    cfg = Config(str(nexus_root / "alembic.ini"))
    cfg.set_main_option("script_location", str(nexus_root / "alembic"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")

    command.upgrade(cfg, "0007_phase22_mesh_v2")
    command.upgrade(cfg, "0008_phase29_curated_admission")

    engine = create_engine(f"sqlite:///{db_file}")
    tables = set(inspect(engine).get_table_names())
    assert "constellation_invites" in tables
    assert "constellation_approved_domains" in tables
    assert "constellation_domain_metadata" in tables
    engine.dispose()

    command.downgrade(cfg, "0007_phase22_mesh_v2")
    engine2 = create_engine(f"sqlite:///{db_file}")
    tables_after = set(inspect(engine2).get_table_names())
    assert "constellation_invites" not in tables_after
    assert "constellation_approved_domains" not in tables_after
    assert "constellation_domain_metadata" not in tables_after
    engine2.dispose()


def test_invite_token_policy_and_automatic_renewal(tmp_path: Path) -> None:
    clock = [1_760_000_000]
    pub_a, priv_a = generate_hybrid_sig_keypair()
    pub_a2, priv_a2 = generate_hybrid_sig_keypair()
    pub_b, priv_b = generate_hybrid_sig_keypair()

    mock = _MockCallbackClient(
        {
            "https://alpha.example.org": (pub_a, "alpha.example.org", ("198.51.100.10",)),
            "https://beta.example.org": (pub_b, "beta.example.org", ("198.51.100.11",)),
        }
    )
    settings = NexusSettings(
        NEXUS_DATABASE_URL=f"sqlite:///{tmp_path / 'inv.db'}",
        NEXUS_SECRET_KEY=TEST_SECRET,
        NEXUS_ADMIN_TOKEN=TEST_ADMIN,
        NEXUS_AUTO_CREATE_TABLES=True,
        NEXUS_CHECKIN_POLICY="invite_token",
        NEXUS_RATE_LIMIT_ADMIN_PER_MINUTE=200,
    )
    app = create_app(settings, http_client=mock, now_fn=lambda: clock[0])
    with TestClient(app) as client:
        info = client.get("/api/v1/nexus/info").json()
        assert info["checkin_policy"] == "invite_token"
        issuer_pub = base64.b64decode(info["nexus_sig_public_key"])

        card_a, sig_a = _make_signed_card(
            domain="alpha.example.org",
            api_base_url="https://alpha.example.org",
            now=clock[0],
            server_pub=pub_a,
            server_priv=priv_a,
        )
        # Missing token rejected BEFORE outbound callback.
        r_missing = client.post(
            "/api/v1/nexus/checkin",
            json={"card": card_a, "signature": sig_a, "allow_constellation_dms": True},
        )
        assert r_missing.status_code == 403
        assert r_missing.json()["detail"] == "invite_token_required"
        assert mock.calls == []

        # Mint domain-locked single-use token.
        inv_resp = client.post(
            "/api/v1/nexus/admin/invites",
            headers=_admin_headers(),
            json={
                "domain_lock": "alpha.example.org",
                "max_uses": 1,
                "expires_in_hours": 1,
                "note": "alpha onboarding",
            },
        )
        assert inv_resp.status_code == 201
        tok = inv_resp.json()["token"]
        assert tok.startswith("cfnx_")

        # List invites never returns plaintext token.
        inv_list = client.get("/api/v1/nexus/admin/invites", headers=_admin_headers()).json()
        assert inv_list["total"] == 1
        assert "token" not in inv_list["invites"][0]
        with app.state.session_factory() as s:
            row = s.scalar(select(ConstellationInvite))
            assert row is not None and row.token_hash != tok

        # Wrong domain rejected.
        card_b, sig_b = _make_signed_card(
            domain="beta.example.org",
            api_base_url="https://beta.example.org",
            now=clock[0],
            server_pub=pub_b,
            server_priv=priv_b,
        )
        r_lock = client.post(
            "/api/v1/nexus/checkin",
            json={
                "card": card_b,
                "signature": sig_b,
                "allow_constellation_dms": True,
                "invite_token": tok,
            },
        )
        assert r_lock.status_code == 403
        assert r_lock.json()["detail"] == "invite_token_domain_mismatch"

        # Alpha consumes token and receives curated voucher + first_seen_at.
        r_ok = client.post(
            "/api/v1/nexus/checkin",
            json={
                "card": card_a,
                "signature": sig_a,
                "allow_constellation_dms": True,
                "invite_token": tok,
            },
        )
        assert r_ok.status_code == 200
        v_env = r_ok.json()["voucher"]
        v = verify_constellation_voucher(v_env, issuer_pub, now=clock[0])
        assert v["admission_tier"] == "curated"
        assert v["domain_first_seen_at"] == clock[0]

        # cfv2. preserves domain_first_seen_at and admission_tier losslessly (< 5.2 KiB).
        cfv2 = encode_constellation_voucher_v2(v_env)
        assert len(cfv2) < 5200
        decoded = decode_constellation_voucher_header(cfv2)
        v2 = verify_constellation_voucher(decoded, issuer_pub, now=clock[0])
        assert v2["admission_tier"] == "curated"
        assert v2["domain_first_seen_at"] == clock[0]

        # Exhausted token rejected for new domain.
        r_exh = client.post(
            "/api/v1/nexus/checkin",
            json={
                "card": card_b,
                "signature": sig_b,
                "allow_constellation_dms": True,
                "invite_token": tok,
            },
        )
        assert r_exh.status_code == 403
        assert r_exh.json()["detail"] == "invite_token_exhausted"

        # Alpha renewal 10 hours later succeeds WITHOUT invite token and preserves first_seen_at.
        first_seen = clock[0]
        clock[0] += 36000
        card_a2, sig_a2 = _make_signed_card(
            domain="alpha.example.org",
            api_base_url="https://alpha.example.org",
            now=clock[0],
            server_pub=pub_a,
            server_priv=priv_a,
        )
        r_renew = client.post(
            "/api/v1/nexus/checkin",
            json={"card": card_a2, "signature": sig_a2, "allow_constellation_dms": True},
        )
        assert r_renew.status_code == 200
        vr = verify_constellation_voucher(r_renew.json()["voucher"], issuer_pub, now=clock[0])
        assert vr["admission_tier"] == "curated"
        assert vr["domain_first_seen_at"] == first_seen

        # Different signing key rejected for approved domain.
        card_bad, sig_bad = _make_signed_card(
            domain="alpha.example.org",
            api_base_url="https://alpha.example.org",
            now=clock[0] + 1,
            server_pub=pub_a2,
            server_priv=priv_a2,
        )
        mock._origins["https://alpha.example.org"] = (
            pub_a2,
            "alpha.example.org",
            ("198.51.100.10",),
        )
        r_key = client.post(
            "/api/v1/nexus/checkin",
            json={"card": card_bad, "signature": sig_bad, "allow_constellation_dms": True},
        )
        assert r_key.status_code == 403
        assert r_key.json()["detail"] == "approved_domain_key_mismatch"

        # Revoked & expired invite tokens rejected.
        card_b_fresh, sig_b_fresh = _make_signed_card(
            domain="beta.example.org",
            api_base_url="https://beta.example.org",
            now=clock[0],
            server_pub=pub_b,
            server_priv=priv_b,
        )
        inv2 = client.post(
            "/api/v1/nexus/admin/invites",
            headers=_admin_headers(),
            json={"max_uses": 1, "expires_in_hours": 1},
        ).json()
        assert (
            client.delete(
                f"/api/v1/nexus/admin/invites/{inv2['id']}", headers=_admin_headers()
            ).status_code
            == 204
        )
        r_rev = client.post(
            "/api/v1/nexus/checkin",
            json={
                "card": card_b_fresh,
                "signature": sig_b_fresh,
                "allow_constellation_dms": True,
                "invite_token": inv2["token"],
            },
        )
        assert r_rev.status_code == 403
        assert r_rev.json()["detail"] == "invite_token_revoked"

        inv3 = client.post(
            "/api/v1/nexus/admin/invites",
            headers=_admin_headers(),
            json={"max_uses": 1, "expires_in_hours": 1},
        ).json()
        clock[0] += 7200
        card_b2, sig_b2 = _make_signed_card(
            domain="beta.example.org",
            api_base_url="https://beta.example.org",
            now=clock[0],
            server_pub=pub_b,
            server_priv=priv_b,
        )
        r_exp = client.post(
            "/api/v1/nexus/checkin",
            json={
                "card": card_b2,
                "signature": sig_b2,
                "allow_constellation_dms": True,
                "invite_token": inv3["token"],
            },
        )
        assert r_exp.status_code == 403
        assert r_exp.json()["detail"] == "invite_token_expired"


def test_manual_approval_and_allowlist_and_unlisted_abuse_report(tmp_path: Path) -> None:
    clock = [1_760_100_000]
    pub, priv = generate_hybrid_sig_keypair()
    mock = _MockCallbackClient(
        {"https://gamma.example.org": (pub, "gamma.example.org", ("203.0.113.5",))}
    )
    settings_manual = NexusSettings(
        NEXUS_DATABASE_URL=f"sqlite:///{tmp_path / 'manual.db'}",
        NEXUS_SECRET_KEY=TEST_SECRET,
        NEXUS_ADMIN_TOKEN=TEST_ADMIN,
        NEXUS_AUTO_CREATE_TABLES=True,
        NEXUS_CHECKIN_POLICY="manual_approval",
        NEXUS_RATE_LIMIT_ADMIN_PER_MINUTE=200,
    )
    app_m = create_app(settings_manual, http_client=mock, now_fn=lambda: clock[0])
    with TestClient(app_m) as client:
        issuer_pub = base64.b64decode(
            client.get("/api/v1/nexus/info").json()["nexus_sig_public_key"]
        )
        card, sig = _make_signed_card(
            domain="gamma.example.org",
            api_base_url="https://gamma.example.org",
            now=clock[0],
            server_pub=pub,
            server_priv=priv,
        )
        r_pend = client.post(
            "/api/v1/nexus/checkin",
            json={
                "card": card,
                "signature": sig,
                "list_publicly": True,
                "allow_constellation_dms": True,
            },
        )
        assert r_pend.status_code == 200
        assert r_pend.json()["status"] == "pending_review"
        assert r_pend.json()["voucher"] is None
        assert client.get("/api/v1/nexus/directory").json()["total"] == 0

        pending = client.get(
            "/api/v1/nexus/admin/listings?status=pending_review", headers=_admin_headers()
        ).json()
        assert [x["domain"] for x in pending["listings"]] == ["gamma.example.org"]

        r_app = client.post(
            "/api/v1/nexus/admin/listings/gamma.example.org/approve", headers=_admin_headers()
        )
        assert r_app.status_code == 200
        assert r_app.json()["status"] == "active"
        assert client.get("/api/v1/nexus/directory").json()["total"] == 1

        # Next check-in yields curated voucher.
        r_vouch = client.post(
            "/api/v1/nexus/checkin",
            json={
                "card": card,
                "signature": sig,
                "list_publicly": False,
                "allow_constellation_dms": True,
            },
        )
        assert r_vouch.status_code == 200
        v = verify_constellation_voucher(r_vouch.json()["voucher"], issuer_pub, now=clock[0])
        assert v["admission_tier"] == "curated"

        # Unlisted Constellation-DM-only domain accepts public abuse report.
        r_rep = client.post(
            "/api/v1/nexus/reports",
            json={"domain": "gamma.example.org", "reason": "spam", "details": "cold spam"},
        )
        assert r_rep.status_code == 201

        # Delisting removes approval too.
        assert (
            client.post(
                "/api/v1/nexus/admin/listings/gamma.example.org/delist",
                headers=_admin_headers(),
                json={"reason": "abuse"},
            ).status_code
            == 200
        )
        with app_m.state.session_factory() as s:
            assert s.get(ConstellationApprovedDomain, "gamma.example.org") is None

    # Allowlist mode
    settings_allow = NexusSettings(
        NEXUS_DATABASE_URL=f"sqlite:///{tmp_path / 'allow.db'}",
        NEXUS_SECRET_KEY=TEST_SECRET,
        NEXUS_ADMIN_TOKEN=TEST_ADMIN,
        NEXUS_AUTO_CREATE_TABLES=True,
        NEXUS_CHECKIN_POLICY="allowlist",
        NEXUS_RATE_LIMIT_ADMIN_PER_MINUTE=200,
    )
    app_a = create_app(settings_allow, http_client=mock, now_fn=lambda: clock[0])
    with TestClient(app_a) as client:
        card, sig = _make_signed_card(
            domain="gamma.example.org",
            api_base_url="https://gamma.example.org",
            now=clock[0],
            server_pub=pub,
            server_priv=priv,
        )
        assert (
            client.post(
                "/api/v1/nexus/checkin",
                json={"card": card, "signature": sig, "allow_constellation_dms": True},
            ).status_code
            == 403
        )
        assert (
            client.put(
                "/api/v1/nexus/admin/approved-domains/gamma.example.org",
                headers=_admin_headers(),
                json={"bypass_subnet_quota": True, "note": "partner"},
            ).status_code
            == 200
        )
        r_ok = client.post(
            "/api/v1/nexus/checkin",
            json={"card": card, "signature": sig, "allow_constellation_dms": True},
        )
        assert r_ok.status_code == 200
        issuer_pub = base64.b64decode(
            client.get("/api/v1/nexus/info").json()["nexus_sig_public_key"]
        )
        assert (
            verify_constellation_voucher(r_ok.json()["voucher"], issuer_pub, now=clock[0])[
                "admission_tier"
            ]
            == "curated"
        )


def test_subnet_sybil_quotas_ipv4_and_ipv6(tmp_path: Path) -> None:
    clock = [1_760_200_000]
    keys = {f"s{i}.example.org": generate_hybrid_sig_keypair() for i in range(4)}
    keys6 = {f"v6-{i}.example.org": generate_hybrid_sig_keypair() for i in range(3)}
    origins: dict[str, tuple[bytes, str, tuple[str, ...]]] = {
        "https://s0.example.org": (keys["s0.example.org"][0], "s0.example.org", ("198.51.100.1",)),
        "https://s1.example.org": (keys["s1.example.org"][0], "s1.example.org", ("198.51.100.2",)),
        "https://s2.example.org": (keys["s2.example.org"][0], "s2.example.org", ("198.51.100.3",)),
        "https://s3.example.org": (keys["s3.example.org"][0], "s3.example.org", ("198.51.100.4",)),
        "https://v6-0.example.org": (
            keys6["v6-0.example.org"][0],
            "v6-0.example.org",
            ("2001:db8:abcd:1::1",),
        ),
        "https://v6-1.example.org": (
            keys6["v6-1.example.org"][0],
            "v6-1.example.org",
            ("2001:db8:abcd:2::2",),
        ),
        "https://v6-2.example.org": (
            keys6["v6-2.example.org"][0],
            "v6-2.example.org",
            ("2001:db8:abcd:3::3",),
        ),
    }
    mock = _MockCallbackClient(origins)
    settings = NexusSettings(
        NEXUS_DATABASE_URL=f"sqlite:///{tmp_path / 'quota.db'}",
        NEXUS_SECRET_KEY=TEST_SECRET,
        NEXUS_ADMIN_TOKEN=TEST_ADMIN,
        NEXUS_AUTO_CREATE_TABLES=True,
        NEXUS_CHECKIN_POLICY="open",
        NEXUS_MAX_DOMAINS_PER_IP_PREFIX=2,
        NEXUS_RATE_LIMIT_ADMIN_PER_MINUTE=200,
    )
    app = create_app(settings, http_client=mock, now_fn=lambda: clock[0])
    with TestClient(app) as client:
        issuer_pub = base64.b64decode(
            client.get("/api/v1/nexus/info").json()["nexus_sig_public_key"]
        )
        for dom in ("s0.example.org", "s1.example.org"):
            pub, priv = keys[dom]
            c, s = _make_signed_card(
                domain=dom,
                api_base_url=f"https://{dom}",
                now=clock[0],
                server_pub=pub,
                server_priv=priv,
            )
            r = client.post(
                "/api/v1/nexus/checkin",
                json={"card": c, "signature": s, "allow_constellation_dms": True},
            )
            assert r.status_code == 200
            v = verify_constellation_voucher(r.json()["voucher"], issuer_pub, now=clock[0])
            assert v["admission_tier"] == "automated"

        # 3rd domain on same IPv4 /24 hits 429.
        pub2, priv2 = keys["s2.example.org"]
        c2, s2 = _make_signed_card(
            domain="s2.example.org",
            api_base_url="https://s2.example.org",
            now=clock[0],
            server_pub=pub2,
            server_priv=priv2,
        )
        r2 = client.post(
            "/api/v1/nexus/checkin",
            json={"card": c2, "signature": s2, "allow_constellation_dms": True},
        )
        assert r2.status_code == 429
        assert r2.json()["detail"] == "subnet_domain_quota_exceeded"

        # Existing active domain renewal succeeds within full /24.
        pub0, priv0 = keys["s0.example.org"]
        c0, s0 = _make_signed_card(
            domain="s0.example.org",
            api_base_url="https://s0.example.org",
            now=clock[0] + 1,
            server_pub=pub0,
            server_priv=priv0,
        )
        r0 = client.post(
            "/api/v1/nexus/checkin",
            json={"card": c0, "signature": s0, "allow_constellation_dms": True},
        )
        assert r0.status_code == 200

        # Approved domain with bypass_subnet_quota=True succeeds.
        assert (
            client.put(
                "/api/v1/nexus/admin/approved-domains/s3.example.org",
                headers=_admin_headers(),
                json={"bypass_subnet_quota": True},
            ).status_code
            == 200
        )
        pub3, priv3 = keys["s3.example.org"]
        c3, s3 = _make_signed_card(
            domain="s3.example.org",
            api_base_url="https://s3.example.org",
            now=clock[0],
            server_pub=pub3,
            server_priv=priv3,
        )
        r3 = client.post(
            "/api/v1/nexus/checkin",
            json={"card": c3, "signature": s3, "allow_constellation_dms": True},
        )
        assert r3.status_code == 200

        # IPv6 /48 quota enforced identically.
        for dom in ("v6-0.example.org", "v6-1.example.org"):
            pub, priv = keys6[dom]
            c, s = _make_signed_card(
                domain=dom,
                api_base_url=f"https://{dom}",
                now=clock[0],
                server_pub=pub,
                server_priv=priv,
            )
            rv = client.post(
                "/api/v1/nexus/checkin",
                json={"card": c, "signature": s, "allow_constellation_dms": True},
            )
            assert rv.status_code == 200
        pub6, priv6 = keys6["v6-2.example.org"]
        c6, s6 = _make_signed_card(
            domain="v6-2.example.org",
            api_base_url="https://v6-2.example.org",
            now=clock[0],
            server_pub=pub6,
            server_priv=priv6,
        )
        r6 = client.post(
            "/api/v1/nexus/checkin",
            json={"card": c6, "signature": s6, "allow_constellation_dms": True},
        )
        assert r6.status_code == 429
        assert r6.json()["detail"] == "subnet_domain_quota_exceeded"
        with app.state.session_factory() as s:
            stmt = select(DirectoryListing).where(DirectoryListing.domain == "s2.example.org")
            assert s.scalar(stmt) is None
