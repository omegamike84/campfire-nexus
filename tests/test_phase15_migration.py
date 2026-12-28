"""Phase 15 Wave 15.1 tests: Community Root ID & M-of-N Domain Migration."""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from campfire_nexus.app import create_app
from campfire_nexus.config import NexusSettings
from campfire_nexus.models import AdminContactInternal, DirectoryListing
from campfire_nexus.pqc import (
    COMMUNITY_MIGRATION_SIG_DOMAIN,
    COMMUNITY_ROOT_DOMAIN,
    SERVER_CARD_SIG_DOMAIN,
    CardVerificationError,
    canonical_json_compact,
    canonical_json_utf8,
    compute_community_id,
    decrypt_admin_contact,
    format_utc_iso,
    verify_migration_certificate,
)
from campfire_nexus.transport import NexusHttpResponse, NexusTransportError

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
    """Mock outbound HTTP callback client returning configured /api/v1/info payloads."""

    def __init__(self) -> None:
        self.responses: dict[str, NexusHttpResponse | Exception] = {}
        self.requested_urls: list[str] = []

    def register_origin(
        self,
        api_base_url: str,
        *,
        home_domain: str,
        server_sig_pub_b64: str,
        federation_enabled: bool = True,
        status_code: int = 200,
    ) -> None:
        url = f"{api_base_url.rstrip('/')}/api/v1/info"
        payload = {
            "home_domain": home_domain,
            "federation_enabled": federation_enabled,
            "server_sig_public_key": server_sig_pub_b64,
        }
        self.responses[url] = NexusHttpResponse(
            status_code=status_code,
            headers={"content-type": "application/json"},
            content=json.dumps(payload).encode("utf-8"),
        )

    def register_error(self, api_base_url: str, error: NexusHttpResponse | Exception) -> None:
        url = f"{api_base_url.rstrip('/')}/api/v1/info"
        self.responses[url] = error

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
        self.requested_urls.append(url)
        entry = self.responses.get(url)
        if entry is None:
            parsed = urlsplit(url)
            return NexusHttpResponse(
                status_code=404,
                headers={},
                content=json.dumps({"error": f"unknown origin {parsed.netloc}"}).encode("utf-8"),
            )
        if isinstance(entry, Exception):
            raise entry
        return entry


def _make_identity() -> dict[str, Any]:
    kp = server_pqc.sig_keygen()
    pub_b64 = base64.b64encode(kp.public_key).decode("ascii")
    fp_hex = server_pqc.sig_fingerprint_sha384(kp.public_key).hex()
    return {
        "pub": kp.public_key,
        "priv": kp.private_key,
        "pub_b64": pub_b64,
        "fp": fp_hex,
    }


def _make_stewards(n: int = 3) -> list[dict[str, Any]]:
    return [_make_identity() for _ in range(n)]


def _steward_descriptors(stewards: list[dict[str, Any]]) -> list[dict[str, str]]:
    return [
        {"steward_sig_fp": s["fp"], "steward_sig_pub": s["pub_b64"]}
        for s in stewards
    ]


def _build_signed_card(
    *,
    domain: str,
    identity: dict[str, Any],
    now: int,
    ttl: int = 3600,
    community_id: str | None = None,
    linked_portals: list[str] | None = None,
    api_base_url: str | None = None,
) -> tuple[dict[str, Any], str]:
    card: dict[str, Any] = {
        "schema_version": 1,
        "domain": domain,
        "api_base_url": api_base_url or f"https://{domain}",
        "community_name": f"Camp {domain}",
        "description": "Phase 15 test community",
        "tags": ["cozy"],
        "public_link": None,
        "require_invite": True,
        "server_sig_public_key": identity["pub_b64"],
        "server_sig_fingerprint_sha384": identity["fp"],
        "listed_rooms": [],
        "linked_portals": linked_portals or [],
        "issued_at": format_utc_iso(now),
        "expires_at": format_utc_iso(now + ttl),
    }
    if community_id is not None:
        card["community_id"] = community_id
    sig = server_pqc.sig_sign(
        identity["priv"],
        canonical_json_compact(card),
        domain_prefix=SERVER_CARD_SIG_DOMAIN,
    )
    return card, base64.b64encode(sig).decode("ascii")


def _build_migration_request(
    *,
    community_id: str,
    threshold: int,
    stewards: list[dict[str, Any]],
    signers: list[dict[str, Any]],
    old_domain: str,
    new_domain: str,
    new_server: dict[str, Any],
    monotonic_seq: int,
    issued_at: str | int,
    new_api_base_url: str | None = None,
    reason: str = "DNS migration",
    sig_domain_prefix: bytes = COMMUNITY_MIGRATION_SIG_DOMAIN,
    new_server_sig_fp_override: str | None = None,
) -> dict[str, Any]:
    cert_payload: dict[str, Any] = {
        "community_id": community_id,
        "issued_at": issued_at,
        "monotonic_seq": monotonic_seq,
        "new_api_base_url": new_api_base_url or f"https://{new_domain}",
        "new_domain": new_domain,
        "new_server_sig_fp": new_server_sig_fp_override or new_server["fp"],
        "new_server_sig_pub": new_server["pub_b64"],
        "old_domain": old_domain,
        "reason": reason,
        "threshold": threshold,
    }
    signing_bytes = canonical_json_utf8(cert_payload)
    quorum_sigs = [
        {
            "steward_fp": s["fp"],
            "signature": base64.b64encode(
                server_pqc.sig_sign(s["priv"], signing_bytes, domain_prefix=sig_domain_prefix)
            ).decode("ascii"),
        }
        for s in signers
    ]
    return {
        "cert_payload": cert_payload,
        "stewards": _steward_descriptors(stewards),
        "quorum_sigs": quorum_sigs,
    }


@pytest.fixture
def nexus_env(tmp_path: Path):
    db_path = tmp_path / "phase15.db"
    clock = _MutableClock(int(time.time()))
    origin = _StubInfoClient()
    app = create_app(
        settings=NexusSettings(
            NEXUS_ENVIRONMENT="test",
            NEXUS_DATABASE_URL=f"sqlite:///{db_path}",
            NEXUS_SECRET_KEY=TEST_SECRET_KEY,
            NEXUS_ADMIN_TOKEN=TEST_ADMIN_TOKEN,
            NEXUS_AUTO_CREATE_TABLES=True,
            NEXUS_RATE_LIMIT_CHECKIN_PER_MINUTE=1000,
            NEXUS_RATE_LIMIT_MIGRATE_PER_MINUTE=1000,
            NEXUS_RATE_LIMIT_DIRECTORY_PER_MINUTE=1000,
            NEXUS_RATE_LIMIT_ADMIN_PER_MINUTE=100,
            NEXUS_SNAPSHOT_CACHE_TTL_SECONDS=60.0,
            NEXUS_OWNERSHIP_CACHE_TTL_SECONDS=3600,
        ),
        http_client=origin,
        now_fn=clock,
    )
    with TestClient(app) as client:
        yield client, app, origin, clock


def _checkin(
    client: TestClient,
    origin: _StubInfoClient,
    *,
    domain: str,
    identity: dict[str, Any],
    now: int,
    community_id: str | None = None,
    linked_portals: list[str] | None = None,
    admin_contact: str | None = None,
):
    api_url = f"https://{domain}"
    origin.register_origin(
        api_url,
        home_domain=domain,
        server_sig_pub_b64=identity["pub_b64"],
    )
    card, sig_b64 = _build_signed_card(
        domain=domain,
        identity=identity,
        now=now,
        community_id=community_id,
        linked_portals=linked_portals,
        api_base_url=api_url,
    )
    body: dict[str, Any] = {"card": card, "signature": sig_b64}
    if admin_contact is not None:
        body["admin_contact"] = admin_contact
    return client.post("/api/v1/nexus/checkin", json=body)


def test_compute_community_id_canonical_and_validation() -> None:
    fp_a = "a" * 96
    fp_b = "b" * 96
    fp_c = "c" * 96

    cid_1 = compute_community_id(2, [fp_c, fp_a, fp_b])
    cid_2 = compute_community_id(2, [fp_a, fp_b, fp_c])
    assert cid_1 == cid_2
    assert len(cid_1) == 96

    expected = hashlib.sha384(
        COMMUNITY_ROOT_DOMAIN
        + json.dumps(
            {"steward_fingerprints": [fp_a, fp_b, fp_c], "threshold": 2},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()
    assert cid_1 == expected

    with pytest.raises(CardVerificationError):
        compute_community_id(0, [fp_a])
    with pytest.raises(CardVerificationError):
        compute_community_id(2, [fp_a])
    with pytest.raises(CardVerificationError):
        compute_community_id(1, [fp_a, fp_a])
    with pytest.raises(CardVerificationError):
        compute_community_id(1, ["A" * 96])
    with pytest.raises(CardVerificationError):
        compute_community_id(1, [f"{i:096x}" for i in range(17)])


def test_community_id_persistence_and_hijack_protection(nexus_env) -> None:
    client, app, origin, clock = nexus_env
    server_1 = _make_identity()
    server_2 = _make_identity()
    stewards_a = _make_stewards(2)
    stewards_b = _make_stewards(2)
    cid_a = compute_community_id(2, [s["fp"] for s in stewards_a])
    cid_b = compute_community_id(2, [s["fp"] for s in stewards_b])

    # Invalid community_id on card rejected with 400
    origin.register_origin(
        "https://bad.example",
        home_domain="bad.example",
        server_sig_pub_b64=server_1["pub_b64"],
    )
    bad_card, bad_sig = _build_signed_card(
        domain="bad.example",
        identity=server_1,
        now=clock.now,
        community_id="not-a-hex-id",
    )
    assert (
        client.post("/api/v1/nexus/checkin", json={"card": bad_card, "signature": bad_sig})
        .status_code
        == 400
    )

    # Check-in with valid community_id persists and returns it
    resp = _checkin(
        client,
        origin,
        domain="alpha.example",
        identity=server_1,
        now=clock.now,
        community_id=cid_a,
    )
    assert resp.status_code == 200
    assert resp.json()["community_id"] == cid_a

    with app.state.session_factory() as session:
        row = session.scalar(
            select(DirectoryListing).where(DirectoryListing.domain == "alpha.example")
        )
        assert row is not None
        assert row.community_id == cid_a
        assert row.migration_seq == 0

    # Directory card envelope carries community_id
    dir_resp = client.get("/api/v1/nexus/directory")
    assert dir_resp.status_code == 200
    assert dir_resp.json()["cards"][0]["card"]["community_id"] == cid_a

    # Hijack attempt: different community_id on same domain -> 409
    clock.now += 10
    hijack = _checkin(
        client,
        origin,
        domain="alpha.example",
        identity=server_1,
        now=clock.now,
        community_id=cid_b,
    )
    assert hijack.status_code == 409
    assert "community_id_mismatch" in hijack.json()["detail"]

    # Stripping community_id on same domain -> 409
    clock.now += 10
    strip = _checkin(
        client,
        origin,
        domain="alpha.example",
        identity=server_1,
        now=clock.now,
        community_id=None,
    )
    assert strip.status_code == 409
    assert "community_id_mismatch" in strip.json()["detail"]

    # Registering same active community_id on a different domain -> 409
    clock.now += 10
    dup_domain = _checkin(
        client,
        origin,
        domain="impostor.example",
        identity=server_2,
        now=clock.now,
        community_id=cid_a,
    )
    assert dup_domain.status_code == 409
    assert "community_id_already_registered" in dup_domain.json()["detail"]


def test_valid_2of3_migration_updates_listing_portals_contact_and_caches(nexus_env) -> None:
    client, app, origin, clock = nexus_env
    old_server = _make_identity()
    new_server = _make_identity()
    peer_1 = _make_identity()
    peer_2 = _make_identity()
    stewards = _make_stewards(3)
    cid = compute_community_id(2, [s["fp"] for s in stewards])

    assert (
        _checkin(
            client,
            origin,
            domain="old.example",
            identity=old_server,
            now=clock.now,
            community_id=cid,
            linked_portals=["peer1.example"],
            admin_contact="ops@old.example",
        ).status_code
        == 200
    )
    assert (
        _checkin(
            client,
            origin,
            domain="peer1.example",
            identity=peer_1,
            now=clock.now,
            linked_portals=["old.example", "peer2.example"],
        ).status_code
        == 200
    )
    assert (
        _checkin(
            client,
            origin,
            domain="peer2.example",
            identity=peer_2,
            now=clock.now,
            linked_portals=["old.example", "new.example"],
        ).status_code
        == 200
    )

    # Warm directory snapshot cache and ownership cache for both domains
    assert client.get("/api/v1/nexus/directory").status_code == 200
    assert app.state.ownership_cache.is_fresh(
        "old.example", "https://old.example", old_server["pub"], clock.now
    )
    app.state.ownership_cache.set(
        "new.example", "https://new.example", new_server["pub"], clock.now
    )

    origin.register_origin(
        "https://new.example",
        home_domain="new.example",
        server_sig_pub_b64=new_server["pub_b64"],
    )
    clock.now += 15
    mig_req = _build_migration_request(
        community_id=cid,
        threshold=2,
        stewards=stewards,
        signers=[stewards[0], stewards[2]],
        old_domain="old.example",
        new_domain="new.example",
        new_server=new_server,
        monotonic_seq=1,
        issued_at=format_utc_iso(clock.now),
        reason="Moving to new host — café",
    )
    resp = client.post("/api/v1/nexus/migrate", json=mig_req)
    assert resp.status_code == 200
    data = resp.json()
    assert data == {
        "status": "migrated",
        "community_id": cid,
        "old_domain": "old.example",
        "new_domain": "new.example",
        "new_api_base_url": "https://new.example",
        "migration_seq": 1,
        "updated_portal_refs": 0,
    }

    # Verify DB state updated atomically
    with app.state.session_factory() as session:
        migrated = session.scalar(
            select(DirectoryListing).where(DirectoryListing.community_id == cid)
        )
        assert migrated is not None
        assert migrated.domain == "new.example"
        assert migrated.api_base_url == "https://new.example"
        assert migrated.server_sig_public_key == new_server["pub"]
        assert migrated.server_sig_fingerprint_sha384 == new_server["fp"]
        assert migrated.migration_seq == 1
        assert migrated.verified_at == clock.now
        assert migrated.updated_at == clock.now

        assert (
            session.scalar(
                select(DirectoryListing).where(DirectoryListing.domain == "old.example")
            )
            is None
        )

        p1 = session.scalar(
            select(DirectoryListing).where(DirectoryListing.domain == "peer1.example")
        )
        p2 = session.scalar(
            select(DirectoryListing).where(DirectoryListing.domain == "peer2.example")
        )
        # Peer servers' signed linked_portals_json MUST NOT be rewritten ahead of their own check-in
        assert p1 is not None and p1.linked_portals_json == ["old.example", "peer2.example"]
        assert p2 is not None and p2.linked_portals_json == ["old.example", "new.example"]

        # Contact re-encrypted under new_domain AAD
        contact_row = session.scalar(
            select(AdminContactInternal).where(AdminContactInternal.domain == "new.example")
        )
        assert contact_row is not None
        assert (
            decrypt_admin_contact(
                TEST_SECRET_KEY,
                "new.example",
                contact_row.contact_ciphertext,
                contact_row.contact_nonce,
            )
            == "ops@old.example"
        )

    # Both ownership caches and directory snapshot cache were invalidated
    assert not app.state.ownership_cache.is_fresh(
        "old.example", "https://old.example", old_server["pub"], clock.now
    )
    assert not app.state.ownership_cache.is_fresh(
        "new.example", "https://new.example", new_server["pub"], clock.now
    )
    assert app.state.snapshot_cache.get_directory(clock.now) is None

    # Stale / replayed monotonic_seq rejected with 409
    replay_resp = client.post("/api/v1/nexus/migrate", json=mig_req)
    assert replay_resp.status_code == 409
    assert "stale_migration_seq" in replay_resp.json()["detail"]

    # old_domain mismatch rejected with 409
    mismatch_req = _build_migration_request(
        community_id=cid,
        threshold=2,
        stewards=stewards,
        signers=[stewards[0], stewards[1]],
        old_domain="old.example",
        new_domain="newer.example",
        new_server=new_server,
        monotonic_seq=2,
        issued_at=format_utc_iso(clock.now),
    )
    mismatch_resp = client.post("/api/v1/nexus/migrate", json=mismatch_req)
    assert mismatch_resp.status_code == 409
    assert "old_domain_mismatch" in mismatch_resp.json()["detail"]


def test_migration_certificate_signature_and_quorum_rejections(nexus_env) -> None:
    client, _app, origin, clock = nexus_env
    old_server = _make_identity()
    new_server = _make_identity()
    rogue = _make_identity()
    stewards = _make_stewards(3)
    cid = compute_community_id(2, [s["fp"] for s in stewards])

    assert (
        _checkin(
            client,
            origin,
            domain="sigtest.example",
            identity=old_server,
            now=clock.now,
            community_id=cid,
        ).status_code
        == 200
    )
    origin.register_origin(
        "https://sigdest.example",
        home_domain="sigdest.example",
        server_sig_pub_b64=new_server["pub_b64"],
    )

    # 1-of-3 insufficient quorum
    low_quorum = _build_migration_request(
        community_id=cid,
        threshold=2,
        stewards=stewards,
        signers=[stewards[0]],
        old_domain="sigtest.example",
        new_domain="sigdest.example",
        new_server=new_server,
        monotonic_seq=1,
        issued_at=format_utc_iso(clock.now),
    )
    resp = client.post("/api/v1/nexus/migrate", json=low_quorum)
    assert resp.status_code == 400
    assert "Insufficient quorum" in resp.json()["detail"]

    # Duplicate steward_fp rejected
    dup_fp = _build_migration_request(
        community_id=cid,
        threshold=2,
        stewards=stewards,
        signers=[stewards[0], stewards[0]],
        old_domain="sigtest.example",
        new_domain="sigdest.example",
        new_server=new_server,
        monotonic_seq=1,
        issued_at=format_utc_iso(clock.now),
    )
    resp = client.post("/api/v1/nexus/migrate", json=dup_fp)
    assert resp.status_code == 400
    assert "Duplicate steward_fp" in resp.json()["detail"]

    # Wrong domain separation prefix rejected
    wrong_domain = _build_migration_request(
        community_id=cid,
        threshold=2,
        stewards=stewards,
        signers=[stewards[0], stewards[1]],
        old_domain="sigtest.example",
        new_domain="sigdest.example",
        new_server=new_server,
        monotonic_seq=1,
        issued_at=format_utc_iso(clock.now),
        sig_domain_prefix=SERVER_CARD_SIG_DOMAIN,
    )
    assert client.post("/api/v1/nexus/migrate", json=wrong_domain).status_code == 400

    # Tampered payload after signing rejected
    tampered = _build_migration_request(
        community_id=cid,
        threshold=2,
        stewards=stewards,
        signers=[stewards[0], stewards[1]],
        old_domain="sigtest.example",
        new_domain="sigdest.example",
        new_server=new_server,
        monotonic_seq=1,
        issued_at=format_utc_iso(clock.now),
    )
    tampered["cert_payload"]["reason"] = "tampered!"
    assert client.post("/api/v1/nexus/migrate", json=tampered).status_code == 400

    # Unknown rogue signer rejected
    rogue_req = _build_migration_request(
        community_id=cid,
        threshold=2,
        stewards=stewards,
        signers=[stewards[0], rogue],
        old_domain="sigtest.example",
        new_domain="sigdest.example",
        new_server=new_server,
        monotonic_seq=1,
        issued_at=format_utc_iso(clock.now),
    )
    resp = client.post("/api/v1/nexus/migrate", json=rogue_req)
    assert resp.status_code == 400
    assert "unknown steward_fp" in resp.json()["detail"]

    # Mismatched new_server_sig_fp rejected
    bad_fp = _build_migration_request(
        community_id=cid,
        threshold=2,
        stewards=stewards,
        signers=[stewards[0], stewards[1]],
        old_domain="sigtest.example",
        new_domain="sigdest.example",
        new_server=new_server,
        monotonic_seq=1,
        issued_at=format_utc_iso(clock.now),
        new_server_sig_fp_override="f" * 96,
    )
    resp = client.post("/api/v1/nexus/migrate", json=bad_fp)
    assert resp.status_code == 400
    assert "new_server_sig_fp mismatch" in resp.json()["detail"]


def test_delisted_community_and_target_domain_conflicts(nexus_env) -> None:
    client, _app, origin, clock = nexus_env
    s_a = _make_identity()
    s_b = _make_identity()
    s_banned = _make_identity()
    s_new = _make_identity()
    st_a = _make_stewards(2)
    cid_a = compute_community_id(2, [s["fp"] for s in st_a])
    st_banned = _make_stewards(2)
    cid_banned = compute_community_id(2, [s["fp"] for s in st_banned])

    assert (
        _checkin(
            client, origin, domain="a.example", identity=s_a, now=clock.now, community_id=cid_a
        ).status_code
        == 200
    )
    assert (
        _checkin(client, origin, domain="taken.example", identity=s_b, now=clock.now).status_code
        == 200
    )
    assert (
        _checkin(
            client,
            origin,
            domain="banned.example",
            identity=s_banned,
            now=clock.now,
            community_id=cid_banned,
        ).status_code
        == 200
    )

    headers = {"Authorization": f"Bearer {TEST_ADMIN_TOKEN}"}
    assert (
        client.post(
            "/api/v1/nexus/admin/listings/banned.example/delist",
            headers=headers,
            json={"reason": "abuse"},
        ).status_code
        == 200
    )

    origin.register_origin(
        "https://fresh.example",
        home_domain="fresh.example",
        server_sig_pub_b64=s_new["pub_b64"],
    )

    # Delisted community cannot migrate away from ban (403)
    banned_mig = _build_migration_request(
        community_id=cid_banned,
        threshold=2,
        stewards=st_banned,
        signers=st_banned,
        old_domain="banned.example",
        new_domain="fresh.example",
        new_server=s_new,
        monotonic_seq=1,
        issued_at=format_utc_iso(clock.now),
    )
    resp = client.post("/api/v1/nexus/migrate", json=banned_mig)
    assert resp.status_code == 403
    assert "community_delisted" in resp.json()["detail"]

    # Fresh check-in on new domain claiming delisted community_id refused (403)
    resp_claim = _checkin(
        client,
        origin,
        domain="fresh.example",
        identity=s_new,
        now=clock.now + 5,
        community_id=cid_banned,
    )
    assert resp_claim.status_code == 403
    assert "community_delisted" in resp_claim.json()["detail"]

    # Migrating onto an already-occupied active domain refused (409)
    origin.register_origin(
        "https://taken.example",
        home_domain="taken.example",
        server_sig_pub_b64=s_new["pub_b64"],
    )
    occupied_mig = _build_migration_request(
        community_id=cid_a,
        threshold=2,
        stewards=st_a,
        signers=st_a,
        old_domain="a.example",
        new_domain="taken.example",
        new_server=s_new,
        monotonic_seq=1,
        issued_at=format_utc_iso(clock.now),
    )
    resp = client.post("/api/v1/nexus/migrate", json=occupied_mig)
    assert resp.status_code == 409
    assert "target_domain_already_occupied" in resp.json()["detail"]

    # Migrating onto a delisted domain ban refused (403)
    ban_target_mig = _build_migration_request(
        community_id=cid_a,
        threshold=2,
        stewards=st_a,
        signers=st_a,
        old_domain="a.example",
        new_domain="banned.example",
        new_server=s_new,
        monotonic_seq=1,
        issued_at=format_utc_iso(clock.now),
    )
    resp = client.post("/api/v1/nexus/migrate", json=ban_target_mig)
    assert resp.status_code == 403
    assert "target_domain_delisted" in resp.json()["detail"]


def test_migration_ssrf_and_callback_failures(nexus_env) -> None:
    client, _app, origin, clock = nexus_env
    old_server = _make_identity()
    new_server = _make_identity()
    wrong_server = _make_identity()
    stewards = _make_stewards(2)
    cid = compute_community_id(2, [s["fp"] for s in stewards])

    assert (
        _checkin(
            client,
            origin,
            domain="src.example",
            identity=old_server,
            now=clock.now,
            community_id=cid,
        ).status_code
        == 200
    )

    for bad_url in (
        "http://dst.example",
        "https://dst.example?x=1",
        "https://dst.example#frag",
        "https://user:pass@dst.example",
        "https://127.0.0.1",
        "https://169.254.169.254",
        "https://other.example",
    ):
        req = _build_migration_request(
            community_id=cid,
            threshold=2,
            stewards=stewards,
            signers=stewards,
            old_domain="src.example",
            new_domain="dst.example",
            new_server=new_server,
            monotonic_seq=1,
            issued_at=format_utc_iso(clock.now),
            new_api_base_url=bad_url,
        )
        assert client.post("/api/v1/nexus/migrate", json=req).status_code == 400, bad_url

    valid_req = _build_migration_request(
        community_id=cid,
        threshold=2,
        stewards=stewards,
        signers=stewards,
        old_domain="src.example",
        new_domain="dst.example",
        new_server=new_server,
        monotonic_seq=1,
        issued_at=format_utc_iso(clock.now),
    )

    # Transport / SSRF DNS failure -> 502
    origin.register_error("https://dst.example", NexusTransportError("blocked IP"))
    assert client.post("/api/v1/nexus/migrate", json=valid_req).status_code == 502

    # Origin HTTP 500 -> 502
    origin.register_error(
        "https://dst.example",
        NexusHttpResponse(status_code=500, headers={}, content=b""),
    )
    assert client.post("/api/v1/nexus/migrate", json=valid_req).status_code == 502

    # Origin reports wrong pubkey -> 400
    origin.register_origin(
        "https://dst.example",
        home_domain="dst.example",
        server_sig_pub_b64=wrong_server["pub_b64"],
    )
    assert client.post("/api/v1/nexus/migrate", json=valid_req).status_code == 400

    # Origin reports federation disabled -> 403
    origin.register_origin(
        "https://dst.example",
        home_domain="dst.example",
        server_sig_pub_b64=new_server["pub_b64"],
        federation_enabled=False,
    )
    assert client.post("/api/v1/nexus/migrate", json=valid_req).status_code == 403


def test_verify_migration_certificate_epoch_int_issued_at() -> None:
    stewards = _make_stewards(2)
    new_server = _make_identity()
    cid = compute_community_id(2, [s["fp"] for s in stewards])
    now = int(time.time())
    req = _build_migration_request(
        community_id=cid,
        threshold=2,
        stewards=stewards,
        signers=stewards,
        old_domain="one.example",
        new_domain="two.example",
        new_server=new_server,
        monotonic_seq=1,
        issued_at=now,
    )
    verified = verify_migration_certificate(
        req["cert_payload"],
        req["stewards"],
        req["quorum_sigs"],
        now=now,
    )
    assert verified.community_id == cid
    assert verified.issued_at == now


def test_legacy_sqlite_schema_upgrade_adds_phase15_columns(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE directory_listings (
            id TEXT PRIMARY KEY,
            domain VARCHAR(253) NOT NULL UNIQUE,
            api_base_url VARCHAR(512) NOT NULL,
            community_name VARCHAR(128) NOT NULL,
            description TEXT NOT NULL,
            tags_json JSON NOT NULL,
            public_link VARCHAR(512),
            require_invite BOOLEAN NOT NULL,
            server_sig_public_key BLOB NOT NULL,
            server_sig_fingerprint_sha384 VARCHAR(96) NOT NULL,
            listed_rooms_json JSON NOT NULL,
            linked_portals_json JSON NOT NULL,
            card_envelope_json JSON NOT NULL,
            status VARCHAR(24) NOT NULL,
            delist_reason VARCHAR(512),
            issued_at BIGINT NOT NULL,
            expires_at BIGINT NOT NULL,
            verified_at BIGINT NOT NULL,
            last_checkin_at BIGINT NOT NULL,
            created_at BIGINT NOT NULL,
            updated_at BIGINT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()

    app = create_app(
        settings=NexusSettings(
            NEXUS_ENVIRONMENT="test",
            NEXUS_DATABASE_URL=f"sqlite:///{db_path}",
            NEXUS_SECRET_KEY=TEST_SECRET_KEY,
            NEXUS_ADMIN_TOKEN=TEST_ADMIN_TOKEN,
            NEXUS_AUTO_CREATE_TABLES=True,
        ),
        http_client=_StubInfoClient(),
    )
    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200
        assert client.get("/api/v1/nexus/directory").status_code == 200

    conn = sqlite3.connect(str(db_path))
    cols = {row[1] for row in conn.execute("PRAGMA table_info(directory_listings)")}
    conn.close()
    assert "community_id" in cols
    assert "migration_seq" in cols

    conn = sqlite3.connect(str(db_path))
    indexes = {row[1] for row in conn.execute("PRAGMA index_list(directory_listings)")}
    conn.close()
    assert "uq_directory_listings_community_id" in indexes


# ---------------------------------------------------------------------------
# Phase 15 Wave 15.3 regression tests
# ---------------------------------------------------------------------------


def test_post_expiry_community_id_hijack_rejected(nexus_env) -> None:
    client, _app, origin, clock = nexus_env
    original = _make_identity()
    attacker = _make_identity()
    stewards = _make_stewards(2)
    cid = compute_community_id(2, [s["fp"] for s in stewards])

    assert (
        _checkin(
            client,
            origin,
            domain="original.example",
            identity=original,
            now=clock.now,
            community_id=cid,
        ).status_code
        == 200
    )

    # Advance past the card's 1h TTL so the original listing is expired in DB.
    clock.now += 7200
    hijack = _checkin(
        client,
        origin,
        domain="squatter.example",
        identity=attacker,
        now=clock.now,
        community_id=cid,
    )
    assert hijack.status_code == 409
    assert "community_id_already_registered" in hijack.json()["detail"]


def test_oversized_checkin_and_migrate_bodies_return_413(nexus_env) -> None:
    client, _app, _origin, _clock = nexus_env
    oversized = b'{"pad":"' + (b"a" * (128 * 1024 + 64)) + b'"}'

    for path in ("/api/v1/nexus/migrate", "/api/v1/nexus/checkin"):
        resp = client.post(
            path,
            content=oversized,
            headers={"content-type": "application/json"},
        )
        assert resp.status_code == 413, path
        assert resp.json()["detail"] == "request_body_too_large"
        assert resp.headers.get("x-content-type-options") == "nosniff"


def test_oversized_chunked_migrate_body_without_content_length_returns_413(nexus_env) -> None:
    client, _app, _origin, _clock = nexus_env

    def _chunks():
        yield b'{"pad":"'
        for _ in range(9):
            yield b"x" * (16 * 1024)
        yield b'"}'

    resp = client.post(
        "/api/v1/nexus/migrate",
        content=_chunks(),
        headers={"content-type": "application/json"},
    )
    assert resp.status_code == 413
    assert resp.json()["detail"] == "request_body_too_large"


def test_migrate_uses_dedicated_rate_limit_bucket(tmp_path: Path) -> None:
    db_path = tmp_path / "ratelimit.db"
    clock = _MutableClock(int(time.time()))
    origin = _StubInfoClient()
    app = create_app(
        settings=NexusSettings(
            NEXUS_ENVIRONMENT="test",
            NEXUS_DATABASE_URL=f"sqlite:///{db_path}",
            NEXUS_SECRET_KEY=TEST_SECRET_KEY,
            NEXUS_ADMIN_TOKEN=TEST_ADMIN_TOKEN,
            NEXUS_AUTO_CREATE_TABLES=True,
            NEXUS_RATE_LIMIT_CHECKIN_PER_MINUTE=10,
            NEXUS_RATE_LIMIT_MIGRATE_PER_MINUTE=2,
        ),
        http_client=origin,
        now_fn=clock,
    )
    server = _make_identity()
    with TestClient(app) as client:
        dummy_body = {"cert_payload": {}, "stewards": [], "quorum_sigs": []}
        assert client.post("/api/v1/nexus/migrate", json=dummy_body).status_code == 400
        assert client.post("/api/v1/nexus/migrate", json=dummy_body).status_code == 400
        assert client.post("/api/v1/nexus/migrate", json=dummy_body).status_code == 429

        # Exhausting "migrate" bucket must NOT block "/checkin".
        resp = _checkin(
            client,
            origin,
            domain="checkin-ok.example",
            identity=server,
            now=clock.now,
        )
        assert resp.status_code == 200


def test_contact_preserved_when_secret_key_empty_or_wrong(tmp_path: Path) -> None:
    db_path = tmp_path / "contact_preserve.db"
    clock = _MutableClock(int(time.time()))
    origin = _StubInfoClient()
    old_server = _make_identity()
    new_server = _make_identity()
    stewards = _make_stewards(2)
    cid = compute_community_id(2, [s["fp"] for s in stewards])

    app_with_key = create_app(
        settings=NexusSettings(
            NEXUS_ENVIRONMENT="test",
            NEXUS_DATABASE_URL=f"sqlite:///{db_path}",
            NEXUS_SECRET_KEY=TEST_SECRET_KEY,
            NEXUS_ADMIN_TOKEN=TEST_ADMIN_TOKEN,
            NEXUS_AUTO_CREATE_TABLES=True,
            NEXUS_RATE_LIMIT_CHECKIN_PER_MINUTE=100,
            NEXUS_RATE_LIMIT_MIGRATE_PER_MINUTE=100,
        ),
        http_client=origin,
        now_fn=clock,
    )
    with TestClient(app_with_key) as client:
        assert (
            _checkin(
                client,
                origin,
                domain="keep-contact.example",
                identity=old_server,
                now=clock.now,
                community_id=cid,
                admin_contact="steward@keep-contact.example",
            ).status_code
            == 200
        )

    origin.register_origin(
        "https://moved-contact.example",
        home_domain="moved-contact.example",
        server_sig_pub_b64=new_server["pub_b64"],
    )
    mig_req = _build_migration_request(
        community_id=cid,
        threshold=2,
        stewards=stewards,
        signers=stewards,
        old_domain="keep-contact.example",
        new_domain="moved-contact.example",
        new_server=new_server,
        monotonic_seq=1,
        issued_at=format_utc_iso(clock.now),
    )

    for bad_key in ("", "wrong-secret-key-that-fails-aes-gcm-decryption!"):
        app_bad_key = create_app(
            settings=NexusSettings(
                NEXUS_ENVIRONMENT="test",
                NEXUS_DATABASE_URL=f"sqlite:///{db_path}",
                NEXUS_SECRET_KEY=bad_key,
                NEXUS_ADMIN_TOKEN=TEST_ADMIN_TOKEN,
                NEXUS_AUTO_CREATE_TABLES=False,
                NEXUS_RATE_LIMIT_MIGRATE_PER_MINUTE=100,
            ),
            http_client=origin,
            now_fn=clock,
        )
        with TestClient(app_bad_key) as client:
            resp = client.post("/api/v1/nexus/migrate", json=mig_req)
            assert resp.status_code == 503
            assert resp.json()["detail"] == "contact_reencryption_unavailable"

            with app_bad_key.state.session_factory() as session:
                contact_row = session.scalar(
                    select(AdminContactInternal).where(
                        AdminContactInternal.domain == "keep-contact.example"
                    )
                )
                assert contact_row is not None
                assert (
                    decrypt_admin_contact(
                        TEST_SECRET_KEY,
                        "keep-contact.example",
                        contact_row.contact_ciphertext,
                        contact_row.contact_nonce,
                    )
                    == "steward@keep-contact.example"
                )


def test_migration_cert_rejects_seq_overflow_excess_sigs_and_long_reason() -> None:
    stewards = _make_stewards(2)
    new_server = _make_identity()
    cid = compute_community_id(2, [s["fp"] for s in stewards])
    now = int(time.time())

    overflow_req = _build_migration_request(
        community_id=cid,
        threshold=2,
        stewards=stewards,
        signers=stewards,
        old_domain="one.example",
        new_domain="two.example",
        new_server=new_server,
        monotonic_seq=2_147_483_648,
        issued_at=now,
    )
    with pytest.raises(CardVerificationError, match="monotonic_seq"):
        verify_migration_certificate(
            overflow_req["cert_payload"],
            overflow_req["stewards"],
            overflow_req["quorum_sigs"],
            now=now,
        )

    long_reason_req = _build_migration_request(
        community_id=cid,
        threshold=2,
        stewards=stewards,
        signers=stewards,
        old_domain="one.example",
        new_domain="two.example",
        new_server=new_server,
        monotonic_seq=1,
        issued_at=now,
        reason="r" * 257,
    )
    with pytest.raises(CardVerificationError, match="reason"):
        verify_migration_certificate(
            long_reason_req["cert_payload"],
            long_reason_req["stewards"],
            long_reason_req["quorum_sigs"],
            now=now,
        )

    too_many_sigs_req = _build_migration_request(
        community_id=cid,
        threshold=2,
        stewards=stewards,
        signers=stewards,
        old_domain="one.example",
        new_domain="two.example",
        new_server=new_server,
        monotonic_seq=1,
        issued_at=now,
    )
    sample_sig = too_many_sigs_req["quorum_sigs"][0]["signature"]
    too_many_sigs_req["quorum_sigs"] = [
        {"steward_fp": stewards[0]["fp"], "signature": sample_sig}
        for _ in range(17)
    ]
    with pytest.raises(CardVerificationError, match="quorum_sigs"):
        verify_migration_certificate(
            too_many_sigs_req["cert_payload"],
            too_many_sigs_req["stewards"],
            too_many_sigs_req["quorum_sigs"],
            now=now,
        )


def test_migrated_directory_response_does_not_serve_stale_domain_or_key(nexus_env) -> None:
    client, _app, origin, clock = nexus_env
    old_server = _make_identity()
    new_server = _make_identity()
    stewards = _make_stewards(2)
    cid = compute_community_id(2, [s["fp"] for s in stewards])

    origin.register_origin(
        "https://old-dir.example",
        home_domain="old-dir.example",
        server_sig_pub_b64=old_server["pub_b64"],
    )
    card, sig_b64 = _build_signed_card(
        domain="old-dir.example",
        identity=old_server,
        now=clock.now,
        community_id=cid,
    )
    card["public_link"] = "https://old-dir.example/join"
    sig_b64 = base64.b64encode(
        server_pqc.sig_sign(
            old_server["priv"],
            canonical_json_compact(card),
            domain_prefix=SERVER_CARD_SIG_DOMAIN,
        )
    ).decode("ascii")
    assert (
        client.post("/api/v1/nexus/checkin", json={"card": card, "signature": sig_b64}).status_code
        == 200
    )

    origin.register_origin(
        "https://new-dir.example",
        home_domain="new-dir.example",
        server_sig_pub_b64=new_server["pub_b64"],
    )
    clock.now += 10
    mig_req = _build_migration_request(
        community_id=cid,
        threshold=2,
        stewards=stewards,
        signers=stewards,
        old_domain="old-dir.example",
        new_domain="new-dir.example",
        new_server=new_server,
        monotonic_seq=1,
        issued_at=format_utc_iso(clock.now),
    )
    assert client.post("/api/v1/nexus/migrate", json=mig_req).status_code == 200

    dir_resp = client.get("/api/v1/nexus/directory")
    assert dir_resp.status_code == 200
    cards = dir_resp.json()["cards"]
    assert len(cards) == 1
    env = cards[0]
    assert env["migrated_from"] == "old-dir.example"
    assert env["awaiting_checkin"] is True
    assert env["migration_seq"] == 1
    assert env["signature"] is None
    assert "migration_cert" in env
    assert env["migration_cert"]["cert_payload"]["new_domain"] == "new-dir.example"
    card_out = env["card"]
    assert card_out["domain"] == "new-dir.example"
    assert card_out["api_base_url"] == "https://new-dir.example"
    assert card_out["server_sig_public_key"] == new_server["pub_b64"]
    assert card_out["server_sig_fingerprint_sha384"] == new_server["fp"]
    assert card_out["public_link"] is None
    assert old_server["pub_b64"] not in json.dumps(card_out)
    assert old_server["fp"] not in json.dumps(card_out)


def test_migration_seq_nonnegative_check_constraint(nexus_env) -> None:
    _client, app, _origin, clock = nexus_env
    server = _make_identity()
    with app.state.session_factory() as session:
        session.add(
            DirectoryListing(
                domain="negseq.example",
                api_base_url="https://negseq.example",
                community_name="NegSeq",
                description="",
                tags_json=[],
                public_link=None,
                require_invite=True,
                server_sig_public_key=server["pub"],
                server_sig_fingerprint_sha384=server["fp"],
                listed_rooms_json=[],
                linked_portals_json=[],
                card_envelope_json={},
                community_id=None,
                migration_seq=-1,
                status="active",
                delist_reason=None,
                issued_at=clock.now,
                expires_at=clock.now + 3600,
                verified_at=clock.now,
                last_checkin_at=clock.now,
                created_at=clock.now,
                updated_at=clock.now,
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()
