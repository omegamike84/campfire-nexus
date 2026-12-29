"""Phase 20 R2 tests: PQ-signed locator attestations, LWW relisted_at sync, Alembic 0005."""

from __future__ import annotations

import copy
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from campfire_nexus.constellation import (
    sign_locator_attestation,
    verify_locator_attestation,
)
from campfire_nexus.mesh_service import (
    export_sync_records,
    is_domain_banned,
    merge_sync_records,
)
from campfire_nexus.models import Base, ConstellationBanTombstone, ConstellationLocator
from campfire_nexus.pqc import (
    CardVerificationError,
    generate_hybrid_sig_keypair,
    sig_fingerprint_sha384,
)


def test_alembic_0005_upgrade_and_downgrade(tmp_path: Path) -> None:
    db_file = tmp_path / "nexus_r2.sqlite"
    cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")
    cfg.set_main_option(
        "script_location", str(Path(__file__).resolve().parents[1] / "alembic")
    )
    command.upgrade(cfg, "head")
    eng = create_engine(f"sqlite:///{db_file}")
    insp = inspect(eng)
    loc_cols = {c["name"] for c in insp.get_columns("constellation_locators")}
    tomb_cols = {c["name"] for c in insp.get_columns("constellation_ban_tombstones")}
    assert "locator_attestation_json" in loc_cols
    assert "relisted_at" in tomb_cols
    command.downgrade(cfg, "0004_phase19_constellation_mesh")
    insp2 = inspect(eng)
    assert "locator_attestation_json" not in {
        c["name"] for c in insp2.get_columns("constellation_locators")
    }
    assert "relisted_at" not in {
        c["name"] for c in insp2.get_columns("constellation_ban_tombstones")
    }
    command.upgrade(cfg, "head")
    eng.dispose()


def test_lww_relist_and_signed_locator_attestations() -> None:
    now = 1_800_000_000
    eng_a = create_engine("sqlite:///:memory:")
    eng_b = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(eng_a)
    Base.metadata.create_all(eng_b)
    sf_a = sessionmaker(bind=eng_a)
    sf_b = sessionmaker(bind=eng_b)

    srv_pub, srv_priv = generate_hybrid_sig_keypair()
    srv_fp = sig_fingerprint_sha384(srv_pub).hex()
    nexus_a = "a" * 96
    nexus_b = "b" * 96

    att = sign_locator_attestation(
        server_priv=srv_priv,
        server_sig_pub=srv_pub,
        domain="guild.example",
        community_id=None,
        api_base_url="https://guild.example",
        issued_at=now,
        expires_at=now + 3600,
    )
    assert verify_locator_attestation(att, now=now)["domain"] == "guild.example"

    tampered = copy.deepcopy(att)
    tampered["attestation"]["api_base_url"] = "https://evil.guild.example"
    try:
        verify_locator_attestation(tampered, now=now)
        raise AssertionError("expected CardVerificationError")
    except CardVerificationError:
        pass

    # 1. Ban on A -> sync to B -> B bans and drops locator.
    with sf_a() as sa:
        sa.add(
            ConstellationBanTombstone(
                domain="bad.example",
                reason="spam",
                source_nexus_id=nexus_a,
                delisted_at=now,
                relisted_at=None,
            )
        )
        sa.commit()
        tombs, _ = export_sync_records(sa, now=now)

    with sf_b() as sb:
        sb.add(
            ConstellationLocator(
                domain="bad.example",
                community_id=None,
                api_base_url="https://bad.example",
                server_sig_fingerprint_sha384=srv_fp,
                list_publicly=False,
                allow_constellation_dms=True,
                source_nexus_id=nexus_b,
                expires_at=now + 3600,
                updated_at=now,
            )
        )
        sb.commit()
        merge_sync_records(sb, sender_nexus_id=nexus_a, tombstones=tombs, locators=[], now=now)
        sb.commit()
        assert is_domain_banned(sb, "bad.example") is True
        assert sb.get(ConstellationLocator, "bad.example") is None

    # 2. Relist on A -> sync to B -> B clears ban state via LWW relisted_at.
    with sf_a() as sa:
        t = sa.get(ConstellationBanTombstone, "bad.example")
        assert t is not None
        t.relisted_at = now + 10
        sa.commit()
        tombs2, _ = export_sync_records(sa, now=now + 10)

    with sf_b() as sb:
        merge_sync_records(
            sb, sender_nexus_id=nexus_a, tombstones=tombs2, locators=[], now=now + 10
        )
        sb.commit()
        assert is_domain_banned(sb, "bad.example") is False

    # 3. Signed locator accepted; tampered attestation rejected; unsigned cannot overwrite signed.
    good_loc = {
        "domain": "guild.example",
        "community_id": None,
        "api_base_url": "https://guild.example",
        "server_sig_fingerprint_sha384": srv_fp,
        "expires_at": now + 3600,
        "locator_attestation": att,
    }
    bad_loc = {
        **good_loc,
        "domain": "fake.example",
        "api_base_url": "https://fake.example",
        "locator_attestation": tampered,
    }
    unsigned_overwrite = {
        "domain": "guild.example",
        "community_id": None,
        "api_base_url": "https://hijack.guild.example",
        "server_sig_fingerprint_sha384": "f" * 96,
        "expires_at": now + 7200,
    }
    with sf_b() as sb:
        _, acc = merge_sync_records(
            sb,
            sender_nexus_id=nexus_a,
            tombstones=[],
            locators=[good_loc, bad_loc],
            now=now + 10,
            require_https=True,
        )
        sb.commit()
        assert acc == 1
        assert sb.get(ConstellationLocator, "fake.example") is None
        saved = sb.get(ConstellationLocator, "guild.example")
        assert saved is not None and saved.locator_attestation_json is not None

        _, acc2 = merge_sync_records(
            sb,
            sender_nexus_id=nexus_a,
            tombstones=[],
            locators=[unsigned_overwrite],
            now=now + 20,
            require_https=True,
        )
        sb.commit()
        assert acc2 == 0
        assert sb.get(ConstellationLocator, "guild.example").api_base_url == "https://guild.example"
