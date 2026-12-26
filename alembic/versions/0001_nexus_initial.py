"""Initial schema for campfire-nexus.

Revision ID: 0001_nexus_initial
Revises:
Create Date: 2026-12-26
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_nexus_initial"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "directory_listings",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("domain", sa.String(length=253), nullable=False),
        sa.Column("api_base_url", sa.String(length=512), nullable=False),
        sa.Column("community_name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("tags_json", sa.JSON(), nullable=False),
        sa.Column("public_link", sa.String(length=512), nullable=True),
        sa.Column("require_invite", sa.Boolean(), nullable=False),
        sa.Column("server_sig_public_key", sa.LargeBinary(), nullable=False),
        sa.Column("server_sig_fingerprint_sha384", sa.String(length=96), nullable=False),
        sa.Column("listed_rooms_json", sa.JSON(), nullable=False),
        sa.Column("linked_portals_json", sa.JSON(), nullable=False),
        sa.Column("card_envelope_json", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("delist_reason", sa.String(length=512), nullable=True),
        sa.Column("issued_at", sa.BigInteger(), nullable=False),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
        sa.Column("verified_at", sa.BigInteger(), nullable=False),
        sa.Column("last_checkin_at", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.Column("updated_at", sa.BigInteger(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("domain"),
    )
    op.create_index("ix_directory_listings_domain", "directory_listings", ["domain"])
    op.create_index("ix_directory_listings_status", "directory_listings", ["status"])
    op.create_index("ix_directory_listings_expires_at", "directory_listings", ["expires_at"])
    op.create_index(
        "ix_directory_listings_status_expires",
        "directory_listings",
        ["status", "expires_at"],
    )

    op.create_table(
        "admin_contacts_internal",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("domain", sa.String(length=253), nullable=False),
        sa.Column("contact_ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("contact_nonce", sa.LargeBinary(), nullable=False),
        sa.Column("updated_at", sa.BigInteger(), nullable=False),
        sa.ForeignKeyConstraint(["domain"], ["directory_listings.domain"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("domain"),
    )
    op.create_index("ix_admin_contacts_internal_domain", "admin_contacts_internal", ["domain"])

    op.create_table(
        "abuse_reports",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("domain", sa.String(length=253), nullable=False),
        sa.Column("reason", sa.String(length=64), nullable=False),
        sa.Column("details", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_abuse_reports_domain", "abuse_reports", ["domain"])
    op.create_index("ix_abuse_reports_status", "abuse_reports", ["status"])

    op.create_table(
        "telemetry_reports",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("install_hash", sa.String(length=32), nullable=False),
        sa.Column("server_version", sa.String(length=64), nullable=False),
        sa.Column("os_name", sa.String(length=32), nullable=False),
        sa.Column("arch", sa.String(length=32), nullable=False),
        sa.Column("active_campfire_rooms", sa.Integer(), nullable=False),
        sa.Column("occupancy_bucket", sa.String(length=16), nullable=False),
        sa.Column("feature_flags_json", sa.JSON(), nullable=False),
        sa.Column("reported_at", sa.BigInteger(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("install_hash"),
    )
    op.create_index("ix_telemetry_reports_install_hash", "telemetry_reports", ["install_hash"])
    op.create_index("ix_telemetry_reports_reported_at", "telemetry_reports", ["reported_at"])

    op.create_table(
        "unlist_replay_nonces",
        sa.Column("nonce_hash", sa.String(length=96), nullable=False),
        sa.Column("domain", sa.String(length=253), nullable=False),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.PrimaryKeyConstraint("nonce_hash"),
    )
    op.create_index("ix_unlist_replay_nonces_domain", "unlist_replay_nonces", ["domain"])
    op.create_index("ix_unlist_replay_nonces_expires_at", "unlist_replay_nonces", ["expires_at"])


def downgrade() -> None:
    op.drop_index("ix_unlist_replay_nonces_expires_at", table_name="unlist_replay_nonces")
    op.drop_index("ix_unlist_replay_nonces_domain", table_name="unlist_replay_nonces")
    op.drop_table("unlist_replay_nonces")

    op.drop_index("ix_telemetry_reports_reported_at", table_name="telemetry_reports")
    op.drop_index("ix_telemetry_reports_install_hash", table_name="telemetry_reports")
    op.drop_table("telemetry_reports")

    op.drop_index("ix_abuse_reports_status", table_name="abuse_reports")
    op.drop_index("ix_abuse_reports_domain", table_name="abuse_reports")
    op.drop_table("abuse_reports")

    op.drop_index("ix_admin_contacts_internal_domain", table_name="admin_contacts_internal")
    op.drop_table("admin_contacts_internal")

    op.drop_index("ix_directory_listings_status_expires", table_name="directory_listings")
    op.drop_index("ix_directory_listings_expires_at", table_name="directory_listings")
    op.drop_index("ix_directory_listings_status", table_name="directory_listings")
    op.drop_index("ix_directory_listings_domain", table_name="directory_listings")
    op.drop_table("directory_listings")
