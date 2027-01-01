"""Phase 29 curated admission: invites, approved domains & domain maturity metadata.

Revision ID: 0008_phase29_curated_admission
Revises: 0007_phase22_mesh_v2
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008_phase29_curated_admission"
down_revision: str | None = "0007_phase22_mesh_v2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "constellation_invites",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("token_hash", sa.String(length=96), nullable=False),
        sa.Column("domain_lock", sa.String(length=253), nullable=True),
        sa.Column("max_uses", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column("uses_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("note", sa.String(length=256), nullable=False, server_default=sa.text("''")),
        sa.Column("expires_at", sa.BigInteger(), nullable=True),
        sa.Column("revoked_at", sa.BigInteger(), nullable=True),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
    )
    op.create_index(
        "ix_constellation_invites_token_hash",
        "constellation_invites",
        ["token_hash"],
        unique=True,
    )

    op.create_table(
        "constellation_approved_domains",
        sa.Column("domain", sa.String(length=253), primary_key=True, nullable=False),
        sa.Column("server_sig_fingerprint_sha384", sa.String(length=96), nullable=True),
        sa.Column(
            "admission_method",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'allowlist'"),
        ),
        sa.Column(
            "bypass_subnet_quota",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column("note", sa.String(length=256), nullable=False, server_default=sa.text("''")),
        sa.Column("approved_at", sa.BigInteger(), nullable=False),
        sa.Column("updated_at", sa.BigInteger(), nullable=False),
    )

    op.create_table(
        "constellation_domain_metadata",
        sa.Column("domain", sa.String(length=253), primary_key=True, nullable=False),
        sa.Column("first_seen_at", sa.BigInteger(), nullable=False),
        sa.Column("callback_ip_prefix", sa.String(length=64), nullable=True),
        sa.Column(
            "status",
            sa.String(length=24),
            nullable=False,
            server_default=sa.text("'active'"),
        ),
        sa.Column(
            "api_base_url",
            sa.String(length=512),
            nullable=False,
            server_default=sa.text("''"),
        ),
        sa.Column("community_id", sa.String(length=96), nullable=True),
        sa.Column(
            "server_sig_fingerprint_sha384",
            sa.String(length=96),
            nullable=False,
            server_default=sa.text("''"),
        ),
        sa.Column(
            "list_publicly",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "allow_constellation_dms",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("last_checkin_at", sa.BigInteger(), nullable=False),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
    )
    op.create_index(
        "ix_constellation_domain_metadata_callback_ip_prefix",
        "constellation_domain_metadata",
        ["callback_ip_prefix"],
        unique=False,
    )
    op.create_index(
        "ix_constellation_domain_metadata_status",
        "constellation_domain_metadata",
        ["status"],
        unique=False,
    )
    op.create_index(
        "ix_constellation_domain_metadata_expires_at",
        "constellation_domain_metadata",
        ["expires_at"],
        unique=False,
    )
    op.create_index(
        "ix_constellation_domain_meta_prefix_status_exp",
        "constellation_domain_metadata",
        ["callback_ip_prefix", "status", "expires_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_constellation_domain_meta_prefix_status_exp",
        table_name="constellation_domain_metadata",
    )
    op.drop_index(
        "ix_constellation_domain_metadata_expires_at",
        table_name="constellation_domain_metadata",
    )
    op.drop_index(
        "ix_constellation_domain_metadata_status",
        table_name="constellation_domain_metadata",
    )
    op.drop_index(
        "ix_constellation_domain_metadata_callback_ip_prefix",
        table_name="constellation_domain_metadata",
    )
    op.drop_table("constellation_domain_metadata")
    op.drop_table("constellation_approved_domains")
    op.drop_index(
        "ix_constellation_invites_token_hash",
        table_name="constellation_invites",
    )
    op.drop_table("constellation_invites")
