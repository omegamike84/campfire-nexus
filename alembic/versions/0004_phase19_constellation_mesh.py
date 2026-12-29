"""Phase 19: Constellation supernode mesh identity, peer states, locators, and ban tombstones.

Revision ID: 0004_phase19_constellation_mesh
Revises: 0003_phase16_nexus_scale_indexes
Create Date: 2026-12-28
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_phase19_constellation_mesh"
down_revision: str | None = "0003_phase16_nexus_scale_indexes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "nexus_identity",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("nexus_id", sa.String(length=96), nullable=False, unique=True),
        sa.Column("sig_public_key", sa.LargeBinary(), nullable=False),
        sa.Column("sig_private_key_enc", sa.LargeBinary(), nullable=False),
        sa.Column("sig_private_key_nonce", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
    )

    op.create_table(
        "constellation_peer_states",
        sa.Column("nexus_id", sa.String(length=96), primary_key=True, nullable=False),
        sa.Column("url", sa.String(length=512), nullable=False),
        sa.Column("nexus_sig_pub", sa.LargeBinary(), nullable=True),
        sa.Column("accept_failover", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="unreachable"),
        sa.Column("last_sync_at", sa.BigInteger(), nullable=True),
        sa.Column("last_heartbeat_at", sa.BigInteger(), nullable=True),
        sa.Column("latency_ms", sa.Integer(), nullable=True),
        sa.Column(
            "consecutive_failures",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("last_error", sa.String(length=256), nullable=True),
    )

    op.create_table(
        "constellation_locators",
        sa.Column("domain", sa.String(length=253), primary_key=True, nullable=False),
        sa.Column("community_id", sa.String(length=96), nullable=True),
        sa.Column("api_base_url", sa.String(length=512), nullable=False),
        sa.Column("server_sig_fingerprint_sha384", sa.String(length=96), nullable=False),
        sa.Column("list_publicly", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column(
            "allow_constellation_dms",
            sa.Boolean(),
            nullable=False,
            server_default=sa.true(),
        ),
        sa.Column("source_nexus_id", sa.String(length=96), nullable=False),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
        sa.Column("updated_at", sa.BigInteger(), nullable=False),
    )
    op.create_index(
        "ix_constellation_locators_community_id",
        "constellation_locators",
        ["community_id"],
    )
    op.create_index(
        "ix_constellation_locators_expires_at",
        "constellation_locators",
        ["expires_at"],
    )

    op.create_table(
        "constellation_ban_tombstones",
        sa.Column("domain", sa.String(length=253), primary_key=True, nullable=False),
        sa.Column(
            "reason",
            sa.String(length=512),
            nullable=False,
            server_default="delisted_by_operator",
        ),
        sa.Column("source_nexus_id", sa.String(length=96), nullable=False),
        sa.Column("delisted_at", sa.BigInteger(), nullable=False),
    )
    op.create_index(
        "ix_constellation_ban_tombstones_delisted_at",
        "constellation_ban_tombstones",
        ["delisted_at"],
    )

    op.create_table(
        "mesh_sync_replay_nonces",
        sa.Column("nonce_hash", sa.String(length=96), primary_key=True, nullable=False),
        sa.Column("sender_nexus_id", sa.String(length=96), nullable=False),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
    )
    op.create_index(
        "ix_mesh_sync_replay_nonces_sender_nexus_id",
        "mesh_sync_replay_nonces",
        ["sender_nexus_id"],
    )
    op.create_index(
        "ix_mesh_sync_replay_nonces_expires_at",
        "mesh_sync_replay_nonces",
        ["expires_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_mesh_sync_replay_nonces_expires_at", table_name="mesh_sync_replay_nonces")
    op.drop_index(
        "ix_mesh_sync_replay_nonces_sender_nexus_id", table_name="mesh_sync_replay_nonces"
    )
    op.drop_table("mesh_sync_replay_nonces")
    op.drop_index(
        "ix_constellation_ban_tombstones_delisted_at", table_name="constellation_ban_tombstones"
    )
    op.drop_table("constellation_ban_tombstones")
    op.drop_index("ix_constellation_locators_expires_at", table_name="constellation_locators")
    op.drop_index("ix_constellation_locators_community_id", table_name="constellation_locators")
    op.drop_table("constellation_locators")
    op.drop_table("constellation_peer_states")
    op.drop_table("nexus_identity")
