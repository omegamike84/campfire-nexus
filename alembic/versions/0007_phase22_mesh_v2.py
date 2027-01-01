"""Phase 22 mesh v2: per-peer trust_bans, cursors, signed tombstones & keyset indexes.

Revision ID: 0007_phase22_mesh_v2
Revises: 0006_phase20_1_locator_pubkey
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007_phase22_mesh_v2"
down_revision: str | None = "0006_phase20_1_locator_pubkey"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("constellation_peer_states") as batch_op:
        batch_op.add_column(
            sa.Column(
                "trust_bans",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("true"),
            )
        )
        batch_op.add_column(
            sa.Column("last_tombstone_cursor", sa.String(length=320), nullable=True)
        )
        batch_op.add_column(
            sa.Column("last_locator_cursor", sa.String(length=320), nullable=True)
        )

    with op.batch_alter_table("constellation_ban_tombstones") as batch_op:
        batch_op.add_column(
            sa.Column(
                "updated_at",
                sa.BigInteger(),
                nullable=False,
                server_default=sa.text("0"),
            )
        )
        batch_op.add_column(
            sa.Column("tombstone_signature_json", sa.Text(), nullable=True)
        )

    op.execute(
        sa.text(
            "UPDATE constellation_ban_tombstones "
            "SET updated_at = CASE "
            "WHEN relisted_at IS NOT NULL AND relisted_at > delisted_at "
            "THEN relisted_at ELSE delisted_at END"
        )
    )

    op.create_index(
        "ix_constellation_locators_updated_domain",
        "constellation_locators",
        ["updated_at", "domain"],
        unique=False,
    )
    op.create_index(
        "ix_constellation_ban_tombstones_updated_domain",
        "constellation_ban_tombstones",
        ["updated_at", "domain"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_constellation_ban_tombstones_updated_domain",
        table_name="constellation_ban_tombstones",
    )
    op.drop_index(
        "ix_constellation_locators_updated_domain",
        table_name="constellation_locators",
    )

    with op.batch_alter_table("constellation_ban_tombstones") as batch_op:
        batch_op.drop_column("tombstone_signature_json")
        batch_op.drop_column("updated_at")

    with op.batch_alter_table("constellation_peer_states") as batch_op:
        batch_op.drop_column("last_locator_cursor")
        batch_op.drop_column("last_tombstone_cursor")
        batch_op.drop_column("trust_bans")
