"""Phase 20 R2: PQ-signed locator attestations and LWW relisted_at tombstones.

Revision ID: 0005_phase20_mesh_r2
Revises: 0004_phase19_constellation_mesh
Create Date: 2026-12-29
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_phase20_mesh_r2"
down_revision: str | None = "0004_phase19_constellation_mesh"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("constellation_locators") as batch_op:
        batch_op.add_column(sa.Column("locator_attestation_json", sa.Text(), nullable=True))

    with op.batch_alter_table("constellation_ban_tombstones") as batch_op:
        batch_op.add_column(sa.Column("relisted_at", sa.BigInteger(), nullable=True))
        batch_op.create_index(
            "ix_constellation_ban_tombstones_relisted_at",
            ["relisted_at"],
        )


def downgrade() -> None:
    with op.batch_alter_table("constellation_ban_tombstones") as batch_op:
        batch_op.drop_index("ix_constellation_ban_tombstones_relisted_at")
        batch_op.drop_column("relisted_at")

    with op.batch_alter_table("constellation_locators") as batch_op:
        batch_op.drop_column("locator_attestation_json")
