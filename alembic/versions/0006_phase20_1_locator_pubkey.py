"""Phase 20.1 LOW-9: Store server_sig_public_key on constellation_locators.

Revision ID: 0006_phase20_1_locator_pubkey
Revises: 0005_phase20_mesh_r2
Create Date: 2026-12-30
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_phase20_1_locator_pubkey"
down_revision: str | None = "0005_phase20_mesh_r2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("constellation_locators") as batch_op:
        batch_op.add_column(sa.Column("server_sig_public_key", sa.LargeBinary(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("constellation_locators") as batch_op:
        batch_op.drop_column("server_sig_public_key")
