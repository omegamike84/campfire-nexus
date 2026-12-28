"""Add Phase 15 community_id and migration_seq columns to directory_listings.

Revision ID: 0002_phase15_community_migration
Revises: 0001_nexus_initial
Create Date: 2026-12-28
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_phase15_community_migration"
down_revision: str | None = "0001_nexus_initial"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("directory_listings") as batch_op:
        batch_op.add_column(sa.Column("community_id", sa.String(length=96), nullable=True))
        batch_op.add_column(
            sa.Column("migration_seq", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.create_index("ix_directory_listings_community_id", ["community_id"])
        batch_op.create_check_constraint(
            "ck_directory_listings_migration_seq_nonneg",
            "migration_seq >= 0",
        )
    op.create_index(
        "uq_directory_listings_community_id",
        "directory_listings",
        ["community_id"],
        unique=True,
        postgresql_where=sa.text("community_id IS NOT NULL"),
        sqlite_where=sa.text("community_id IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("uq_directory_listings_community_id", table_name="directory_listings")
    with op.batch_alter_table("directory_listings") as batch_op:
        batch_op.drop_constraint(
            "ck_directory_listings_migration_seq_nonneg",
            type_="check",
        )
        batch_op.drop_index("ix_directory_listings_community_id")
        batch_op.drop_column("migration_seq")
        batch_op.drop_column("community_id")
