"""Add Phase 16 Nexus scale columns, GIN/FTS indexes, and directory_mutual_edges table.

Revision ID: 0003_phase16_nexus_scale_indexes
Revises: 0002_phase15_community_migration
Create Date: 2026-12-28
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

import sqlalchemy as sa
from alembic import op

revision: str = "0003_phase16_nexus_scale_indexes"
down_revision: str | None = "0002_phase15_community_migration"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _parse_json_list(raw: Any) -> list[Any]:
    if isinstance(raw, list):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return []
        return parsed if isinstance(parsed, list) else []
    return []


def _room_open_seats(room: dict[str, Any]) -> int:
    max_occ = room.get("max_occupants")
    occ = room.get("occupant_count")
    if (
        isinstance(max_occ, int)
        and not isinstance(max_occ, bool)
        and max_occ >= 0
        and isinstance(occ, int)
        and not isinstance(occ, bool)
        and occ >= 0
    ):
        return max(0, max_occ - occ)
    return 0


def _backfill_existing_rows(conn: sa.Connection) -> None:
    rows = conn.execute(
        sa.text(
            "SELECT domain, community_name, description, tags_json, "
            "listed_rooms_json, linked_portals_json, status "
            "FROM directory_listings"
        )
    ).mappings()

    portal_map: dict[str, set[str]] = {}
    updates: list[dict[str, Any]] = []
    for row in rows:
        tags = [str(t) for t in _parse_json_list(row["tags_json"]) if isinstance(t, str)]
        rooms = [r for r in _parse_json_list(row["listed_rooms_json"]) if isinstance(r, dict)]
        total_occ = 0
        open_seats = 0
        for room in rooms:
            occ = room.get("occupant_count")
            if isinstance(occ, int) and not isinstance(occ, bool) and occ >= 0:
                total_occ += occ
            open_seats += _room_open_seats(room)
        search_text = " ".join(
            [
                str(row["domain"] or ""),
                str(row["community_name"] or ""),
                str(row["description"] or ""),
                " ".join(tags),
            ]
        ).lower()
        updates.append(
            {
                "domain": row["domain"],
                "total_occupants": total_occ,
                "open_seats": open_seats,
                "search_text": search_text,
            }
        )
        if row["status"] == "active":
            portals = {
                str(p)
                for p in _parse_json_list(row["linked_portals_json"])
                if isinstance(p, str) and p and p != row["domain"]
            }
            portal_map[str(row["domain"])] = portals

    if updates:
        conn.execute(
            sa.text(
                "UPDATE directory_listings "
                "SET total_occupants = :total_occupants, "
                "    open_seats = :open_seats, "
                "    search_text = :search_text "
                "WHERE domain = :domain"
            ),
            updates,
        )

    edge_rows: list[dict[str, str]] = []
    for src, peers in portal_map.items():
        for dst in peers:
            if dst > src:
                dst_peers = portal_map.get(dst)
                if dst_peers is not None and src in dst_peers:
                    edge_rows.append({"source_domain": src, "target_domain": dst})
    if edge_rows:
        conn.execute(
            sa.text(
                "INSERT INTO directory_mutual_edges (source_domain, target_domain) "
                "VALUES (:source_domain, :target_domain)"
            ),
            edge_rows,
        )


def _create_sqlite_fts(conn: sa.Connection) -> None:
    try:
        conn.execute(
            sa.text(
                "CREATE VIRTUAL TABLE IF NOT EXISTS directory_listings_fts "
                "USING fts5(search_text, tags_text, tokenize='unicode61')"
            )
        )
    except sa.exc.OperationalError:
        return

    conn.execute(
        sa.text(
            "CREATE TRIGGER IF NOT EXISTS trg_directory_listings_fts_ai "
            "AFTER INSERT ON directory_listings BEGIN "
            "  INSERT INTO directory_listings_fts(rowid, search_text, tags_text) "
            "  VALUES (new.rowid, coalesce(new.search_text, ''), "
            "          lower(coalesce(CAST(new.tags_json AS TEXT), ''))); "
            "END"
        )
    )
    conn.execute(
        sa.text(
            "CREATE TRIGGER IF NOT EXISTS trg_directory_listings_fts_ad "
            "AFTER DELETE ON directory_listings BEGIN "
            "  DELETE FROM directory_listings_fts WHERE rowid = old.rowid; "
            "END"
        )
    )
    conn.execute(
        sa.text(
            "CREATE TRIGGER IF NOT EXISTS trg_directory_listings_fts_au "
            "AFTER UPDATE OF search_text, tags_json ON directory_listings BEGIN "
            "  DELETE FROM directory_listings_fts WHERE rowid = old.rowid; "
            "  INSERT INTO directory_listings_fts(rowid, search_text, tags_text) "
            "  VALUES (new.rowid, coalesce(new.search_text, ''), "
            "          lower(coalesce(CAST(new.tags_json AS TEXT), ''))); "
            "END"
        )
    )
    conn.execute(sa.text("DELETE FROM directory_listings_fts"))
    conn.execute(
        sa.text(
            "INSERT INTO directory_listings_fts(rowid, search_text, tags_text) "
            "SELECT rowid, coalesce(search_text, ''), "
            "       lower(coalesce(CAST(tags_json AS TEXT), '')) "
            "FROM directory_listings"
        )
    )


def upgrade() -> None:
    bind = op.get_bind()
    dialect_name = bind.dialect.name

    with op.batch_alter_table("directory_listings") as batch_op:
        batch_op.add_column(
            sa.Column("total_occupants", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.add_column(
            sa.Column("open_seats", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.add_column(
            sa.Column("search_text", sa.Text(), nullable=False, server_default="")
        )
        batch_op.create_index("ix_directory_listings_total_occupants", ["total_occupants"])
        batch_op.create_index("ix_directory_listings_open_seats", ["open_seats"])
        batch_op.create_index(
            "ix_directory_listings_status_expires_open_seats",
            ["status", "expires_at", "open_seats"],
        )
        batch_op.create_index(
            "ix_directory_listings_status_expires_total_occ",
            ["status", "expires_at", "total_occupants"],
        )

    op.create_table(
        "directory_mutual_edges",
        sa.Column("source_domain", sa.String(length=253), nullable=False),
        sa.Column("target_domain", sa.String(length=253), nullable=False),
        sa.CheckConstraint(
            "source_domain < target_domain",
            name="ck_directory_mutual_edges_ordered",
        ),
        sa.ForeignKeyConstraint(
            ["source_domain"],
            ["directory_listings.domain"],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["target_domain"],
            ["directory_listings.domain"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("source_domain", "target_domain"),
    )
    op.create_index(
        "ix_directory_mutual_edges_source_domain",
        "directory_mutual_edges",
        ["source_domain"],
    )
    op.create_index(
        "ix_directory_mutual_edges_target_domain",
        "directory_mutual_edges",
        ["target_domain"],
    )

    _backfill_existing_rows(bind)

    if dialect_name == "postgresql":
        bind.execute(
            sa.text(
                "CREATE INDEX IF NOT EXISTS ix_directory_listings_tags_gin "
                "ON directory_listings USING gin ((tags_json::jsonb))"
            )
        )
        bind.execute(
            sa.text(
                "CREATE INDEX IF NOT EXISTS ix_directory_listings_search_fts "
                "ON directory_listings "
                "USING gin (to_tsvector('simple', coalesce(search_text, '')))"
            )
        )
    elif dialect_name == "sqlite":
        _create_sqlite_fts(bind)


def downgrade() -> None:
    bind = op.get_bind()
    dialect_name = bind.dialect.name

    if dialect_name == "postgresql":
        bind.execute(sa.text("DROP INDEX IF EXISTS ix_directory_listings_search_fts"))
        bind.execute(sa.text("DROP INDEX IF EXISTS ix_directory_listings_tags_gin"))
    elif dialect_name == "sqlite":
        bind.execute(sa.text("DROP TRIGGER IF EXISTS trg_directory_listings_fts_au"))
        bind.execute(sa.text("DROP TRIGGER IF EXISTS trg_directory_listings_fts_ad"))
        bind.execute(sa.text("DROP TRIGGER IF EXISTS trg_directory_listings_fts_ai"))
        bind.execute(sa.text("DROP TABLE IF EXISTS directory_listings_fts"))

    op.drop_index(
        "ix_directory_mutual_edges_target_domain",
        table_name="directory_mutual_edges",
    )
    op.drop_index(
        "ix_directory_mutual_edges_source_domain",
        table_name="directory_mutual_edges",
    )
    op.drop_table("directory_mutual_edges")

    with op.batch_alter_table("directory_listings") as batch_op:
        batch_op.drop_index("ix_directory_listings_status_expires_total_occ")
        batch_op.drop_index("ix_directory_listings_status_expires_open_seats")
        batch_op.drop_index("ix_directory_listings_open_seats")
        batch_op.drop_index("ix_directory_listings_total_occupants")
        batch_op.drop_column("search_text")
        batch_op.drop_column("open_seats")
        batch_op.drop_column("total_occupants")
