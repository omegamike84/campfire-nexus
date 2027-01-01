"""SQLAlchemy 2.x ORM models for campfire-nexus (SQLite & PostgreSQL compatible)."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    Uuid,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Declarative base for all Nexus tables."""


class DirectoryListing(Base):
    """Publicly discoverable PQ-signed Campfire server listing."""

    __tablename__ = "directory_listings"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    domain: Mapped[str] = mapped_column(String(253), nullable=False, unique=True, index=True)
    api_base_url: Mapped[str] = mapped_column(String(512), nullable=False)
    community_name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    tags_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    public_link: Mapped[str | None] = mapped_column(String(512), nullable=True)
    require_invite: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    server_sig_public_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    server_sig_fingerprint_sha384: Mapped[str] = mapped_column(String(96), nullable=False)
    listed_rooms_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    linked_portals_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    card_envelope_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    community_id: Mapped[str | None] = mapped_column(String(96), nullable=True, index=True)
    migration_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_occupants: Mapped[int] = mapped_column(Integer, nullable=False, default=0, index=True)
    open_seats: Mapped[int] = mapped_column(Integer, nullable=False, default=0, index=True)
    search_text: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active", index=True)
    delist_reason: Mapped[str | None] = mapped_column(String(512), nullable=True)
    issued_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    verified_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_checkin_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    updated_at: Mapped[int] = mapped_column(BigInteger, nullable=False)

    __table_args__ = (
        Index("ix_directory_listings_status_expires", "status", "expires_at"),
        Index(
            "ix_directory_listings_status_expires_open_seats",
            "status",
            "expires_at",
            "open_seats",
        ),
        Index(
            "ix_directory_listings_status_expires_total_occ",
            "status",
            "expires_at",
            "total_occupants",
        ),
        Index(
            "uq_directory_listings_community_id",
            "community_id",
            unique=True,
            postgresql_where=text("community_id IS NOT NULL"),
            sqlite_where=text("community_id IS NOT NULL"),
        ),
        CheckConstraint("migration_seq >= 0", name="ck_directory_listings_migration_seq_nonneg"),
    )


class DirectoryMutualEdge(Base):
    """Incrementally maintained canonical mutual portal edge (source_domain < target_domain)."""

    __tablename__ = "directory_mutual_edges"

    source_domain: Mapped[str] = mapped_column(
        String(253),
        ForeignKey("directory_listings.domain", ondelete="CASCADE"),
        primary_key=True,
        index=True,
    )
    target_domain: Mapped[str] = mapped_column(
        String(253),
        ForeignKey("directory_listings.domain", ondelete="CASCADE"),
        primary_key=True,
        index=True,
    )

    __table_args__ = (
        CheckConstraint(
            "source_domain < target_domain",
            name="ck_directory_mutual_edges_ordered",
        ),
    )


class AdminContactInternal(Base):
    """Strictly private AES-256-GCM encrypted admin contact info (never publicly exposed)."""

    __tablename__ = "admin_contacts_internal"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    domain: Mapped[str] = mapped_column(
        String(253),
        ForeignKey("directory_listings.domain", ondelete="CASCADE"),
        nullable=False,
        unique=True,
        index=True,
    )
    contact_ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    contact_nonce: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    updated_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class AbuseReport(Base):
    """Publicly submitted abuse report for operator moderation review."""

    __tablename__ = "abuse_reports"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    domain: Mapped[str] = mapped_column(String(253), nullable=False, index=True)
    reason: Mapped[str] = mapped_column(String(64), nullable=False)
    details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open", index=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class TelemetryReport(Base):
    """Anonymous zero-PII telemetry heartbeat keyed only by 32-hex install_hash."""

    __tablename__ = "telemetry_reports"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    install_hash: Mapped[str] = mapped_column(String(32), nullable=False, unique=True, index=True)
    server_version: Mapped[str] = mapped_column(String(64), nullable=False)
    os_name: Mapped[str] = mapped_column(String(32), nullable=False)
    arch: Mapped[str] = mapped_column(String(32), nullable=False)
    active_campfire_rooms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    occupancy_bucket: Mapped[str] = mapped_column(String(16), nullable=False)
    feature_flags_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    reported_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)


class UnlistReplayNonce(Base):
    """Replay protection cache for PQ-signed self-unlist requests."""

    __tablename__ = "unlist_replay_nonces"

    nonce_hash: Mapped[str] = mapped_column(String(96), primary_key=True)
    domain: Mapped[str] = mapped_column(String(253), nullable=False, index=True)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class NexusIdentity(Base):
    """Per-node Hybrid Ed25519+ML-DSA-65 Constellation signing identity (singleton id=1)."""

    __tablename__ = "nexus_identity"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    nexus_id: Mapped[str] = mapped_column(String(96), nullable=False, unique=True)
    sig_public_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    sig_private_key_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    sig_private_key_nonce: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class ConstellationPeerState(Base):
    """Configured peer supernode state, verified pubkey, and health telemetry."""

    __tablename__ = "constellation_peer_states"

    nexus_id: Mapped[str] = mapped_column(String(96), primary_key=True)
    url: Mapped[str] = mapped_column(String(512), nullable=False)
    nexus_sig_pub: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    accept_failover: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    trust_bans: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    last_tombstone_cursor: Mapped[str | None] = mapped_column(String(320), nullable=True)
    last_locator_cursor: Mapped[str | None] = mapped_column(String(320), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="unreachable")
    last_sync_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    last_heartbeat_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_error: Mapped[str | None] = mapped_column(String(256), nullable=True)


class ConstellationLocator(Base):
    """Minimal locator record for opted-in Constellation DM servers (supports unlisted)."""

    __tablename__ = "constellation_locators"
    __table_args__ = (Index("ix_constellation_locators_updated_domain", "updated_at", "domain"),)

    domain: Mapped[str] = mapped_column(String(253), primary_key=True)
    community_id: Mapped[str | None] = mapped_column(String(96), nullable=True, index=True)
    api_base_url: Mapped[str] = mapped_column(String(512), nullable=False)
    server_sig_fingerprint_sha384: Mapped[str] = mapped_column(String(96), nullable=False)
    server_sig_public_key: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    list_publicly: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    allow_constellation_dms: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    source_nexus_id: Mapped[str] = mapped_column(String(96), nullable=False)
    locator_attestation_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    updated_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class ConstellationBanTombstone(Base):
    """Cross-mesh replicated abuse-ban tombstone preventing failover venue-shopping.

    Tombstones are keyed and synchronized strictly by canonical ``domain``.
    """

    __tablename__ = "constellation_ban_tombstones"
    __table_args__ = (
        Index("ix_constellation_ban_tombstones_updated_domain", "updated_at", "domain"),
    )

    domain: Mapped[str] = mapped_column(String(253), primary_key=True)
    reason: Mapped[str] = mapped_column(String(512), nullable=False, default="delisted_by_operator")
    source_nexus_id: Mapped[str] = mapped_column(String(96), nullable=False)
    delisted_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    relisted_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True, index=True)
    updated_at: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default=text("0")
    )
    tombstone_signature_json: Mapped[str | None] = mapped_column(Text, nullable=True)


class MeshSyncReplayNonce(Base):
    """Replay protection cache for signed Nexus-to-Nexus mesh sync payloads."""

    __tablename__ = "mesh_sync_replay_nonces"

    nonce_hash: Mapped[str] = mapped_column(String(96), primary_key=True)
    sender_nexus_id: Mapped[str] = mapped_column(String(96), nullable=False, index=True)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class ConstellationInvite(Base):
    """Phase 29 operator-minted onboarding token (SHA-384 hash-only storage)."""

    __tablename__ = "constellation_invites"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    token_hash: Mapped[str] = mapped_column(String(96), nullable=False, unique=True, index=True)
    domain_lock: Mapped[str | None] = mapped_column(String(253), nullable=True)
    max_uses: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    uses_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    note: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    expires_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    revoked_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class ConstellationApprovedDomain(Base):
    """Phase 29 pre-approved or invite-admitted domain binding for automatic renewals."""

    __tablename__ = "constellation_approved_domains"

    domain: Mapped[str] = mapped_column(String(253), primary_key=True)
    server_sig_fingerprint_sha384: Mapped[str | None] = mapped_column(String(96), nullable=True)
    admission_method: Mapped[str] = mapped_column(
        String(32), nullable=False, default="allowlist"
    )
    bypass_subnet_quota: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    note: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    approved_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    updated_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class ConstellationDomainMetadata(Base):
    """Phase 29 persistent domain maturity, subnet prefix & admission review metadata."""

    __tablename__ = "constellation_domain_metadata"
    __table_args__ = (
        Index(
            "ix_constellation_domain_meta_prefix_status_exp",
            "callback_ip_prefix",
            "status",
            "expires_at",
        ),
    )

    domain: Mapped[str] = mapped_column(String(253), primary_key=True)
    first_seen_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    callback_ip_prefix: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active", index=True)
    api_base_url: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    community_id: Mapped[str | None] = mapped_column(String(96), nullable=True)
    server_sig_fingerprint_sha384: Mapped[str] = mapped_column(
        String(96), nullable=False, default=""
    )
    list_publicly: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    allow_constellation_dms: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    last_checkin_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
