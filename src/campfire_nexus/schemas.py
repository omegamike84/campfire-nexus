"""Pydantic v2 request/response schemas for campfire-nexus."""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

OccupancyBucket = Literal["0", "1-5", "6-15", "16-50", "51+"]
_FEATURE_FLAG_RE = re.compile(r"^[A-Za-z0-9_-]{1,48}$")


class CheckinRequest(BaseModel):
    """Check-in payload containing a PQ-signed server card envelope & optional private contact."""

    model_config = ConfigDict(extra="forbid")

    card: dict[str, Any]
    signature: str = Field(min_length=1, max_length=8192)
    admin_contact: str | None = Field(default=None, max_length=254)
    list_publicly: bool = True
    allow_constellation_dms: bool = False
    locator_attestation: dict[str, Any] | None = None
    invite_token: str | None = Field(default=None, max_length=256)

    @field_validator("admin_contact")
    @classmethod
    def _strip_contact(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return value.strip()


class CheckinResponse(BaseModel):
    status: Literal["listed", "vouched", "pending_review"] = "listed"
    domain: str
    expires_at: str
    verified_at: int
    admin_contact_stored: bool
    community_id: str | None = None
    voucher: dict[str, Any] | None = None
    mesh_roster: dict[str, Any] | None = None


class MigrationRequest(BaseModel):
    """M-of-N steward-signed DomainMigrationCertificate submission."""

    model_config = ConfigDict(extra="forbid")

    cert_payload: dict[str, Any]
    stewards: list[dict[str, Any]] = Field(default_factory=list, max_length=64)
    quorum_sigs: list[dict[str, Any]] = Field(default_factory=list, max_length=64)


class MigrationResponse(BaseModel):
    status: Literal["migrated"] = "migrated"
    community_id: str
    old_domain: str
    new_domain: str
    new_api_base_url: str
    migration_seq: int
    updated_portal_refs: int


class UnlistProofRequest(BaseModel):
    """PQ-signed proof authorizing self-removal of a server listing."""

    model_config = ConfigDict(extra="forbid")

    action: Literal["unlist"]
    domain: str = Field(min_length=1, max_length=253)
    timestamp: int
    nonce: str = Field(min_length=8, max_length=128)
    signature: str = Field(min_length=1, max_length=8192)


class UnlistResponse(BaseModel):
    status: Literal["unlisted"] = "unlisted"
    domain: str


class TelemetryPayload(BaseModel):
    """Strict zero-PII anonymous telemetry schema (rejects any extra fields with 422)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1]
    install_hash: str = Field(pattern=r"^[0-9a-f]{32}$")
    server_version: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._+-]+$")
    os_name: str = Field(min_length=1, max_length=32, pattern=r"^[A-Za-z0-9._-]+$")
    arch: str = Field(min_length=1, max_length=32, pattern=r"^[A-Za-z0-9._-]+$")
    active_campfire_rooms: int = Field(ge=0, le=100_000)
    occupancy_bucket: OccupancyBucket
    feature_flags: list[str] = Field(default_factory=list)

    @field_validator("feature_flags")
    @classmethod
    def _validate_feature_flags(cls, value: list[str]) -> list[str]:
        if len(value) > 32:
            raise ValueError("At most 32 feature_flags entries are permitted")
        cleaned: set[str] = set()
        for flag in value:
            if not isinstance(flag, str) or not _FEATURE_FLAG_RE.fullmatch(flag):
                raise ValueError(f"Invalid feature flag: {flag!r}")
            cleaned.add(flag)
        return sorted(cleaned)


class TelemetryAckResponse(BaseModel):
    status: Literal["accepted"] = "accepted"
    reported_at: int


class DirectoryEdge(BaseModel):
    source: str
    target: str


class DirectoryResponse(BaseModel):
    cards: list[dict[str, Any]]
    edges: list[DirectoryEdge]
    total: int
    limit: int = 100
    offset: int = 0
    generated_at: str


class TelemetrySummaryResponse(BaseModel):
    total_reporting_installs: int
    active_listed_servers: int
    total_active_campfire_rooms: int
    server_versions: dict[str, int]
    os_names: dict[str, int]
    architectures: dict[str, int]
    occupancy_buckets: dict[str, int]
    feature_flags: dict[str, int]
    window_seconds: int
    generated_at: int


class AbuseReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain: str = Field(min_length=1, max_length=253)
    reason: str = Field(min_length=2, max_length=64)
    details: str = Field(default="", max_length=2000)


class AbuseReportResponse(BaseModel):
    id: str
    domain: str
    status: str
    created_at: int


class AdminReportItem(BaseModel):
    id: str
    domain: str
    reason: str
    details: str
    status: str
    created_at: int


class AdminReportsResponse(BaseModel):
    reports: list[AdminReportItem]
    total: int


class AdminDelistRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="delisted_by_operator", min_length=1, max_length=512)


class AdminListingStatusResponse(BaseModel):
    domain: str
    status: str
    reason: str | None = None
    updated_at: int


class AdminContactResponse(BaseModel):
    domain: str
    admin_contact: str | None
    updated_at: int | None


class AdminInviteCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain_lock: str | None = Field(default=None, max_length=253)
    max_uses: int = Field(default=1, ge=1, le=1000)
    expires_in_hours: int | None = Field(default=168, ge=1, le=8760)
    note: str = Field(default="", max_length=256)


class AdminInviteCreateResponse(BaseModel):
    id: str
    token: str
    domain_lock: str | None = None
    max_uses: int
    uses_count: int
    note: str
    expires_at: int | None = None
    created_at: int


class AdminInviteItem(BaseModel):
    id: str
    domain_lock: str | None = None
    max_uses: int
    uses_count: int
    note: str
    expires_at: int | None = None
    revoked_at: int | None = None
    created_at: int


class AdminInvitesResponse(BaseModel):
    invites: list[AdminInviteItem]
    total: int


class AdminApprovedDomainRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    server_sig_fingerprint_sha384: str | None = Field(default=None, min_length=96, max_length=96)
    bypass_subnet_quota: bool = True
    note: str = Field(default="", max_length=256)


class AdminApprovedDomainItem(BaseModel):
    domain: str
    server_sig_fingerprint_sha384: str | None = None
    admission_method: str
    bypass_subnet_quota: bool
    note: str
    approved_at: int
    updated_at: int


class AdminApprovedDomainsResponse(BaseModel):
    domains: list[AdminApprovedDomainItem]
    total: int


class AdminListingItem(BaseModel):
    domain: str
    api_base_url: str
    status: str
    list_publicly: bool
    allow_constellation_dms: bool
    callback_ip_prefix: str | None = None
    first_seen_at: int
    last_checkin_at: int
    expires_at: int


class AdminListingsResponse(BaseModel):
    listings: list[AdminListingItem]
    total: int


class NexusInfoResponse(BaseModel):
    nexus_id: str
    nexus_url: str
    title: str
    nexus_sig_public_key: str
    pqc_suite_version: str
    max_voucher_ttl_seconds: int
    checkin_policy: str = "open"
    mesh_roster: dict[str, Any]


class ConstellationResolveResponse(BaseModel):
    domain: str
    community_id: str | None = None
    api_base_url: str
    server_sig_fingerprint_sha384: str | None = None
    attested: bool = True
    locator_attestation: dict[str, Any] | None = None
    expires_at: int
    source_nexus_id: str


class MeshSyncRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    payload: dict[str, Any]
    signature: str = Field(min_length=1, max_length=8192)


class MeshSyncResponse(BaseModel):
    payload: dict[str, Any]
    signature: str
    accepted_tombstones: int = 0
    accepted_locators: int = 0


class MeshSelfNodeInfo(BaseModel):
    nexus_id: str
    url: str
    title: str
    pqc_suite_version: str


class MeshPeerStatusItem(BaseModel):
    nexus_id: str
    url: str
    status: Literal["online", "degraded", "unreachable"]
    last_sync_at: int | None = None
    latency_ms: int | None = None
    accept_failover: bool = True


class MeshStatusResponse(BaseModel):
    self_node: MeshSelfNodeInfo
    peers: list[MeshPeerStatusItem]
    generated_at: int
