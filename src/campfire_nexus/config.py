"""Configuration and production guardrails for campfire-nexus."""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Literal

from pydantic import AliasChoices, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_WEAK_SECRET_MARKERS = frozenset(
    {
        "changeme",
        "change-me",
        "secret",
        "password",
        "dev-secret",
        "replace-me",
        "default",
        "test",
    }
)


def parse_allowlist(raw: str | tuple[str, ...] | list[str]) -> tuple[str, ...]:
    """Normalize comma-separated or sequence hostnames for NEXUS_ALLOWLIST."""
    items = raw.split(",") if isinstance(raw, str) else raw
    result: list[str] = []
    seen: set[str] = set()
    for item in items:
        norm = str(item).strip().lower()
        if norm.startswith("[") and norm.endswith("]"):
            norm = norm[1:-1]
        norm = norm.rstrip(".")
        if norm and norm not in seen:
            seen.add(norm)
            result.append(norm)
    return tuple(result)


def parse_trusted_proxy_cidrs(raw: str | tuple[str, ...] | list[str]) -> tuple[IPNetwork, ...]:
    """Parse comma-separated or sequence IPv4/IPv6 CIDR entries for trusted proxies."""
    items = raw.split(",") if isinstance(raw, str) else raw
    result: list[IPNetwork] = []
    seen: set[str] = set()
    for item in items:
        norm = str(item).strip()
        if not norm:
            continue
        network = ipaddress.ip_network(norm, strict=False)
        key = str(network)
        if key not in seen:
            seen.add(key)
            result.append(network)
    return tuple(result)


_HEX96_RE = re.compile(r"^[0-9a-f]{96}$")
MAX_NEXUS_PEERS = 16


def parse_nexus_peers(
    raw: str | list[dict[str, object]] | tuple[dict[str, object], ...],
) -> tuple[dict[str, object], ...]:
    """Parse and validate NEXUS_PEERS JSON list of trusted sibling supernodes."""
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return ()
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"NEXUS_PEERS must be valid JSON array: {exc}") from exc
    else:
        parsed = list(raw)
    if not isinstance(parsed, list):
        raise ValueError("NEXUS_PEERS must be a JSON array")
    if len(parsed) > MAX_NEXUS_PEERS:
        raise ValueError(f"NEXUS_PEERS supports at most {MAX_NEXUS_PEERS} peers")
    seen_ids: set[str] = set()
    result: list[dict[str, object]] = []
    for entry in parsed:
        if not isinstance(entry, dict):
            raise ValueError("Each NEXUS_PEERS entry must be an object")
        url = str(entry.get("url", "")).strip().rstrip("/")
        nexus_id = str(entry.get("nexus_id", "")).strip().lower()
        accept_failover = bool(entry.get("accept_failover", True))
        if not url or not (url.startswith("https://") or url.startswith("http://")):
            raise ValueError(f"Invalid peer url in NEXUS_PEERS: {url!r}")
        if not _HEX96_RE.fullmatch(nexus_id):
            raise ValueError(f"NEXUS_PEERS nexus_id must be 96 lowercase hex chars: {nexus_id!r}")
        if nexus_id in seen_ids:
            continue
        seen_ids.add(nexus_id)
        peer_entry: dict[str, object] = {
            "url": url,
            "nexus_id": nexus_id,
            "accept_failover": accept_failover,
        }
        if "trust_bans" in entry and entry["trust_bans"] is not None:
            peer_entry["trust_bans"] = bool(entry["trust_bans"])
        result.append(peer_entry)
    return tuple(result)


class NexusSettings(BaseSettings):
    """Environment-driven settings for Campfire Nexus."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=True,
    )

    NEXUS_ENVIRONMENT: Literal["development", "production", "test"] = "development"
    debug: bool = Field(
        default=False,
        validation_alias=AliasChoices("NEXUS_DEBUG", "debug"),
    )
    NEXUS_DATABASE_URL: str = "sqlite:///./campfire_nexus.db"
    NEXUS_SECRET_KEY: str = ""
    NEXUS_ADMIN_TOKEN: str = ""
    NEXUS_ALLOWLIST: str = ""
    NEXUS_MAX_CARD_TTL_SECONDS: int = Field(default=86400, ge=60, le=86400)
    NEXUS_CLOCK_SKEW_SECONDS: int = Field(default=300, ge=30, le=600)
    NEXUS_CALLBACK_TIMEOUT_SECONDS: float = Field(default=8.0, ge=0.5, le=10.0)
    NEXUS_CALLBACK_MAX_BYTES: int = Field(default=512 * 1024, ge=1024, le=512 * 1024)
    NEXUS_TRUST_PROXY_HEADERS: bool = False
    NEXUS_TRUSTED_PROXY_CIDRS: str = ""
    NEXUS_AUTO_CREATE_TABLES: bool = False
    NEXUS_RATE_LIMIT_CHECKIN_PER_MINUTE: int = Field(default=30, ge=0, le=10_000)
    NEXUS_RATE_LIMIT_MIGRATE_PER_MINUTE: int = Field(default=10, ge=0, le=10_000)
    NEXUS_RATE_LIMIT_TELEMETRY_PER_MINUTE: int = Field(default=60, ge=0, le=10_000)
    NEXUS_RATE_LIMIT_DIRECTORY_PER_MINUTE: int = Field(default=120, ge=0, le=10_000)
    NEXUS_RATE_LIMIT_TELEMETRY_SUMMARY_PER_MINUTE: int = Field(default=60, ge=0, le=10_000)
    NEXUS_RATE_LIMIT_REPORT_PER_MINUTE: int = Field(default=15, ge=0, le=10_000)
    NEXUS_RATE_LIMIT_UNLIST_PER_MINUTE: int = Field(default=20, ge=0, le=10_000)
    NEXUS_RATE_LIMIT_ADMIN_PER_MINUTE: int = Field(default=5, ge=0, le=10_000)
    NEXUS_RATE_LIMIT_RESOLVE_PER_MINUTE: int = Field(default=60, ge=0, le=10_000)
    NEXUS_RATE_LIMIT_MESH_SYNC_PER_MINUTE: int = Field(default=60, ge=0, le=10_000)
    NEXUS_RATE_LIMIT_INFO_PER_MINUTE: int = Field(default=60, ge=0, le=10_000)
    NEXUS_ROSTER_CACHE_TTL_SECONDS: int = Field(default=300, ge=5, le=3600)
    NEXUS_TRUST_PEER_BANS: bool = True
    NEXUS_PUBLIC_URL: str = ""
    NEXUS_PEERS: str = ""
    NEXUS_CONSTELLATION_VOUCHER_TTL_SECONDS: int = Field(default=21600, ge=300, le=43200)
    NEXUS_MESH_SYNC_INTERVAL_SECONDS: float = Field(default=60.0, ge=2.0, le=3600.0)
    NEXUS_CHECKIN_POLICY: Literal["open", "invite_token", "manual_approval", "allowlist"] = "open"
    NEXUS_MAX_DOMAINS_PER_IP_PREFIX: int = Field(default=5, ge=0, le=10_000)
    telemetry_daily_quota_per_ip: int = Field(
        default=24,
        ge=0,
        le=100_000,
        validation_alias=AliasChoices(
            "NEXUS_TELEMETRY_DAILY_QUOTA_PER_IP",
            "telemetry_daily_quota_per_ip",
        ),
    )
    reports_daily_quota_per_ip: int = Field(
        default=10,
        ge=0,
        le=100_000,
        validation_alias=AliasChoices(
            "NEXUS_REPORTS_DAILY_QUOTA_PER_IP",
            "reports_daily_quota_per_ip",
        ),
    )
    NEXUS_SNAPSHOT_CACHE_TTL_SECONDS: float = Field(default=8.0, ge=0.0, le=60.0)
    NEXUS_OWNERSHIP_CACHE_TTL_SECONDS: int = Field(default=12 * 3600, ge=0, le=86400)
    NEXUS_REAPER_INTERVAL_SECONDS: float = Field(default=300.0, ge=1.0, le=3600.0)
    NEXUS_TITLE: str = "Campfire Nexus"

    @field_validator("NEXUS_DATABASE_URL")
    @classmethod
    def _validate_db_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("NEXUS_DATABASE_URL must not be empty")
        return cleaned

    @field_validator("NEXUS_TRUSTED_PROXY_CIDRS")
    @classmethod
    def _validate_trusted_proxy_cidrs(cls, value: str) -> str:
        # Fail fast at startup on malformed CIDR entries.
        parse_trusted_proxy_cidrs(value)
        return value.strip()

    @field_validator("NEXUS_PEERS")
    @classmethod
    def _validate_nexus_peers(cls, value: str) -> str:
        parse_nexus_peers(value)
        return value.strip()

    @model_validator(mode="after")
    def _validate_production_guardrails(self) -> NexusSettings:
        if self.NEXUS_ENVIRONMENT == "production":
            if len(self.NEXUS_SECRET_KEY.strip()) < 32:
                raise ValueError(
                    "NEXUS_SECRET_KEY must be at least 32 characters in production"
                )
            if self.NEXUS_SECRET_KEY.strip().lower() in _WEAK_SECRET_MARKERS:
                raise ValueError("NEXUS_SECRET_KEY must not be a placeholder value in production")
            if len(self.NEXUS_ADMIN_TOKEN.strip()) < 24:
                raise ValueError(
                    "NEXUS_ADMIN_TOKEN must be at least 24 characters in production"
                )
            if self.NEXUS_ADMIN_TOKEN.strip().lower() in _WEAK_SECRET_MARKERS:
                raise ValueError("NEXUS_ADMIN_TOKEN must not be a placeholder value in production")
            if self.NEXUS_ALLOWLIST.strip():
                raise ValueError(
                    "NEXUS_ALLOWLIST must be empty in production to enforce HTTPS & public IPs"
                )
        return self

    @property
    def allowlist_tuple(self) -> tuple[str, ...]:
        return parse_allowlist(self.NEXUS_ALLOWLIST)

    @property
    def trusted_proxy_cidrs_tuple(self) -> tuple[IPNetwork, ...]:
        return parse_trusted_proxy_cidrs(self.NEXUS_TRUSTED_PROXY_CIDRS)

    @property
    def peers_tuple(self) -> tuple[dict[str, object], ...]:
        return parse_nexus_peers(self.NEXUS_PEERS)

    @model_validator(mode="after")
    def _validate_peer_https_in_prod(self) -> NexusSettings:
        if self.NEXUS_ENVIRONMENT == "production":
            for peer in self.peers_tuple:
                if not str(peer["url"]).startswith("https://"):
                    raise ValueError("NEXUS_PEERS entries must use https:// in production")
            if self.NEXUS_PUBLIC_URL.strip() and not self.NEXUS_PUBLIC_URL.strip().startswith(
                "https://"
            ):
                raise ValueError("NEXUS_PUBLIC_URL must use https:// in production")
        return self
