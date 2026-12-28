"""Configuration and production guardrails for campfire-nexus."""

from __future__ import annotations

import ipaddress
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
