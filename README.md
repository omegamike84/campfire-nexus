# Campfire Nexus

Open-source (`Apache-2.0`) discovery directory, default **Campsite Relay**, and anonymous zero-PII telemetry service for **Campfire**.

## Privacy & Security Posture

- **PQ-Signed Server Cards (`PROTOCOL.md` v0.11):** Every listing is verified with Hybrid **`Ed25519 + ML-DSA-65`** (OpenSSL 3.5+ / FIPS 204) over canonical compact JSON prefixed with `campfire-server-card-v1|`.
- **SSRF-Hardened Ownership Verification:** On check-in, Nexus calls back to `https://<domain>/api/v1/info` through a DNS-pinned `httpcore` transport (`follow_redirects=False`, 512 KiB cap, blocking loopback/private/CGNAT/link-local/metadata/obfuscated IPs) to confirm `home_domain`, `federation_enabled: true`, and an exact `server_sig_public_key` match.
- **Zero-PII Telemetry:** `POST /api/v1/nexus/telemetry` enforces `extra="forbid"` and accepts only an anonymous 32-hex `install_hash`, server version, OS/arch, active room count, coarse occupancy bucket (`"0" | "1-5" | "6-15" | "16-50" | "51+"`), and a deduplicated list of feature flag names (`list[str]`, up to 32 items matching `^[A-Za-z0-9_-]{1,48}$`). IP addresses, domains, usernames, and channel names are rejected with `422`.
- **Strictly Private Admin Contact:** Optional operator contact info submitted during check-in is encrypted at rest with **`AES-256-GCM`** under **`HKDF-SHA384(NEXUS_SECRET_KEY, "campfire-nexus-contact-v1")`** in the internal `admin_contacts_internal` table. It is never exposed on any public JSON endpoint or HTML page and is accessible only via `GET /api/v1/nexus/admin/listings/{domain}/contact` with `Authorization: Bearer <NEXUS_ADMIN_TOKEN>`.
- **Automatic TTL Expiry & Self-Unlist:** Server cards expire automatically when `expires_at <= now` (max TTL `86400s`). Operators can immediately remove their listing via a PQ-signed `DELETE /api/v1/nexus/listings/{domain}` proof with nonce replay protection.
- **Strict Web UI CSP:** `GET /` serves static assets with `Content-Security-Policy: default-src 'self'`, zero external CDNs, and `textContent`-only DOM rendering.

## Self-Hosting (Docker Compose)

```bash
export POSTGRES_PASSWORD=$(openssl rand -hex 24)
export NEXUS_SECRET_KEY=$(openssl rand -hex 32)
export NEXUS_ADMIN_TOKEN=$(openssl rand -hex 32)
docker compose up -d --build
docker compose exec nexus alembic upgrade head
```

Place a TLS 1.3 reverse proxy (e.g., Caddy 2.10+ with `X25519MLKEM768`) in front of `127.0.0.1:8080`.

## Environment Variables

| Variable | Default | Notes |
| --- | --- | --- |
| `NEXUS_ENVIRONMENT` | `development` | Set to `production` to enforce secret/token/allowlist guardrails. |
| `NEXUS_DATABASE_URL` | `sqlite:///./campfire_nexus.db` | SQLite or PostgreSQL (`postgresql+psycopg://...`). |
| `NEXUS_SECRET_KEY` | *(empty)* | Required in production (`>= 32` chars). Derives `AES-256-GCM` key for private admin contacts. |
| `NEXUS_ADMIN_TOKEN` | *(empty)* | Required in production (`>= 24` chars). Bearer token for admin moderation endpoints. |
| `NEXUS_ALLOWLIST` | *(empty)* | Comma-separated hostnames allowed for non-HTTPS / private callbacks in dev/test only (must be empty in production). |
| `NEXUS_MAX_CARD_TTL_SECONDS` | `86400` | Maximum allowed Server Card lifetime (`60..86400`). |
| `NEXUS_CLOCK_SKEW_SECONDS` | `300` | Maximum clock skew for `issued_at` and unlist timestamps. |
| `NEXUS_TRUST_PROXY_HEADERS` | `false` | Trust `X-Forwarded-For` for in-memory rate limiting when behind a reverse proxy. |
| `NEXUS_AUTO_CREATE_TABLES` | `false` | Dev/test helper; use `alembic upgrade head` in production. |

## API Overview

| Method & Path | Auth | Purpose |
| --- | --- | --- |
| `GET /healthz` | Public | Liveness and database connectivity check. |
| `GET /` | Public | Web directory, mutual Portal trails, telemetry dashboard & abuse report form. |
| `POST /api/v1/nexus/checkin` | PQ Card + Origin Callback | Verify and upsert a PQ-signed Server Card (optional encrypted `admin_contact`). |
| `DELETE /api/v1/nexus/listings/{domain}` | PQ Proof | Self-unlist using `{action:"unlist", domain, timestamp, nonce, signature}` under `campfire-nexus-unlist-v1\|`. |
| `GET /api/v1/nexus/directory` | Public | Campsite Relay JSON API (`?q=`, `?tag=`, `?theme=`, `?min_open_seats=`, `?limit=`, `?offset=`). |
| `POST /api/v1/nexus/telemetry` | Public (Zero-PII) | Submit anonymous heartbeat (`extra="forbid"`). |
| `GET /api/v1/nexus/telemetry/summary` | Public | Aggregate telemetry counts and histograms. |
| `POST /api/v1/nexus/reports` | Public (Rate-limited) | File an abuse report for moderation review. |
| `GET /api/v1/nexus/admin/reports` | Bearer Admin Token | List abuse reports. |
| `POST /api/v1/nexus/admin/listings/{domain}/delist` | Bearer Admin Token | Delist an abusive server (blocks future check-ins with `403`). |
| `POST /api/v1/nexus/admin/listings/{domain}/relist` | Bearer Admin Token | Re-enable a previously delisted server. |
| `GET /api/v1/nexus/admin/listings/{domain}/contact` | Bearer Admin Token | Decrypt and retrieve a listing's private admin contact. |

## Local Development & Tests

Requires Python 3.12+ and OpenSSL 3.5+ (Debian Trixie ships OpenSSL 3.5+ natively).

```bash
ruff check src tests
PYTHONPATH=src pytest -v tests
```

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
