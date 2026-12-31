# Campfire Nexus

Open-source (`Apache-2.0`) discovery directory, **Campsite Relay**, **Constellation Supernode Mesh**, and zero-PII telemetry service for **Campfire**.

- **Current Milestone:** Phase 22 Complete (Attested Locator Resolution, Keyset-Paginated Signed Mesh Sync, Optional Caddy Profile)
- **Protocol:** `campfire-server/PROTOCOL.md` v0.25
- **Alembic Head:** `0007_phase22_mesh_v2`

---

## Privacy, Constellation Mesh, and Security Posture

- **PQ-Signed Server Cards (`PROTOCOL.md` v0.25):** Nexus verifies every listing with Hybrid **`Ed25519 + ML-DSA-65`** (OpenSSL 3.5+ / FIPS 204). It signs canonical compact JSON prefixed with `campfire-server-card-v1|`.
- **Constellation Supernode Mesh (Phases 19 and 20):** Nexus operates as a DNS-style locator and voucher hub for non-peered federated DMs. Sibling supernodes configured in `NEXUS_PEERS` exchange 1-hop `ConstellationMeshRoster` snapshots over `/api/v1/nexus/mesh/sync`. Each mesh entry carries a PQ-signed locator attestation (`CONSTELLATION_LOCATOR_ATTESTATION_SIG_DOMAIN`) and LWW `relisted_at` vs `delisted_at` timestamps.
- **Unlisted Constellation Participation:** Servers can opt into Constellation DMs (`allow_constellation_dms=true`) without appearing in the public Campsite Relay directory. Nexus issues short-lived PQ-signed `ConstellationVoucher` proofs (`6h` default TTL) without exposing client IP addresses.
- **Connected Supernodes Dashboard (`#constellation`):** The built-in web UI displays live health, verified `nexus_id` fingerprints, and sync status for connected peer supernodes through `GET /api/v1/nexus/mesh/status`.
- **Community Migration and Scale Indexes (Phases 15 and 16):** Supports PQ-signed `DomainMigrationCertificate` handoffs (`POST /api/v1/nexus/migrate`) and indexed PostgreSQL directory filtering (`open_seats`, JSONB GIN tags, and `tsvector` search).
- **SSRF-Hardened Ownership Check (12h Cache):** On check-in, Nexus fetches `https://<domain>/api/v1/info` through a DNS-pinned `httpcore` transport. It sets `follow_redirects=False` and caps responses at `512 KiB`. It blocks loopback, private, CGNAT, link-local, metadata, obfuscated IPv4, `%zone_id`, and IPv6 transition addresses (`NAT64`, `Teredo`, `6to4`). It confirms `home_domain`, `federation_enabled: true`, and `server_sig_public_key`. It caches verified tuples for 12 hours (`NEXUS_OWNERSHIP_CACHE_TTL_SECONDS`) and checks again if the URL or key changes.
- **Zero-PII Telemetry and SQL Aggregation:** `POST /api/v1/nexus/telemetry` enforces `extra="forbid"`. It accepts only a 32-hex `install_hash`, server version, OS/arch, active room count, occupancy bucket (`"0" | "1-5" | "6-15" | "16-50" | "51+"`), and up to 32 feature flag names (`^[A-Za-z0-9_-]{1,48}$`). It rejects IPs, domains, usernames, and channel names with `422`. `GET /api/v1/nexus/telemetry/summary` aggregates counts in SQL behind a short snapshot cache.
- **Private Admin Contact:** Nexus encrypts optional operator contact info at rest with **`AES-256-GCM`** under **`HKDF-SHA384(NEXUS_SECRET_KEY, "campfire-nexus-contact-v1")`**. Public endpoints and HTML never show it. Only `GET /api/v1/nexus/admin/listings/{domain}/contact` returns it with `Authorization: Bearer <NEXUS_ADMIN_TOKEN>`.
- **Automatic Expiry, Reaper, and Self-Unlist:** Server cards expire when `expires_at <= now` (max TTL `86400s`). A 5-minute reaper (`NEXUS_REAPER_INTERVAL_SECONDS`) deletes expired `active` listings (keeps `delisted` bans), expired nonces, telemetry older than 30 days, and reports older than 90 days. Operators can remove a listing with a PQ-signed `DELETE /api/v1/nexus/listings/{domain}` proof and nonce.
- **Scale, Rate Limits, and Proxy Trust:** Nexus computes mutual portal edges in `O(N * degree)` with adjacency sets. It caches `/directory` and `/telemetry/summary` (`NEXUS_SNAPSHOT_CACHE_TTL_SECONDS`, default `8s`). Non-SQLite databases use `pool_size=15, max_overflow=20, pool_pre_ping=True`. Nexus reads client IP from `request.client.host` unless the peer IP is in `NEXUS_TRUSTED_PROXY_CIDRS` (rightmost non-trusted `X-Forwarded-For` hop). All `/api/v1/nexus/admin/*` endpoints enforce `5/min/IP` before checking the token.
- **Strict CSP and Docs Gate:** `GET /` serves static files with `Content-Security-Policy: default-src 'self'`, no external CDNs, and `textContent`-only DOM writes. `/api/*` and `/healthz` emit `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`. `/api/docs`, `/api/redoc`, and `/api/openapi.json` return `404` unless `NEXUS_DEBUG=true`.

---

## Requirements

- **Docker Compose deployment:** Docker Engine and Docker Compose v2.
- **Local Python install:** Python `3.12+` and OpenSSL `3.5+` (Debian Trixie includes OpenSSL 3.5+).

---

## Clone the Repository

Clone `campfire-nexus` (`main` for releases, or `dev` for active development):

```bash
git clone --branch main https://github.com/omegamike84/campfire-nexus.git
cd campfire-nexus
```

To use a specific release tag instead of `main`, run `git checkout <release-tag>`.

---

## Install and Compile

### Production (Docker Compose)

1. Generate required secrets:

```bash
export POSTGRES_PASSWORD=$(openssl rand -hex 24)
export NEXUS_SECRET_KEY=$(openssl rand -hex 32)
export NEXUS_ADMIN_TOKEN=$(openssl rand -hex 32)
```

2. Optional: Set `NEXUS_PUBLIC_URL` and `NEXUS_PEERS` (JSON array of trusted peer supernodes) to join a Constellation Mesh.
3. Build and start the containers:

```bash
docker compose up -d --build
```

The container runs `alembic upgrade head` on startup. Set `NEXUS_AUTO_MIGRATE=false` to run migrations manually with `docker compose exec nexus alembic upgrade head`.

4. Put a TLS 1.3 reverse proxy (for example, Caddy 2.10+ with `X25519MLKEM768`) in front of `127.0.0.1:8080`, or enable the bundled optional `caddy` profile (`Caddyfile.example`):

```bash
export NEXUS_DOMAIN=nexus.example.org
export NEXUS_TRUSTED_PROXY_CIDRS=172.29.0.10/32
export FORWARDED_ALLOW_IPS=172.29.0.10
docker compose --profile caddy up -d --build
```

5. If using a host reverse proxy instead of the bundled `caddy` profile, set `NEXUS_TRUSTED_PROXY_CIDRS` to your proxy IP or CIDR (for example, `127.0.0.1/32` or the Docker bridge gateway) and matching `FORWARDED_ALLOW_IPS`. Note: `NEXUS_TRUST_PROXY_HEADERS=true` without `NEXUS_TRUSTED_PROXY_CIDRS` ignores `X-Forwarded-For`.
6. Check service health:

```bash
curl -fsS http://127.0.0.1:8080/healthz
```

### Localhost Testing with a Dev `campfire-server`

In `production` mode, Nexus rejects `NEXUS_ALLOWLIST` and blocks loopback or self-signed callbacks. Use `development` mode for localhost tests:

```bash
export POSTGRES_PASSWORD=$(openssl rand -hex 24)
export NEXUS_SECRET_KEY=$(openssl rand -hex 32)
export NEXUS_ADMIN_TOKEN=$(openssl rand -hex 32)
export NEXUS_ENVIRONMENT=development
export NEXUS_ALLOWLIST=localhost,127.0.0.1
docker compose up -d --build
docker compose exec nexus alembic upgrade head
```

### Local Python Install (Development)

1. Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

2. Install the package in editable mode:

```bash
pip install -e .
```

3. Run lint and tests:

```bash
ruff check src tests
PYTHONPATH=src pytest -v tests
```

---

## Upgrade After a Release

### Docker Compose Upgrade

1. Back up the PostgreSQL database:

```bash
docker compose exec -T postgres \
  pg_dump -U "${POSTGRES_USER:-nexus}" "${POSTGRES_DB:-nexus}" \
  | gzip -c > "./nexus-pre-upgrade-$(date -u +%Y%m%dT%H%M%SZ).sql.gz"
```

2. Fetch and pull the latest `main` branch (or check out a release tag):

```bash
git fetch origin
git checkout main
git pull --ff-only origin main
```

To upgrade to a tagged release instead, run `git checkout <release-tag>`.

3. Pull base images, rebuild, and restart the containers:

```bash
docker compose pull postgres
docker compose up -d --build
```

4. If you set `NEXUS_AUTO_MIGRATE=false`, run migrations manually:

```bash
docker compose exec nexus alembic upgrade head
```

5. Check service health and mesh status:

```bash
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8080/api/v1/nexus/mesh/status
```

### Local Python Upgrade

1. Stop the running Uvicorn process.
2. Pull the latest `main` branch:

```bash
git fetch origin
git checkout main
git pull --ff-only origin main
```

3. Activate your virtual environment and upgrade the package:

```bash
source .venv/bin/activate
pip install --upgrade -e .
```

4. Run database migrations and tests:

```bash
alembic upgrade head
PYTHONPATH=src pytest -v tests
```

5. Start Uvicorn again.

---

## Environment Variables

| Variable | Default | Notes |
| --- | --- | --- |
| `NEXUS_ENVIRONMENT` | `development` | Set to `production` to enforce secret, token, and allowlist checks. `docker-compose.yml` defaults to `production`. |
| `NEXUS_DEBUG` | `false` | Set to `true` to enable `/api/docs`, `/api/redoc`, and `/api/openapi.json`. Keep `false` in production. |
| `NEXUS_DATABASE_URL` | `sqlite:///./campfire_nexus.db` | SQLite or PostgreSQL (`postgresql+psycopg://...`). Non-SQLite uses `pool_size=15, max_overflow=20`. |
| `NEXUS_SECRET_KEY` | *(empty)* | Required in production (`>= 32` chars). Derives the `AES-256-GCM` key for admin contacts and signing key sealing. |
| `NEXUS_ADMIN_TOKEN` | *(empty)* | Required in production (`>= 24` chars). Bearer token for admin endpoints. |
| `NEXUS_PUBLIC_URL` | *(empty)* | Public HTTPS URL of this Nexus supernode for Constellation vouchers and mesh roster headers. |
| `NEXUS_PEERS` | *(empty)* | JSON array of up to 16 trusted sibling supernodes (`[{"url":"https://...","nexus_id":"<96-hex>","accept_failover":true}]`). |
| `NEXUS_CONSTELLATION_VOUCHER_TTL_SECONDS` | `21600` | Constellation voucher lifetime (`300..43200` seconds; default `6h`). |
| `NEXUS_MESH_SYNC_INTERVAL_SECONDS` | `60.0` | Background 1-hop mesh sync interval (`2..3600` seconds). |
| `NEXUS_ALLOWLIST` | *(empty)* | Comma-separated hostnames allowed for non-HTTPS or private callbacks in dev/test only. Keep empty in production. |
| `NEXUS_TRUSTED_PROXY_CIDRS` | *(empty)* | Comma-separated IPv4/IPv6 CIDRs of trusted proxies allowed to send `X-Forwarded-For`. Leave empty for direct access. |
| `NEXUS_MAX_CARD_TTL_SECONDS` | `86400` | Maximum Server Card lifetime (`60..86400`). |
| `NEXUS_CLOCK_SKEW_SECONDS` | `300` | Maximum clock skew for `issued_at` and unlist timestamps. |
| `NEXUS_SNAPSHOT_CACHE_TTL_SECONDS` | `8.0` | In-memory cache TTL (`0..60s`) for `/directory` and `/telemetry/summary`. |
| `NEXUS_OWNERSHIP_CACHE_TTL_SECONDS` | `43200` | Verified ownership callback cache TTL (`12h`). Checks again if URL or key changes. |
| `NEXUS_REAPER_INTERVAL_SECONDS` | `300.0` | Reaper interval (`5m`) for expired listings, nonces, telemetry older than 30 days, and reports older than 90 days. |
| `NEXUS_RATE_LIMIT_*_PER_MINUTE` | `30`/`60`/`120`/`60`/`15`/`20`/`5`/`60`/`60` | Per-IP limits for `CHECKIN`, `TELEMETRY`, `DIRECTORY`, `TELEMETRY_SUMMARY`, `REPORT`, `UNLIST`, `ADMIN`, `RESOLVE`, and `MESH_SYNC`. |
| `NEXUS_AUTO_CREATE_TABLES` | `false` | Dev/test helper. Use `alembic upgrade head` in production. |
| `NEXUS_AUTO_MIGRATE` | `true` *(Docker)* | Runs `alembic upgrade head` on container startup. Set `false` for manual migrations. |

---

## API Overview

| Method and Path | Auth | Purpose |
| --- | --- | --- |
| `GET /healthz` | Public | Checks liveness and database access. |
| `GET /` | Public | Shows the web directory, mutual Portal trails, `#constellation` supernode dashboard, telemetry dashboard, and report form. |
| `GET /api/v1/nexus/info` | Public | Returns Nexus identity, `nexus_id` (`SHA-384`), Hybrid PQ public key, and Constellation capabilities. |
| `POST /api/v1/nexus/checkin` | PQ Card + Origin Callback | Verifies and saves a PQ-signed Server Card (with optional encrypted `admin_contact` and `allow_constellation_dms`). |
| `POST /api/v1/nexus/migrate` | PQ Migration Cert | Applies a PQ-signed `DomainMigrationCertificate` for community domain handoff. |
| `DELETE /api/v1/nexus/listings/{domain}` | PQ Proof | Removes a listing with `{action:"unlist", domain, timestamp, nonce, signature}` under `campfire-nexus-unlist-v1\|`. |
| `GET /api/v1/nexus/directory` | Public | Campsite Relay JSON API (`?q=`, `?tag=`, `?theme=`, `?min_open_seats=`, `?limit=`, `?offset=`). |
| `POST /api/v1/nexus/constellation/resolve` | PQ Signed Request | Resolves a target server across local or 1-hop mesh entries and issues a signed `ConstellationVoucher`. |
| `POST /api/v1/nexus/mesh/sync` | PQ Signed Peer Request | Exchanges 1-hop `ConstellationMeshRoster` snapshots with PQ-signed locator attestations and LWW `relisted_at` timestamps. |
| `GET /api/v1/nexus/mesh/status` | Public | Returns local supernode identity and connected peer supernode health for the `#constellation` UI. |
| `POST /api/v1/nexus/telemetry` | Public (Zero-PII) | Accepts an anonymous heartbeat (`extra="forbid"`). |
| `GET /api/v1/nexus/telemetry/summary` | Public | Returns aggregate telemetry counts and histograms. |
| `POST /api/v1/nexus/reports` | Public (Rate-limited) | Submits an abuse report. |
| `GET /api/v1/nexus/admin/reports` | Bearer Admin Token | Lists abuse reports. |
| `POST /api/v1/nexus/admin/listings/{domain}/delist` | Bearer Admin Token | Delists an abusive server and blocks future check-ins with `403`. |
| `POST /api/v1/nexus/admin/listings/{domain}/relist` | Bearer Admin Token | Re-enables a delisted server and updates `relisted_at` for LWW mesh sync. |
| `GET /api/v1/nexus/admin/listings/{domain}/contact` | Bearer Admin Token | Decrypts and returns a listing's private admin contact. |

---

## License

Apache License 2.0 — see [`LICENSE`](./LICENSE).
