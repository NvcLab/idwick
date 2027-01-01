# Upgrading & Migration Guide (`v0.8.x` / `v0.9.x` → `v1.0.0`)

This guide covers upgrading self-hosted **idwick** deployments from `v0.8.x` or `v0.9.x` to **`v1.0.0`**, including pre-migration backups, automatic schema migrations, KEK re-encryption across all 8 encrypted stores, post-upgrade verification, and rollback procedures.

---

## 1. SemVer `v1.0` Stability Guarantees

Starting with **`v1.0.0`**, idwick follows strict [Semantic Versioning 2.0.0](https://semver.org/):

- **Patch releases (`v1.0.x`):** Bug fixes, security patches, dependency updates, and non-breaking UX/documentation improvements. Safe for unattended rollouts.
- **Minor releases (`v1.x.0`):** Backward-compatible features, additive OpenAPI 3.1 fields/endpoints, additive config keys, and forward-compatible database migrations. Existing OIDC/OAuth 2.1 clients, SDKs (`@idwick/sdk@1.x`, `idwick==1.x`, `idwick-sdk@1.x`), and declarative `idwick config` manifests remain compatible.
- **Major releases (`v2.0.0`+):** Breaking API, config, or schema changes are reserved for major releases with advance deprecation notices and explicit migration tooling.
- **Zero telemetry:** `v1.0.0` preserves the zero phone-home telemetry invariant across all runtime modes and SDKs.

### Release Channels & 3-Minor Security Support

Choose the container tag matching your upgrade appetite:

| Channel | Docker Image Tag | What You Receive |
| :--- | :--- | :--- |
| **Security & bugfix patches only** *(conservative)* | `ghcr.io/nvclab/idwick:v1.0` | Only `v1.0.x` security backports and critical fixes — no new providers, modules, or schema migrations from `v1.1+` |
| **All compatible `v1.x` releases** *(standard)* | `ghcr.io/nvclab/idwick:v1` or `:latest` | All `v1.x` minor and patch releases (new providers/modules remain disabled by default until configured) |
| **Immutable GitOps pin** *(strict)* | `ghcr.io/nvclab/idwick:v1.0.0@sha256:...` | Exact pinned digest; upgrade via Renovate/Dependabot PRs |

Security fixes merged into `main` with the `security` label are automatically backported to the **latest 3 `release/X.Y` branches** by `.github/workflows/security-backport.yml`. Backport patch tags update only `:vX.Y.Z` and `:vX.Y`, never downgrading `:latest` or `:v1`.

---

## 2. Pre-Migration Checklist & Backups

Database schema migrations run automatically on startup via `sqlx::migrate!` (serialized with `pg_advisory_lock` on PostgreSQL so multi-replica rollouts are safe). **Always take a verified database backup before upgrading**, as SQL migrations are forward-only.

### A. PostgreSQL 16 / 17 / 18 (`docker-compose.yml` or external PostgreSQL)

```bash
# Default isolated Docker Compose stack (docker-compose.yml)
docker compose exec -T postgres pg_dump \
  -U "${POSTGRES_USER:-idwick}" \
  -d "${POSTGRES_DB:-idwick}" \
  --format=custom --no-owner --no-acl \
  > "idwick-pg-pre-v1.0.0-$(date -u +%Y%m%dT%H%M%SZ).dump"

# Verify the dump archive is readable
pg_restore --list "idwick-pg-pre-v1.0.0-"*.dump | head -n 20
```

For external PostgreSQL (`docker-compose.external.yml` or managed Postgres), run `pg_dump --format=custom --no-owner --no-acl "$DATABASE_URL" > backup.dump`.

### B. Single-File SQLite WAL (`docker-compose.sqlite.yml`)

Never copy a live SQLite WAL database with plain `cp` while `idwick` is writing (doing so can capture an inconsistent `-wal`/`-shm` pair). Use either a brief stop + WAL checkpoint or SQLite's online backup API:

```bash
# Option 1 (recommended): Stop idwick briefly, checkpoint WAL, and archive /data
docker compose -f docker-compose.sqlite.yml stop idwick
docker run --rm \
  -v idwick_data:/data:ro \
  -v "$PWD":/backup \
  alpine:3.21 tar -czf "/backup/idwick-sqlite-pre-v1.0.0-$(date -u +%Y%m%dT%H%M%SZ).tar.gz" -C /data .

# Option 2 (online, if sqlite3 CLI is available on the host volume):
sqlite3 /path/to/idwick.db ".backup '/path/to/idwick-pre-v1.0.0.db'"
```

### C. Export Declarative Non-Secret Configuration (Optional Snapshot)

```bash
docker compose exec idwick idwick config export --output idwick-config-pre-v1.0.0.yaml
```

---

## 3. Upgrading Docker Compose Deployments

### A. Isolated PostgreSQL 18 + Valkey 9 (`docker-compose.yml`)

1. Update `.env` to pin `v1.0.0`:

   ```dotenv
   IDWICK_IMAGE=ghcr.io/nvclab/idwick:v1.0.0
   ```

2. Optionally verify the image's SLSA build provenance and SPDX SBOM before starting:

   ```bash
   gh attestation verify oci://ghcr.io/nvclab/idwick:v1.0.0 --owner NvcLab
   ```

3. Pull and recreate `idwick`:

   ```bash
   docker compose pull idwick
   docker compose up -d idwick
   ```

### B. External PostgreSQL / Valkey (`docker-compose.external.yml`)

```bash
# Update IDWICK_IMAGE=ghcr.io/nvclab/idwick:v1.0.0 in .env, then:
docker compose -f docker-compose.external.yml pull idwick
docker compose -f docker-compose.external.yml up -d idwick
```

### C. Single-Container SQLite WAL (`docker-compose.sqlite.yml`)

```bash
# Update IDWICK_IMAGE=ghcr.io/nvclab/idwick:v1.0.0 in .env, then:
docker compose -f docker-compose.sqlite.yml pull idwick
docker compose -f docker-compose.sqlite.yml up -d idwick
```

---

## 4. Upgrading Helm Chart Deployments (Kubernetes)

1. Review chart value changes and verify your current release values:

   ```bash
   helm get values idwick -n idwick > idwick-values.yaml
   ```

2. Back up your PostgreSQL database (or SQLite PVC snapshot if running single-replica SQLite WAL).

3. Upgrade to chart `1.0.0` (`appVersion: 1.0.0`):

   ```bash
   helm upgrade idwick oci://ghcr.io/nvclab/charts/idwick \
     --version 1.0.0 \
     --namespace idwick \
     -f idwick-values.yaml
   ```

4. Monitor the rollout and inspect startup logs:

   ```bash
   kubectl rollout status deployment/idwick -n idwick
   kubectl logs -n idwick -l app.kubernetes.io/name=idwick --tail=50
   ```

> **Note for multi-replica clusters:** On PostgreSQL, the first pod acquires a `pg_advisory_lock` and applies any pending migrations while peer pods wait cleanly before serving `/ready`. Multi-replica deployments with `sqlite://` are blocked at Helm template render time.

---

## 5. What Changes Between `v0.8.x`, `v0.9.x`, and `v1.0.0`

| Upgrade Path | Schema Migrations | Operational Notes |
| :--- | :--- | :--- |
| **`v0.8.x` → `v1.0.0`** | Adds `personal_access_tokens`, `mcp_gateway_servers`, `mcp_gateway_bundles`, `mcp_gateway_bundle_assignments`, `user_mcp_connections`, and `oauth_clients` columns (`require_pushed_authorization_requests`, `allow_pat_introspection`, `dcr_*`). | Existing users, sessions, signing keys, clients, passkeys, TOTP seeds, and webhooks carry over seamlessly. PAR (`POST /oauth/par`), PATs (`idw_pat_...`), and MCP features are additive; Unified MCP Gateway (`MCP_GATEWAY_ENABLED`) and DCR (`MCP_DCR_MODE`) default to disabled. |
| **`v0.9.x` → `v1.0.0`** | No destructive schema changes; safe direct drop-in upgrade. | `idwick keys rotate-kek` and `idwick doctor` now cover all **8** KEK-encrypted stores (including `mcp_gateway_servers` and `user_mcp_connections`). |

---

## 6. Post-Upgrade Verification

Run the built-in diagnostic command with structured JSON output:

```bash
# Docker Compose
docker compose exec idwick idwick doctor --json

# Kubernetes
kubectl exec -n idwick deploy/idwick -- idwick doctor --json
```

Verify that:
- `database`, `cache` (Valkey or in-memory), `signing_keys`, and `kek_posture` report healthy (`ok`).
- `GET /health` and `GET /ready` return `200 OK`.
- `GET /.well-known/openid-configuration`, `GET /.well-known/oauth-authorization-server`, and `GET /api/v1/meta/capabilities` return `200 OK`.

---

## 7. Zero-Downtime KEK Rotation Across All 8 Stores

If `idwick doctor --json` reports rows on an older `kek_version` (or you are rotating `MASTER_ENCRYPTION_KEY` as part of your `v1.0.0` rollout), run `idwick keys rotate-kek`. As of `v1.0.0`, KEK rotation covers all **8** AES-256-GCM encrypted stores in bounded, idempotent `UnitOfWork` batches:

1. `signing_keys` (OIDC private signing keys)
2. `telegram_bots` (Telegram bot tokens)
3. `email_smtp_config` (Admin-managed SMTP password)
4. `webhook_endpoints` (HMAC-SHA256 webhook signing secrets)
5. `user_credentials` (`kind = 'totp'` MFA seeds)
6. `outbox_events` (`email.invite` and `security_alert.new_login` payloads)
7. `mcp_gateway_servers` (upstream MCP server encrypted credentials)
8. `user_mcp_connections` (per-user delegated MCP OAuth tokens)

```bash
# 1. Generate a new 256-bit KEK
docker compose exec idwick idwick keys generate-kek

# 2. Update env: increment KEK_VERSION, set MASTER_ENCRYPTION_KEY=<new>,
#    and keep PREVIOUS_MASTER_ENCRYPTION_KEYS="<old_ver>:<old_key>". Restart idwick.

# 3. Preview pending rows across all 8 stores
docker compose exec idwick idwick keys rotate-kek --dry-run --json

# 4. Re-encrypt all active rows (add --reencrypt-dead-letter if keeping dead-letter outbox rows)
docker compose exec idwick idwick keys rotate-kek --batch-size 200 --json

# 5. Confirm safe_to_remove_previous_keks=true and clean doctor output, then remove old KEK
docker compose exec idwick idwick doctor --json
```

See [`docs/operations.md`](operations.md) for full CLI flags and audit log details.

---

## 8. Rollback Procedure

### Case 1: Upgrading from `v0.9.x` → `v1.0.0` (no incompatible schema change)

Pin the previous image tag (`ghcr.io/nvclab/idwick:v0.9.0`) in `.env` or Helm values and redeploy:

```bash
# Docker Compose
docker compose up -d idwick

# Helm
helm rollback idwick -n idwick
```

### Case 2: Upgrading from `v0.8.x` → `v1.0.0` (new migrations were applied)

Because `v0.9`/`v1.0` adds new tables and columns tracked in `_sqlx_migrations`, rolling back to `v0.8.x` requires restoring your pre-migration backup:

1. Stop `idwick`:

   ```bash
   docker compose stop idwick
   ```

2. Restore the database:

   - **PostgreSQL:**
     ```bash
     docker compose exec -T postgres pg_restore \
       --clean --if-exists --no-owner --no-acl \
       -U "${POSTGRES_USER:-idwick}" \
       -d "${POSTGRES_DB:-idwick}" \
       < idwick-pg-pre-v1.0.0-*.dump
     ```
   - **SQLite WAL:** Replace the `/data` volume contents from your pre-upgrade `.tar.gz` or `.backup` file (remove any leftover `idwick.db-wal` / `idwick.db-shm` files from the newer run).

3. Pin `IDWICK_IMAGE=ghcr.io/nvclab/idwick:v0.8.0` and start `idwick`:

   ```bash
   docker compose up -d idwick
   docker compose exec idwick idwick doctor
   ```

---

## 9. SDK Upgrade Notes

When upgrading client applications to `v1.0.0`:

- **TypeScript:** `npm install @idwick/sdk@1.0.0`
- **Python / FastAPI:** `uv add "idwick[fastapi]==1.0.0"` (or `pip install "idwick[fastapi]==1.0.0"`)
- **Rust / Axum:** `idwick-sdk = { version = "1.0", features = ["axum"] }`

All three SDKs maintain wire compatibility with `v0.9.x` and `v1.0.0` servers, including RFC 9126 PAR, RFC 8707 `resource` indicators, RFC 9728 Protected Resource Metadata, and Personal Access Token (`idw_pat_...`) introspection.
