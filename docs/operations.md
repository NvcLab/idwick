# Operations Runbook

Operational CLI workflows for self-hosted **idwick** deployments (PostgreSQL 16+ or single-file SQLite WAL).

---

## 1. Zero-Downtime KEK Rotation (`idwick keys rotate-kek`)

idwick encrypts sensitive data at rest with AES-256-GCM bound to a versioned Key Encryption Key (`KEK_VERSION`) across eight stores:

1. `signing_keys` (asymmetric OIDC private signing keys)
2. `telegram_bots` (Telegram bot tokens)
3. `email_smtp_config` (Admin-managed SMTP password, when set)
4. `webhook_endpoints` (HMAC-SHA256 webhook signing secrets)
5. `user_credentials` (`kind = 'totp'` MFA seeds)
6. `outbox_events` (`email.invite` and `security_alert.new_login` encrypted payloads)
7. `mcp_gateway_servers` (upstream MCP server encrypted credentials, when set)
8. `user_mcp_connections` (per-user delegated MCP OAuth credentials)

### Rotation procedure

1. **Generate a new 256-bit KEK:**

   ```bash
   idwick keys generate-kek
   ```

2. **Deploy the new KEK alongside the previous key(s):**
   Set the new key as `MASTER_ENCRYPTION_KEY`, increment `KEK_VERSION`, and keep the previous key(s) in `PREVIOUS_MASTER_ENCRYPTION_KEYS` (`<version>:<key>`, comma-separated or JSON map) so running instances can decrypt legacy rows while encrypting all new writes under the new version:

   ```bash
   MASTER_ENCRYPTION_KEY="<new-256-bit-key>"
   KEK_VERSION=2
   PREVIOUS_MASTER_ENCRYPTION_KEYS="1:<old-256-bit-key>"
   ```

   *(YAML alternative: `crypto.kek_version: 2` and `crypto.previous_encryption_keys: { 1: "<old-256-bit-key>" }`.)*

3. **Inspect current KEK posture with `idwick doctor`:**

   ```bash
   idwick doctor
   ```

   When legacy rows exist, `doctor` prints a `[WARN]` line with exact per-store counts.

4. **Preview the rotation (`--dry-run`):**

   ```bash
   idwick keys rotate-kek --dry-run --json
   ```

5. **Re-encrypt all active stores in bounded, idempotent batches:**

   ```bash
   idwick keys rotate-kek --batch-size 200
   ```

   If `dead_letter` outbox events remain on an older `kek_version` and you intend to retry them later, include `--reencrypt-dead-letter`:

   ```bash
   idwick keys rotate-kek --batch-size 200 --reencrypt-dead-letter --json
   ```

   Re-running `idwick keys rotate-kek` is idempotent (`0` rows updated). Each live rotation records a `keys.kek_rotated` audit log entry with safe per-store counts (zero secret material).

6. **Verify and remove the old KEK:**
   Once `rotate-kek` reports `safe_to_remove_previous_keks: true` and `idwick doctor` prints `[OK] KEK encryption posture: all encrypted rows use active kek_version=2`, remove the old key from `PREVIOUS_MASTER_ENCRYPTION_KEYS`.

---

## 2. Declarative Configuration Export & Import (GitOps)

`idwick config export` and `idwick config import` manage versioned (`schema_version: 1`) **strictly non-secret** instance configuration:

- `oauth_clients` (metadata, grants, scopes, redirect URIs including RFC 8252 native reverse-DNS schemes, custom claims, step-up defaults — **never** `client_secret_hash`)
- `governance_settings` (registration mode, email domain allowlist, step-up age, login alert settings, GDPR export/deletion settings)
- `email_smtp` (SMTP host, port, TLS mode, sender metadata — **never** SMTP passwords)
- `webhook_endpoints` (`url`, `events`, `enabled` — **never** HMAC signing secrets)

Users, sessions, signing keys, Telegram bots, registration invites, and `audit_logs` are **never** exported or deleted.

### Exporting configuration

```bash
# Export YAML to stdout (default format, deterministically sorted for clean Git diffs)
idwick config export

# Export to a file (format inferred from extension or overridden with --format)
idwick config export --output idwick-instance.yaml
idwick config export --format json --output idwick-instance.json
```

### Example declarative manifest (`schema_version: 1`)

```yaml
schema_version: 1
oauth_clients:
  - client_id: grafana
    name: Grafana
    is_public: false
    redirect_uris:
      - https://grafana.example.com/login/generic_oauth
    post_logout_redirect_uris:
      - https://grafana.example.com/
    allowed_scopes:
      - openid
      - profile
      - email
      - roles
    allowed_grants:
      - authorization_code
      - refresh_token
    signing_algorithm: EdDSA
    # Optional import-only env pointer for NEW confidential clients (never exported):
    client_secret_env: GRAFANA_OIDC_CLIENT_SECRET
governance_settings:
  registration_mode: invite_only
  allowed_email_domains:
    - example.com
  allow_existing_users_outside_domains: true
  sensitive_action_max_age_secs: 300
  security_alerts_enabled: true
  security_alerts_revoke_link_ttl_secs: 86400
  security_alerts_cooldown_secs: 300
  privacy_data_export_enabled: true
  privacy_account_deletion_mode: grace_period
  privacy_deletion_grace_period_days: 14
email_smtp:
  enabled: true
  host: smtp.example.com
  port: 587
  tls_mode: starttls
  username: noreply@example.com
  from_address: noreply@example.com
  from_name: idwick
  timeout_secs: 15
  magic_link_enabled: true
  otp_enabled: true
  # Optional import-only env pointer (existing stored SMTP password is preserved when omitted):
  # password_env: SMTP_PASSWORD
webhook_endpoints:
  - url: https://hooks.example.com/idwick
    events:
      - user.created
      - session.revoked
    enabled: true
    # Optional import-only env pointer for NEW webhooks (never exported):
    signing_secret_env: IDWICK_WEBHOOK_SECRET
```

### Importing configuration

1. **Preview changes (`--dry-run`):**
   Validates every URI, SSRF rule, governance bound, schema field, and secret policy without mutating storage or generating secrets:

   ```bash
   idwick config import idwick-instance.yaml --dry-run
   ```

2. **Apply additive upsert (default — never deletes unlisted resources):**

   ```bash
   idwick config import idwick-instance.yaml
   ```

   - Existing `oauth_clients` keep their stored `client_secret_hash` untouched.
   - Existing `webhook_endpoints` (matched by canonical URL) keep their stored encrypted signing secret untouched.
   - Existing `email_smtp` keeps its stored encrypted password untouched unless `password_env` is supplied.
   - New confidential `oauth_clients` and new `webhook_endpoints` **fail closed** unless either `client_secret_env` / `signing_secret_env` is set or `--generate-missing-secrets` is passed.

3. **Generate missing one-time secrets securely (`0600` file):**

   ```bash
   idwick config import idwick-instance.yaml \
     --generate-missing-secrets \
     --secrets-out ./idwick-generated-secrets.json
   ```

4. **Reconcile deletions explicitly (`--prune`):**
   Deletes unlisted `oauth_clients` and `webhook_endpoints` only (never touches users, sessions, signing keys, Telegram bots, invites, or `audit_logs`):

   ```bash
   idwick config import idwick-instance.yaml --prune --dry-run
   idwick config import idwick-instance.yaml --prune
   ```

Every live import executes inside a single atomic transaction and records a `config.imported` entry in `audit_logs` with safe summary counts (zero secret values).

## Offline GeoIP Enrichment (Optional)

idwick supports optional read-time approximate location enrichment for active sessions (`GET /api/v1/sessions`, `GET /api/v1/admin/users/{id}`), personal security activity (`GET /api/v1/profile/activity`), GDPR exports (`GET /api/v1/profile/export`), and new-login security alerts (Email and Telegram) using a local MaxMind `.mmdb` database.

- **Configuration:** Set `GEOIP_MMDB_PATH=/path/to/GeoLite2-City.mmdb` (or `geoip.mmdb_path` in YAML). When unset, a zero-overhead no-op implementation is used.
- **Supported formats:** Any valid MaxMind DB v2 `.mmdb` file with city or country records (e.g. `GeoLite2-City`, `DB-IP City Lite`, `GeoLite2-Country`).
- **Privacy & safety:** Loaded purely in safe Rust (`maxminddb::Reader::open_readfile`, no `unsafe` or `mmap`). Zero outbound HTTP calls, zero automatic database downloads, and zero GeoIP labels in Prometheus `/metrics` or structured error logs. Non-global addresses (loopback, RFC 1918, link-local, CGNAT `100.64.0.0/10`, IPv6 ULA `fc00::/7`, unspecified, broadcast, multicast) are skipped before lookup.
- **Localization:** Respects `Accept-Language` on API requests and the alert/user locale for Email and Telegram notifications, falling back to English and then ISO country code.
- **Verification:** `idwick` fails fast on startup if `GEOIP_MMDB_PATH` points to a missing, unreadable, or corrupt file. Run `idwick doctor` to validate the file and print its `database_type`, `ip_version`, and `build_epoch`.
- **Minimal builds:** Binaries compiled with `--no-default-features` (without the `geoip` Cargo feature) still run when `GEOIP_MMDB_PATH` is unset, and fail fast with a clear message if `GEOIP_MMDB_PATH` is explicitly configured.
