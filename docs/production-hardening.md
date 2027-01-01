# Production Hardening Checklist

Use this checklist before exposing **idwick `v1.0.0`** to production traffic. Every control below maps directly to built-in configuration flags, runtime invariants, or CLI verification commands.

---

## 1. Reverse Proxy, TLS & Network Boundaries

- [ ] **Terminate TLS at a hardened reverse proxy (Caddy, Nginx, Traefik, or Ingress Controller):**
  Set `OIDC_ISSUER=https://auth.example.com` (strict `https://`, no trailing slash). When `OIDC_ISSUER` is `https://`, idwick automatically sets `Secure` on SSO/CSRF cookies and emits `Strict-Transport-Security` headers.
- [ ] **Keep the container bound to loopback or an internal network:**
  Set `IDWICK_BIND_ADDR=127.0.0.1` in Docker Compose (or ClusterIP Service in Kubernetes). Never expose PostgreSQL (`5432`), Valkey (`6379`), or Prometheus `/metrics` (`9090`) to public interfaces.
- [ ] **Configure `TRUSTED_PROXIES` strictly:**
  List only the exact CIDR(s) of your reverse proxy (e.g., `TRUSTED_PROXIES=127.0.0.1/32,10.0.0.0/24`) and set `CLIENT_IP_HEADER=X-Forwarded-For` (or `CF-Connecting-IP` when behind Cloudflare). Untrusted peers cannot spoof rate-limit or audit-log client IPs.
- [ ] **Lock down ForwardAuth redirects:**
  If using `GET /api/v1/auth/forward`, set `FORWARD_AUTH_ALLOWED_ORIGINS` to an explicit comma-separated allowlist of protected application origins (prevents open redirects).
- [ ] **Keep outbound SSRF protection enabled:**
  Leave `OUTBOUND_ALLOW_PRIVATE_IPS=false` (default) so Webhooks, OIDC Back-Channel Logout, and Audit Export enforce `https://` and block loopback, RFC 1918, link-local, and cloud metadata IPs.
- [ ] **Protect internal endpoints:**
  Leave `INTERNAL_API_KEY` unset unless you call `POST /internal/users/batch` or `POST /internal/auth/telegram-miniapp`. When set, generate a high-entropy secret (`openssl rand -hex 32`) and never expose `/internal/*` to browsers.

---

## 2. Container & Supply-Chain Security

- [ ] **Pin immutable releases and verify attestations:**
  Pin `ghcr.io/nvclab/idwick:v1.0.0` (or digest) and verify SLSA provenance + SPDX SBOM:
  ```bash
  gh attestation verify oci://ghcr.io/nvclab/idwick:v1.0.0 --owner NvcLab
  ```
- [ ] **Preserve distroless runtime hardening:**
  Official Docker Compose and Helm manifests run as non-root `UID/GID 10001` on `distroless/cc-debian13:nonroot` with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, `RuntimeDefault` seccomp, and `automountServiceAccountToken: false`. Do not relax these flags.
- [ ] **Keep database traffic isolated:**
  Use the default `internal: true` Docker network (or Kubernetes `NetworkPolicy`) so PostgreSQL and Valkey have no external egress or host port exposure.

---

## 3. Cryptography, KEK Lifecycle & Signing Keys

- [ ] **Generate and store `MASTER_ENCRYPTION_KEY` in a secret manager:**
  Generate a 256-bit key with `idwick keys generate-kek` (or `openssl rand -hex 32`). Inject it via Kubernetes Secrets, Vault/Infisical, or restricted host secrets—never commit it to Git.
- [ ] **Schedule zero-downtime OIDC signing key rotation (`idwick keys rotate`):**
  idwick defaults to `EdDSA` (`Ed25519`) and supports `ES256`/`RS256`. Running `idwick keys rotate` promotes a new `active` key while keeping the previous key in `verify_only` for `max_token_ttl_secs + key_rotation_buffer_secs` before retiring it.
- [ ] **Plan zero-downtime KEK rotation (`idwick keys rotate-kek`):**
  Rotate `MASTER_ENCRYPTION_KEY` periodically without downtime by incrementing `KEK_VERSION`, placing old key(s) in `PREVIOUS_MASTER_ENCRYPTION_KEYS="<ver>:<key>"`, and running:
  ```bash
  idwick keys rotate-kek --dry-run --json
  idwick keys rotate-kek --batch-size 200 --json
  ```
  This re-encrypts all **8** AES-256-GCM stores (`signing_keys`, `telegram_bots`, `email_smtp_config`, `webhook_endpoints`, `user_credentials` TOTP, `outbox_events`, `mcp_gateway_servers`, `user_mcp_connections`). Remove old keys only after `safe_to_remove_previous_keks: true` and `idwick doctor --json` reports clean posture.
- [ ] **Audit KEK posture automatically:**
  Run `idwick doctor --json` in CI/CD or health checks to catch misconfigurations, stale KEK versions, or weak runtime defaults early.

---

## 4. Database, Cache & Backup / Restore Drills

- [ ] **Choose the right topology:**
  - **Multi-replica / HA:** PostgreSQL 16–18 (`sslmode=require`) + Valkey 9 (`rediss://`) for distributed rate limiting, PAR single-use `GETDEL`, SSE session kickout Pub/Sub, and MCP tool-list caching.
  - **Single-node / edge:** SQLite WAL (`docker-compose.sqlite.yml`) with automatic in-memory cache (strictly `replicaCount=1`).
- [ ] **Automate encrypted offsite backups:**
  - **PostgreSQL:** Daily `pg_dump --format=custom --no-owner --no-acl` (or WAL-G / pgBackRest PITR) encrypted at rest and replicated offsite.
  - **SQLite WAL:** Use `sqlite3 /data/idwick.db ".backup '/backups/idwick.db'"` (online consistent snapshot) or stop-and-archive. Never `cp` an active WAL file.
- [ ] **Back up `MASTER_ENCRYPTION_KEY` separately from database dumps:**
  A database backup without its matching `MASTER_ENCRYPTION_KEY` cannot decrypt signing keys, TOTP seeds, webhook secrets, or MCP credentials.
- [ ] **Test restore drills quarterly:**
  Restore a backup into an isolated staging environment and verify `idwick doctor --json` passes.

---

## 5. Observability, Alerting & Audit Trails

- [ ] **Enable structured JSON logs:**
  Keep `IDWICK_OBSERVABILITY__LOG_FORMAT=json` and `LOG_LEVEL=info` in production. Logs automatically scrub tokens, cookies, passwords, and KEKs.
- [ ] **Scrape Prometheus `/metrics` on an internal interface only:**
  Set `METRICS_ENABLED=true`, `METRICS_HOST=127.0.0.1` (or cluster-internal pod IP), `METRICS_PORT=9090`. All metrics use bounded-cardinality labels with zero PII. Alert on 5xx spikes, `/ready` failures, high `429` rates, and Outbox dead-letter queue growth.
- [ ] **Configure Sentry / GlitchTip error tracking (optional):**
  Set `SENTRY_DSN` and `SENTRY_ENVIRONMENT=production`. idwick's built-in `before_send` scrubber strips `Cookie`, `Authorization`, query strings, JWTs, KEKs, and PII before any event leaves the process.
- [ ] **Configure OpenTelemetry tracing (optional):**
  Set `OTEL_EXPORTER_OTLP_ENDPOINT` (OTLP/HTTP) and `OTEL_TRACES_SAMPLER_ARG` (e.g., `0.1` in high-traffic environments). Sensitive headers and OAuth query params (`code`, `token`, `state`) are scrubbed.
- [ ] **Tune audit log retention & external SIEM export:**
  Configure `AUDIT_RETENTION_DAYS` (default `90`). For tamper-evident off-host retention, enable `AUDIT_EXPORT_ENABLED=true` with either `AUDIT_EXPORT_SINK=webhook` (HMAC-SHA256 signed) or `AUDIT_EXPORT_SINK=syslog` (`AUDIT_EXPORT_SYSLOG_TRANSPORT=tls`, RFC 5424).

---

## 6. OAuth 2.1 PAR & Personal Access Token (PAT) Policies

- [ ] **Enforce Pushed Authorization Requests (RFC 9126) for sensitive clients:**
  Enable `require_pushed_authorization_requests` per confidential/high-value OAuth client—or enforce it globally with `OIDC_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS=true`—and keep `OIDC_PAR_TTL_SECONDS` tight (default `60`s).
- [ ] **Constrain Personal Access Tokens (`idw_pat_...`):**
  - Set `PAT_ENABLED=false` if your deployment does not need user API tokens.
  - When enabled, keep `PAT_ALLOW_NON_EXPIRING=false` (default), cap `PAT_MAX_TTL_DAYS` (e.g., `90`), and limit `PAT_MAX_ACTIVE_PER_USER` (e.g., `10`–`25`).
  - Only grant `allow_pat_introspection=true` to specific confidential OAuth clients (resource servers) that explicitly require `/oauth/introspect` PAT validation.
- [ ] **Keep OIDC client hygiene strict:**
  Never use wildcard redirect URIs (rejected by idwick), always require PKCE `S256` (enforced by default), and use least-privilege scopes per client.

---

## 7. MCP OAuth 2.1, Guarded DCR & Unified MCP Gateway Hardening

- [ ] **Keep Dynamic Client Registration (`POST /oauth/register`) locked down:**
  - Default `MCP_DCR_MODE=disabled` unless MCP clients require dynamic onboarding.
  - Prefer `MCP_DCR_MODE=initial_access_token` (admin-issued one-time or bounded registration tokens) over `open`.
  - If `open` is required, enforce strict ceilings: `MCP_DCR_MAX_ACTIVE_CLIENTS`, `MCP_DCR_IDLE_TTL_DAYS`, and `MCP_DCR_RATE_LIMIT_PER_HOUR`. DCR clients are automatically restricted to a non-privileged ceiling (public PKCE clients only, no admin/impersonation/PAT-introspection privileges).
- [ ] **Enable RFC 9728 Protected Resource Metadata only when needed:**
  Control `/.well-known/oauth-protected-resource` with `MCP_PROTECTED_RESOURCE_METADATA_ENABLED`. Enforce RFC 8707 `resource` (`aud`) binding on all MCP resource servers.
- [ ] **Harden the optional Unified MCP Gateway (`POST /mcp`):**
  - Keep `MCP_GATEWAY_ENABLED=false` unless you actively proxy upstream MCP servers through idwick.
  - Keep `MCP_GATEWAY_ALLOW_PRIVATE_UPSTREAMS=false` (default) to block SSRF to internal networks, localhost, and cloud metadata endpoints. Only enable private upstreams when proxying trusted cluster-internal MCP servers with explicit network segmentation.
  - Bound upstream blast radius with `MCP_GATEWAY_DEFAULT_TIMEOUT_SECS`, `MCP_GATEWAY_MAX_RESPONSE_BYTES`, `MCP_GATEWAY_TOOL_RATE_LIMIT_PER_MINUTE`, and `MCP_GATEWAY_USER_RATE_LIMIT_PER_MINUTE`.
  - Enforce least-privilege **tool-level RBAC** and **Access Bundles** in `/admin/mcp`, and require **AAL2 step-up** (`urn:idwick:aal:2`) for destructive or write-capable MCP tools.

---

## 8. Account Governance, MFA & Anti-Abuse

- [ ] **Restrict open sign-ups when operating private/team instances:**
  Set `REGISTRATION_MODE=invite_only` or `closed`, and optionally restrict `REGISTRATION_ALLOWED_EMAIL_DOMAINS`.
- [ ] **Disable password auth unless required:**
  `PASSWORD_ENABLED=false` by default (prefer Passkeys/WebAuthn, OAuth/OIDC IdPs, or Magic Links). If enabled, keep `PASSWORD_HIBP_ENABLED=true` and `PASSWORD_REQUIRE_EMAIL_VERIFICATION=true`.
- [ ] **Enable anti-abuse protection on public registration/login:**
  Configure `ANTI_ABUSE_PROVIDER` (`turnstile`, `hcaptcha`, or `pow`) and optionally `ANTI_ABUSE_DISPOSABLE_EMAIL_BLOCKING=true`.
- [ ] **Keep step-up and security alerts active:**
  Maintain `SECURITY_SENSITIVE_ACTION_MAX_AGE_SECS=300` (re-authentication required for passkey, 2FA, and password changes) and `SECURITY_ALERTS_ENABLED=true` for new-device/new-IP login alerts.
- [ ] **Keep admin impersonation disabled unless audited workflows require it:**
  Leave `IMPERSONATION_MODE=disabled` and `IMPERSONATION_ALLOW_ADMIN_TARGET=false` unless explicitly needed.
- [ ] **Disable `/docs` if undesired on public endpoints:**
  Set `ENABLE_DOCS=false` if you do not want interactive OpenAPI UI served at `/docs` in production (you can still export the spec offline with `idwick openapi`).
