# idwick Helm Chart

Official Kubernetes Helm chart for **[idwick](https://idwick.nvclab.com)** — a lightweight, headless-first self-hosted OpenID Connect (OIDC) Identity Provider written in Rust (~18 MB RAM, zero telemetry).

## Installation (OCI via GHCR)

```bash
# Generate a 256-bit AES-256-GCM Master Encryption Key
KEK=$(openssl rand -hex 32)

# Option 1: Single-replica SQLite WAL mode (default, zero external database)
helm install idwick oci://ghcr.io/nvclab/charts/idwick \
  --version 0.9.0 \
  --namespace idwick --create-namespace \
  --set config.oidcIssuer="https://auth.example.com" \
  --set secret.masterEncryptionKey="$KEK" \
  --set ingress.enabled=true \
  --set ingress.hosts[0].host="auth.example.com"

# Option 2: External PostgreSQL 16+ & Valkey 9 with an existing Kubernetes Secret
helm install idwick oci://ghcr.io/nvclab/charts/idwick \
  --version 0.9.0 \
  --namespace idwick --create-namespace \
  --set replicaCount=2 \
  --set persistence.enabled=false \
  --set config.oidcIssuer="https://auth.example.com" \
  --set secret.existingSecret="idwick-secrets"
```

## Existing Secret Keys

When using `secret.existingSecret`, the Secret must contain:
- `MASTER_ENCRYPTION_KEY` (required — 64 hex chars or 32-byte base64)
- `DATABASE_URL` (automatically referenced via `secretKeyRef` when `config.databaseUrl` is empty, or left at the default SQLite URL while `persistence.enabled=false` or `replicaCount > 1`)
- `VALKEY_URL` (optional — referenced via `secretKeyRef` when `config.valkeyUrl` is empty)

> **Multi-replica guard:** Setting `replicaCount > 1` with an embedded `sqlite:` `DATABASE_URL` fails at template render time. Use an external PostgreSQL 16+ database for multi-replica deployments.

## Prometheus Metrics

Set `config.metricsEnabled=true` (and optionally `config.metricsPort`, default `9090`) to expose internal Prometheus metrics via `METRICS_ENABLED="true"`, `METRICS_HOST="0.0.0.0"`, and `METRICS_PORT`.

## Security Defaults

- Runs as non-root (`UID/GID 10001`) on `distroless/cc-debian13:nonroot`
- `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`
- `RuntimeDefault` seccomp profile and `automountServiceAccountToken: false`

## Links

- Website: [idwick.nvclab.com](https://idwick.nvclab.com)
- Source & Docs: [github.com/NvcLab/idwick](https://github.com/NvcLab/idwick)
- Live Demo: [id.nvclab.com](https://id.nvclab.com)
- Security Policy: [SECURITY.md](https://github.com/NvcLab/idwick/blob/main/SECURITY.md)
