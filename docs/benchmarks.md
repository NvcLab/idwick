# Stress Testing & Benchmarks

This document records reproducible load, latency, and memory benchmarks for **idwick** using [Grafana k6](https://grafana.com/docs/k6/latest/) and the bundled benchmark suites in [`scripts/benchmarks/`](../scripts/benchmarks/):

- [`scripts/benchmarks/k6-stress.js`](../scripts/benchmarks/k6-stress.js) — Core 6-scenario stress, rate-limiting, SPA header, and body-limit resilience suite.
- [`scripts/benchmarks/k6-v1-endpoints.js`](../scripts/benchmarks/k6-v1-endpoints.js) — `v1.0` endpoint suite covering RFC 8414 Discovery + ETag, Public Capabilities + ETag, RFC 9126 PAR, RFC 7662 PAT introspection, and Unified MCP Gateway `tools/list`.
- [`scripts/benchmarks/run-sqlite-benchmark.sh`](../scripts/benchmarks/run-sqlite-benchmark.sh) — One-command local SQLite WAL benchmark runner that boots a temporary release `idwick` instance, seeds a PAR client and active `idw_pat_...` token, runs k6, and samples process RSS.

---

## Test Suite Overview

### 1. Core Stress & Resilience (`scripts/benchmarks/k6-stress.js`)

Executes six concurrent scenarios simultaneously:

1. **`public_reads_stress`**: `/.well-known/openid-configuration`, `/.well-known/jwks.json`, `/health`, `/api/v1/ui/config` (ramping VUs → sustained plateau → ramp-down).
2. **`spa_serving_stress`**: `GET /login` with `Accept-Encoding: br, gzip`, asserting `200 OK`, `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Strict-Transport-Security` (when `https://`).
3. **`auth_rate_limit_stress`**: Concurrent invalid login attempts against `POST /api/v1/auth/password/login`, verifying `429 Too Many Requests` throttling and zero HTTP 5xx responses.
4. **`oidc_validation_stress`**: Concurrent invalid `GET /oauth/authorize` (asserting direct `400`/`429` with zero redirects) and invalid `POST /oauth/token` exchanges.
5. **`unauth_guard_stress`**: Concurrent unauthenticated requests to `/api/v1/profile` and `/api/v1/admin/users` (asserting `401`/`429`).
6. **`oversized_body_stress`**: 80 KiB JSON payloads exceeding `DefaultBodyLimit` (64 KiB), asserting immediate rejection (`413` / early close).

### 2. `v1.0` Endpoints Suite (`scripts/benchmarks/k6-v1-endpoints.js`)

Executes five concurrent scenarios targeting `v0.9` / `v1.0` capabilities:

1. **`oauth_discovery_etag`**: `GET /.well-known/oauth-authorization-server` (RFC 8414) — cold `200 OK` verifying `ETag` + `pushed_authorization_request_endpoint`, paired with conditional `If-None-Match` verifying `304 Not Modified`.
2. **`capabilities_etag`**: `GET /api/v1/meta/capabilities` — cold `200 OK` verifying `ETag` + `par_enabled`, paired with conditional `If-None-Match` verifying `304 Not Modified`.
3. **`par_push`**: `POST /oauth/par` (RFC 9126 Pushed Authorization Requests with PKCE `S256`) — asserts `201 Created` and `urn:ietf:params:oauth:request_uri:...` when `PAR_CLIENT_ID` is configured (or strict `400`/`401`/`429` rejection in unauthenticated smoke mode).
4. **`pat_introspect`**: `POST /oauth/introspect` (RFC 7662) — live Personal Access Token (`idw_pat_...`) introspection asserting `200 OK` and `"active":true` when `PAT_TOKEN` and caller credentials (`INTERNAL_API_KEY` or confidential OAuth client) are configured.
5. **`mcp_tools_list`**: `POST /mcp` — Unified MCP Gateway JSON-RPC 2.0 `tools/list` authenticated via Bearer PAT/OAuth token (asserting `200 OK` + `"tools"` array when enabled, or fail-closed `401`/`404` when unauthenticated/disabled).

---

## Measured Results (`v1.0.0` — Local SQLite WAL + In-Memory Cache)

**Environment:** Native release binary (`cargo build --release --bin idwick`, `35 MiB`), embedded SQLite WAL + in-memory cache, `127.0.0.1` loopback, Linux x86_64 (`AMD Ryzen 7 250`, 16 threads, 14 GiB RAM), `k6 v2.4.0`.

### 1. Core Stress Suite (`k6-stress.js`, `MAX_VUS=40`, `HOLD=20s`)

- **Topology**: `SERVE_UI=true`, default production rate limits (`auth=60/min`, `token=30/min`), up to **82 active VUs** (`92` max VUs), 50 seconds total.

| Metric | Result |
| :--- | :--- |
| **Total HTTP Requests** | **1,929,487** |
| **Sustained Throughput** | **38,589 req/s** |
| **Checks Passed** | **3,545,439 / 3,545,439 (100.00%)** |
| **HTTP 5xx Server Errors** | **0** |
| **Rate-Limited (`429`)** | **1,020,699** (`20,414 req/s`) |
| **Overall Latency (p50 / p95 / max)** | `0.35 ms` / `4.11 ms` / `52.59 ms` |
| **Discovery / JWKS (`p95`)** | `24.40 ms` / `0.62 ms` |
| **SPA `/login` (`p95`, `CSP`+`XFO`+`nosniff`)** | `2.45 ms` |
| **OIDC Authorize / Token Reject (`p95`)** | `1.29 ms` / `1.30 ms` |
| **Process RSS (idle → peak)** | `28.60 MiB` → **`42.45 MiB`** |

### 2. `v1.0` Authenticated Endpoints Suite (`k6-v1-endpoints.js`, `MAX_VUS=30`, `HOLD=20s`)

- **Topology**: `MCP_GATEWAY_ENABLED=true`, seeded public PKCE PAR client (`bench-par-client`), active user PAT (`idw_pat_...`), rate limits raised (`1,000,000/min`) to measure true server & SQLite WAL throughput without `429` short-circuiting, **105 max VUs** concurrently across all 5 scenarios, 30 seconds total.

| Metric | Result |
| :--- | :--- |
| **Total HTTP Requests** | **314,670** (`10,487 req/s`) |
| **Checks Passed** | **489,618 / 489,618 (100.00%)** |
| **HTTP Failures / 5xx Errors** | **0 (0.00%)** |
| **ETag `304 Not Modified` Hits** | **139,718** (`4,657 req/s`) |
| **`GET /.well-known/oauth-authorization-server` (`200` p50 / p95)** | `0.64 ms` / `17.60 ms` |
| **`GET /.well-known/oauth-authorization-server` (`304` p50 / p95)** | `0.63 ms` / `17.63 ms` |
| **`GET /api/v1/meta/capabilities` (`200` p50 / p95)** | `7.50 ms` / `30.81 ms` |
| **`GET /api/v1/meta/capabilities` (`304` p50 / p95)** | `7.47 ms` / `30.35 ms` |
| **`POST /oauth/par` (`201 Created`, p50 / p95)** | `18.82 ms` / `45.18 ms` |
| **`POST /oauth/introspect` (`idw_pat_...`, p50 / p95)** | `21.97 ms` / `49.71 ms` |
| **`POST /mcp` (`tools/list`, p50 / p95)** | `29.39 ms` / `60.88 ms` |
| **Process RSS (post-seed idle → peak)** | `47.70 MiB`\* → **`89.77 MiB`** |

\* Post-seed idle RSS includes a `19 MiB` Argon2id arena allocated during temporary benchmark user registration.

---

## SQLite WAL vs. PostgreSQL 18 + Valkey 9 Tradeoffs

| Dimension | SQLite WAL + In-Memory Cache (`docker-compose.sqlite.yml`) | PostgreSQL 18 + Valkey 9 (`docker-compose.yml`) |
| :--- | :--- | :--- |
| **Best Fit** | Single-node homelabs, edge appliances, small teams | Multi-replica HA, high-concurrency PAT/PAR/MCP workloads |
| **Memory Footprint** | Ultra-low (`~28–45 MiB` idle, `<90 MiB` under 105-VU DB load) | Low (`~24–65 MiB` for `idwick` + `~12 MiB` Valkey + `~41 MiB` PG) |
| **DB-Backed Concurrency** | Single-writer WAL pool (`max_connections=20`) — `p95` stays `<150 ms` at 105 concurrent DB VUs (`~1.8k req/s`), then queues smoothly | True concurrent MVCC writes + distributed Valkey rate-limiting & PAR/MCP tool-list cache across replicas |
| **Zero-Dependency Setup** | Single binary / single container, zero external services | Standard PostgreSQL 16–18 + Valkey/Redis deployment |

---

## Reference Baseline (`v0.8.0` — Container & Full-Stack PostgreSQL 18 + Valkey 9)

### 1. Single-Container SQLite WAL (`docker-compose.sqlite.yml`, `127.0.0.1`)

- **Deployment**: Hardened distroless container (`UID 10001`, `read_only: true`, `cap_drop: ALL`, `256 MiB` RAM limit), embedded SQLite WAL + in-memory cache.
- **Load**: `k6-stress.js`, up to **114 active VUs** (`125` max VUs), 25 seconds.

| Metric | Result |
| :--- | :--- |
| **Total HTTP Requests** | **1,184,044** (`47,361 req/s`) |
| **Checks Passed** | **1,533,728 / 1,533,736 (99.9995%)** *(8 early TCP closes on >64 KiB body)* |
| **HTTP 5xx Server Errors** | **0** |
| **Overall Latency (p50 / p95 / max)** | `1.20 ms` / `3.50 ms` / `28.55 ms` |
| **Container RAM (idle → peak)** | `6.63 MiB` → **`23.47 MiB` / 256 MiB (8.7%)** |

### 2. Full Stack Behind TLS Reverse Proxy + Tunnel (PostgreSQL 18 + Valkey 9)

Measured with `k6-stress.js` against a self-hosted production-like stack (`idwick` `256 MiB` limit + `valkey` `128 MiB` + `postgres` `512 MiB`) routed over HTTPS through an edge tunnel and Caddy reverse proxy:

| Metric | Moderate Stress (`MAX_VUS=40`, `HOLD=45s`) | Heavy Stress (`MAX_VUS=100`, `HOLD=60s`) |
| :--- | :---: | :---: |
| **Peak / Max VUs** | `85` / `92` VUs | `216` max VUs |
| **Total HTTP Requests** | **41,366** (`551.5 req/s`) | **100,126** (`929.7 req/s`) |
| **Checks Passed** | **53,426 / 53,426 (100.00%)** | **117,650 / 117,722 (99.94%)**\* |
| **Rate-Limited (`429`)** | **29,040** (`387.2 req/s`) | **83,038** (`771.1 req/s`) |
| **Server Log Errors (`ERROR`/`PANIC`)** | **0** | **0** |
| **OIDC Authorize / Token Reject (`p95`)** | `29.65 ms` / `29.71 ms` | `32.26 ms` / `32.43 ms` |
| **Public Reads (`p95` / `p99`)** | `366.30 ms` / `439.61 ms` | `579.70 ms` / `< 970 ms` |
| **SPA `/login` (`p95`, `CSP`+`XFO`+`HSTS`)** | `382.53 ms` (100% pass) | `597.94 ms` (100% pass) |
| **`idwick` CPU (idle → peak)** | `0.19%` → **`15.40%`** | `0.23%` → **`15.66%`** |
| **`idwick` RAM (idle → peak / limit)** | `23.95 MiB` → **`25.33 MiB` / 256 MiB** | `24.77 MiB` → **`64.44 MiB` / 256 MiB**\*\* |
| **`idwick` PIDs** | `14–16` | `14–17` |
| **`valkey` RAM (peak / limit)** | `8.56 MiB` / 128 MiB | `11.76 MiB` / 128 MiB |
| **`postgres` RAM (peak / limit)** | `38.51 MiB` / 512 MiB | `40.68 MiB` / 512 MiB |

\* In the 216-VU heavy run, 72 requests (`0.06%`) experienced transient edge-tunnel connection drops while `idwick` itself recorded **0** server errors.

\*\* The `~38 MiB` RAM step during the heavy run corresponds to two concurrent Argon2id (`19 MiB` each) constant-work dummy password verifications allocated in glibc arenas, remaining at ~25% of the `256 MiB` container limit.

---

## Running Locally

### Option A: One-Command Local SQLite WAL Runner (Recommended)

```bash
# 1. Build the release binary
cargo build --release --manifest-path backend/Cargo.toml --bin idwick

# 2. Run both k6-stress.js and k6-v1-endpoints.js with automatic seeding & RSS tracking
SUITE=all MAX_VUS=30 HOLD=20s ./scripts/benchmarks/run-sqlite-benchmark.sh
```

### Option B: Docker Compose (SQLite WAL or PostgreSQL 18 + Valkey 9)

```bash
# 1. Start a local stack (use docker-compose.yml for PostgreSQL 18 + Valkey 9,
#    or docker-compose.sqlite.yml for embedded SQLite WAL)
export IDWICK_BIND_ADDR=127.0.0.1 IDWICK_BIND_PORT=18080
export OIDC_ISSUER=http://127.0.0.1:18080 SERVE_UI=true ENABLE_DOCS=false
export MASTER_ENCRYPTION_KEY="$(openssl rand -hex 32)"
docker compose -p idwick-bench -f docker-compose.sqlite.yml up -d --build

# 2. Run core stress suite
k6 run \
  -e BASE_URL=http://127.0.0.1:18080 \
  -e MAX_VUS=60 \
  -e HOLD=45s \
  --summary-export=./k6-stress-results.json \
  scripts/benchmarks/k6-stress.js

# 3. Run v1.0 endpoints suite (omit PAR_CLIENT_ID / PAT_TOKEN for unauthenticated smoke mode)
k6 run \
  -e BASE_URL=http://127.0.0.1:18080 \
  -e MAX_VUS=30 \
  -e HOLD=30s \
  -e PAR_CLIENT_ID=bench-par-client \
  -e PAR_REDIRECT_URI=http://127.0.0.1:3000/callback \
  -e INTERNAL_API_KEY="$INTERNAL_API_KEY" \
  -e PAT_TOKEN="$BENCH_PAT" \
  -e MCP_GATEWAY_ENABLED=true \
  --summary-export=./k6-v1-results.json \
  scripts/benchmarks/k6-v1-endpoints.js

# 4. Tear down
docker compose -p idwick-bench -f docker-compose.sqlite.yml down -v
```
