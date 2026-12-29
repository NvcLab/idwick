# Stress Testing & Benchmarks

This document records reproducible load and resilience benchmarks for **idwick** using [Grafana k6](https://grafana.com/docs/k6/latest/) and the bundled multi-scenario suite in [`scripts/benchmarks/k6-stress.js`](../scripts/benchmarks/k6-stress.js).

## Test Suite Overview

`scripts/benchmarks/k6-stress.js` executes six concurrent scenarios simultaneously:

1. **`public_reads_stress`**: `/.well-known/openid-configuration`, `/.well-known/jwks.json`, `/health`, `/api/v1/ui/config` (ramping VUs → sustained plateau → ramp-down).
2. **`spa_serving_stress`**: `GET /login` with `Accept-Encoding: br, gzip`, asserting `200 OK`, `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Strict-Transport-Security` (when `https://`).
3. **`auth_rate_limit_stress`**: Concurrent invalid login attempts against `POST /api/v1/auth/password/login`, verifying `429 Too Many Requests` throttling and zero HTTP 5xx responses.
4. **`oidc_validation_stress`**: Concurrent invalid `GET /oauth/authorize` (asserting direct `400`/`429` with zero redirects) and invalid `POST /oauth/token` exchanges.
5. **`unauth_guard_stress`**: Concurrent unauthenticated requests to `/api/v1/profile` and `/api/v1/admin/users` (asserting `401`/`429`).
6. **`oversized_body_stress`**: 80 KiB JSON payloads exceeding `DefaultBodyLimit` (64 KiB), asserting immediate rejection (`413` / early close).

---

## Measured Results (`v0.8.0`)

### 1. Local Single-Container SQLite WAL (`docker-compose.sqlite.yml`, `127.0.0.1`)

- **Deployment**: Hardened distroless container (`UID 10001`, `read_only: true`, `cap_drop: ALL`, `256 MiB` RAM limit), embedded SQLite WAL + in-memory cache.
- **Load**: Up to **114 active VUs** (`125` max VUs), 25 seconds.

| Metric | Result |
| :--- | :--- |
| **Total HTTP Requests** | **1,184,044** |
| **Sustained Throughput** | **47,361 req/s** |
| **Checks Passed** | **1,533,728 / 1,533,736 (99.9995%)** *(8 early TCP closes on >64 KiB body)* |
| **HTTP 5xx Server Errors** | **0** |
| **Rate-Limited (`429`)** | **460,805** (`18,432 req/s`) |
| **Overall Latency (p50 / p95 / max)** | `1.20 ms` / `3.50 ms` / `28.55 ms` |
| **Discovery / JWKS (`p95`)** | `2.98 ms` / `2.96 ms` |
| **SPA `/login` (`p95`)** | `4.66 ms` |
| **Container RAM (idle → peak)** | `6.63 MiB` → **`23.47 MiB` / 256 MiB (8.7%)** |

---

### 2. Full Stack Behind TLS Reverse Proxy + Tunnel (PostgreSQL 18 + Valkey 9)

Measured against a self-hosted production-like stack (`idwick` `256 MiB` limit + `valkey` `128 MiB` + `postgres` `512 MiB`) routed over HTTPS through an edge tunnel and Caddy reverse proxy:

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

```bash
# 1. Start a local SQLite container on 127.0.0.1:18080
export IDWICK_BIND_ADDR=127.0.0.1 IDWICK_BIND_PORT=18080
export OIDC_ISSUER=http://127.0.0.1:18080 SERVE_UI=true ENABLE_DOCS=false
export MASTER_ENCRYPTION_KEY="$(openssl rand -hex 32)"
docker compose -p idwick-bench -f docker-compose.sqlite.yml up -d --build

# 2. Run k6 stress benchmark
k6 run \
  -e BASE_URL=http://127.0.0.1:18080 \
  -e MAX_VUS=60 \
  -e HOLD=45s \
  --summary-export=./k6-results.json \
  scripts/benchmarks/k6-stress.js

# 3. Tear down
docker compose -p idwick-bench -f docker-compose.sqlite.yml down -v
```
