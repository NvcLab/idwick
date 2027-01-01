#!/usr/bin/env bash
set -euo pipefail

# Reproducible local SQLite WAL benchmark runner for idwick + Grafana k6.
#
# Usage:
#   ./scripts/benchmarks/run-sqlite-benchmark.sh
#   SUITE=v1 MAX_VUS=30 HOLD=20s ./scripts/benchmarks/run-sqlite-benchmark.sh
#   SUITE=stress MAX_VUS=40 HOLD=20s ./scripts/benchmarks/run-sqlite-benchmark.sh
#
# Environment variables:
#   IDWICK_BIN    Path to release idwick binary (auto-detected via Cargo target-dir if unset)
#   UI_DIR        Optional path to built frontend/dist for SPA serving (default: ./frontend/dist if present)
#   BENCH_PORT    Loopback port for temporary idwick server (default: 18080)
#   MAX_VUS       Peak VUs passed to k6 (default: 30)
#   HOLD          Sustained plateau duration passed to k6 (default: 20s)
#   SUITE         "all" | "stress" | "v1" (default: "all")
#   RESULTS_DIR   Optional directory to save k6 JSON summaries (default: none)

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ -z "${IDWICK_BIN:-}" ]]; then
  if [[ -x "${ROOT_DIR}/backend/target/release/idwick" ]]; then
    IDWICK_BIN="${ROOT_DIR}/backend/target/release/idwick"
  elif command -v cargo >/dev/null 2>&1; then
    CARGO_TARGET_DIR_DETECTED="$(cargo metadata --manifest-path "${ROOT_DIR}/backend/Cargo.toml" --no-deps --format-version 1 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])' 2>/dev/null || true)"
    IDWICK_BIN="${CARGO_TARGET_DIR_DETECTED:-${ROOT_DIR}/backend/target}/release/idwick"
  else
    IDWICK_BIN="${ROOT_DIR}/backend/target/release/idwick"
  fi
fi
UI_DIR="${UI_DIR:-${ROOT_DIR}/frontend/dist}"
BENCH_PORT="${BENCH_PORT:-18080}"
MAX_VUS="${MAX_VUS:-30}"
HOLD="${HOLD:-20s}"
SUITE="${SUITE:-all}"
RESULTS_DIR="${RESULTS_DIR:-}"
BASE_URL="http://127.0.0.1:${BENCH_PORT}"

for cmd in k6 curl openssl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "error: required command '$cmd' not found in PATH" >&2
    exit 1
  fi
done

if [[ ! -x "$IDWICK_BIN" ]]; then
  echo "error: idwick binary not found or not executable at: $IDWICK_BIN" >&2
  echo "hint: run 'cargo build --release --manifest-path backend/Cargo.toml --bin idwick' first" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d -t idwick-bench.XXXXXX)"
SERVER_PID=""
SAMPLER_PID=""

cleanup() {
  if [[ -n "${SAMPLER_PID}" ]] && kill -0 "${SAMPLER_PID}" 2>/dev/null; then
    kill "${SAMPLER_PID}" 2>/dev/null || true
    wait "${SAMPLER_PID}" 2>/dev/null || true
  fi
  if [[ -n "${SERVER_PID}" ]] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

read_rss_kb() {
  local pid="$1"
  if [[ -r "/proc/${pid}/status" ]]; then
    awk '/^VmRSS:/ {print $2}' "/proc/${pid}/status" 2>/dev/null || echo "0"
  else
    ps -o rss= -p "${pid}" 2>/dev/null | tr -d ' ' || echo "0"
  fi
}

format_mib() {
  local kb="$1"
  python3 -c "print(f'{int(${kb:-0}) / 1024:.2f} MiB')"
}

start_server() {
  local mode="$1"
  local cfg_file="${TMP_DIR}/config-${mode}.yml"
  local db_file="${TMP_DIR}/idwick-${mode}.db"
  local log_file="${TMP_DIR}/idwick-${mode}.log"
  local serve_ui="false"
  local ui_dir_line="ui_dir: null"

  if [[ -d "${UI_DIR}" ]]; then
    serve_ui="true"
    ui_dir_line="ui_dir: \"${UI_DIR}\""
  fi

  local token_rl=30
  local auth_rl=60
  if [[ "$mode" == "v1" ]]; then
    # Raise rate limits in v1 happy-path suite to measure real PAR, PAT introspect, and MCP throughput.
    token_rl=1000000
    auth_rl=1000000
  fi

  cat >"${cfg_file}" <<EOF
server:
  host: "127.0.0.1"
  port: ${BENCH_PORT}
  serve_ui: ${serve_ui}
  enable_docs: false
  ${ui_dir_line}

database:
  url: "sqlite://${db_file}"
  run_migrations: true

cache:
  backend: "memory"

oidc:
  issuer: "${BASE_URL}"
  par_ttl_seconds: 60

rate_limit:
  token_max_requests: ${token_rl}
  token_window_secs: 60
  auth_max_requests: ${auth_rl}
  auth_window_secs: 60

registration:
  mode: "open"

password:
  enabled: true
  registration_enabled: true
  require_email_verification: false
  hibp:
    enabled: false

pat:
  enabled: true
  max_active_per_user: 50
  max_ttl_days: 365

mcp:
  dcr_mode: "disabled"
  protected_resource_metadata_enabled: true

mcp_gateway:
  enabled: true

observability:
  log_level: "warn"
  log_format: "json"

oauth_clients:
  - client_id: "bench-par-client"
    name: "Benchmark PAR Client"
    is_public: true
    redirect_uris:
      - "http://127.0.0.1:3000/callback"
    allowed_scopes:
      - "openid"
      - "profile"
      - "email"
    allowed_grants:
      - "authorization_code"
      - "refresh_token"
EOF

  local master_key
  master_key="$(openssl rand -hex 32)"
  INTERNAL_API_KEY_VAL="$(openssl rand -hex 32)"

  MASTER_ENCRYPTION_KEY="${master_key}" \
  INTERNAL_API_KEY="${INTERNAL_API_KEY_VAL}" \
  IDWICK_CONFIG="${cfg_file}" \
    "${IDWICK_BIN}" serve >"${log_file}" 2>&1 &
  SERVER_PID=$!

  for _ in $(seq 1 60); do
    if curl -fsS "${BASE_URL}/health" >/dev/null 2>&1; then
      return 0
    fi
    if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
      echo "error: idwick exited prematurely (see ${log_file}):" >&2
      cat "${log_file}" >&2
      return 1
    fi
    sleep 0.25
  done

  echo "error: timed out waiting for idwick at ${BASE_URL}/health" >&2
  return 1
}

stop_server() {
  if [[ -n "${SAMPLER_PID}" ]] && kill -0 "${SAMPLER_PID}" 2>/dev/null; then
    kill "${SAMPLER_PID}" 2>/dev/null || true
    wait "${SAMPLER_PID}" 2>/dev/null || true
    SAMPLER_PID=""
  fi
  if [[ -n "${SERVER_PID}" ]] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
    SERVER_PID=""
  fi
}

start_rss_sampler() {
  local pid="$1"
  local out_file="$2"
  echo "0" >"${out_file}"
  (
    local peak=0
    while kill -0 "${pid}" 2>/dev/null; do
      local cur
      cur="$(read_rss_kb "${pid}")"
      if [[ "${cur:-0}" -gt "${peak}" ]]; then
        peak="${cur}"
        echo "${peak}" >"${out_file}"
      fi
      sleep 0.25
    done
  ) &
  SAMPLER_PID=$!
}

seed_pat_token() {
  local cookie_jar="${TMP_DIR}/cookies.txt"
  local bench_email="bench-user@example.com"
  local bench_pass="BenchPassw0rd!2026#Safe"

  # Register temporary benchmark user (open registration mode)
  curl -fsS -c "${cookie_jar}" -b "${cookie_jar}" \
    -H "Content-Type: application/json" \
    -d "{\"email\":\"${bench_email}\",\"password\":\"${bench_pass}\",\"display_name\":\"Benchmark User\"}" \
    "${BASE_URL}/api/v1/auth/password/register" >/dev/null

  # Extract CSRF cookie value for state-changing authenticated request
  local csrf_token
  csrf_token="$(awk '$6 == "idwick_csrf" {print $7}' "${cookie_jar}" | tail -n 1)"

  # Create an active Personal Access Token (idw_pat_...)
  local pat_resp
  pat_resp="$(curl -fsS -c "${cookie_jar}" -b "${cookie_jar}" \
    -H "Content-Type: application/json" \
    -H "Origin: ${BASE_URL}" \
    -H "X-CSRF-Token: ${csrf_token}" \
    -d '{"name":"k6-benchmark-pat","scopes":["openid","profile","email"],"expires_in_days":1}' \
    "${BASE_URL}/api/v1/profile/tokens")"

  python3 -c 'import json, sys; print(json.load(sys.stdin)["plaintext_token"])' <<<"${pat_resp}"
}

run_stress_suite() {
  echo "=== [1/2] Running k6-stress.js (SQLite WAL, default rate limits) ==="
  start_server "stress"
  local idle_kb
  idle_kb="$(read_rss_kb "${SERVER_PID}")"
  local peak_file="${TMP_DIR}/peak-stress.kb"
  start_rss_sampler "${SERVER_PID}" "${peak_file}"

  local summary_args=()
  if [[ -n "${RESULTS_DIR}" ]]; then
    mkdir -p "${RESULTS_DIR}"
    summary_args=(--summary-export="${RESULTS_DIR}/k6-stress-summary.json")
  fi

  local k6_rc=0
  k6 run \
    -e "BASE_URL=${BASE_URL}" \
    -e "MAX_VUS=${MAX_VUS}" \
    -e "HOLD=${HOLD}" \
    "${summary_args[@]}" \
    "${ROOT_DIR}/scripts/benchmarks/k6-stress.js" || k6_rc=$?

  local peak_kb
  peak_kb="$(cat "${peak_file}")"
  stop_server

  echo "RSS (stress): idle=$(format_mib "${idle_kb}") -> peak=$(format_mib "${peak_kb}")"
  return "${k6_rc}"
}

run_v1_suite() {
  echo "=== [2/2] Running k6-v1-endpoints.js (SQLite WAL, PAR + PAT + Capabilities + MCP Gateway) ==="
  start_server "v1"
  local idle_kb
  idle_kb="$(read_rss_kb "${SERVER_PID}")"

  local pat_token
  pat_token="$(seed_pat_token)"

  local peak_file="${TMP_DIR}/peak-v1.kb"
  start_rss_sampler "${SERVER_PID}" "${peak_file}"

  local summary_args=()
  if [[ -n "${RESULTS_DIR}" ]]; then
    mkdir -p "${RESULTS_DIR}"
    summary_args=(--summary-export="${RESULTS_DIR}/k6-v1-summary.json")
  fi

  local k6_rc=0
  k6 run \
    -e "BASE_URL=${BASE_URL}" \
    -e "MAX_VUS=${MAX_VUS}" \
    -e "HOLD=${HOLD}" \
    -e "PAR_CLIENT_ID=bench-par-client" \
    -e "PAR_REDIRECT_URI=http://127.0.0.1:3000/callback" \
    -e "INTERNAL_API_KEY=${INTERNAL_API_KEY_VAL}" \
    -e "PAT_TOKEN=${pat_token}" \
    -e "MCP_GATEWAY_ENABLED=true" \
    "${summary_args[@]}" \
    "${ROOT_DIR}/scripts/benchmarks/k6-v1-endpoints.js" || k6_rc=$?

  local peak_kb
  peak_kb="$(cat "${peak_file}")"
  stop_server

  echo "RSS (v1-endpoints): idle=$(format_mib "${idle_kb}") -> peak=$(format_mib "${peak_kb}")"
  return "${k6_rc}"
}

case "${SUITE}" in
  stress)
    run_stress_suite
    ;;
  v1)
    run_v1_suite
    ;;
  all)
    run_stress_suite
    run_v1_suite
    ;;
  *)
    echo "error: unsupported SUITE='${SUITE}' (expected: all | stress | v1)" >&2
    exit 1
    ;;
esac
