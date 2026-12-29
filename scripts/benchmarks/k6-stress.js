import http from 'k6/http';
import { check, sleep } from 'k6';
import { Counter, Trend } from 'k6/metrics';

// Parameterized k6 stress & resilience benchmark for idwick.
//
// Usage:
//   k6 run -e BASE_URL=http://127.0.0.1:8080 -e MAX_VUS=60 -e HOLD=45s scripts/benchmarks/k6-stress.js
//
// Environment variables:
//   BASE_URL   Target server URL (default: http://127.0.0.1:8080)
//   MAX_VUS    Peak VUs for public reads; other scenarios scale proportionally (default: 40)
//   HOLD       Sustained plateau duration, e.g. 30s, 60s, 3m (default: 45s)
//   THINK_MS   Optional per-iteration think time in ms (default: 0 for max throughput)
//   P95_MS     p95 latency threshold in ms (default: 250 for HTTPS, 100 for localhost)
//   P99_MS     p99 latency threshold in ms (default: 500 for HTTPS, 250 for localhost)
const BASE = (__ENV.BASE_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const IS_HTTPS = BASE.startsWith('https://');
const MAX_VUS = Number(__ENV.MAX_VUS || 40);
const HOLD = __ENV.HOLD || '45s';
const THINK_S = Number(__ENV.THINK_MS || 0) / 1000;
const P95_MS = Number(__ENV.P95_MS || (IS_HTTPS ? 250 : 100));
const P99_MS = Number(__ENV.P99_MS || (IS_HTTPS ? 500 : 250));

const SPA_VUS = Math.max(6, Math.floor(MAX_VUS / 3));
const AUTH_VUS = Math.max(4, Math.floor(MAX_VUS / 5));
const GUARD_VUS = Math.max(4, Math.floor(MAX_VUS / 5));

const server5xx = new Counter('server_5xx_errors');
const rateLimited429 = new Counter('rate_limited_429');
const discoveryLatency = new Trend('discovery_ms', true);
const jwksLatency = new Trend('jwks_ms', true);
const spaLatency = new Trend('spa_login_ms', true);
const authzRejectLatency = new Trend('oauth_reject_ms', true);
const tokenRejectLatency = new Trend('token_reject_ms', true);

export const options = {
  scenarios: {
    // 1. Public OIDC Discovery, JWKS, Health & UI Config (ramp -> plateau -> ramp-down)
    public_reads_stress: {
      executor: 'ramping-vus',
      exec: 'publicReads',
      startVUs: 2,
      stages: [
        { duration: '10s', target: Math.max(5, Math.floor(MAX_VUS / 2)) },
        { duration: '10s', target: MAX_VUS },
        { duration: HOLD, target: MAX_VUS },
        { duration: '10s', target: 0 },
      ],
    },
    // 2. SPA routes & security headers (CSP, XFO, nosniff, HSTS)
    spa_serving_stress: {
      executor: 'ramping-vus',
      exec: 'spaServing',
      startVUs: 2,
      startTime: '5s',
      stages: [
        { duration: '10s', target: SPA_VUS },
        { duration: HOLD, target: SPA_VUS },
        { duration: '5s', target: 0 },
      ],
    },
    // 3. Login rate-limiter & Argon2id resilience
    auth_rate_limit_stress: {
      executor: 'constant-vus',
      exec: 'authRateLimit',
      vus: AUTH_VUS,
      duration: HOLD,
      startTime: '10s',
    },
    // 4. OIDC /oauth/authorize & /oauth/token strict rejection under concurrency
    oidc_validation_stress: {
      executor: 'constant-vus',
      exec: 'oidcValidation',
      vus: SPA_VUS,
      duration: HOLD,
      startTime: '10s',
    },
    // 5. Protected API / Admin routes unauthenticated access guard under concurrency
    unauth_guard_stress: {
      executor: 'constant-vus',
      exec: 'unauthGuard',
      vus: GUARD_VUS,
      duration: HOLD,
      startTime: '10s',
    },
    // 6. Oversized body (> 64 KiB DefaultBodyLimit) guard
    oversized_body_stress: {
      executor: 'per-vu-iterations',
      exec: 'oversizedBody',
      vus: 10,
      iterations: 5,
      startTime: '15s',
    },
  },
  thresholds: {
    server_5xx_errors: ['count==0'],
    'http_req_duration{scenario:public_reads_stress}': [`p(95)<${P95_MS}`, `p(99)<${P99_MS}`],
    'http_req_duration{scenario:spa_serving_stress}': [`p(95)<${P95_MS}`],
    rate_limited_429: ['count>0'],
  },
};

function track(res) {
  if (res.status >= 500 || res.status === 0) {
    server5xx.add(1);
  }
  if (res.status === 429) {
    rateLimited429.add(1);
  }
}

export function publicReads() {
  const r1 = http.get(`${BASE}/.well-known/openid-configuration`);
  track(r1);
  discoveryLatency.add(r1.timings.duration);
  check(r1, { 'discovery 200/429': (r) => r.status === 200 || r.status === 429 });

  const r2 = http.get(`${BASE}/.well-known/jwks.json`);
  track(r2);
  jwksLatency.add(r2.timings.duration);
  check(r2, { 'jwks 200/429': (r) => r.status === 200 || r.status === 429 });

  const r3 = http.get(`${BASE}/health`);
  track(r3);
  check(r3, { 'health 200': (r) => r.status === 200 });

  const r4 = http.get(`${BASE}/api/v1/ui/config`);
  track(r4);
  check(r4, { 'ui config 200/429': (r) => r.status === 200 || r.status === 429 });

  if (THINK_S > 0) sleep(THINK_S);
}

export function spaServing() {
  const r = http.get(`${BASE}/login`, {
    headers: { 'Accept-Encoding': 'br, gzip' },
  });
  track(r);
  spaLatency.add(r.timings.duration);
  check(r, {
    'spa 200': (res) => res.status === 200,
    'spa has csp': (res) => Boolean(res.headers['Content-Security-Policy']),
    'spa has xfo': (res) => res.headers['X-Frame-Options'] === 'DENY',
    'spa has nosniff': (res) => res.headers['X-Content-Type-Options'] === 'nosniff',
    'spa has hsts (https)': (res) => !IS_HTTPS || Boolean(res.headers['Strict-Transport-Security']),
  });

  if (THINK_S > 0) sleep(THINK_S);
}

export function authRateLimit() {
  const payload = JSON.stringify({
    email: 'nonexistent-benchmark@example.com',
    password: 'WrongPassword123!',
  });
  const r = http.post(`${BASE}/api/v1/auth/password/login`, payload, {
    headers: { 'Content-Type': 'application/json' },
  });
  track(r);
  check(r, {
    'login 400/401/403/404/429 (no 5xx)': (res) =>
      [400, 401, 403, 404, 429].includes(res.status),
  });

  if (THINK_S > 0) sleep(THINK_S);
}

export function oidcValidation() {
  const r1 = http.get(
    `${BASE}/oauth/authorize?client_id=unknown-bench&redirect_uri=https://invalid.example/cb&response_type=code`,
    { redirects: 0 },
  );
  track(r1);
  authzRejectLatency.add(r1.timings.duration);
  check(r1, {
    'authorize invalid rejected 400/429 (no redirect)': (res) =>
      res.status === 400 || res.status === 429,
  });

  const r2 = http.post(
    `${BASE}/oauth/token`,
    'grant_type=authorization_code&code=invalid-code&client_id=unknown-bench&redirect_uri=https://invalid.example/cb&code_verifier=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } },
  );
  track(r2);
  tokenRejectLatency.add(r2.timings.duration);
  check(r2, {
    'token invalid rejected 400/401/429': (res) =>
      [400, 401, 429].includes(res.status),
  });

  if (THINK_S > 0) sleep(THINK_S);
}

export function unauthGuard() {
  const r1 = http.get(`${BASE}/api/v1/profile`);
  track(r1);
  check(r1, { 'profile unauth 401/429': (res) => res.status === 401 || res.status === 429 });

  const r2 = http.get(`${BASE}/api/v1/admin/users`);
  track(r2);
  check(r2, { 'admin unauth 401/429': (res) => res.status === 401 || res.status === 429 });

  if (THINK_S > 0) sleep(THINK_S);
}

const BIG_PAYLOAD = JSON.stringify({ email: 'a@b.com', password: 'x'.repeat(80 * 1024) });

export function oversizedBody() {
  const r = http.post(`${BASE}/api/v1/auth/password/login`, BIG_PAYLOAD, {
    headers: { 'Content-Type': 'application/json' },
  });
  // Hyper/Axum may early-close the TCP socket when rejecting >64 KiB bodies (producing 413,
  // client EOF status 0, or reverse-proxy 502) — all indicate the oversized body was blocked.
  check(r, {
    'oversized body blocked (413/400/429/early-close)': (res) =>
      [0, 400, 413, 429, 502].includes(res.status),
  });
}
