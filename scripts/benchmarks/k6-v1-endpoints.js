import http from 'k6/http';
import encoding from 'k6/encoding';
import { check, sleep } from 'k6';
import { Counter, Trend } from 'k6/metrics';

// Parameterized k6 benchmark for idwick v0.9 / v1.0 endpoints:
//   1. GET  /.well-known/oauth-authorization-server (RFC 8414 Discovery + ETag 304)
//   2. GET  /api/v1/meta/capabilities               (Public Capabilities + ETag 304)
//   3. POST /oauth/par                              (RFC 9126 Pushed Authorization Requests)
//   4. POST /oauth/introspect                       (RFC 7662 PAT idw_pat_... introspection)
//   5. POST /mcp                                    (MCP Gateway JSON-RPC 2.0 tools/list)
//
// Usage (unauthenticated smoke / guard mode):
//   k6 run -e BASE_URL=http://127.0.0.1:8080 -e MAX_VUS=30 -e HOLD=30s scripts/benchmarks/k6-v1-endpoints.js
//
// Usage (full authenticated happy-path mode):
//   k6 run \
//     -e BASE_URL=http://127.0.0.1:18080 \
//     -e MAX_VUS=30 -e HOLD=30s \
//     -e PAR_CLIENT_ID=bench-client \
//     -e PAR_REDIRECT_URI=http://127.0.0.1:3000/callback \
//     -e INTERNAL_API_KEY="$INTERNAL_API_KEY" \
//     -e PAT_TOKEN="$BENCH_PAT" \
//     -e MCP_GATEWAY_ENABLED=true \
//     scripts/benchmarks/k6-v1-endpoints.js
//
// Environment variables:
//   BASE_URL                 Target server URL (default: http://127.0.0.1:8080)
//   MAX_VUS                  Peak VUs for discovery/capabilities; write/auth scenarios scale proportionally (default: 30)
//   HOLD                     Sustained plateau duration, e.g. 20s, 30s, 60s (default: 30s)
//   THINK_MS                 Optional per-iteration think time in ms (default: 0)
//   P95_MS                   p95 latency threshold in ms (default: 400 for HTTPS, 200 for localhost)
//   P99_MS                   p99 latency threshold in ms (default: 800 for HTTPS, 400 for localhost)
//   PAR_CLIENT_ID            Optional registered OAuth client_id for happy-path POST /oauth/par
//   PAR_CLIENT_SECRET        Optional client_secret for confidential PAR client (Basic auth)
//   PAR_REDIRECT_URI         Registered redirect_uri for PAR_CLIENT_ID (default: http://127.0.0.1:3000/callback)
//   PAR_SCOPE                Requested OAuth scopes for PAR (default: "openid profile email")
//   PAT_TOKEN                Optional active Personal Access Token (idw_pat_...) for /oauth/introspect & /mcp
//   INTERNAL_API_KEY         Optional INTERNAL_API_KEY Bearer credential for POST /oauth/introspect
//   INTROSPECT_CLIENT_ID     Optional confidential client_id for POST /oauth/introspect (when INTERNAL_API_KEY unset)
//   INTROSPECT_CLIENT_SECRET Optional confidential client_secret for POST /oauth/introspect
//   MCP_BEARER_TOKEN         Optional Bearer token for POST /mcp (defaults to PAT_TOKEN when set)
//   MCP_GATEWAY_ENABLED      "true" | "false" | "auto" (default: "auto")
const BASE = (__ENV.BASE_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const IS_HTTPS = BASE.startsWith('https://');
const MAX_VUS = Number(__ENV.MAX_VUS || 30);
const HOLD = __ENV.HOLD || '30s';
const THINK_S = Number(__ENV.THINK_MS || 0) / 1000;
const P95_MS = Number(__ENV.P95_MS || (IS_HTTPS ? 400 : 200));
const P99_MS = Number(__ENV.P99_MS || (IS_HTTPS ? 800 : 400));

const PAR_CLIENT_ID = (__ENV.PAR_CLIENT_ID || '').trim();
const PAR_CLIENT_SECRET = (__ENV.PAR_CLIENT_SECRET || '').trim();
const PAR_REDIRECT_URI = (__ENV.PAR_REDIRECT_URI || 'http://127.0.0.1:3000/callback').trim();
const PAR_SCOPE = (__ENV.PAR_SCOPE || 'openid profile email').trim();

const PAT_TOKEN = (__ENV.PAT_TOKEN || '').trim();
const INTERNAL_API_KEY = (__ENV.INTERNAL_API_KEY || '').trim();
const INTROSPECT_CLIENT_ID = (__ENV.INTROSPECT_CLIENT_ID || '').trim();
const INTROSPECT_CLIENT_SECRET = (__ENV.INTROSPECT_CLIENT_SECRET || '').trim();

const MCP_BEARER_TOKEN = (__ENV.MCP_BEARER_TOKEN || PAT_TOKEN).trim();
const MCP_GATEWAY_ENABLED = (__ENV.MCP_GATEWAY_ENABLED || 'auto').trim().toLowerCase();

// RFC 7636 Appendix B S256 code_challenge test vector (43-char unpadded base64url).
const PKCE_S256_CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

const READ_VUS = Math.max(4, MAX_VUS);
const WRITE_VUS = Math.max(4, Math.floor(MAX_VUS / 2));

const server5xx = new Counter('server_5xx_errors');
const rateLimited429 = new Counter('rate_limited_429');
const etag304Hits = new Counter('etag_304_hits');

const oauthAsDiscoveryMs = new Trend('oauth_as_discovery_ms', true);
const oauthAsEtag304Ms = new Trend('oauth_as_etag_304_ms', true);
const capabilitiesMs = new Trend('capabilities_ms', true);
const capabilitiesEtag304Ms = new Trend('capabilities_etag_304_ms', true);
const parMs = new Trend('par_ms', true);
const patIntrospectMs = new Trend('pat_introspect_ms', true);
const mcpToolsListMs = new Trend('mcp_tools_list_ms', true);

export const options = {
  scenarios: {
    // 1. RFC 8414 OAuth Authorization Server Metadata + ETag 304 validation
    oauth_discovery_etag: {
      executor: 'ramping-vus',
      exec: 'oauthDiscoveryEtag',
      startVUs: 2,
      stages: [
        { duration: '5s', target: READ_VUS },
        { duration: HOLD, target: READ_VUS },
        { duration: '5s', target: 0 },
      ],
    },
    // 2. Public Runtime Capabilities + ETag 304 validation
    capabilities_etag: {
      executor: 'ramping-vus',
      exec: 'capabilitiesEtag',
      startVUs: 2,
      stages: [
        { duration: '5s', target: READ_VUS },
        { duration: HOLD, target: READ_VUS },
        { duration: '5s', target: 0 },
      ],
    },
    // 3. RFC 9126 Pushed Authorization Requests (POST /oauth/par)
    par_push: {
      executor: 'constant-vus',
      exec: 'parPush',
      vus: WRITE_VUS,
      duration: HOLD,
      startTime: '5s',
    },
    // 4. RFC 7662 Personal Access Token Introspection (POST /oauth/introspect)
    pat_introspect: {
      executor: 'constant-vus',
      exec: 'patIntrospect',
      vus: WRITE_VUS,
      duration: HOLD,
      startTime: '5s',
    },
    // 5. Unified MCP Gateway tools/list (POST /mcp)
    mcp_tools_list: {
      executor: 'constant-vus',
      exec: 'mcpToolsList',
      vus: WRITE_VUS,
      duration: HOLD,
      startTime: '5s',
    },
  },
  thresholds: {
    server_5xx_errors: ['count==0'],
    'http_req_duration{scenario:oauth_discovery_etag}': [`p(95)<${P95_MS}`, `p(99)<${P99_MS}`],
    'http_req_duration{scenario:capabilities_etag}': [`p(95)<${P95_MS}`, `p(99)<${P99_MS}`],
    'http_req_duration{scenario:par_push}': [`p(95)<${P95_MS}`],
    'http_req_duration{scenario:pat_introspect}': [`p(95)<${P95_MS}`],
    'http_req_duration{scenario:mcp_tools_list}': [`p(95)<${P95_MS}`],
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

function getHeaderCaseInsensitive(headers, targetLower) {
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === targetLower) {
      return headers[key];
    }
  }
  return '';
}

function encodeForm(fields) {
  return Object.keys(fields)
    .map((k) => `${encodeURIComponent(k)}=${encodeURIComponent(fields[k])}`)
    .join('&');
}

function basicAuthHeader(id, secret) {
  return `Basic ${encoding.b64encode(`${id}:${secret}`)}`;
}

export function setup() {
  const rAs = http.get(`${BASE}/.well-known/oauth-authorization-server`);
  const rCap = http.get(`${BASE}/api/v1/meta/capabilities`);
  return {
    oauthAsEtag: getHeaderCaseInsensitive(rAs.headers, 'etag'),
    capabilitiesEtag: getHeaderCaseInsensitive(rCap.headers, 'etag'),
  };
}

export function oauthDiscoveryEtag(data) {
  // Cold GET (full JSON document)
  const r1 = http.get(`${BASE}/.well-known/oauth-authorization-server`);
  track(r1);
  oauthAsDiscoveryMs.add(r1.timings.duration);
  const etag = getHeaderCaseInsensitive(r1.headers, 'etag') || data.oauthAsEtag;
  check(r1, {
    'oauth-as 200/429': (r) => r.status === 200 || r.status === 429,
    'oauth-as has etag & par_endpoint': (r) =>
      r.status === 429 ||
      (Boolean(etag) && r.body.includes('pushed_authorization_request_endpoint')),
  });

  // Conditional GET (ETag 304 Not Modified)
  if (etag) {
    const r2 = http.get(`${BASE}/.well-known/oauth-authorization-server`, {
      headers: { 'If-None-Match': etag },
    });
    track(r2);
    oauthAsEtag304Ms.add(r2.timings.duration);
    if (r2.status === 304) {
      etag304Hits.add(1);
    }
    check(r2, {
      'oauth-as conditional 304/429': (r) => r.status === 304 || r.status === 429,
    });
  }

  if (THINK_S > 0) sleep(THINK_S);
}

export function capabilitiesEtag(data) {
  // Cold GET (full capabilities JSON)
  const r1 = http.get(`${BASE}/api/v1/meta/capabilities`);
  track(r1);
  capabilitiesMs.add(r1.timings.duration);
  const etag = getHeaderCaseInsensitive(r1.headers, 'etag') || data.capabilitiesEtag;
  check(r1, {
    'capabilities 200/429': (r) => r.status === 200 || r.status === 429,
    'capabilities has etag & par_enabled': (r) =>
      r.status === 429 || (Boolean(etag) && r.body.includes('"par_enabled"')),
  });

  // Conditional GET (ETag 304 Not Modified)
  if (etag) {
    const r2 = http.get(`${BASE}/api/v1/meta/capabilities`, {
      headers: { 'If-None-Match': etag },
    });
    track(r2);
    capabilitiesEtag304Ms.add(r2.timings.duration);
    if (r2.status === 304) {
      etag304Hits.add(1);
    }
    check(r2, {
      'capabilities conditional 304/429': (r) => r.status === 304 || r.status === 429,
    });
  }

  if (THINK_S > 0) sleep(THINK_S);
}

export function parPush() {
  const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };

  if (PAR_CLIENT_ID) {
    const fields = {
      response_type: 'code',
      redirect_uri: PAR_REDIRECT_URI,
      scope: PAR_SCOPE,
      code_challenge: PKCE_S256_CHALLENGE,
      code_challenge_method: 'S256',
      state: `bench-${__VU}-${__ITER}`,
    };
    if (PAR_CLIENT_SECRET) {
      headers.Authorization = basicAuthHeader(PAR_CLIENT_ID, PAR_CLIENT_SECRET);
    } else {
      fields.client_id = PAR_CLIENT_ID;
    }

    const r = http.post(`${BASE}/oauth/par`, encodeForm(fields), { headers });
    track(r);
    parMs.add(r.timings.duration);
    check(r, {
      'par created 201/429': (res) => res.status === 201 || res.status === 429,
      'par returns request_uri': (res) =>
        res.status === 429 || res.body.includes('urn:ietf:params:oauth:request_uri:'),
    });
  } else {
    // Fallback validation stress when no PAR_CLIENT_ID is configured
    const body = encodeForm({
      client_id: 'unknown-bench-client',
      response_type: 'code',
      redirect_uri: PAR_REDIRECT_URI,
      scope: PAR_SCOPE,
      code_challenge: PKCE_S256_CHALLENGE,
      code_challenge_method: 'S256',
    });
    const r = http.post(`${BASE}/oauth/par`, body, { headers });
    track(r);
    parMs.add(r.timings.duration);
    check(r, {
      'par invalid rejected 400/401/429': (res) => [400, 401, 429].includes(res.status),
    });
  }

  if (THINK_S > 0) sleep(THINK_S);
}

export function patIntrospect() {
  const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
  const hasCallerAuth =
    Boolean(INTERNAL_API_KEY) || Boolean(INTROSPECT_CLIENT_ID && INTROSPECT_CLIENT_SECRET);

  if (PAT_TOKEN && hasCallerAuth) {
    if (INTERNAL_API_KEY) {
      headers.Authorization = `Bearer ${INTERNAL_API_KEY}`;
    } else {
      headers.Authorization = basicAuthHeader(INTROSPECT_CLIENT_ID, INTROSPECT_CLIENT_SECRET);
    }
    const body = encodeForm({
      token: PAT_TOKEN,
      token_type_hint: 'access_token',
    });
    const r = http.post(`${BASE}/oauth/introspect`, body, { headers });
    track(r);
    patIntrospectMs.add(r.timings.duration);
    check(r, {
      'pat introspect 200/429': (res) => res.status === 200 || res.status === 429,
      'pat introspect active=true': (res) =>
        res.status === 429 || res.body.includes('"active":true'),
    });
  } else {
    // Fallback guard check when no PAT_TOKEN + caller auth is configured
    const body = encodeForm({
      token: 'idw_pat_benchmark_placeholder_token',
      token_type_hint: 'access_token',
    });
    const r = http.post(`${BASE}/oauth/introspect`, body, { headers });
    track(r);
    patIntrospectMs.add(r.timings.duration);
    check(r, {
      'pat introspect unauth rejected 400/401/429': (res) =>
        [400, 401, 429].includes(res.status),
    });
  }

  if (THINK_S > 0) sleep(THINK_S);
}

const MCP_TOOLS_LIST_BODY = JSON.stringify({
  jsonrpc: '2.0',
  id: 1,
  method: 'tools/list',
  params: {},
});

export function mcpToolsList() {
  const headers = { 'Content-Type': 'application/json' };
  if (MCP_BEARER_TOKEN) {
    headers.Authorization = `Bearer ${MCP_BEARER_TOKEN}`;
  }

  const r = http.post(`${BASE}/mcp`, MCP_TOOLS_LIST_BODY, { headers });
  track(r);
  mcpToolsListMs.add(r.timings.duration);

  if (MCP_GATEWAY_ENABLED === 'false') {
    check(r, {
      'mcp disabled 404/429': (res) => res.status === 404 || res.status === 429,
    });
  } else if (MCP_BEARER_TOKEN) {
    const allowed = MCP_GATEWAY_ENABLED === 'true' ? [200, 429] : [200, 404, 429];
    check(r, {
      'mcp tools/list ok (200/404/429)': (res) => allowed.includes(res.status),
      'mcp tools/list jsonrpc result': (res) =>
        res.status !== 200 || res.body.includes('"tools"'),
    });
  } else {
    check(r, {
      'mcp unauth guard 401/404/429': (res) => [401, 404, 429].includes(res.status),
    });
  }

  if (THINK_S > 0) sleep(THINK_S);
}
