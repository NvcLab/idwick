// Minimal zero-build Browser SPA OIDC Authorization Code + PKCE (S256) client for idwick.
// Update CONFIG to match your idwick issuer and public OAuth2 client_id.

const CONFIG = {
  issuer: "http://127.0.0.1:8080",
  clientId: "idwick-dev-client",
  redirectUri: `${window.location.origin}${window.location.pathname}`,
  scope: "openid profile email",
};

const STORAGE_KEYS = {
  verifier: "idwick_pkce_verifier",
  state: "idwick_oauth_state",
};

const outputEl = document.getElementById("output");
const loginBtn = document.getElementById("login-btn");
const logoutBtn = document.getElementById("logout-btn");

function setOutput(value) {
  outputEl.textContent = typeof value === "string" ? value : JSON.stringify(value, null, 2);
}

function base64UrlEncode(bytes) {
  let binary = "";
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function randomUrlSafe(byteLength = 32) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

async function pkceChallengeS256(verifier) {
  const data = new TextEncoder().encode(verifier);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return base64UrlEncode(new Uint8Array(digest));
}

async function startLogin() {
  const verifier = randomUrlSafe(48);
  const challenge = await pkceChallengeS256(verifier);
  const state = randomUrlSafe(24);

  sessionStorage.setItem(STORAGE_KEYS.verifier, verifier);
  sessionStorage.setItem(STORAGE_KEYS.state, state);

  const params = new URLSearchParams({
    response_type: "code",
    client_id: CONFIG.clientId,
    redirect_uri: CONFIG.redirectUri,
    scope: CONFIG.scope,
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
  });

  window.location.assign(`${CONFIG.issuer}/oauth/authorize?${params.toString()}`);
}

async function handleCallback(code, returnedState) {
  const expectedState = sessionStorage.getItem(STORAGE_KEYS.state);
  const verifier = sessionStorage.getItem(STORAGE_KEYS.verifier);

  sessionStorage.removeItem(STORAGE_KEYS.state);
  sessionStorage.removeItem(STORAGE_KEYS.verifier);

  // Strip sensitive `code` and `state` from the browser URL bar immediately.
  window.history.replaceState({}, document.title, CONFIG.redirectUri);

  if (!expectedState || !verifier || expectedState !== returnedState) {
    setOutput("Error: OAuth state mismatch or missing PKCE verifier.");
    return;
  }

  const body = new URLSearchParams({
    grant_type: "authorization_code",
    client_id: CONFIG.clientId,
    redirect_uri: CONFIG.redirectUri,
    code,
    code_verifier: verifier,
  });

  const tokenResp = await fetch(`${CONFIG.issuer}/oauth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
  });

  const tokens = await tokenResp.json();
  if (!tokenResp.ok) {
    setOutput({ error: "token_exchange_failed", details: tokens });
    return;
  }

  // Keep access_token in memory only (avoid localStorage for XSS resilience).
  const userInfoResp = await fetch(`${CONFIG.issuer}/oauth/userinfo`, {
    headers: { Authorization: `Bearer ${tokens.access_token}` },
  });
  if (!userInfoResp.ok) {
    setOutput({ error: "userinfo_failed", status: userInfoResp.status });
    return;
  }
  const userInfo = await userInfoResp.json();

  logoutBtn.hidden = false;
  setOutput({
    signedIn: true,
    tokenType: tokens.token_type,
    expiresIn: tokens.expires_in,
    userinfo: userInfo,
  });
}

loginBtn.addEventListener("click", () => {
  startLogin().catch((err) => setOutput(`Login failed: ${err.message}`));
});

logoutBtn.addEventListener("click", () => {
  Object.values(STORAGE_KEYS).forEach((key) => sessionStorage.removeItem(key));
  logoutBtn.hidden = true;
  setOutput("Local session cleared.");
  window.location.assign(`${CONFIG.issuer}/oauth/logout`);
});

const params = new URLSearchParams(window.location.search);
const code = params.get("code");
const state = params.get("state");
const oauthError = params.get("error");

if (oauthError) {
  window.history.replaceState({}, document.title, CONFIG.redirectUri);
  setOutput({ error: oauthError, description: params.get("error_description") });
} else if (code && state) {
  handleCallback(code, state).catch((err) => setOutput(`Callback failed: ${err.message}`));
} else if (code) {
  window.history.replaceState({}, document.title, CONFIG.redirectUri);
  setOutput({ error: "missing_state", description: "Callback missing required state parameter." });
}
