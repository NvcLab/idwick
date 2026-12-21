export interface QuickstartClient {
  client_id: string
  is_public: boolean
  allowed_grants: readonly string[]
  signing_algorithm: string
  redirect_uris: readonly string[]
  post_logout_redirect_uris: readonly string[]
  allowed_scopes: readonly string[]
}

export const GRANT_AUTHORIZATION_CODE = 'authorization_code'
export const GRANT_REFRESH_TOKEN = 'refresh_token'
export const GRANT_CLIENT_CREDENTIALS = 'client_credentials'
export const GRANT_DEVICE_CODE = 'urn:ietf:params:oauth:grant-type:device_code'

export const OAUTH_GRANTS = [
  GRANT_AUTHORIZATION_CODE,
  GRANT_REFRESH_TOKEN,
  GRANT_CLIENT_CREDENTIALS,
  GRANT_DEVICE_CODE,
] as const

export type OAuthGrant = (typeof OAUTH_GRANTS)[number]

export const DEFAULT_ALLOWED_GRANTS: OAuthGrant[] = [
  GRANT_AUTHORIZATION_CODE,
  GRANT_REFRESH_TOKEN,
]

export const SIGNING_ALGORITHMS = ['EdDSA', 'ES256', 'RS256'] as const

export type SigningAlgorithm = (typeof SIGNING_ALGORITHMS)[number]

export function normalizeSigningAlgorithm(value: string | undefined): SigningAlgorithm {
  if (value === 'ES256' || value === 'RS256' || value === 'EdDSA') {
    return value
  }
  return 'EdDSA'
}

export function formatGrantBadgeLabel(grant: string): string {
  if (grant === GRANT_DEVICE_CODE) return 'device_code'
  return grant
}

export function parseLines(raw: string | undefined): string[] {
  if (!raw) return []
  return raw
    .split(/[\n,]/)
    .map((line) => line.trim())
    .filter(Boolean)
}

export function parseScopes(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

export type QuickstartFramework =
  | 'ts-spa'
  | 'ts-api'
  | 'python'
  | 'rust'
  | 'caddy'
  | 'env'
  | 'json'

export interface QuickstartFrameworkMeta {
  id: QuickstartFramework
  label: string
  filename: string
  sdk?: {
    packageName: string
    installCommand: string
    registryLabel: string
    registryUrl: string
    docsUrl: string
  }
}

export const QUICKSTART_FRAMEWORKS: readonly QuickstartFrameworkMeta[] = [
  {
    id: 'ts-spa',
    label: 'TS (SPA)',
    filename: 'src/auth/idwick.ts',
    sdk: {
      packageName: '@idwick/sdk',
      installCommand: 'npm install @idwick/sdk',
      registryLabel: 'npm',
      registryUrl: 'https://www.npmjs.com/package/@idwick/sdk',
      docsUrl: 'https://github.com/NvcLab/idwick/tree/main/sdks/typescript',
    },
  },
  {
    id: 'ts-api',
    label: 'TS (API)',
    filename: 'src/auth/verify.ts',
    sdk: {
      packageName: '@idwick/sdk',
      installCommand: 'npm install @idwick/sdk',
      registryLabel: 'npm',
      registryUrl: 'https://www.npmjs.com/package/@idwick/sdk',
      docsUrl: 'https://github.com/NvcLab/idwick/tree/main/sdks/typescript',
    },
  },
  {
    id: 'python',
    label: 'Python (FastAPI)',
    filename: 'app/auth.py',
    sdk: {
      packageName: 'idwick[fastapi]',
      installCommand: 'uv add "idwick[fastapi]"',
      registryLabel: 'PyPI',
      registryUrl: 'https://pypi.org/project/idwick/',
      docsUrl: 'https://github.com/NvcLab/idwick/tree/main/sdks/python',
    },
  },
  {
    id: 'rust',
    label: 'Rust (Axum)',
    filename: 'src/main.rs',
    sdk: {
      packageName: 'idwick-sdk',
      installCommand: 'cargo add idwick-sdk --features axum',
      registryLabel: 'crates.io',
      registryUrl: 'https://crates.io/crates/idwick-sdk',
      docsUrl: 'https://github.com/NvcLab/idwick/tree/main/sdks/rust',
    },
  },
  { id: 'caddy', label: 'Caddy', filename: 'Caddyfile' },
  { id: 'env', label: '.env', filename: '.env.production' },
  { id: 'json', label: 'JSON', filename: 'client-config.json' },
]

export type QuickstartHintId =
  | 'publicPkce'
  | 'confidentialSecret'
  | 'signingAlgorithm'
  | 'clientCredentials'
  | 'deviceCode'

export function getDefaultQuickstartFramework(
  client: Pick<QuickstartClient, 'is_public'>,
): QuickstartFramework {
  if (client.is_public) {
    return 'ts-spa'
  }
  return 'ts-api'
}

export function getClientQuickstartHints(
  client: Pick<QuickstartClient, 'is_public' | 'allowed_grants'>,
): QuickstartHintId[] {
  const hints: QuickstartHintId[] = [client.is_public ? 'publicPkce' : 'confidentialSecret']
  hints.push('signingAlgorithm')
  if (client.allowed_grants.includes(GRANT_CLIENT_CREDENTIALS)) {
    hints.push('clientCredentials')
  }
  if (client.allowed_grants.includes(GRANT_DEVICE_CODE)) {
    hints.push('deviceCode')
  }
  return hints
}

function escapeSingleQuoted(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/'/g, "\\'")
}

function escapeDoubleQuoted(value: string): string {
  return JSON.stringify(value)
}

export function buildQuickstartSnippet(
  framework: QuickstartFramework,
  client: QuickstartClient,
  issuer: string,
  discoveryUrl: string,
): string {
  const redirectUri = client.redirect_uris[0] ?? 'https://app.example.com/callback'
  const scopes = client.allowed_scopes.join(' ') || 'openid profile email'
  const cleanIssuer = issuer.replace(/\/$/, '')
  const signingAlg = normalizeSigningAlgorithm(client.signing_algorithm)
  const hasClientCredentials =
    !client.is_public && client.allowed_grants.includes(GRANT_CLIENT_CREDENTIALS)

  const sqIssuer = escapeSingleQuoted(cleanIssuer)
  const sqClientId = escapeSingleQuoted(client.client_id)
  const sqRedirectUri = escapeSingleQuoted(redirectUri)
  const sqScopes = escapeSingleQuoted(scopes)
  const dqIssuer = escapeDoubleQuoted(cleanIssuer)
  const dqClientId = escapeDoubleQuoted(client.client_id)

  switch (framework) {
    case 'ts-spa': {
      const secretLine = client.is_public
        ? ''
        : '\n    clientSecret: process.env.OIDC_CLIENT_SECRET, // server-side only'
      return `// Official @idwick/sdk — OIDC Authorization Code + PKCE (S256)
import {
  buildAuthorizationUrl,
  exchangeAuthorizationCode,
  fetchDiscovery,
  generatePkcePair,
  generateRandomNonce,
  generateRandomState,
} from '@idwick/sdk'

const discovery = await fetchDiscovery('${sqIssuer}')

export async function startLogin() {
  const pkce = await generatePkcePair()
  const state = generateRandomState()
  const nonce = generateRandomNonce()

  // Persist pkce.codeVerifier, state, and nonce in sessionStorage / HttpOnly cookie
  const loginUrl = buildAuthorizationUrl({
    authorizationEndpoint: discovery.authorization_endpoint,
    clientId: '${sqClientId}',
    redirectUri: '${sqRedirectUri}',
    scope: '${sqScopes}',
    state,
    nonce,
    codeChallenge: pkce.codeChallenge,
  })
  return { loginUrl, state, nonce, codeVerifier: pkce.codeVerifier }
}

export async function handleCallback(code: string, codeVerifier: string) {
  return exchangeAuthorizationCode({
    tokenEndpoint: discovery.token_endpoint,
    clientId: '${sqClientId}',
    redirectUri: '${sqRedirectUri}',
    code,
    codeVerifier,${secretLine}
  })
}`
    }

    case 'ts-api': {
      const m2mSection = hasClientCredentials
        ? `

// Machine-to-machine (client_credentials) token request:
import { fetchDiscovery, requestClientCredentialsToken } from '@idwick/sdk'

const discovery = await fetchDiscovery('${sqIssuer}')
const { access_token } = await requestClientCredentialsToken({
  tokenEndpoint: discovery.token_endpoint,
  clientId: '${sqClientId}',
  clientSecret: process.env.OIDC_CLIENT_SECRET!,
  scope: '${sqScopes}',
})`
        : ''

      return `// Official @idwick/sdk — Stateless JWT / JWKS access token verification
import { IdwickClient } from '@idwick/sdk'

export const idwick = new IdwickClient({
  baseUrl: '${sqIssuer}',
  audience: '${sqClientId}',
  algorithms: ['${signingAlg}'],
})

export async function authenticateRequest(bearerToken: string) {
  const claims = await idwick.verifyAccessToken(bearerToken)
  return {
    sub: claims.sub,
    scope: claims.scope,
    roles: claims.roles ?? [],
  }
}${m2mSection}`
    }

    case 'python':
      return `# Official idwick Python SDK — FastAPI JWT verification
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI
from idwick.fastapi import IdwickAuth
from idwick.models import IdwickUser

auth = IdwickAuth(
    issuer=${dqIssuer},
    audience=${dqClientId},
    algorithms=(${escapeDoubleQuoted(signingAlg)},),
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    yield
    await auth.aclose()


app = FastAPI(lifespan=lifespan)


@app.get("/api/me")
async def me(user: Annotated[IdwickUser, Depends(auth.require_user())]) -> dict[str, object]:
    return {
        "sub": user.sub,
        "scopes": list(user.scopes),
        "role": user.role,
    }`

    case 'rust': {
      const secretImport = client.is_public ? '' : ', SecretString'
      const secretBuilder = client.is_public
        ? ''
        : '\n        .with_client_secret(SecretString::from(std::env::var("OIDC_CLIENT_SECRET")?))'
      return `// Official idwick-sdk — Axum 0.8 extractor + cached JWKS verification
use axum::{Json, Router, extract::FromRef, routing::get};
use idwick_sdk::{Algorithm, IdwickClaims, IdwickClient, IdwickClientConfig${secretImport}};
use serde_json::{Value, json};

#[derive(Clone)]
struct AppState {
    idwick: IdwickClient,
}

impl FromRef<AppState> for IdwickClient {
    fn from_ref(state: &AppState) -> Self {
        state.idwick.clone()
    }
}

async fn me(claims: IdwickClaims) -> Json<Value> {
    Json(json!({
        "sub": claims.sub,
        "preferred_username": claims.preferred_username,
        "roles": claims.roles,
        "is_admin": claims.is_admin(),
    }))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = IdwickClientConfig::new(${dqIssuer}, ${dqClientId})
        .with_allowed_algorithms(vec![Algorithm::${signingAlg}])${secretBuilder};
    let idwick = IdwickClient::new(config)?;

    let app = Router::new()
        .route("/api/me", get(me))
        .with_state(AppState { idwick });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}`
    }

    case 'caddy':
      return `# Caddyfile — ForwardAuth zero-code protection
app.example.com {
    forward_auth ${cleanIssuer} {
        uri /api/v1/auth/forward
        copy_headers X-Idwick-User-Id X-Idwick-User-Email X-Idwick-User-Role
    }
    reverse_proxy localhost:3000
}`

    case 'env': {
      const lines = [
        `OIDC_ISSUER=${cleanIssuer}`,
        `OIDC_DISCOVERY_URL=${discoveryUrl}`,
        `OIDC_CLIENT_ID=${client.client_id}`,
      ]
      if (!client.is_public) {
        lines.push('OIDC_CLIENT_SECRET=<paste-secret-here>')
      }
      lines.push(`OIDC_REDIRECT_URI=${redirectUri}`)
      lines.push(`OIDC_SCOPES="${scopes}"`)
      lines.push(`OIDC_SIGNING_ALGORITHM=${signingAlg}`)
      return lines.join('\n')
    }

    case 'json':
      return JSON.stringify(
        {
          issuer: cleanIssuer,
          discovery_url: discoveryUrl,
          client_id: client.client_id,
          is_public: client.is_public,
          allowed_grants: client.allowed_grants,
          signing_algorithm: client.signing_algorithm,
          redirect_uris: client.redirect_uris,
          post_logout_redirect_uris: client.post_logout_redirect_uris,
          allowed_scopes: client.allowed_scopes,
        },
        null,
        2,
      )
  }
}
