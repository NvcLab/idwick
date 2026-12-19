import type { AdminClientDto } from '@/api/client'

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

export type QuickstartFramework = 'spa' | 'fastapi' | 'caddy' | 'env' | 'json'

export function buildQuickstartSnippet(
  framework: QuickstartFramework,
  client: AdminClientDto,
  issuer: string,
  discoveryUrl: string,
): string {
  const redirectUri = client.redirect_uris[0] ?? 'https://app.example.com/callback'
  const scopes = client.allowed_scopes.join(' ') || 'openid profile email'
  const cleanIssuer = issuer.replace(/\/$/, '')

  switch (framework) {
    case 'spa':
      return `// Browser SPA — Authorization Code + PKCE (S256)
import { UserManager } from 'oidc-client-ts'

export const auth = new UserManager({
  authority: '${cleanIssuer}',
  client_id: '${client.client_id}',
  redirect_uri: '${redirectUri}',
  response_type: 'code',
  scope: '${scopes}',
})

// Trigger sign-in:
await auth.signinRedirect()`

    case 'fastapi':
      return `# FastAPI — authlib OIDC integration
from authlib.integrations.starlette_client import OAuth

oauth = OAuth()
oauth.register(
    name="idwick",
    server_metadata_url="${discoveryUrl}",
    client_id="${client.client_id}",${
      client.is_public ? '' : '\n    client_secret=os.environ["OIDC_CLIENT_SECRET"],'
    }
    client_kwargs={
        "scope": "${scopes}",
        "code_challenge_method": "S256",
    },
)`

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
