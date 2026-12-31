import { IdwickConfigError, InsufficientScopeError } from './errors.js'
import { stripTrailingSlashes, validateHttpUrl } from './http.js'
import type { AccessTokenClaims } from './jwt.js'
import type { IntrospectResponse } from './oidc.js'

/** Prefix for all idwick Personal Access Tokens (`idw_pat_<secret>`). */
export const PAT_TOKEN_PREFIX = 'idw_pat_'

/** RFC 9728 OAuth 2.0 Protected Resource Metadata document. */
export interface ProtectedResourceMetadata {
  resource: string
  authorization_servers: string[]
  bearer_methods_supported: string[]
  scopes_supported?: string[]
  jwks_uri?: string
  resource_name?: string
  resource_documentation?: string
}

export interface BuildProtectedResourceMetadataParams {
  /** Canonical RFC 8707 resource identifier URI (e.g. `https://mcp.example.com`). */
  resource: string
  /** One or more OAuth 2.0 authorization server issuer URLs (e.g. `['https://auth.example.com']`). */
  authorizationServers: readonly string[]
  /** Optional scopes supported by this protected resource. */
  scopesSupported?: readonly string[]
  /** Bearer token transmission methods (defaults to `['header']`). */
  bearerMethodsSupported?: readonly string[]
  /** Optional JWKS URI for this resource server. */
  jwksUri?: string
  /** Optional human-readable resource name. */
  resourceName?: string
  /** Optional human-readable documentation URL. */
  resourceDocumentation?: string
  /** Allow plain `http://` for non-loopback hosts (loopback is always allowed; default: `false`). */
  allowInsecureHttp?: boolean
}

export interface BuildWwwAuthenticateHeaderParams {
  /** RFC 9728 Protected Resource Metadata URL (`resource_metadata="..."`). */
  resourceMetadataUrl?: string
  /** Space-delimited or list of required OAuth2 scopes (`scope="..."`). */
  scope?: string | readonly string[]
  /** Optional RFC 6750 `realm` parameter. */
  realm?: string
  /** Optional RFC 6750 `error` code (e.g. `'invalid_token'`, `'insufficient_scope'`). */
  error?: string
  /** Optional RFC 6750 `error_description`. */
  errorDescription?: string
}

/** Typed introspection result for an active idwick Personal Access Token (`personal_access_token`). */
export interface PersonalAccessTokenInfo {
  readonly active: true
  readonly token_type: 'personal_access_token'
  readonly sub: string
  readonly username?: string
  readonly email?: string
  readonly scope?: string
  readonly scopes: readonly string[]
  readonly exp?: number
  readonly iat?: number
  readonly nbf?: number
  readonly jti?: string
  readonly iss?: string
}

export type ScopeSource =
  | string
  | readonly string[]
  | ReadonlySet<string>
  | Pick<AccessTokenClaims, 'scope'>
  | Pick<IntrospectResponse, 'scope'>
  | Pick<PersonalAccessTokenInfo, 'scopes'>
  | null
  | undefined

function sanitizeHeaderParam(value: string, label: string): string {
  if (/[\r\n]/.test(value)) {
    throw new IdwickConfigError(`${label} must not contain CR or LF characters`)
  }
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')
}

/**
 * Builds an RFC 9728 OAuth 2.0 Protected Resource Metadata document suitable for serving at
 * `GET /.well-known/oauth-protected-resource`.
 */
export function buildProtectedResourceMetadata(
  params: BuildProtectedResourceMetadataParams,
): ProtectedResourceMetadata {
  const allowInsecureHttp = params.allowInsecureHttp ?? false
  const resource = stripTrailingSlashes(
    validateHttpUrl(params.resource, 'resource', allowInsecureHttp),
  )

  if (!params.authorizationServers || params.authorizationServers.length === 0) {
    throw new IdwickConfigError('authorizationServers must contain at least one issuer URL')
  }
  const authorizationServers = params.authorizationServers.map((server, idx) =>
    stripTrailingSlashes(validateHttpUrl(server, `authorizationServers[${idx}]`, allowInsecureHttp)),
  )

  const bearerMethods = params.bearerMethodsSupported?.length
    ? [...params.bearerMethodsSupported]
    : ['header']

  const doc: ProtectedResourceMetadata = {
    resource,
    authorization_servers: authorizationServers,
    bearer_methods_supported: bearerMethods,
  }

  if (params.scopesSupported && params.scopesSupported.length > 0) {
    doc.scopes_supported = [...params.scopesSupported]
  }
  if (params.jwksUri !== undefined) {
    doc.jwks_uri = validateHttpUrl(params.jwksUri, 'jwksUri', allowInsecureHttp)
  }
  if (params.resourceName !== undefined && params.resourceName.trim().length > 0) {
    doc.resource_name = params.resourceName.trim()
  }
  if (params.resourceDocumentation !== undefined) {
    doc.resource_documentation = validateHttpUrl(
      params.resourceDocumentation,
      'resourceDocumentation',
      allowInsecureHttp,
    )
  }
  return doc
}

/**
 * Builds an RFC 6750 / RFC 9728 `WWW-Authenticate` header value for `401 Unauthorized` or
 * `403 Forbidden` responses (e.g. `Bearer resource_metadata="...", scope="..."`).
 */
export function buildWwwAuthenticateHeader(params: BuildWwwAuthenticateHeaderParams = {}): string {
  const parts: string[] = []
  if (params.realm !== undefined && params.realm.trim().length > 0) {
    parts.push(`realm="${sanitizeHeaderParam(params.realm.trim(), 'realm')}"`)
  }
  if (params.resourceMetadataUrl !== undefined && params.resourceMetadataUrl.trim().length > 0) {
    parts.push(
      `resource_metadata="${sanitizeHeaderParam(params.resourceMetadataUrl.trim(), 'resourceMetadataUrl')}"`,
    )
  }
  if (params.error !== undefined && params.error.trim().length > 0) {
    parts.push(`error="${sanitizeHeaderParam(params.error.trim(), 'error')}"`)
  }
  if (params.errorDescription !== undefined && params.errorDescription.trim().length > 0) {
    parts.push(
      `error_description="${sanitizeHeaderParam(params.errorDescription.trim(), 'errorDescription')}"`,
    )
  }
  if (params.scope !== undefined) {
    const scopeStr =
      typeof params.scope === 'string'
        ? params.scope.trim()
        : params.scope
            .map((s) => s.trim())
            .filter((s) => s.length > 0)
            .join(' ')
    if (scopeStr.length > 0) {
      parts.push(`scope="${sanitizeHeaderParam(scopeStr, 'scope')}"`)
    }
  }
  return parts.length > 0 ? `Bearer ${parts.join(', ')}` : 'Bearer'
}

/** Parses a space-delimited scope string or scope collection into a deduplicated list. */
export function parseScopes(source: ScopeSource): string[] {
  if (!source) return []
  if (typeof source === 'string') {
    return Array.from(new Set(source.split(/\s+/).filter((s) => s.length > 0)))
  }
  if (Array.isArray(source)) {
    return Array.from(new Set(source.map((s) => s.trim()).filter((s) => s.length > 0)))
  }
  if (source instanceof Set) {
    return Array.from(new Set([...source].map((s) => s.trim()).filter((s) => s.length > 0)))
  }
  if (typeof source === 'object') {
    if ('scopes' in source && Array.isArray(source.scopes)) {
      return Array.from(new Set(source.scopes.map((s) => s.trim()).filter((s) => s.length > 0)))
    }
    if ('scope' in source && typeof source.scope === 'string') {
      return Array.from(new Set(source.scope.split(/\s+/).filter((s) => s.length > 0)))
    }
  }
  return []
}

/** Returns `true` when an RFC 7662 introspection response represents an active idwick PAT. */
export function isPersonalAccessTokenIntrospection(response: IntrospectResponse): boolean {
  return (
    response.active === true &&
    response.token_type === 'personal_access_token' &&
    typeof response.sub === 'string' &&
    response.sub.length > 0
  )
}

/**
 * Parses an RFC 7662 introspection response into a typed `PersonalAccessTokenInfo` when the token
 * is an active idwick Personal Access Token (`token_type === "personal_access_token"`), or `null`
 * otherwise.
 */
export function parsePersonalAccessTokenIntrospection(
  response: IntrospectResponse,
): PersonalAccessTokenInfo | null {
  if (!isPersonalAccessTokenIntrospection(response) || !response.sub) {
    return null
  }
  return {
    active: true,
    token_type: 'personal_access_token',
    sub: response.sub,
    username: response.username,
    email: response.email,
    scope: response.scope,
    scopes: parseScopes(response.scope),
    exp: response.exp,
    iat: response.iat,
    nbf: response.nbf,
    jti: response.jti,
    iss: response.iss,
  }
}

/**
 * Asserts that `granted` contains every scope listed in `required`.
 * Throws `InsufficientScopeError` with `requiredScopes`, `grantedScopes`, and `missingScopes`
 * when any required scope is absent.
 */
export function requireScopes(granted: ScopeSource, required: string | readonly string[]): void {
  const requiredList = parseScopes(required)
  if (requiredList.length === 0) {
    return
  }
  const grantedList = parseScopes(granted)
  const grantedSet = new Set(grantedList)
  const missing = requiredList.filter((scope) => !grantedSet.has(scope))
  if (missing.length > 0) {
    throw new InsufficientScopeError({
      requiredScopes: requiredList,
      grantedScopes: grantedList,
      missingScopes: missing,
    })
  }
}
