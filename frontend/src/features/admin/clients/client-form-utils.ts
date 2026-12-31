import {
  GRANT_AUTHORIZATION_CODE,
  GRANT_CLIENT_CREDENTIALS,
  GRANT_DEVICE_CODE,
  GRANT_REFRESH_TOKEN,
  type OAuthGrant,
  type SigningAlgorithm,
} from './client-utils.ts'
import { isValidOAuthRedirectUri } from './preset-utils.ts'

export const STANDARD_OIDC_SCOPES = [
  'openid',
  'profile',
  'email',
  'offline_access',
  'roles',
] as const

export type StandardOidcScope = (typeof STANDARD_OIDC_SCOPES)[number]

export const DEFAULT_ALLOWED_SCOPES: string[] = ['openid', 'profile', 'email']

export const CUSTOM_SCOPE_REGEX = /^[a-z0-9:._-]{1,64}$/

const STANDARD_SCOPE_SET: ReadonlySet<string> = new Set(STANDARD_OIDC_SCOPES)

export function normalizeScope(raw: string): string {
  return raw.trim().toLowerCase()
}

export function isValidCustomScope(raw: string): boolean {
  return CUSTOM_SCOPE_REGEX.test(normalizeScope(raw))
}

export function deduplicateScopes(scopes: readonly string[]): string[] {
  const seen = new Set<string>()
  const result: string[] = []
  for (const raw of scopes) {
    const trimmed = raw.trim()
    if (!trimmed || seen.has(trimmed)) continue
    seen.add(trimmed)
    result.push(trimmed)
  }
  return result
}

export function toggleScopeSelection(
  current: readonly string[],
  scope: string,
  checked: boolean,
): string[] {
  const normalized = scope.trim()
  if (!normalized) return deduplicateScopes(current)
  if (checked) {
    return deduplicateScopes([...current, normalized])
  }
  return current.filter((item) => item !== normalized)
}

/**
 * Returns admin-configured custom API scopes that are not already in the standard OIDC list.
 */
export function getGovernanceCustomScopes(governanceScopes: readonly string[]): string[] {
  return deduplicateScopes(governanceScopes).filter((scope) => !STANDARD_SCOPE_SET.has(scope))
}

/**
 * Returns selected scopes that are neither standard OIDC scopes nor admin governance scopes,
 * ensuring ad-hoc and pre-existing custom scopes are preserved cleanly as removable chips.
 */
export function getAdHocCustomScopes(
  selected: readonly string[],
  governanceScopes: readonly string[],
): string[] {
  const governanceSet = new Set(getGovernanceCustomScopes(governanceScopes))
  return deduplicateScopes(selected).filter(
    (scope) => !STANDARD_SCOPE_SET.has(scope) && !governanceSet.has(scope),
  )
}

export type RedirectUriKind = 'empty' | 'https' | 'localhost' | 'http' | 'native' | 'invalid'

const LOOPBACK_HOSTNAMES = new Set(['localhost', '127.0.0.1', '[::1]', '::1'])

/**
 * Classifies a redirect URI row for live inline validation badges in the dynamic URI list builder.
 */
export function classifyRedirectUri(raw: string): RedirectUriKind {
  const trimmed = raw.trim()
  if (!trimmed) return 'empty'
  if (!isValidOAuthRedirectUri(trimmed)) return 'invalid'

  const lower = trimmed.toLowerCase()
  if (lower.startsWith('https://')) return 'https'
  if (lower.startsWith('http://')) {
    try {
      const parsed = new URL(trimmed)
      if (LOOPBACK_HOSTNAMES.has(parsed.hostname.toLowerCase())) {
        return 'localhost'
      }
    } catch {
      return 'invalid'
    }
    return 'http'
  }
  return 'native'
}

export function stringToUriList(raw: string | undefined): string[] {
  if (!raw) return []
  return raw
    .split(/[\n,]/)
    .map((line) => line.trim())
    .filter(Boolean)
}

export function uriListToString(rows: readonly string[]): string {
  return rows
    .map((row) => row.trim())
    .filter(Boolean)
    .join('\n')
}

export const MAX_AGE_PRESETS = ['none', '300', '900', '3600', '86400'] as const

export type MaxAgePresetValue = (typeof MAX_AGE_PRESETS)[number]
export type MaxAgePresetSelection = MaxAgePresetValue | 'custom'

export function resolveMaxAgePreset(rawValue: string | undefined): MaxAgePresetSelection {
  const trimmed = (rawValue ?? '').trim()
  if (!trimmed) return 'none'
  if (
    trimmed === '300' ||
    trimmed === '900' ||
    trimmed === '3600' ||
    trimmed === '86400'
  ) {
    return trimmed
  }
  return 'custom'
}

export interface AdvancedSettingsValues {
  post_logout_redirect_uris?: string
  backchannel_logout_uri?: string
  backchannel_logout_session_required: boolean
  require_pushed_authorization_requests: boolean
  allow_pat_introspection: boolean
  allowed_resources?: string
  default_max_age_secs?: string
  default_acr_value: 'none' | 'urn:idwick:aal:1' | 'urn:idwick:aal:2'
}

/**
 * Counts how many non-default advanced OIDC client options are configured,
 * used to auto-expand the Advanced section on edit and display an active count badge.
 */
export function countActiveAdvancedSettings(values: AdvancedSettingsValues): number {
  let count = 0
  if (stringToUriList(values.post_logout_redirect_uris).length > 0) count += 1
  if (values.backchannel_logout_uri?.trim()) count += 1
  if (values.backchannel_logout_session_required) count += 1
  if (values.require_pushed_authorization_requests) count += 1
  if (values.allow_pat_introspection) count += 1
  if (stringToUriList(values.allowed_resources).length > 0) count += 1
  if (values.default_max_age_secs?.trim()) count += 1
  if (values.default_acr_value !== 'none') count += 1
  return count
}

export type GuidedClientTemplateId = 'web-spa' | 'backend-m2m' | 'mobile-cli' | 'mcp-ai'

export interface GuidedClientTemplate {
  id: GuidedClientTemplateId
  is_public: boolean
  allowed_grants: readonly OAuthGrant[]
  allowed_scopes: readonly string[]
  signing_algorithm: SigningAlgorithm
  require_pushed_authorization_requests: boolean
}

export const GUIDED_CLIENT_TEMPLATES: readonly [
  GuidedClientTemplate,
  ...GuidedClientTemplate[],
] = [
  {
    id: 'web-spa',
    is_public: true,
    allowed_grants: [GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN],
    allowed_scopes: ['openid', 'profile', 'email'],
    signing_algorithm: 'EdDSA',
    require_pushed_authorization_requests: false,
  },
  {
    id: 'backend-m2m',
    is_public: false,
    allowed_grants: [GRANT_CLIENT_CREDENTIALS],
    allowed_scopes: ['openid'],
    signing_algorithm: 'EdDSA',
    require_pushed_authorization_requests: false,
  },
  {
    id: 'mobile-cli',
    is_public: true,
    allowed_grants: [GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN, GRANT_DEVICE_CODE],
    allowed_scopes: ['openid', 'profile', 'email', 'offline_access'],
    signing_algorithm: 'EdDSA',
    require_pushed_authorization_requests: false,
  },
  {
    id: 'mcp-ai',
    is_public: true,
    allowed_grants: [GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN],
    allowed_scopes: ['openid', 'profile', 'email', 'offline_access'],
    signing_algorithm: 'EdDSA',
    require_pushed_authorization_requests: true,
  },
]

export function getGuidedClientTemplate(id: GuidedClientTemplateId): GuidedClientTemplate {
  const found = GUIDED_CLIENT_TEMPLATES.find((item) => item.id === id)
  return found ?? GUIDED_CLIENT_TEMPLATES[0]
}
