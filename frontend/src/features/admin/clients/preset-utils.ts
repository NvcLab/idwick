import {
  DEFAULT_ALLOWED_GRANTS,
  normalizeSigningAlgorithm,
  type SigningAlgorithm,
} from './client-utils.ts'

export interface PresetFormInitialValues {
  client_id: string
  name: string
  is_public: boolean
  allowed_grants: string[]
  signing_algorithm: SigningAlgorithm
  redirect_uris: string
  post_logout_redirect_uris: string
  allowed_scopes: string[]
  backchannel_logout_uri: string
  backchannel_logout_session_required: boolean
  require_pushed_authorization_requests: boolean
  allow_pat_introspection: boolean
  default_max_age_secs: string
  default_acr_value: 'none' | 'urn:idwick:aal:1' | 'urn:idwick:aal:2'
}

export interface PresetSummaryLike {
  id: string
  name: string
  category: string
  description: string
}

export interface RenderedPresetLike {
  client_id: string
  is_public: boolean
  allowed_grants: readonly string[]
  signing_algorithm: string
  redirect_uris: readonly string[]
  post_logout_redirect_uris: readonly string[]
  allowed_scopes: readonly string[]
}

const MAX_REVERSE_DNS_SCHEME_LEN = 64

function isValidReverseDnsScheme(scheme: string): boolean {
  if (
    scheme.length < 3 ||
    scheme.length > MAX_REVERSE_DNS_SCHEME_LEN ||
    !scheme.includes('.')
  ) {
    return false
  }
  if (!/^[a-z]/.test(scheme)) {
    return false
  }
  const labels = scheme.split('.')
  return labels.every((label) => /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label))
}

function hasPathTraversal(raw: string): boolean {
  const lower = raw.toLowerCase()
  return (
    lower.includes('/../') ||
    lower.endsWith('/..') ||
    lower.includes('/./') ||
    lower.endsWith('/.') ||
    lower.includes(':..') ||
    lower.includes(':./') ||
    lower.endsWith(':.') ||
    lower.includes('%2e%2e') ||
    lower.includes('%2f..') ||
    lower.includes('..%2f')
  )
}

/**
 * Validates an OAuth2/OIDC client `redirect_uri` on the client side, matching the backend's
 * strict `http(s)` + RFC 8252 §7.1 reverse-DNS private-use URI scheme rules.
 */
export function isValidOAuthRedirectUri(raw: string): boolean {
  if (!raw || raw.trim() !== raw) return false
  if (/[\x00-\x1f\x7f\s]/.test(raw)) return false
  if (raw.startsWith('//') || raw.startsWith('/') || raw.includes('\\') || raw.includes('#') || raw.includes('*')) {
    return false
  }
  if (hasPathTraversal(raw)) return false

  const colonIdx = raw.indexOf(':')
  if (colonIdx <= 0) return false
  const rawScheme = raw.slice(0, colonIdx)
  const afterScheme = raw.slice(colonIdx + 1)

  if (afterScheme.startsWith('//')) {
    const rest = afterScheme.slice(2)
    const authority = rest.split(/[/?]/, 1)[0] ?? ''
    if (authority.includes('@')) return false
  }

  let parsed: URL
  try {
    parsed = new URL(raw)
  } catch {
    return false
  }

  if (parsed.hash || parsed.username || parsed.password) {
    return false
  }

  const lowerScheme = rawScheme.toLowerCase()
  if (lowerScheme === 'https' || lowerScheme === 'http') {
    return Boolean(parsed.hostname)
  }

  if (!isValidReverseDnsScheme(rawScheme)) {
    return false
  }

  const parsedScheme = parsed.protocol.replace(/:$/, '')
  if (parsedScheme !== rawScheme) {
    return false
  }

  if (parsed.pathname.split('/').some((seg) => seg === '..' || seg === '.')) {
    return false
  }

  const hasHost = Boolean(parsed.hostname)
  const hasNonTrivialPath = parsed.pathname.length > 0 && parsed.pathname !== '/'
  return hasHost || hasNonTrivialPath
}

export type AppUrlValidationResult =
  | { ok: true; normalized: string }
  | { ok: false; errorKey: 'appUrlRequired' | 'appUrlInvalid' | 'appUrlHttpsRequired' }

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1'])

/**
 * Validates and normalizes an application base URL for preset rendering.
 * Permits `https://` or loopback `http://localhost` / `http://127.0.0.1` / `http://[::1]`.
 */
export function validatePresetAppUrl(raw: string): AppUrlValidationResult {
  const trimmed = raw.trim()
  if (!trimmed) {
    return { ok: false, errorKey: 'appUrlRequired' }
  }
  if (/[\x00-\x1f\x7f\s'"`$;|&<>\\{}#?]/.test(trimmed) || hasPathTraversal(trimmed)) {
    return { ok: false, errorKey: 'appUrlInvalid' }
  }

  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    return { ok: false, errorKey: 'appUrlInvalid' }
  }

  if (parsed.username || parsed.password || parsed.hash || parsed.search || !parsed.hostname) {
    return { ok: false, errorKey: 'appUrlInvalid' }
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, errorKey: 'appUrlInvalid' }
  }
  if (parsed.protocol === 'http:' && !LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
    return { ok: false, errorKey: 'appUrlHttpsRequired' }
  }

  let pathEnd = parsed.pathname.length
  while (pathEnd > 0 && parsed.pathname.charCodeAt(pathEnd - 1) === 47) {
    pathEnd -= 1
  }
  const cleanPath =
    pathEnd === parsed.pathname.length ? parsed.pathname : parsed.pathname.slice(0, pathEnd)
  return { ok: true, normalized: `${parsed.origin}${cleanPath}` }
}

export function buildClientFormValuesFromRenderedPreset(
  preset: Pick<PresetSummaryLike, 'name'>,
  rendered: RenderedPresetLike,
): PresetFormInitialValues {
  return {
    client_id: rendered.client_id,
    name: preset.name,
    is_public: rendered.is_public,
    allowed_grants:
      rendered.allowed_grants.length > 0 ? [...rendered.allowed_grants] : [...DEFAULT_ALLOWED_GRANTS],
    signing_algorithm: normalizeSigningAlgorithm(rendered.signing_algorithm),
    redirect_uris: rendered.redirect_uris.join('\n'),
    post_logout_redirect_uris: rendered.post_logout_redirect_uris.join('\n'),
    allowed_scopes: Array.from(
      new Set(rendered.allowed_scopes.map((s) => s.trim()).filter(Boolean)),
    ),
    backchannel_logout_uri: '',
    backchannel_logout_session_required: false,
    require_pushed_authorization_requests: false,
    allow_pat_introspection: false,
    default_max_age_secs: '',
    default_acr_value: 'none',
  }
}

export function filterPresets<T extends PresetSummaryLike>(
  presets: readonly T[],
  query: string,
): T[] {
  const needle = query.trim().toLowerCase()
  if (!needle) return [...presets]
  return presets.filter(
    (preset) =>
      preset.name.toLowerCase().includes(needle) ||
      preset.id.toLowerCase().includes(needle) ||
      preset.category.toLowerCase().includes(needle) ||
      preset.description.toLowerCase().includes(needle),
  )
}
