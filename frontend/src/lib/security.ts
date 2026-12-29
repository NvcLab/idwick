/**
 * Strictly validates that a user- or config-supplied URL uses `https://`
 * (blocking `javascript:`, `data:`, `http:`, and embedded credentials).
 */
export function safeHttpsUrl(raw: string | null | undefined): string | null {
  if (!raw) return null
  const trimmed = raw.trim()
  if (!trimmed || trimmed.length > 2048) return null
  try {
    const parsed = new URL(trimmed)
    if (parsed.protocol !== 'https:') return null
    if (parsed.username || parsed.password) return null
    return parsed.toString()
  } catch {
    return null
  }
}

/**
 * Strictly validates a relative `return_to` path starting with `/` (never `//` or `\`).
 */
export function safeReturnTo(raw: string | null | undefined): string | null {
  if (!raw) return null
  const trimmed = raw.trim()
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.includes('\\')) {
    return null
  }
  for (let i = 0; i < trimmed.length; i++) {
    const code = trimmed.charCodeAt(i)
    if (code < 0x20 || code === 0x7f) return null
  }
  return trimmed
}

const BLOCKED_REDIRECT_PROTOCOLS = new Set([
  'javascript:',
  'data:',
  'vbscript:',
  'blob:',
  'file:',
])

/**
 * Defense-in-depth validator for backend-returned OIDC redirect URLs (permits `https:`,
 * `http:`, and RFC 8252 native custom schemes while blocking executable/dangerous schemes).
 */
export function safeRedirectUrl(raw: string | null | undefined): string | null {
  if (!raw) return null
  const trimmed = raw.trim()
  if (!trimmed || trimmed.length > 4096) return null
  try {
    const parsed = new URL(trimmed)
    if (BLOCKED_REDIRECT_PROTOCOLS.has(parsed.protocol.toLowerCase())) return null
    return parsed.toString()
  } catch {
    return null
  }
}

/**
 * Extracts a safe display origin/host for an OIDC redirect URI.
 */
export function formatRedirectHost(raw: string): string {
  try {
    const parsed = new URL(raw)
    return `${parsed.origin}${parsed.pathname}`
  } catch {
    return raw
  }
}
