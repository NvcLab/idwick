const LAST_LOGIN_METHOD_KEY = 'idwick.last_login_method'
const SAFE_METHOD_SLUG_RE = /^[a-z0-9_-]{1,32}$/i

export function getLastLoginMethod(): string | null {
  try {
    if (typeof window === 'undefined') return null
    const val = window.localStorage.getItem(LAST_LOGIN_METHOD_KEY)?.trim() ?? ''
    return SAFE_METHOD_SLUG_RE.test(val) ? val : null
  } catch {
    return null
  }
}

export function setLastLoginMethod(method: string): void {
  try {
    if (typeof window === 'undefined') return
    const trimmed = method.trim()
    if (SAFE_METHOD_SLUG_RE.test(trimmed)) {
      window.localStorage.setItem(LAST_LOGIN_METHOD_KEY, trimmed)
    }
  } catch {
    // Ignore storage errors in private/restricted browser contexts.
  }
}
