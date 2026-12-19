const LAST_LOGIN_METHOD_KEY = 'idwick.last_login_method'

export function getLastLoginMethod(): string | null {
  try {
    if (typeof window === 'undefined') return null
    const val = window.localStorage.getItem(LAST_LOGIN_METHOD_KEY)
    return val && val.trim().length > 0 ? val.trim() : null
  } catch {
    return null
  }
}

export function setLastLoginMethod(method: string): void {
  try {
    if (typeof window === 'undefined') return
    const trimmed = method.trim()
    if (trimmed.length > 0) {
      window.localStorage.setItem(LAST_LOGIN_METHOD_KEY, trimmed)
    }
  } catch {
    // Ignore storage errors in private/restricted browser contexts.
  }
}
