import {
  shouldTriggerKickoutForResponse,
  triggerInstantKickout,
} from '../lib/session-guard.ts'

let csrfCookieName = 'idwick_csrf'

export function setCsrfCookieName(name: string): void {
  if (name.trim()) {
    csrfCookieName = name.trim()
  }
}

export function readCookie(name: string): string | null {
  const cookies = document.cookie.split(';')
  for (const raw of cookies) {
    const idx = raw.indexOf('=')
    if (idx === -1) continue
    const key = raw.slice(0, idx).trim()
    if (key === name) {
      const rawValue = raw.slice(idx + 1).trim()
      try {
        return decodeURIComponent(rawValue)
      } catch {
        return rawValue
      }
    }
  }
  return null
}

const MUTATING_METHODS = new Set(['POST', 'PATCH', 'PUT', 'DELETE'])

async function parseResponseBody(response: Response): Promise<unknown> {
  if (response.status === 204 || response.status === 205) {
    return undefined
  }
  const contentType = response.headers.get('content-type') ?? ''
  if (contentType.includes('json')) {
    const text = await response.text()
    if (!text) return undefined
    try {
      return JSON.parse(text)
    } catch {
      return text
    }
  }
  const text = await response.text()
  return text || undefined
}

export const customFetch = async <T>(url: string, options: RequestInit = {}): Promise<T> => {
  const method = (options.method ?? 'GET').toUpperCase()
  const headers = new Headers(options.headers)

  if (MUTATING_METHODS.has(method)) {
    const token = readCookie(csrfCookieName)
    if (token && !headers.has('X-CSRF-Token')) {
      headers.set('X-CSRF-Token', token)
    }
  }

  const response = await fetch(url, {
    ...options,
    headers,
    credentials: options.credentials ?? 'same-origin',
  })

  const data = await parseResponseBody(response)

  if (typeof window !== 'undefined' && window.location) {
    const kickout = shouldTriggerKickoutForResponse(
      url,
      response.status,
      data,
      window.location.pathname,
    )
    if (kickout) {
      triggerInstantKickout(kickout)
    }
  }

  return {
    data,
    status: response.status,
    headers: response.headers,
  } as T
}
