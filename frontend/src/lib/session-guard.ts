export const SESSION_BROADCAST_CHANNEL = 'idwick-session'
export const SESSION_STORAGE_SYNC_KEY = 'idwick:session_sync'

const KICKOUT_COOLDOWN_MS = 1_000

const PROTECTED_ROUTE_PREFIXES = [
  '/overview',
  '/profile',
  '/admin',
  '/consent',
  '/device',
  '/step-up',
] as const

const CREDENTIAL_VERIFY_ERROR_CODES = new Set([
  'invalid_credentials',
  'invalid_mfa_code',
  'invalid_otp_code',
  'mfa_verification_failed',
  'step_up_challenge_invalid',
  'webauthn_challenge_invalid',
  'passkey_not_found',
  'telegram_widget_replayed',
])

const PUBLIC_AUTH_ENDPOINT_PREFIXES = [
  '/api/v1/ui/config',
  '/api/v1/auth/providers',
  '/api/v1/auth/login',
  '/api/v1/auth/logout',
  '/api/v1/auth/password/',
  '/api/v1/auth/email/',
  '/api/v1/auth/mfa/',
  '/api/v1/auth/passkey/',
  '/api/v1/auth/telegram/',
  '/api/v1/auth/dev/',
  '/api/v1/auth/pow',
  '/api/v1/auth/register',
  '/api/v1/auth/sessions/revoke-by-token',
] as const

const KNOWN_KICKOUT_REASONS = new Set([
  'revoked',
  'session_revoked',
  'password_changed',
  'impersonation_ended',
  'pending_deletion',
])

export interface KickoutOptions {
  reason?: string
  code?: string
  suspendedUntil?: string | null
  suspendedReason?: string | null
  broadcast?: boolean
}

export interface SessionSyncMessage {
  id: string
  type: 'kickout' | 'logout'
  reason?: string
  code?: string
  suspendedUntil?: string | null
  suspendedReason?: string | null
  timestamp: number
}

export interface SessionGuardAdapter {
  cancelQueries: () => void
  clearSessionQueries: () => void
  navigateToLogin: (targetUrl: string) => void
  getPathname?: () => string
}

let activeAdapter: SessionGuardAdapter | null = null
let lastKickoutAt = 0
let broadcastCounter = 0
const sseClosers = new Set<() => void>()
const seenSyncMessageIds = new Set<string>()

export function isProtectedPath(pathname: string): boolean {
  const normalized = pathname.trim()
  return PROTECTED_ROUTE_PREFIXES.some(
    (prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`),
  )
}

export function isPublicAuthEndpoint(url: string): boolean {
  let pathname = url
  try {
    if (url.startsWith('http://') || url.startsWith('https://')) {
      pathname = new URL(url).pathname
    } else {
      const qIdx = url.indexOf('?')
      pathname = qIdx === -1 ? url : url.slice(0, qIdx)
    }
  } catch {
    // Keep raw path when URL parsing fails.
  }

  if (PUBLIC_AUTH_ENDPOINT_PREFIXES.some((prefix) => pathname.startsWith(prefix))) {
    return true
  }
  // Provider-specific OAuth start/callback endpoints: /api/v1/auth/{provider}/login|callback
  if (/^\/api\/v1\/auth\/[^/]+\/(login|callback)$/.test(pathname)) {
    return true
  }
  return false
}

export function isKnownKickoutReason(reason: string | null | undefined): boolean {
  return typeof reason === 'string' && KNOWN_KICKOUT_REASONS.has(reason)
}

export function buildLoginRedirectUrl(options?: KickoutOptions): string {
  const code = options?.code
  const reason = options?.reason

  if (code === 'account_banned' || reason === 'banned') {
    const params = new URLSearchParams({ error: 'account_banned' })
    if (options?.suspendedReason) {
      params.set('reason', options.suspendedReason)
    }
    return `/login?${params.toString()}`
  }

  if (code === 'account_suspended' || reason === 'suspended') {
    const params = new URLSearchParams({ error: 'account_suspended' })
    if (options?.suspendedUntil) {
      params.set('until', options.suspendedUntil)
    }
    if (options?.suspendedReason) {
      params.set('reason', options.suspendedReason)
    }
    return `/login?${params.toString()}`
  }

  if (reason && KNOWN_KICKOUT_REASONS.has(reason)) {
    return `/login?reason=${encodeURIComponent(reason)}`
  }

  return '/login'
}

export function shouldTriggerKickoutForResponse(
  url: string,
  status: number,
  body: unknown,
  pathname: string,
): KickoutOptions | null {
  if (!isProtectedPath(pathname) || isPublicAuthEndpoint(url)) {
    return null
  }

  const record =
    body && typeof body === 'object' ? (body as Record<string, unknown>) : undefined
  const code = typeof record?.code === 'string' ? record.code : undefined
  const suspendedUntil =
    typeof record?.suspended_until === 'string'
      ? record.suspended_until
      : typeof record?.suspendedUntil === 'string'
        ? record.suspendedUntil
        : undefined
  const suspendedReason =
    typeof record?.suspended_reason === 'string'
      ? record.suspended_reason
      : typeof record?.suspendedReason === 'string'
        ? record.suspendedReason
        : undefined

  if (status === 401) {
    if (code && CREDENTIAL_VERIFY_ERROR_CODES.has(code)) {
      return null
    }
    return {
      code: code ?? 'session_invalid',
      reason: 'revoked',
    }
  }

  if (status === 403 && (code === 'account_suspended' || code === 'account_banned')) {
    return {
      code,
      reason: code === 'account_banned' ? 'banned' : 'suspended',
      suspendedUntil,
      suspendedReason,
    }
  }

  return null
}

export function configureSessionGuard(adapter: SessionGuardAdapter | null): void {
  activeAdapter = adapter
}

export function registerSseCloser(closer: () => void): () => void {
  sseClosers.add(closer)
  return () => {
    sseClosers.delete(closer)
  }
}

export function closeAllSseStreams(): void {
  for (const close of Array.from(sseClosers)) {
    try {
      close()
    } catch {
      // Ignore EventSource teardown errors.
    }
  }
}

function nextSyncMessageId(): string {
  broadcastCounter += 1
  return `${Date.now()}-${broadcastCounter}-${Math.random().toString(36).slice(2, 8)}`
}

function rememberSyncMessageId(id: string): boolean {
  if (seenSyncMessageIds.has(id)) {
    return false
  }
  seenSyncMessageIds.add(id)
  if (seenSyncMessageIds.size > 64) {
    const oldest = seenSyncMessageIds.values().next().value
    if (oldest) {
      seenSyncMessageIds.delete(oldest)
    }
  }
  return true
}

export function broadcastSessionEvent(
  event: Omit<SessionSyncMessage, 'id' | 'timestamp'>,
): void {
  const message: SessionSyncMessage = {
    ...event,
    id: nextSyncMessageId(),
    timestamp: Date.now(),
  }
  rememberSyncMessageId(message.id)

  if (typeof BroadcastChannel !== 'undefined') {
    try {
      const channel = new BroadcastChannel(SESSION_BROADCAST_CHANNEL)
      channel.postMessage(message)
      channel.close()
    } catch {
      // Fall back to localStorage below.
    }
  }

  if (typeof globalThis.localStorage !== 'undefined') {
    try {
      globalThis.localStorage.setItem(SESSION_STORAGE_SYNC_KEY, JSON.stringify(message))
    } catch {
      // Ignore storage quota or private mode restrictions.
    }
  }
}

function parseSyncMessage(raw: unknown): SessionSyncMessage | null {
  if (!raw || typeof raw !== 'object') return null
  const rec = raw as Record<string, unknown>
  if (
    typeof rec.id !== 'string' ||
    (rec.type !== 'kickout' && rec.type !== 'logout') ||
    typeof rec.timestamp !== 'number'
  ) {
    return null
  }
  return {
    id: rec.id,
    type: rec.type,
    reason: typeof rec.reason === 'string' ? rec.reason : undefined,
    code: typeof rec.code === 'string' ? rec.code : undefined,
    suspendedUntil: typeof rec.suspendedUntil === 'string' ? rec.suspendedUntil : undefined,
    suspendedReason: typeof rec.suspendedReason === 'string' ? rec.suspendedReason : undefined,
    timestamp: rec.timestamp,
  }
}

export function subscribeCrossTabSessionSync(
  onMessage: (message: SessionSyncMessage) => void,
): () => void {
  const handleParsed = (msg: SessionSyncMessage | null) => {
    if (!msg) return
    if (!rememberSyncMessageId(msg.id)) return
    onMessage(msg)
  }

  let channel: BroadcastChannel | null = null
  if (typeof BroadcastChannel !== 'undefined') {
    try {
      channel = new BroadcastChannel(SESSION_BROADCAST_CHANNEL)
      channel.onmessage = (ev: MessageEvent) => {
        handleParsed(parseSyncMessage(ev.data))
      }
    } catch {
      channel = null
    }
  }

  const onStorage = (ev: StorageEvent) => {
    if (ev.key !== SESSION_STORAGE_SYNC_KEY || !ev.newValue) return
    try {
      handleParsed(parseSyncMessage(JSON.parse(ev.newValue)))
    } catch {
      // Ignore malformed storage payloads.
    }
  }

  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('storage', onStorage)
  }

  return () => {
    if (channel) {
      try {
        channel.close()
      } catch {
        // Ignore close errors.
      }
    }
    if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
      window.removeEventListener('storage', onStorage)
    }
  }
}

function currentPathname(): string {
  if (activeAdapter?.getPathname) {
    return activeAdapter.getPathname()
  }
  if (typeof window !== 'undefined' && window.location) {
    return window.location.pathname
  }
  return ''
}

export function triggerInstantKickout(options?: KickoutOptions): boolean {
  const now = Date.now()
  if (now - lastKickoutAt < KICKOUT_COOLDOWN_MS) {
    return false
  }
  lastKickoutAt = now

  closeAllSseStreams()
  activeAdapter?.cancelQueries()
  activeAdapter?.clearSessionQueries()

  if (options?.broadcast !== false) {
    broadcastSessionEvent({
      type: 'kickout',
      reason: options?.reason,
      code: options?.code,
      suspendedUntil: options?.suspendedUntil,
      suspendedReason: options?.suspendedReason,
    })
  }

  const pathname = currentPathname()
  if (!isProtectedPath(pathname)) {
    return false
  }

  const targetUrl = buildLoginRedirectUrl(options)
  if (activeAdapter) {
    activeAdapter.navigateToLogin(targetUrl)
  } else if (typeof window !== 'undefined' && window.location) {
    window.location.replace(targetUrl)
  }

  return true
}

export function resetSessionGuardForTests(): void {
  activeAdapter = null
  lastKickoutAt = 0
  broadcastCounter = 0
  sseClosers.clear()
  seenSyncMessageIds.clear()
}
