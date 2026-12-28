import { useEffect, useRef } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { PROFILE_QUERY_KEY } from '@/hooks/useProfile'
import {
  registerSseCloser,
  shouldTriggerKickoutForResponse,
  triggerInstantKickout,
} from '@/lib/session-guard'

const PROBE_THROTTLE_MS = 2_000

async function probeSessionValidity(): Promise<void> {
  if (typeof window === 'undefined' || typeof fetch === 'undefined') return
  try {
    const response = await fetch('/api/v1/profile', {
      method: 'GET',
      credentials: 'same-origin',
      cache: 'no-store',
    })
    if (response.status === 200) {
      return
    }
    let body: unknown
    const contentType = response.headers.get('content-type') ?? ''
    if (contentType.includes('json')) {
      try {
        body = await response.json()
      } catch {
        body = undefined
      }
    }
    const kickout = shouldTriggerKickoutForResponse(
      '/api/v1/profile',
      response.status,
      body,
      window.location.pathname,
    )
    if (kickout) {
      triggerInstantKickout(kickout)
    }
  } catch {
    // Ignore transient offline network errors; SSE / next visibility event will re-check.
  }
}

/**
 * Maintains a live Server-Sent Events connection to `GET /api/v1/auth/session/events`
 * while an authenticated user is on a protected SPA view, immediately purging cached
 * data and redirecting to `/login` when the session is revoked, suspended, or banned.
 */
export function useSessionGuard(enabled = true): void {
  const queryClient = useQueryClient()
  const lastProbeAtRef = useRef(0)

  useEffect(() => {
    if (!enabled || typeof window === 'undefined') return

    let eventSource: EventSource | null = null
    let closed = false

    const closeStream = () => {
      closed = true
      if (eventSource) {
        eventSource.close()
        eventSource = null
      }
    }

    const unregisterCloser = registerSseCloser(closeStream)

    const maybeProbe = () => {
      if (closed) return
      const now = Date.now()
      if (now - lastProbeAtRef.current < PROBE_THROTTLE_MS) return
      lastProbeAtRef.current = now
      void probeSessionValidity()
    }

    if (typeof EventSource !== 'undefined') {
      const es = new EventSource('/api/v1/auth/session/events', {
        withCredentials: true,
      })
      eventSource = es

      es.addEventListener('session_revoked', (ev: Event) => {
        if (closed) return
        let reason = 'revoked'
        if ('data' in ev && typeof (ev as MessageEvent).data === 'string') {
          try {
            const parsed = JSON.parse((ev as MessageEvent).data) as { reason?: unknown }
            if (typeof parsed.reason === 'string' && parsed.reason) {
              reason = parsed.reason
            }
          } catch {
            // Fall back to generic revoked reason.
          }
        }
        closeStream()
        triggerInstantKickout({ reason })
      })

      es.addEventListener('error', () => {
        if (closed) return
        // EventSource hides HTTP status codes (e.g. 401/403 on reconnect). Probe `/api/v1/profile`
        // immediately so revoked or suspended sessions kick out without waiting for retries.
        maybeProbe()
      })
    }

    const onVisibilityChange = () => {
      if (closed || document.visibilityState !== 'visible') return
      const streamDropped = !eventSource || eventSource.readyState !== EventSource.OPEN
      if (streamDropped) {
        maybeProbe()
      } else {
        void queryClient.invalidateQueries({ queryKey: PROFILE_QUERY_KEY })
      }
    }

    document.addEventListener('visibilitychange', onVisibilityChange)

    return () => {
      document.removeEventListener('visibilitychange', onVisibilityChange)
      unregisterCloser()
      closeStream()
    }
  }, [enabled, queryClient])
}
