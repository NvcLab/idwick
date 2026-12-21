import { queryOptions, type QueryClient } from '@tanstack/react-query'
import { api, normalizeApiError, setCsrfCookieName } from '@/api/client'

/** Matches backend `Cache-Control: public, max-age=60, stale-while-revalidate=300`. */
export const PUBLIC_BOOTSTRAP_STALE_TIME_MS = 60_000

export const UI_CONFIG_QUERY_KEY = ['ui-config'] as const
export const AUTH_PROVIDERS_QUERY_KEY = ['auth-providers'] as const

export const uiConfigQueryOptions = queryOptions({
  queryKey: UI_CONFIG_QUERY_KEY,
  queryFn: async ({ signal }) => {
    const res = await api.GET('/api/v1/ui/config', { signal })
    if (res.error || !res.data) {
      throw normalizeApiError(res.error, res.response.status)
    }
    setCsrfCookieName(res.data.csrf_cookie_name)
    return res.data
  },
  staleTime: PUBLIC_BOOTSTRAP_STALE_TIME_MS,
  retry: 1,
})

export const authProvidersQueryOptions = queryOptions({
  queryKey: AUTH_PROVIDERS_QUERY_KEY,
  queryFn: async ({ signal }) => {
    const res = await api.GET('/api/v1/auth/providers', { signal })
    if (res.error || !res.data) {
      throw normalizeApiError(res.error, res.response.status)
    }
    return res.data.providers
  },
  staleTime: PUBLIC_BOOTSTRAP_STALE_TIME_MS,
  retry: 1,
})

/**
 * Starts public bootstrap queries in parallel before component tree mount
 * so `/login` does not pay a sequential React mount waterfall.
 */
export function prefetchPublicBootstrap(queryClient: QueryClient, pathname: string): void {
  const tasks: Array<Promise<void>> = [queryClient.prefetchQuery(uiConfigQueryOptions)]
  if (pathname === '/login' || pathname.startsWith('/login/')) {
    tasks.push(queryClient.prefetchQuery(authProvidersQueryOptions))
  }
  void Promise.all(tasks)
}
