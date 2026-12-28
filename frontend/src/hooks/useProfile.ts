import { useMutation, useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router'
import { normalizeApiError, type ProfileResponse } from '@/api/client'
import { getProfile, logout } from '@/api/generated'
import { AUTH_PROVIDERS_QUERY_KEY, UI_CONFIG_QUERY_KEY } from '@/lib/bootstrap-queries'
import { broadcastSessionEvent, closeAllSseStreams } from '@/lib/session-guard'

export const PROFILE_QUERY_KEY = ['profile'] as const

/**
 * Removes all user-scoped and admin-scoped cached queries while preserving
 * public bootstrap queries (`ui-config`, `auth-providers`) so account switches,
 * logouts, and impersonation transitions cannot leak prior-user data.
 */
export function clearSessionQueries(queryClient: QueryClient): void {
  queryClient.removeQueries({
    predicate: (query) =>
      query.queryKey[0] !== UI_CONFIG_QUERY_KEY[0] &&
      query.queryKey[0] !== AUTH_PROVIDERS_QUERY_KEY[0],
  })
}

export function useProfile(options?: { enabled?: boolean }) {
  return useQuery<ProfileResponse>({
    queryKey: PROFILE_QUERY_KEY,
    enabled: options?.enabled ?? true,
    retry: false,
    queryFn: async ({ signal }) => {
      const res = await getProfile({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })
}

export function useOptionalProfile() {
  const queryClient = useQueryClient()

  return useQuery<ProfileResponse | null>({
    queryKey: ['profile-check'],
    retry: false,
    queryFn: async ({ signal }) => {
      const res = await getProfile({ signal })
      if (res.status !== 200) return null
      queryClient.setQueryData(PROFILE_QUERY_KEY, res.data)
      return res.data
    },
  })
}

export function useLogout() {
  const queryClient = useQueryClient()
  const navigate = useNavigate()

  return useMutation({
    mutationFn: async () => {
      const res = await logout()
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
    },
    onSuccess: () => {
      closeAllSseStreams()
      clearSessionQueries(queryClient)
      broadcastSessionEvent({ type: 'logout' })
      void navigate('/login', { replace: true })
    },
  })
}
