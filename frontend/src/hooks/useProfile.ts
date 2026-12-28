import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router'
import { normalizeApiError, type ProfileResponse } from '@/api/client'
import { getProfile, logout } from '@/api/generated'
import { AUTH_PROVIDERS_QUERY_KEY, UI_CONFIG_QUERY_KEY } from '@/lib/bootstrap-queries'

export const PROFILE_QUERY_KEY = ['profile'] as const

export function useProfile(options?: { enabled?: boolean }) {
  return useQuery<ProfileResponse>({
    queryKey: PROFILE_QUERY_KEY,
    enabled: options?.enabled ?? true,
    retry: false,
    queryFn: async () => {
      const res = await getProfile()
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
    queryFn: async () => {
      const res = await getProfile()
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
      queryClient.removeQueries({
        predicate: (query) =>
          query.queryKey[0] !== UI_CONFIG_QUERY_KEY[0] &&
          query.queryKey[0] !== AUTH_PROVIDERS_QUERY_KEY[0],
      })
      void navigate('/login', { replace: true })
    },
  })
}
