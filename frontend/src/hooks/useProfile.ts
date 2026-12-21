import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router'
import { api, normalizeApiError, type ProfileResponse } from '@/api/client'
import { AUTH_PROVIDERS_QUERY_KEY, UI_CONFIG_QUERY_KEY } from '@/lib/bootstrap-queries'

export const PROFILE_QUERY_KEY = ['profile'] as const

export function useProfile(options?: { enabled?: boolean }) {
  return useQuery<ProfileResponse>({
    queryKey: PROFILE_QUERY_KEY,
    enabled: options?.enabled ?? true,
    retry: false,
    queryFn: async () => {
      const res = await api.GET('/api/v1/profile')
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
  })
}

export function useOptionalProfile() {
  return useQuery<ProfileResponse | null>({
    queryKey: ['profile-check'],
    retry: false,
    queryFn: async () => {
      const res = await api.GET('/api/v1/profile')
      if (res.error || !res.data) return null
      return res.data
    },
  })
}

export function useLogout() {
  const queryClient = useQueryClient()
  const navigate = useNavigate()

  return useMutation({
    mutationFn: async () => {
      const res = await api.POST('/api/v1/auth/logout')
      if (res.error) {
        throw normalizeApiError(res.error, res.response.status)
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
