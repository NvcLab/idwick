import { useMutation, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, LogOut } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router'
import { toast } from '@/components/ui/toast'
import { normalizeApiError, type ProfileResponse } from '@/api/client'
import { stopImpersonation } from '@/api/generated'
import { Button } from '@/components/ui/button'
import { PROFILE_QUERY_KEY } from '@/hooks/useProfile'
import { formatDateTime } from '@/lib/format'

interface ImpersonationBannerProps {
  profile: ProfileResponse
}

export function ImpersonationBanner({ profile }: ImpersonationBannerProps) {
  const { t, i18n } = useTranslation()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const imp = profile.impersonation

  const stopMutation = useMutation({
    mutationFn: async () => {
      const res = await stopImpersonation()
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: async (data) => {
      await queryClient.invalidateQueries({ queryKey: PROFILE_QUERY_KEY })
      toast.success(t('impersonation.banner.stopped'))
      if (data.restored_admin_session) {
        void navigate('/admin/users', { replace: true })
      } else {
        void navigate('/login', { replace: true })
      }
    },
    onError: (err) => {
      const normalized = normalizeApiError(err)
      toast.error(normalized.detail)
    },
  })

  if (!imp) return null

  const targetLabel = profile.display_name || profile.username || profile.email || profile.id
  const actorLabel = imp.actor_display_name || imp.actor_email || imp.actor_user_id

  return (
    <div
      role="alert"
      className="sticky top-0 z-50 w-full border-b border-amber-500/40 bg-amber-500/15 backdrop-blur-md text-amber-950 dark:text-amber-100"
    >
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-2.5 text-sm">
        <div className="flex items-center gap-2.5 min-w-0">
          <AlertTriangle className="size-4 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden="true" />
          <div className="min-w-0">
            <span className="font-semibold">
              {t('impersonation.banner.title', { target: targetLabel })}
            </span>
            <span className="mx-1.5 opacity-60">•</span>
            <span className="text-xs opacity-90">
              {t('impersonation.banner.meta', {
                actor: actorLabel,
                expiresAt: formatDateTime(imp.expires_at, i18n.resolvedLanguage),
              })}
              {imp.reason ? ` — ${imp.reason}` : ''}
            </span>
          </div>
        </div>
        <Button
          type="button"
          size="sm"
          variant="destructive"
          disabled={stopMutation.isPending}
          onClick={() => stopMutation.mutate()}
          className="shrink-0 gap-1.5"
        >
          <LogOut className="size-3.5" aria-hidden="true" />
          {t('impersonation.banner.exitButton')}
        </Button>
      </div>
    </div>
  )
}
