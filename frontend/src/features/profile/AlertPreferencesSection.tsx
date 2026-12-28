import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Bell, Info, Mail, Send } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from '@/components/ui/toast'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import {
  getProfileAlerts,
  patchProfileAlerts,
  type ProfileAlertPreferencesResponse,
  type UpdateProfileAlertPreferencesRequest,
} from '@/api/generated'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'

export const PROFILE_ALERTS_QUERY_KEY = ['profile', 'alerts'] as const

interface AlertPreferencesSectionProps {
  isImpersonated: boolean
}

export function AlertPreferencesSection({ isImpersonated }: AlertPreferencesSectionProps) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const [actionError, setActionError] = useState<NormalizedApiError | null>(null)

  const alertsQuery = useQuery({
    queryKey: PROFILE_ALERTS_QUERY_KEY,
    queryFn: async ({ signal }) => {
      const res = await getProfileAlerts({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  const updateMutation = useMutation({
    mutationFn: async (body: UpdateProfileAlertPreferencesRequest) => {
      const res = await patchProfileAlerts(body)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (updated: ProfileAlertPreferencesResponse) => {
      setActionError(null)
      queryClient.setQueryData(PROFILE_ALERTS_QUERY_KEY, updated)
      toast.success(t('profile.alerts.savedToast'))
    },
    onError: (err) => {
      setActionError(normalizeApiError(err))
    },
  })

  const data = alertsQuery.data
  const activeError =
    actionError ?? (alertsQuery.error ? normalizeApiError(alertsQuery.error) : null)

  return (
    <Card>
      <CardHeader>
        <div className="flex items-center gap-2">
          <Bell className="size-4 text-muted-foreground" aria-hidden="true" />
          <CardTitle className="text-base">{t('profile.alerts.title')}</CardTitle>
        </div>
        <CardDescription>{t('profile.alerts.subtitle')}</CardDescription>
      </CardHeader>

      <CardContent className="flex flex-col gap-4">
        <ProblemAlert error={activeError} />

        {data && !data.alerts_globally_enabled ? (
          <Alert>
            <Info className="size-4" aria-hidden="true" />
            <AlertDescription>{t('profile.alerts.globallyDisabledNotice')}</AlertDescription>
          </Alert>
        ) : null}

        {alertsQuery.isLoading || !data ? (
          <div className="flex flex-col gap-3">
            <Skeleton className="h-14 w-full" />
            <Skeleton className="h-14 w-full" />
          </div>
        ) : (
          <div className="flex flex-col divide-y rounded-lg border">
            <div className="flex items-start justify-between gap-4 p-4">
              <div className="flex items-start gap-3 min-w-0">
                <Mail className="size-4 mt-0.5 text-muted-foreground shrink-0" aria-hidden="true" />
                <div className="flex flex-col gap-1 min-w-0">
                  <Label htmlFor="alert-pref-email" className="text-sm font-medium cursor-pointer">
                    {t('profile.alerts.emailLabel')}
                  </Label>
                  <p className="text-xs text-muted-foreground">
                    {t('profile.alerts.emailDesc')}
                  </p>
                  {!data.has_verified_email ? (
                    <p className="text-xs text-warning">
                      {t('profile.alerts.emailNotVerifiedHint')}
                    </p>
                  ) : null}
                </div>
              </div>
              <Switch
                id="alert-pref-email"
                checked={data.new_login_email}
                disabled={isImpersonated || updateMutation.isPending}
                onCheckedChange={(checked) =>
                  updateMutation.mutate({ new_login_email: checked })
                }
              />
            </div>

            <div className="flex items-start justify-between gap-4 p-4">
              <div className="flex items-start gap-3 min-w-0">
                <Send className="size-4 mt-0.5 text-muted-foreground shrink-0" aria-hidden="true" />
                <div className="flex flex-col gap-1 min-w-0">
                  <Label
                    htmlFor="alert-pref-telegram"
                    className="text-sm font-medium cursor-pointer"
                  >
                    {t('profile.alerts.telegramLabel')}
                  </Label>
                  <p className="text-xs text-muted-foreground">
                    {t('profile.alerts.telegramDesc')}
                  </p>
                  {!data.has_telegram_identity ? (
                    <p className="text-xs text-warning">
                      {t('profile.alerts.telegramNotLinkedHint')}
                    </p>
                  ) : null}
                </div>
              </div>
              <Switch
                id="alert-pref-telegram"
                checked={data.new_login_telegram}
                disabled={isImpersonated || updateMutation.isPending}
                onCheckedChange={(checked) =>
                  updateMutation.mutate({ new_login_telegram: checked })
                }
              />
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  )
}
