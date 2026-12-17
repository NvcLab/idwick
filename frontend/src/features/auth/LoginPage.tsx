import { useQuery } from '@tanstack/react-query'
import { ExternalLink, ShieldCheck } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useNavigate, useSearchParams } from 'react-router'
import { api, normalizeApiError, type NormalizedApiError } from '@/api/client'
import { AuthSplitShell } from '@/components/layout/AuthSplitShell'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Separator } from '@/components/ui/separator'
import { AlreadySignedInCard } from '@/features/auth/AlreadySignedInCard'
import { OAuthProviderList } from '@/features/auth/OAuthProviderList'
import { TelegramAuthSection } from '@/features/auth/TelegramAuthSection'
import { useOptionalProfile } from '@/hooks/useProfile'
import { useBranding } from '@/lib/branding-context'
import { safeReturnTo } from '@/lib/security'

export function LoginPage() {
  const { t } = useTranslation()
  const { config } = useBranding()
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()

  const returnTo = safeReturnTo(searchParams.get('return_to'))
  const queryErrorCode = searchParams.get('error')
  const queryErrorDesc = searchParams.get('error_description')

  const providersQuery = useQuery({
    queryKey: ['auth-providers'],
    queryFn: async () => {
      const res = await api.GET('/api/v1/auth/providers')
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data.providers
    },
  })

  const profileQuery = useOptionalProfile()

  const completeRedirect = (redirectTo?: string | null) => {
    const safe = safeReturnTo(redirectTo ?? returnTo)
    if (safe) {
      window.location.assign(safe)
    } else {
      void navigate('/profile')
    }
  }

  const queryError: NormalizedApiError | null = queryErrorCode
    ? {
        status: 400,
        code: queryErrorCode,
        title: t('login.errorTitle'),
        detail: queryErrorDesc ?? t(`errors.${queryErrorCode}`, { defaultValue: queryErrorCode }),
      }
    : null

  const hasTelegram = Boolean(
    config.telegram?.enabled &&
      ((config.telegram.widget_bot_username && !config.telegram.oidc_enabled) ||
        config.telegram.otp_enabled),
  )

  return (
    <AuthSplitShell>
      <div className="flex flex-col gap-4">
        {returnTo ? (
          <div className="inline-flex items-center gap-2 self-start rounded-full border bg-card px-3 py-1 text-xs text-muted-foreground shadow-2xs">
            <ExternalLink className="size-3 text-primary shrink-0" aria-hidden="true" />
            <span className="truncate max-w-[320px]">{t('login.returnToNotice')}</span>
          </div>
        ) : null}

        <Card className="rounded-2xl border bg-card shadow-sm">
          <CardHeader className="flex flex-col gap-1.5 pb-4">
            <CardTitle className="text-xl font-semibold tracking-tight text-balance">
              {t('login.title', { brand: config.brand_name })}
            </CardTitle>
            <CardDescription className="text-pretty">{t('login.subtitle')}</CardDescription>
          </CardHeader>

          <CardContent className="flex flex-col gap-4">
            <ProblemAlert
              error={
                queryError ??
                (providersQuery.error ? normalizeApiError(providersQuery.error) : null)
              }
            />

            {profileQuery.data ? (
              <AlreadySignedInCard profile={profileQuery.data} returnTo={returnTo} />
            ) : null}

            <OAuthProviderList
              providers={providersQuery.data}
              isLoading={providersQuery.isLoading}
              returnTo={returnTo}
              hasFallbackAuth={hasTelegram}
            />

            {hasTelegram ? (
              <>
                {providersQuery.data && providersQuery.data.length > 0 ? (
                  <div className="relative flex items-center py-0.5">
                    <Separator className="flex-1" />
                    <span className="px-3 text-xs text-muted-foreground">
                      {t('login.telegramDivider')}
                    </span>
                    <Separator className="flex-1" />
                  </div>
                ) : null}
                <TelegramAuthSection returnTo={returnTo} onAuthenticated={completeRedirect} />
              </>
            ) : null}
          </CardContent>
        </Card>

        <p className="flex items-center justify-center gap-1.5 text-center text-xs text-muted-foreground/80">
          <ShieldCheck className="size-3.5 text-primary/80 shrink-0" aria-hidden="true" />
          <span>{t('login.securityCaption')}</span>
        </p>
      </div>
    </AuthSplitShell>
  )
}
