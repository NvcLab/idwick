import { useCallback } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ExternalLink, ShieldCheck } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useNavigate, useSearchParams } from 'react-router'
import { api, normalizeApiError, type NormalizedApiError } from '@/api/client'
import { isPasskeysEnabled } from '@/api/passkeys'
import { AuthSplitShell } from '@/components/layout/AuthSplitShell'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Separator } from '@/components/ui/separator'
import { AlreadySignedInCard } from '@/features/auth/AlreadySignedInCard'
import { EmailAuthSection } from '@/features/auth/EmailAuthSection'
import { OAuthProviderList } from '@/features/auth/OAuthProviderList'
import { PasskeyAuthSection } from '@/features/auth/PasskeyAuthSection'
import { PasswordAuthSection } from '@/features/auth/PasswordAuthSection'
import { TelegramAuthSection } from '@/features/auth/TelegramAuthSection'
import { useOptionalProfile } from '@/hooks/useProfile'
import { useBranding } from '@/lib/branding-context'
import { safeReturnTo } from '@/lib/security'
import { isWebAuthnSupported } from '@/lib/webauthn'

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

  const completeRedirect = useCallback(
    (redirectTo?: string | null) => {
      const safe = safeReturnTo(redirectTo ?? returnTo)
      if (safe) {
        window.location.assign(safe)
      } else {
        void navigate('/profile')
      }
    },
    [navigate, returnTo],
  )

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
  const hasPasskeys = isPasskeysEnabled(config) && isWebAuthnSupported()
  const hasPassword = Boolean(config.password_enabled)
  const hasEmail = Boolean(config.email_magic_link_enabled || config.email_otp_enabled)
  const hasOAuthProviders = Boolean(providersQuery.data && providersQuery.data.length > 0)

  return (
    <AuthSplitShell>
      <div className="flex flex-col gap-5 sm:gap-6 min-w-0">
        {returnTo ? (
          <div className="inline-flex max-w-full min-w-0 items-center gap-2 self-center sm:self-start rounded-full border bg-muted/40 px-3 py-1 text-xs text-muted-foreground">
            <ExternalLink className="size-3 text-primary shrink-0" aria-hidden="true" />
            <span className="truncate min-w-0">{t('login.returnToNotice')}</span>
          </div>
        ) : null}

        <div className="flex flex-col gap-5 sm:gap-6 min-w-0 max-sm:rounded-2xl max-sm:border max-sm:bg-card max-sm:p-5 max-sm:shadow-xs">
          <div className="flex flex-col gap-1.5 sm:gap-2 min-w-0">
            <h1 className="text-2xl font-semibold tracking-tight text-balance">
              {t('login.title', { brand: config.brand_name })}
            </h1>
            <p className="text-sm text-muted-foreground text-pretty">{t('login.subtitle')}</p>
          </div>

          <div className="flex flex-col gap-4 min-w-0">
            <ProblemAlert
              error={
                queryError ??
                (providersQuery.error ? normalizeApiError(providersQuery.error) : null)
              }
            />

            {profileQuery.data ? (
              <AlreadySignedInCard profile={profileQuery.data} returnTo={returnTo} />
            ) : null}

            {hasPasskeys ? (
              <>
                <PasskeyAuthSection returnTo={returnTo} onAuthenticated={completeRedirect} />
                {hasPassword || hasEmail || hasOAuthProviders || hasTelegram ? (
                  <div className="relative flex items-center py-1">
                    <Separator className="flex-1" />
                    <span className="px-3 font-mono text-[11px] uppercase tracking-wider text-muted-foreground text-center">
                      {t('login.orDivider')}
                    </span>
                    <Separator className="flex-1" />
                  </div>
                ) : null}
              </>
            ) : null}

            {hasPassword ? (
              <>
                <PasswordAuthSection
                  registrationEnabled={Boolean(config.password_registration_enabled)}
                  antiAbuseProvider={config.anti_abuse?.provider ?? 'none'}
                  antiAbuseSiteKey={config.anti_abuse?.site_key}
                  returnTo={returnTo}
                  onAuthenticated={completeRedirect}
                />
                {hasEmail || hasOAuthProviders || hasTelegram ? (
                  <div className="relative flex items-center py-1">
                    <Separator className="flex-1" />
                    <span className="px-3 font-mono text-[11px] uppercase tracking-wider text-muted-foreground text-center">
                      {t('login.orDivider')}
                    </span>
                    <Separator className="flex-1" />
                  </div>
                ) : null}
              </>
            ) : null}

            {hasEmail ? (
              <>
                <EmailAuthSection
                  magicLinkEnabled={Boolean(config.email_magic_link_enabled)}
                  otpEnabled={Boolean(config.email_otp_enabled)}
                  returnTo={returnTo}
                  onAuthenticated={completeRedirect}
                />
                {hasOAuthProviders || hasTelegram ? (
                  <div className="relative flex items-center py-1">
                    <Separator className="flex-1" />
                    <span className="px-3 font-mono text-[11px] uppercase tracking-wider text-muted-foreground text-center">
                      {t('login.orDivider')}
                    </span>
                    <Separator className="flex-1" />
                  </div>
                ) : null}
              </>
            ) : null}

            <OAuthProviderList
              providers={providersQuery.data}
              isLoading={providersQuery.isLoading}
              returnTo={returnTo}
              hasFallbackAuth={hasTelegram || hasPasskeys || hasEmail || hasPassword}
            />

            {hasTelegram ? (
              <>
                {providersQuery.data && providersQuery.data.length > 0 ? (
                  <div className="relative flex items-center py-1">
                    <Separator className="flex-1" />
                    <span className="px-3 font-mono text-[11px] uppercase tracking-wider text-muted-foreground text-center">
                      {t('login.telegramDivider')}
                    </span>
                    <Separator className="flex-1" />
                  </div>
                ) : null}
                <TelegramAuthSection returnTo={returnTo} onAuthenticated={completeRedirect} />
              </>
            ) : null}
          </div>
        </div>

        <p className="flex items-center justify-center sm:justify-start gap-1.5 pt-2 sm:border-t sm:border-border/60 text-xs text-muted-foreground/80">
          <ShieldCheck className="size-3.5 text-muted-foreground shrink-0" aria-hidden="true" />
          <span className="text-pretty">{t('login.securityCaption')}</span>
        </p>
      </div>
    </AuthSplitShell>
  )
}
