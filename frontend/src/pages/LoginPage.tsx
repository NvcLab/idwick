import { useEffect, useRef, useState } from 'react'
import { ArrowRight, KeyRound, MessageSquare, ShieldCheck } from 'lucide-react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Link, useNavigate, useSearchParams } from 'react-router'
import { api, normalizeApiError, type NormalizedApiError } from '@/api/client'
import { AuthCardShell } from '@/components/AuthCardShell'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button, buttonVariants } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Separator } from '@/components/ui/separator'
import { useBranding } from '@/lib/branding-context'
import { safeReturnTo } from '@/lib/security'
import { cn } from '@/lib/utils'

interface TelegramWidgetUser {
  id: number
  first_name: string
  last_name?: string
  username?: string
  photo_url?: string
  auth_date: number
  hash: string
}

declare global {
  interface Window {
    __idwickTelegramWidgetAuth?: (user: TelegramWidgetUser) => void
  }
}

export function LoginPage() {
  const { t } = useTranslation()
  const { config, logoSrc } = useBranding()
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()

  const returnTo = safeReturnTo(searchParams.get('return_to'))
  const queryErrorCode = searchParams.get('error')
  const queryErrorDesc = searchParams.get('error_description')

  const [telegramError, setTelegramError] = useState<NormalizedApiError | null>(null)
  const [otpTelegramId, setOtpTelegramId] = useState('')
  const [otpChallengeId, setOtpChallengeId] = useState<string | null>(null)
  const [otpCode, setOtpCode] = useState('')
  const widgetContainerRef = useRef<HTMLDivElement | null>(null)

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

  const profileQuery = useQuery({
    queryKey: ['profile-check'],
    queryFn: async () => {
      const res = await api.GET('/api/v1/profile')
      if (res.error || !res.data) return null
      return res.data
    },
    retry: false,
  })

  const completeRedirect = (redirectTo?: string | null) => {
    const safe = safeReturnTo(redirectTo ?? returnTo)
    if (safe) {
      window.location.assign(safe)
    } else {
      void navigate('/profile')
    }
  }

  const widgetMutation = useMutation({
    mutationFn: async (user: TelegramWidgetUser) => {
      const res = await api.POST('/api/v1/auth/telegram/widget', {
        body: {
          bot_id: config.telegram?.widget_bot_id ?? undefined,
          id: user.id,
          first_name: user.first_name,
          last_name: user.last_name,
          username: user.username,
          photo_url: user.photo_url,
          auth_date: user.auth_date,
          hash: user.hash,
          return_to: returnTo ?? undefined,
        },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setTelegramError(null)
      completeRedirect(data.redirect_to)
    },
    onError: (err) => setTelegramError(normalizeApiError(err)),
  })

  const otpStartMutation = useMutation({
    mutationFn: async () => {
      const trimmed = otpTelegramId.trim()
      if (!/^\d+$/.test(trimmed)) {
        throw {
          status: 400,
          code: 'invalid_telegram_user_id',
          title: t('errors.validation_error'),
          detail: t('login.telegramOtpInvalidId'),
        } satisfies NormalizedApiError
      }
      const parsed = Number.parseInt(trimmed, 10)
      if (!Number.isSafeInteger(parsed) || parsed <= 0) {
        throw {
          status: 400,
          code: 'invalid_telegram_user_id',
          title: t('errors.validation_error'),
          detail: t('login.telegramOtpInvalidId'),
        } satisfies NormalizedApiError
      }
      const res = await api.POST('/api/v1/auth/telegram/otp/start', {
        body: {
          bot_id: config.telegram?.widget_bot_id ?? undefined,
          telegram_user_id: parsed,
        },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setTelegramError(null)
      setOtpChallengeId(data.challenge_id)
      setOtpCode('')
    },
    onError: (err) => setTelegramError(normalizeApiError(err)),
  })

  const otpVerifyMutation = useMutation({
    mutationFn: async () => {
      if (!otpChallengeId) return null
      const res = await api.POST('/api/v1/auth/telegram/otp/verify', {
        body: {
          challenge_id: otpChallengeId,
          code: otpCode.trim(),
          return_to: returnTo ?? undefined,
        },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      if (!data) return
      setTelegramError(null)
      completeRedirect(data.redirect_to)
    },
    onError: (err) => {
      setOtpChallengeId(null)
      setOtpCode('')
      setTelegramError(normalizeApiError(err))
    },
  })

  const widgetBotUsername = config.telegram?.enabled
    ? config.telegram.widget_bot_username ?? null
    : null
  const showTelegramWidget = Boolean(widgetBotUsername && !config.telegram?.oidc_enabled)
  const showTelegramOtp = Boolean(config.telegram?.enabled && config.telegram?.otp_enabled)

  const widgetMutateRef = useRef(widgetMutation.mutate)
  useEffect(() => {
    widgetMutateRef.current = widgetMutation.mutate
  }, [widgetMutation.mutate])

  useEffect(() => {
    if (!showTelegramWidget || !widgetBotUsername || !widgetContainerRef.current) return
    const container = widgetContainerRef.current
    container.replaceChildren()
    window.__idwickTelegramWidgetAuth = (user) => {
      widgetMutateRef.current(user)
    }
    const script = document.createElement('script')
    script.src = 'https://telegram.org/js/telegram-widget.js?22'
    script.async = true
    script.setAttribute('data-telegram-login', widgetBotUsername)
    script.setAttribute('data-size', 'large')
    script.setAttribute('data-onauth', '__idwickTelegramWidgetAuth(user)')
    container.appendChild(script)

    return () => {
      container.replaceChildren()
      delete window.__idwickTelegramWidgetAuth
    }
  }, [showTelegramWidget, widgetBotUsername])

  const urlProblem: NormalizedApiError | null = queryErrorCode
    ? {
        status: 401,
        code: queryErrorCode,
        title: t('login.title', { brand: config.brand_name }),
        detail: queryErrorDesc ?? t('errors.unknown_error'),
      }
    : null

  const activeError =
    telegramError ??
    urlProblem ??
    (providersQuery.error ? normalizeApiError(providersQuery.error) : null)

  const buildLoginHref = (baseLoginUrl: string) => {
    if (!returnTo) return baseLoginUrl
    const sep = baseLoginUrl.includes('?') ? '&' : '?'
    return `${baseLoginUrl}${sep}return_to=${encodeURIComponent(returnTo)}`
  }

  const hasRedirectProviders = Boolean(providersQuery.data && providersQuery.data.length > 0)
  const hasAnyMethod = hasRedirectProviders || showTelegramWidget || showTelegramOtp

  return (
    <AuthCardShell>
      <Card className="shadow-sm">
        <CardHeader className="flex flex-col items-center gap-2 text-center">
          <div className="flex size-12 items-center justify-center rounded-xl bg-muted">
            <img
              src={logoSrc}
              alt={config.brand_name}
              width={32}
              height={32}
              className="size-8 object-contain"
            />
          </div>
          <CardTitle className="text-xl text-balance">
            {t('login.title', { brand: config.brand_name })}
          </CardTitle>
          <CardDescription>{t('login.subtitle')}</CardDescription>
        </CardHeader>

        <CardContent className="flex flex-col gap-4">
          <ProblemAlert error={activeError} />

          {returnTo ? (
            <Alert>
              <ShieldCheck aria-hidden="true" />
              <AlertDescription>{t('login.returningTo')}</AlertDescription>
            </Alert>
          ) : null}

          {profileQuery.data ? (
            <div className="rounded-lg border bg-muted/40 p-3 flex items-center justify-between gap-3">
              <span className="text-sm text-muted-foreground truncate min-w-0">
                {t('login.alreadySignedIn', {
                  user:
                    profileQuery.data.display_name ??
                    profileQuery.data.email ??
                    profileQuery.data.username ??
                    profileQuery.data.id,
                })}
              </span>
              {returnTo ? (
                <a
                  href={returnTo}
                  className={buttonVariants({ size: 'sm', variant: 'secondary' })}
                >
                  {t('common.continue', { defaultValue: t('login.goToProfile') })}
                  <ArrowRight data-icon="inline-end" aria-hidden="true" />
                </a>
              ) : (
                <Link
                  to="/profile"
                  className={buttonVariants({ size: 'sm', variant: 'secondary' })}
                >
                  {t('login.goToProfile')}
                  <ArrowRight data-icon="inline-end" aria-hidden="true" />
                </Link>
              )}
            </div>
          ) : null}

          {providersQuery.isLoading ? (
            <p className="text-center text-sm text-muted-foreground py-4">
              {t('common.loading')}
            </p>
          ) : hasAnyMethod ? (
            <div className="flex flex-col gap-3">
              {hasRedirectProviders ? (
                <div className="flex flex-col gap-2.5">
                  {providersQuery.data!.map((provider) => (
                    <a
                      key={provider.id}
                      href={buildLoginHref(provider.login_url)}
                      className={cn(buttonVariants({ size: 'lg' }), 'w-full justify-between')}
                    >
                      <span className="flex items-center gap-2">
                        <KeyRound className="size-4" aria-hidden="true" />
                        {t('login.continueWith', { provider: provider.display_name })}
                      </span>
                      <ArrowRight className="size-4 opacity-70" aria-hidden="true" />
                    </a>
                  ))}
                </div>
              ) : null}

              {showTelegramWidget ? (
                <div className="flex flex-col items-center gap-2 pt-1">
                  {hasRedirectProviders ? <Separator className="my-1" /> : null}
                  <div ref={widgetContainerRef} className="min-h-10 flex justify-center" />
                </div>
              ) : null}

              {showTelegramOtp ? (
                <div className="flex flex-col gap-3 pt-1">
                  {hasRedirectProviders || showTelegramWidget ? <Separator className="my-1" /> : null}
                  <div className="flex items-center gap-2 text-sm font-medium">
                    <MessageSquare className="size-4" aria-hidden="true" />
                    {t('login.telegramOtpTitle')}
                  </div>

                  {!otpChallengeId ? (
                    <form
                      className="flex flex-col gap-2.5"
                      onSubmit={(e) => {
                        e.preventDefault()
                        otpStartMutation.mutate()
                      }}
                    >
                      <div className="flex flex-col gap-1.5">
                        <Label htmlFor="tg-otp-user-id">{t('login.telegramUserId')}</Label>
                        <Input
                          id="tg-otp-user-id"
                          inputMode="numeric"
                          placeholder="123456789"
                          value={otpTelegramId}
                          onChange={(e) => setOtpTelegramId(e.target.value)}
                        />
                      </div>
                      <Button
                        type="submit"
                        variant="outline"
                        disabled={otpStartMutation.isPending}
                      >
                        {otpStartMutation.isPending
                          ? t('common.loading')
                          : t('login.telegramOtpSend')}
                      </Button>
                    </form>
                  ) : (
                    <form
                      className="flex flex-col gap-2.5"
                      onSubmit={(e) => {
                        e.preventDefault()
                        otpVerifyMutation.mutate()
                      }}
                    >
                      <div className="flex flex-col gap-1.5">
                        <Label htmlFor="tg-otp-code">{t('login.telegramOtpCode')}</Label>
                        <Input
                          id="tg-otp-code"
                          inputMode="numeric"
                          autoComplete="one-time-code"
                          placeholder="123456"
                          value={otpCode}
                          onChange={(e) => setOtpCode(e.target.value)}
                        />
                      </div>
                      <div className="flex gap-2">
                        <Button
                          type="button"
                          variant="outline"
                          onClick={() => {
                            setOtpChallengeId(null)
                            setOtpCode('')
                          }}
                        >
                          {t('common.cancel')}
                        </Button>
                        <Button
                          type="submit"
                          className="flex-1"
                          disabled={otpVerifyMutation.isPending}
                        >
                          {otpVerifyMutation.isPending
                            ? t('common.loading')
                            : t('login.telegramOtpVerify')}
                        </Button>
                      </div>
                    </form>
                  )}
                </div>
              ) : null}
            </div>
          ) : (
            <p className="text-center text-sm text-muted-foreground py-4">
              {t('login.noProviders')}
            </p>
          )}
        </CardContent>
      </Card>
    </AuthCardShell>
  )
}
