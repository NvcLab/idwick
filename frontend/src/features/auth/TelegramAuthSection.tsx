import { useEffect, useRef, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { AnimatePresence } from 'motion/react'
import * as m from 'motion/react-m'
import { ArrowLeft, ExternalLink, MessageSquare, Send } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import { telegramOtpStart, telegramOtpVerify, telegramWidgetLogin } from '@/api/generated'
import { ProviderIcon } from '@/components/branding/ProviderIcon'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button, buttonVariants } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { useBranding } from '@/lib/branding-context'
import { setLastLoginMethod } from '@/lib/last-login'
import { clearSessionQueries, PROFILE_QUERY_KEY } from '@/hooks/useProfile'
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

interface TelegramAuthSectionProps {
  returnTo: string | null
  inviteCode?: string
  onAuthenticated: (redirectTo?: string | null) => void
  onMfaRequired?: (challenge: string, methods: string[], redirectTo?: string | null) => void
  compact?: boolean
}

export function TelegramAuthSection({
  returnTo,
  inviteCode,
  onAuthenticated,
  onMfaRequired,
  compact = false,
}: TelegramAuthSectionProps) {
  const { t } = useTranslation()
  const { config } = useBranding()
  const queryClient = useQueryClient()

  const [telegramError, setTelegramError] = useState<NormalizedApiError | null>(null)
  const [otpTelegramId, setOtpTelegramId] = useState('')
  const [otpChallengeId, setOtpChallengeId] = useState<string | null>(null)
  const [otpCode, setOtpCode] = useState('')
  const widgetContainerRef = useRef<HTMLDivElement | null>(null)

  const widgetBotUsername = config.telegram?.enabled
    ? (config.telegram.widget_bot_username ?? null)
    : null
  const showWidget = Boolean(widgetBotUsername && !config.telegram?.oidc_enabled)
  const showOtp = Boolean(config.telegram?.enabled && config.telegram?.otp_enabled)
  const bothEnabled = showWidget && showOtp
  const [activeMode, setActiveMode] = useState<'widget' | 'otp'>('widget')
  const effectiveMode: 'widget' | 'otp' = bothEnabled ? activeMode : showWidget ? 'widget' : 'otp'

  const widgetMutation = useMutation({
    mutationFn: async (user: TelegramWidgetUser) => {
      const res = await telegramWidgetLogin({
        bot_id: config.telegram?.widget_bot_id ?? undefined,
        id: user.id,
        first_name: user.first_name,
        last_name: user.last_name,
        username: user.username,
        photo_url: user.photo_url,
        auth_date: user.auth_date,
        hash: user.hash,
        return_to: returnTo ?? undefined,
        invite_code: inviteCode?.trim() || undefined,
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setTelegramError(null)
      setLastLoginMethod('telegram')
      if (data.mfa_required && data.mfa_challenge && onMfaRequired) {
        onMfaRequired(data.mfa_challenge, data.mfa_methods ?? [], data.redirect_to)
        return
      }
      clearSessionQueries(queryClient)
      if (data.user) {
        queryClient.setQueryData(PROFILE_QUERY_KEY, data.user)
      }
      onAuthenticated(data.redirect_to)
    },
    onError: (err) => setTelegramError(normalizeApiError(err)),
  })

  const otpStartMutation = useMutation({
    mutationFn: async () => {
      const trimmed = otpTelegramId.trim()
      const isNumeric = /^\d+$/.test(trimmed)
      const strippedUsername = trimmed.replace(/^@/, '')
      const isUsername = /^[A-Za-z0-9_]{3,64}$/.test(strippedUsername)

      if (!isNumeric && !isUsername) {
        throw {
          status: 400,
          code: 'invalid_telegram_user_id',
          title: t('errors.validation_error'),
          detail: t('login.telegramOtpInvalidId'),
        } satisfies NormalizedApiError
      }

      const body: {
        bot_id?: string
        telegram_user_id?: number
        telegram_username?: string
        invite_code?: string
      } = {
        bot_id: config.telegram?.widget_bot_id ?? undefined,
        invite_code: inviteCode?.trim() || undefined,
      }

      if (isNumeric) {
        const parsed = Number.parseInt(trimmed, 10)
        if (!Number.isSafeInteger(parsed) || parsed <= 0) {
          throw {
            status: 400,
            code: 'invalid_telegram_user_id',
            title: t('errors.validation_error'),
            detail: t('login.telegramOtpInvalidId'),
          } satisfies NormalizedApiError
        }
        body.telegram_user_id = parsed
      } else {
        body.telegram_username = strippedUsername
      }

      const res = await telegramOtpStart(body)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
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
      const res = await telegramOtpVerify({
        challenge_id: otpChallengeId,
        code: otpCode.trim(),
        return_to: returnTo ?? undefined,
        invite_code: inviteCode?.trim() || undefined,
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      if (!data) return
      setTelegramError(null)
      setLastLoginMethod('telegram')
      if (data.mfa_required && data.mfa_challenge && onMfaRequired) {
        onMfaRequired(data.mfa_challenge, data.mfa_methods ?? [], data.redirect_to)
        return
      }
      clearSessionQueries(queryClient)
      if (data.user) {
        queryClient.setQueryData(PROFILE_QUERY_KEY, data.user)
      }
      onAuthenticated(data.redirect_to)
    },
    onError: (err) => {
      const normalized = normalizeApiError(err)
      // Backend consumes OTP challenges atomically via GETDEL on verify attempts
      if (
        normalized.code === 'telegram_otp_invalid' ||
        normalized.code === 'otp_expired' ||
        normalized.code === 'challenge_not_found' ||
        normalized.status === 401 ||
        normalized.status === 404 ||
        normalized.status === 410
      ) {
        setOtpChallengeId(null)
      }
      setOtpCode('')
      setTelegramError(normalized)
    },
  })

  const widgetMutateRef = useRef(widgetMutation.mutate)
  useEffect(() => {
    widgetMutateRef.current = widgetMutation.mutate
  }, [widgetMutation.mutate])

  useEffect(() => {
    if (!showWidget || effectiveMode !== 'widget' || !widgetBotUsername || !widgetContainerRef.current)
      return

    const container = widgetContainerRef.current
    container.innerHTML = ''
    window.__idwickTelegramWidgetAuth = (user: TelegramWidgetUser) => {
      widgetMutateRef.current(user)
    }

    const script = document.createElement('script')
    script.src = 'https://telegram.org/js/telegram-widget.js?22'
    script.async = true
    script.setAttribute('data-telegram-login', widgetBotUsername)
    script.setAttribute('data-size', 'large')
    script.setAttribute('data-radius', '8')
    script.setAttribute('data-onauth', '__idwickTelegramWidgetAuth(user)')
    script.setAttribute('data-request-access', 'write')
    container.appendChild(script)

    return () => {
      container.innerHTML = ''
      delete window.__idwickTelegramWidgetAuth
    }
  }, [showWidget, effectiveMode, widgetBotUsername])

  if (!showWidget && !showOtp) {
    return null
  }

  return (
    <div className="flex flex-col gap-3.5 min-w-0">
      <ProblemAlert error={telegramError} />

      <div
        className={cn(
          'flex flex-col gap-3.5 min-w-0',
          compact ? '' : 'rounded-xl border bg-card p-4',
        )}
      >
        {bothEnabled ? (
          <div
            role="tablist"
            aria-label={t('login.telegramDivider')}
            className="grid grid-cols-2 gap-1 rounded-lg border bg-muted/40 p-1"
          >
            <button
              type="button"
              role="tab"
              aria-selected={effectiveMode === 'widget'}
              onClick={() => {
                setActiveMode('widget')
                setTelegramError(null)
              }}
              className={cn(
                'flex items-center justify-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors min-w-0',
                effectiveMode === 'widget'
                  ? 'bg-background text-foreground shadow-2xs ring-1 ring-border/70'
                  : 'text-muted-foreground hover:text-foreground',
              )}
            >
              <ProviderIcon provider="telegram" className="size-3.5 shrink-0" />
              <span className="truncate">{t('login.telegramWidgetTitle')}</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={effectiveMode === 'otp'}
              onClick={() => {
                setActiveMode('otp')
                setTelegramError(null)
              }}
              className={cn(
                'flex items-center justify-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors min-w-0',
                effectiveMode === 'otp'
                  ? 'bg-background text-foreground shadow-2xs ring-1 ring-border/70'
                  : 'text-muted-foreground hover:text-foreground',
              )}
            >
              <MessageSquare className="size-3.5 shrink-0" aria-hidden="true" />
              <span className="truncate">{t('login.telegramOtpTitle')}</span>
            </button>
          </div>
        ) : null}

        {effectiveMode === 'widget' && showWidget ? (
          <div className="flex flex-col items-center gap-2.5 py-1 min-w-0">
            {!bothEnabled ? (
              <div className="flex items-center gap-2 text-xs font-medium text-muted-foreground">
                <ProviderIcon provider="telegram" className="size-3.5 shrink-0" />
                <span>{t('login.telegramWidgetTitle')}</span>
              </div>
            ) : null}
            <div
              ref={widgetContainerRef}
              className="w-full max-w-full min-h-10 overflow-x-auto flex items-center justify-center"
            />
          </div>
        ) : null}

        {effectiveMode === 'otp' && showOtp ? (
          <div className="flex flex-col gap-3 min-w-0">
            {!bothEnabled ? (
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <MessageSquare className="size-4 text-primary shrink-0" aria-hidden="true" />
                  <span className="text-sm font-medium truncate">{t('login.telegramOtpTitle')}</span>
                </div>
                <Badge variant="outline" className="font-mono text-[10px] shrink-0" translate="no">
                  OTP
                </Badge>
              </div>
            ) : null}

            <AnimatePresence mode="wait" initial={false}>
              {!otpChallengeId ? (
                <m.form
                  key="otp-step-1"
                  initial={{ opacity: 0, x: -8 }}
                  animate={{ opacity: 1, x: 0 }}
                  exit={{ opacity: 0, x: 8 }}
                  transition={{ duration: 0.18 }}
                  className="flex flex-col gap-3"
                  onSubmit={(event) => {
                    event.preventDefault()
                    if (otpStartMutation.isPending) return
                    otpStartMutation.mutate()
                  }}
                >
                  <p className="text-xs text-muted-foreground text-pretty">
                    {t('login.telegramOtpDesc')}
                  </p>
                  {widgetBotUsername ? (
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-muted/30 px-3 py-2">
                      <span className="text-xs text-muted-foreground">
                        {t('login.telegramBotStep')}
                      </span>
                      <a
                        href={`https://t.me/${encodeURIComponent(widgetBotUsername)}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        className={cn(
                          buttonVariants({ variant: 'outline', size: 'sm' }),
                          'h-7 px-2.5 text-xs gap-1.5',
                        )}
                      >
                        <ExternalLink className="size-3" aria-hidden="true" />
                        {t('login.telegramOpenBot', { bot: widgetBotUsername })}
                      </a>
                    </div>
                  ) : null}
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="telegram-user-id">{t('login.telegramUserIdLabel')}</Label>
                    <Input
                      id="telegram-user-id"
                      type="text"
                      autoComplete="off"
                      placeholder={t('login.telegramUserIdPlaceholder')}
                      value={otpTelegramId}
                      onChange={(event) => setOtpTelegramId(event.target.value)}
                      disabled={otpStartMutation.isPending}
                      dir="ltr"
                      translate="no"
                      className="h-11 sm:h-9 font-mono"
                    />
                  </div>
                  <Button
                    type="submit"
                    className="h-11 sm:h-9 w-full active:scale-[0.985] transition-[transform,background-color] duration-150"
                    disabled={otpStartMutation.isPending || !otpTelegramId.trim()}
                  >
                    <Send className="size-3.5" aria-hidden="true" />
                    {otpStartMutation.isPending ? t('common.loading') : t('login.telegramOtpSend')}
                  </Button>
                </m.form>
              ) : (
                <m.form
                  key="otp-step-2"
                  initial={{ opacity: 0, x: 8 }}
                  animate={{ opacity: 1, x: 0 }}
                  exit={{ opacity: 0, x: -8 }}
                  transition={{ duration: 0.18 }}
                  className="flex flex-col gap-3"
                  onSubmit={(event) => {
                    event.preventDefault()
                    if (otpVerifyMutation.isPending) return
                    otpVerifyMutation.mutate()
                  }}
                >
                  <p className="text-xs text-muted-foreground text-pretty">
                    {t('login.telegramOtpCodeSent')}
                  </p>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="telegram-otp-code">{t('login.telegramOtpCodeLabel')}</Label>
                    <Input
                      id="telegram-otp-code"
                      type="text"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      maxLength={6}
                      placeholder="000000"
                      value={otpCode}
                      onChange={(event) => setOtpCode(event.target.value)}
                      disabled={otpVerifyMutation.isPending}
                      dir="ltr"
                      translate="no"
                      className="h-11 sm:h-9 font-mono tabular-nums tracking-[0.35em] text-center text-base"
                    />
                  </div>
                  <div className="flex flex-col-reverse sm:flex-row sm:items-center gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      className="h-10 sm:h-9 w-full sm:w-auto"
                      disabled={otpVerifyMutation.isPending}
                      onClick={() => {
                        setOtpChallengeId(null)
                        setOtpCode('')
                        setTelegramError(null)
                      }}
                    >
                      <ArrowLeft className="size-3.5 rtl:rotate-180" aria-hidden="true" />
                      {t('common.back')}
                    </Button>
                    <Button
                      type="submit"
                      className="h-10 sm:h-9 w-full sm:flex-1 active:scale-[0.985] transition-[transform,background-color] duration-150"
                      disabled={otpVerifyMutation.isPending || otpCode.trim().length < 6}
                    >
                      {otpVerifyMutation.isPending
                        ? t('common.loading')
                        : t('login.telegramOtpVerify')}
                    </Button>
                  </div>
                </m.form>
              )}
            </AnimatePresence>
          </div>
        ) : null}
      </div>
    </div>
  )
}
