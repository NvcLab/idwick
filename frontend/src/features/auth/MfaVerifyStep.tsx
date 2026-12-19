import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import {
  ArrowLeft,
  Fingerprint,
  KeyRound,
  Loader2,
  Mail,
  ShieldCheck,
  Smartphone,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { api, normalizeApiError, type NormalizedApiError } from '@/api/client'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { PROFILE_QUERY_KEY } from '@/hooks/useProfile'
import { cn } from '@/lib/utils'
import { isWebAuthnSupported, performPasskeyAuthentication } from '@/lib/webauthn'

export type MfaMethod = 'webauthn' | 'totp' | 'email_otp' | 'backup_code'

const METHOD_PRIORITY: readonly MfaMethod[] = ['webauthn', 'totp', 'email_otp', 'backup_code']

function sortMfaMethods(raw: string[]): MfaMethod[] {
  const unique = new Set(raw)
  const ordered: MfaMethod[] = []
  for (const m of METHOD_PRIORITY) {
    if (unique.has(m)) {
      if (m === 'webauthn' && !isWebAuthnSupported()) {
        continue
      }
      ordered.push(m)
    }
  }
  return ordered.length > 0 ? ordered : ['totp']
}

interface MfaVerifyStepProps {
  challenge: string
  methods: string[]
  returnTo: string | null
  onAuthenticated: (redirectTo?: string | null) => void
  onCancel: () => void
}

export function MfaVerifyStep({
  challenge,
  methods,
  returnTo,
  onAuthenticated,
  onCancel,
}: MfaVerifyStepProps) {
  const { t, i18n } = useTranslation()
  const queryClient = useQueryClient()

  const sortedMethods = useMemo(() => sortMfaMethods(methods), [methods])
  const [activeMethod, setActiveMethod] = useState<MfaMethod>(sortedMethods[0] ?? 'totp')
  const [code, setCode] = useState('')
  const [emailSent, setEmailSent] = useState(false)
  const [error, setError] = useState<NormalizedApiError | null>(null)

  useEffect(() => {
    const first = sortedMethods[0] ?? 'totp'
    if (!sortedMethods.includes(activeMethod)) {
      setActiveMethod(first)
    }
  }, [sortedMethods, activeMethod])

  const sendEmailMutation = useMutation({
    mutationFn: async () => {
      const res = await api.POST('/api/v1/auth/mfa/email/send', {
        body: {
          mfa_challenge: challenge,
          locale: i18n.language,
        },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: () => {
      setError(null)
      setEmailSent(true)
    },
    onError: (err) => setError(normalizeApiError(err)),
  })

  const verifyCodeMutation = useMutation({
    mutationFn: async () => {
      const res = await api.POST('/api/v1/auth/mfa/verify', {
        body: {
          mfa_challenge: challenge,
          method: activeMethod,
          code: code.trim(),
        },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setError(null)
      queryClient.setQueryData(PROFILE_QUERY_KEY, data.user)
      void queryClient.invalidateQueries({ queryKey: ['profile-check'] })
      onAuthenticated(data.redirect_to ?? returnTo)
    },
    onError: (err) => {
      const normalized = normalizeApiError(err)
      setError(normalized)
      if (
        normalized.code === 'mfa_challenge_locked' ||
        normalized.code === 'mfa_challenge_invalid'
      ) {
        setCode('')
      }
    },
  })

  const verifyPasskeyMutation = useMutation({
    mutationFn: async () => {
      const startRes = await api.POST('/api/v1/auth/mfa/webauthn/start', {
        body: { mfa_challenge: challenge },
      })
      if (startRes.error || !startRes.data) {
        throw normalizeApiError(startRes.error, startRes.response.status)
      }
      const assertion = await performPasskeyAuthentication(
        startRes.data.options as Parameters<typeof performPasskeyAuthentication>[0],
      )
      const verifyRes = await api.POST('/api/v1/auth/mfa/verify', {
        body: {
          mfa_challenge: challenge,
          method: 'webauthn',
          credential: assertion as unknown as Record<string, never>,
        },
      })
      if (verifyRes.error || !verifyRes.data) {
        throw normalizeApiError(verifyRes.error, verifyRes.response.status)
      }
      return verifyRes.data
    },
    onSuccess: (data) => {
      setError(null)
      queryClient.setQueryData(PROFILE_QUERY_KEY, data.user)
      void queryClient.invalidateQueries({ queryKey: ['profile-check'] })
      onAuthenticated(data.redirect_to ?? returnTo)
    },
    onError: (err) => setError(normalizeApiError(err)),
  })

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (!code.trim()) return
    setError(null)
    verifyCodeMutation.mutate()
  }

  const methodMeta: Record<MfaMethod, { label: string; icon: typeof ShieldCheck }> = {
    webauthn: { label: t('login.mfa.methodPasskey'), icon: Fingerprint },
    totp: { label: t('login.mfa.methodTotp'), icon: Smartphone },
    email_otp: { label: t('login.mfa.methodEmail'), icon: Mail },
    backup_code: { label: t('login.mfa.methodBackup'), icon: KeyRound },
  }

  return (
    <div className="flex flex-col gap-4 min-w-0">
      <div className="flex flex-col gap-1">
        <div className="flex items-center gap-2">
          <ShieldCheck className="size-5 text-primary shrink-0" aria-hidden="true" />
          <h1 className="text-xl font-semibold tracking-tight">{t('login.mfa.title')}</h1>
        </div>
        <p className="text-sm text-muted-foreground">{t('login.mfa.subtitle')}</p>
      </div>

      <ProblemAlert error={error} />

      {sortedMethods.length > 1 ? (
        <div
          role="tablist"
          aria-label={t('login.mfa.title')}
          className="flex flex-wrap gap-1.5 rounded-lg border bg-muted/30 p-1"
        >
          {sortedMethods.map((method) => {
            const { label, icon: Icon } = methodMeta[method]
            const selected = activeMethod === method
            return (
              <button
                key={method}
                type="button"
                role="tab"
                aria-selected={selected}
                onClick={() => {
                  setActiveMethod(method)
                  setCode('')
                  setError(null)
                }}
                className={cn(
                  'flex flex-1 min-w-[96px] items-center justify-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors cursor-pointer',
                  selected
                    ? 'bg-background text-foreground shadow-xs border border-border/80'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                <Icon className="size-3.5 shrink-0" aria-hidden="true" />
                <span className="truncate">{label}</span>
              </button>
            )
          })}
        </div>
      ) : null}

      {activeMethod === 'webauthn' ? (
        <div className="flex flex-col gap-3 rounded-xl border bg-muted/20 p-4">
          <p className="text-sm text-muted-foreground">{t('login.mfa.passkeyPrompt')}</p>
          <Button
            type="button"
            size="lg"
            className="w-full h-11"
            disabled={verifyPasskeyMutation.isPending}
            onClick={() => {
              setError(null)
              verifyPasskeyMutation.mutate()
            }}
          >
            {verifyPasskeyMutation.isPending ? (
              <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            ) : (
              <Fingerprint className="size-4" aria-hidden="true" />
            )}
            {verifyPasskeyMutation.isPending
              ? t('login.passkeyConfirmOnDevice')
              : t('login.mfa.verifyWithPasskey')}
          </Button>
        </div>
      ) : (
        <form onSubmit={handleSubmit} className="flex flex-col gap-3">
          {activeMethod === 'email_otp' ? (
            <div className="flex flex-col gap-2">
              {emailSent ? (
                <p className="text-xs text-muted-foreground">{t('login.mfa.emailCodeSent')}</p>
              ) : null}
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="self-start"
                disabled={sendEmailMutation.isPending}
                onClick={() => {
                  setError(null)
                  sendEmailMutation.mutate()
                }}
              >
                {sendEmailMutation.isPending ? (
                  <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Mail className="size-3.5" aria-hidden="true" />
                )}
                {emailSent ? t('login.mfa.resendEmailCode') : t('login.mfa.sendEmailCode')}
              </Button>
            </div>
          ) : null}

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="mfa-code-input" className="text-xs font-medium">
              {activeMethod === 'totp'
                ? t('login.mfa.totpLabel')
                : activeMethod === 'email_otp'
                  ? t('login.mfa.emailLabel')
                  : t('login.mfa.backupLabel')}
            </Label>
            <Input
              id="mfa-code-input"
              type="text"
              inputMode={activeMethod === 'backup_code' ? 'text' : 'numeric'}
              autoComplete="one-time-code"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder={activeMethod === 'backup_code' ? 'XXXX-XXXX' : '000000'}
              className="h-11 font-mono text-center text-base tracking-[0.25em]"
              maxLength={activeMethod === 'backup_code' ? 16 : 8}
              required
            />
          </div>

          <Button
            type="submit"
            size="lg"
            className="w-full h-11"
            disabled={verifyCodeMutation.isPending || !code.trim()}
          >
            {verifyCodeMutation.isPending ? (
              <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            ) : null}
            {t('login.mfa.verifyButton')}
          </Button>
        </form>
      )}

      <button
        type="button"
        onClick={onCancel}
        className="inline-flex items-center gap-1.5 self-start text-xs text-muted-foreground hover:text-foreground transition-colors cursor-pointer"
      >
        <ArrowLeft className="size-3.5" aria-hidden="true" />
        {t('login.mfa.backToSignIn')}
      </button>
    </div>
  )
}
