import { useState, type FormEvent } from 'react'
import { useMutation } from '@tanstack/react-query'
import { CheckCircle2, KeyRound, Loader2, Mail, RotateCcw } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { api, normalizeApiError, type NormalizedApiError } from '@/api/client'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'

interface EmailAuthSectionProps {
  magicLinkEnabled: boolean
  otpEnabled: boolean
  returnTo: string | null
  onAuthenticated: (redirectTo?: string | null) => void
}

export function EmailAuthSection({
  magicLinkEnabled,
  otpEnabled,
  returnTo,
  onAuthenticated,
}: EmailAuthSectionProps) {
  const { t, i18n } = useTranslation()
  const defaultTab = magicLinkEnabled ? 'magic-link' : 'otp'
  const [activeTab, setActiveTab] = useState<'magic-link' | 'otp'>(defaultTab)

  const [email, setEmail] = useState('')
  const [magicLinkSent, setMagicLinkSent] = useState(false)
  const [otpStep, setOtpStep] = useState<'email' | 'code'>('email')
  const [otpCode, setOtpCode] = useState('')
  const [formError, setFormError] = useState<NormalizedApiError | null>(null)

  const magicStartMutation = useMutation({
    mutationFn: async (targetEmail: string) => {
      const res = await api.POST('/api/v1/auth/email/magic-link/start', {
        body: {
          email: targetEmail.trim(),
          return_to: returnTo ?? undefined,
          locale: i18n.language,
        },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: () => {
      setFormError(null)
      setMagicLinkSent(true)
    },
    onError: (err) => {
      setFormError(normalizeApiError(err))
    },
  })

  const otpStartMutation = useMutation({
    mutationFn: async (targetEmail: string) => {
      const res = await api.POST('/api/v1/auth/email/otp/start', {
        body: {
          email: targetEmail.trim(),
          return_to: returnTo ?? undefined,
          locale: i18n.language,
        },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: () => {
      setFormError(null)
      setOtpStep('code')
    },
    onError: (err) => {
      setFormError(normalizeApiError(err))
    },
  })

  const otpVerifyMutation = useMutation({
    mutationFn: async ({ targetEmail, code }: { targetEmail: string; code: string }) => {
      const res = await api.POST('/api/v1/auth/email/otp/verify', {
        body: {
          email: targetEmail.trim(),
          code: code.trim(),
          return_to: returnTo ?? undefined,
        },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setFormError(null)
      onAuthenticated(data.redirect_to)
    },
    onError: (err) => {
      setFormError(normalizeApiError(err))
    },
  })

  const handleMagicLinkSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (!email.trim()) return
    magicStartMutation.mutate(email)
  }

  const handleOtpStartSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (!email.trim()) return
    otpStartMutation.mutate(email)
  }

  const handleOtpVerifySubmit = (e: FormEvent) => {
    e.preventDefault()
    if (!email.trim() || !otpCode.trim()) return
    otpVerifyMutation.mutate({ targetEmail: email, code: otpCode })
  }

  const showTabs = magicLinkEnabled && otpEnabled

  const magicLinkContent = magicLinkSent ? (
    <div className="rounded-xl border bg-muted/30 p-4 flex flex-col gap-3">
      <div className="flex items-start gap-2.5">
        <CheckCircle2 className="size-4 text-primary shrink-0 mt-0.5" aria-hidden="true" />
        <div className="flex flex-col gap-1 text-sm">
          <p className="font-medium">{t('login.email.magicLinkSentTitle')}</p>
          <p className="text-xs text-muted-foreground">
            {t('login.email.magicLinkSentDesc', { email: email.trim() })}
          </p>
        </div>
      </div>
      <Button
        type="button"
        variant="outline"
        size="sm"
        className="self-start"
        onClick={() => {
          setMagicLinkSent(false)
          setFormError(null)
        }}
      >
        <RotateCcw className="size-3.5" aria-hidden="true" />
        {t('login.email.useAnotherEmail')}
      </Button>
    </div>
  ) : (
    <form onSubmit={handleMagicLinkSubmit} className="flex flex-col gap-3">
      <div className="flex flex-col gap-1.5">
        <Label htmlFor="email-magic-input">{t('login.email.emailLabel')}</Label>
        <Input
          id="email-magic-input"
          type="email"
          autoComplete="email"
          required
          placeholder="you@example.com"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          disabled={magicStartMutation.isPending}
        />
      </div>
      <Button type="submit" className="w-full" disabled={magicStartMutation.isPending}>
        {magicStartMutation.isPending ? (
          <Loader2 className="size-4 animate-spin" aria-hidden="true" />
        ) : (
          <Mail className="size-4" aria-hidden="true" />
        )}
        {t('login.email.sendMagicLink')}
      </Button>
    </form>
  )

  const otpContent =
    otpStep === 'code' ? (
      <form onSubmit={handleOtpVerifySubmit} className="flex flex-col gap-3">
        <p className="text-xs text-muted-foreground">
          {t('login.email.otpSentDesc', { email: email.trim() })}
        </p>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="email-otp-code">{t('login.email.otpCodeLabel')}</Label>
          <Input
            id="email-otp-code"
            type="text"
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="[0-9]{6}"
            maxLength={6}
            required
            placeholder="123456"
            className="font-mono tracking-[0.25em] text-center text-base"
            value={otpCode}
            onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
            disabled={otpVerifyMutation.isPending}
          />
        </div>
        <div className="flex items-center gap-2">
          <Button type="submit" className="flex-1" disabled={otpVerifyMutation.isPending}>
            {otpVerifyMutation.isPending ? (
              <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            ) : (
              <KeyRound className="size-4" aria-hidden="true" />
            )}
            {t('login.email.verifyCode')}
          </Button>
          <Button
            type="button"
            variant="outline"
            onClick={() => {
              setOtpStep('email')
              setOtpCode('')
              setFormError(null)
            }}
            disabled={otpVerifyMutation.isPending}
          >
            {t('common.back')}
          </Button>
        </div>
      </form>
    ) : (
      <form onSubmit={handleOtpStartSubmit} className="flex flex-col gap-3">
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="email-otp-input">{t('login.email.emailLabel')}</Label>
          <Input
            id="email-otp-input"
            type="email"
            autoComplete="email"
            required
            placeholder="you@example.com"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            disabled={otpStartMutation.isPending}
          />
        </div>
        <Button type="submit" className="w-full" disabled={otpStartMutation.isPending}>
          {otpStartMutation.isPending ? (
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
          ) : (
            <KeyRound className="size-4" aria-hidden="true" />
          )}
          {t('login.email.sendOtp')}
        </Button>
      </form>
    )

  return (
    <div className="flex flex-col gap-3">
      <ProblemAlert error={formError} />
      {showTabs ? (
        <Tabs
          value={activeTab}
          onValueChange={(v) => {
            setActiveTab(v === 'otp' ? 'otp' : 'magic-link')
            setFormError(null)
          }}
        >
          <TabsList className="grid w-full grid-cols-2">
            <TabsTrigger value="magic-link">{t('login.email.magicLinkTab')}</TabsTrigger>
            <TabsTrigger value="otp">{t('login.email.otpTab')}</TabsTrigger>
          </TabsList>
          <TabsContent value="magic-link" className="mt-3">
            {magicLinkContent}
          </TabsContent>
          <TabsContent value="otp" className="mt-3">
            {otpContent}
          </TabsContent>
        </Tabs>
      ) : magicLinkEnabled ? (
        magicLinkContent
      ) : (
        otpContent
      )}
    </div>
  )
}
