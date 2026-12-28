import { useMemo, useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/browser'
import {
  Check,
  Copy,
  Fingerprint,
  KeyRound,
  Loader2,
  Mail,
  ShieldCheck,
  Smartphone,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { encode } from 'uqr'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import {
  getStepUpMethods,
  stepUpEmailOtpStart,
  stepUpPasskeyStart,
  stepUpReauthStart,
  stepUpVerify,
  totpEnrollConfirm,
  totpEnrollStart,
  type StepUpMethodsResponse,
} from '@/api/generated'
import { finishPasskeyRegister, PASSKEYS_QUERY_KEY, startPasskeyRegister } from '@/api/passkeys'
import { ProviderIcon } from '@/components/branding/ProviderIcon'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Separator } from '@/components/ui/separator'
import { Skeleton } from '@/components/ui/skeleton'
import { useClipboard } from '@/hooks/useClipboard'
import {
  isWebAuthnCancellationError,
  isWebAuthnSupported,
  performPasskeyAuthentication,
  performPasskeyRegistration,
  suggestPasskeyLabel,
} from '@/lib/webauthn'

export const ACR_AAL1 = 'urn:idwick:aal:1'
export const ACR_AAL2 = 'urn:idwick:aal:2'

type StepUpMethodTab = 'passkey' | 'totp' | 'password' | 'email_otp' | 'oauth'

interface StepUpFlowProps {
  requiredAcr?: string | null
  maxAgeSecs?: number | null
  returnTo?: string | null
  initialError?: NormalizedApiError | null
  onSuccess: () => void
  onCancel?: () => void
}

function StepUpQrSvg({ value }: { value: string }) {
  const matrix = useMemo(() => encode(value, { ecc: 'M', border: 2 }), [value])
  return (
    <svg
      viewBox={`0 0 ${matrix.size} ${matrix.size}`}
      role="img"
      aria-label="TOTP QR Code"
      className="size-44 rounded-lg bg-white p-2 border shadow-xs"
      shapeRendering="crispEdges"
    >
      <rect width={matrix.size} height={matrix.size} fill="#ffffff" />
      {matrix.data.map((row, y) =>
        row.map((cell, x) =>
          cell ? <rect key={`${x}-${y}`} x={x} y={y} width={1} height={1} fill="#09090b" /> : null,
        ),
      )}
    </svg>
  )
}

function pickInitialMethod(
  methods: StepUpMethodsResponse,
  requiresAal2: boolean,
): StepUpMethodTab | null {
  if (methods.passkey_available && isWebAuthnSupported()) return 'passkey'
  if (methods.totp_available) return 'totp'
  if (requiresAal2) return null
  if (methods.password_available) return 'password'
  if (methods.email_otp_available) return 'email_otp'
  if (methods.oauth_reauth_providers.length > 0) return 'oauth'
  return null
}

export function StepUpFlow({
  requiredAcr,
  maxAgeSecs,
  returnTo,
  initialError,
  onSuccess,
  onCancel,
}: StepUpFlowProps) {
  const { t, i18n } = useTranslation()
  const queryClient = useQueryClient()
  const { isCopied, copy } = useClipboard()

  const requiresAal2 = requiredAcr === ACR_AAL2
  const webAuthnSupported = isWebAuthnSupported()

  const [selectedMethod, setSelectedMethod] = useState<StepUpMethodTab | null>(null)
  const [error, setError] = useState<NormalizedApiError | null>(initialError ?? null)
  const [password, setPassword] = useState('')
  const [totpCode, setTotpCode] = useState('')
  const [emailChallengeId, setEmailChallengeId] = useState<string | null>(null)
  const [emailCode, setEmailCode] = useState('')
  const [isPasskeyBusy, setIsPasskeyBusy] = useState(false)

  // On-the-fly AAL2 enrollment state
  const [totpEnrollData, setTotpEnrollData] = useState<{
    enrollment_token: string
    secret: string
    otpauth_uri: string
  } | null>(null)
  const [totpEnrollCode, setTotpEnrollCode] = useState('')
  const [isEnrollingPasskey, setIsEnrollingPasskey] = useState(false)

  const methodsQuery = useQuery({
    queryKey: ['step-up-methods'],
    retry: false,
    queryFn: async ({ signal }) => {
      const res = await getStepUpMethods({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  const verifyMutation = useMutation({
    mutationFn: async (payload: Parameters<typeof stepUpVerify>[0]) => {
      const res = await stepUpVerify(payload)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      setError(null)
      void queryClient.invalidateQueries({ queryKey: ['step-up-methods'] })
      void queryClient.invalidateQueries({ queryKey: ['sessions'] })
      onSuccess()
    },
    onError: (err) => setError(normalizeApiError(err)),
  })

  const sendEmailOtpMutation = useMutation({
    mutationFn: async () => {
      const res = await stepUpEmailOtpStart({ locale: i18n.resolvedLanguage ?? 'en' })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setError(null)
      setEmailChallengeId(data.challenge_id)
      setEmailCode('')
    },
    onError: (err) => setError(normalizeApiError(err)),
  })

  const reauthMutation = useMutation({
    mutationFn: async (provider: string) => {
      const res = await stepUpReauthStart(provider, { return_to: returnTo ?? '/profile' })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      window.location.assign(data.authorization_url)
    },
    onError: (err) => setError(normalizeApiError(err)),
  })

  const startTotpEnrollMutation = useMutation({
    mutationFn: async () => {
      const res = await totpEnrollStart()
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setError(null)
      setTotpEnrollCode('')
      setTotpEnrollData({
        enrollment_token: data.enrollment_token,
        secret: data.secret,
        otpauth_uri: data.otpauth_uri,
      })
    },
    onError: (err) => setError(normalizeApiError(err)),
  })

  const confirmTotpEnrollMutation = useMutation({
    mutationFn: async () => {
      if (!totpEnrollData) return null
      const res = await totpEnrollConfirm({
        enrollment_token: totpEnrollData.enrollment_token,
        code: totpEnrollCode.trim(),
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      if (!data) return
      setError(null)
      setTotpEnrollData(null)
      void queryClient.invalidateQueries({ queryKey: ['step-up-methods'] })
      void queryClient.invalidateQueries({ queryKey: ['profile-mfa-status'] })
      onSuccess()
    },
    onError: (err) => setError(normalizeApiError(err)),
  })

  const handlePasskeyVerify = async () => {
    setError(null)
    setIsPasskeyBusy(true)
    try {
      const startRes = await stepUpPasskeyStart()
      if (startRes.status !== 200) {
        throw normalizeApiError(startRes.data, startRes.status)
      }
      const assertion = await performPasskeyAuthentication(
        startRes.data.options as unknown as
          | PublicKeyCredentialRequestOptionsJSON
          | { publicKey: PublicKeyCredentialRequestOptionsJSON },
      )
      await verifyMutation.mutateAsync({
        method: 'passkey',
        challenge_id: startRes.data.challenge_id,
        credential: assertion as unknown as Record<string, unknown>,
        required_acr: requiredAcr ?? undefined,
      })
    } catch (err) {
      if (!isWebAuthnCancellationError(err)) {
        setError(normalizeApiError(err))
      }
    } finally {
      setIsPasskeyBusy(false)
    }
  }

  const handleInlinePasskeyEnroll = async () => {
    setError(null)
    setIsEnrollingPasskey(true)
    try {
      const label = suggestPasskeyLabel() || undefined
      const { challenge_id, options } = await startPasskeyRegister(label)
      const credential = await performPasskeyRegistration(options)
      await finishPasskeyRegister({ challenge_id, label, credential })
      void queryClient.invalidateQueries({ queryKey: PASSKEYS_QUERY_KEY })
      void queryClient.invalidateQueries({ queryKey: ['step-up-methods'] })
      onSuccess()
    } catch (err) {
      if (!isWebAuthnCancellationError(err)) {
        setError(normalizeApiError(err))
      }
    } finally {
      setIsEnrollingPasskey(false)
    }
  }

  const handlePasswordSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (!password) return
    setError(null)
    verifyMutation.mutate({
      method: 'password',
      password,
      required_acr: requiredAcr ?? undefined,
    })
  }

  const handleTotpSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (!totpCode.trim()) return
    setError(null)
    verifyMutation.mutate({
      method: 'totp',
      code: totpCode.trim(),
      required_acr: requiredAcr ?? undefined,
    })
  }

  const handleEmailOtpSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (!emailChallengeId || !emailCode.trim()) return
    setError(null)
    verifyMutation.mutate({
      method: 'email_otp',
      challenge_id: emailChallengeId,
      code: emailCode.trim(),
      required_acr: requiredAcr ?? undefined,
    })
  }

  const handleTotpEnrollConfirm = (e: FormEvent) => {
    e.preventDefault()
    if (!totpEnrollCode.trim()) return
    setError(null)
    confirmTotpEnrollMutation.mutate()
  }

  if (methodsQuery.isLoading) {
    return (
      <div className="flex flex-col gap-3">
        <Skeleton className="h-5 w-48" />
        <Skeleton className="h-10 w-full" />
        <Skeleton className="h-10 w-full" />
      </div>
    )
  }

  if (methodsQuery.error) {
    return <ProblemAlert error={normalizeApiError(methodsQuery.error)} />
  }

  const methods = methodsQuery.data
  if (!methods) return null

  const availableTabs: StepUpMethodTab[] = []
  if (methods.passkey_available && webAuthnSupported) availableTabs.push('passkey')
  if (methods.totp_available) availableTabs.push('totp')
  if (!requiresAal2) {
    if (methods.password_available) availableTabs.push('password')
    if (methods.email_otp_available) availableTabs.push('email_otp')
    if (methods.oauth_reauth_providers.length > 0) availableTabs.push('oauth')
  }

  const activeTab =
    selectedMethod && availableTabs.includes(selectedMethod)
      ? selectedMethod
      : pickInitialMethod(methods, requiresAal2)

  const needsAal2Enrollment = requiresAal2 && availableTabs.length === 0

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant={requiresAal2 ? 'default' : 'secondary'} className="font-mono text-xs">
          {requiresAal2 ? t('stepUp.badgeAal2') : t('stepUp.badgeAal1')}
        </Badge>
        {typeof maxAgeSecs === 'number' ? (
          <span className="text-xs text-muted-foreground">
            {maxAgeSecs === 0
              ? t('stepUp.maxAgeImmediate')
              : t('stepUp.maxAgeWindow', { seconds: maxAgeSecs })}
          </span>
        ) : null}
      </div>

      <ProblemAlert error={error} />

      {needsAal2Enrollment ? (
        <div className="flex flex-col gap-4 rounded-xl border bg-muted/30 p-4">
          <div className="flex flex-col gap-1">
            <h3 className="text-sm font-semibold flex items-center gap-2">
              <ShieldCheck className="size-4 text-primary" aria-hidden="true" />
              {t('stepUp.enrollAal2Title')}
            </h3>
            <p className="text-xs text-muted-foreground text-pretty">
              {t('stepUp.enrollAal2Desc')}
            </p>
          </div>

          {totpEnrollData ? (
            <form onSubmit={handleTotpEnrollConfirm} className="flex flex-col gap-3">
              <div className="flex flex-col items-center gap-2">
                <StepUpQrSvg value={totpEnrollData.otpauth_uri} />
                <div className="flex items-center gap-2">
                  <code className="rounded bg-muted px-2 py-1 font-mono text-xs select-all">
                    {totpEnrollData.secret}
                  </code>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => void copy('step-up-totp', totpEnrollData.secret)}
                  >
                    {isCopied('step-up-totp') ? (
                      <Check className="size-3.5" aria-hidden="true" />
                    ) : (
                      <Copy className="size-3.5" aria-hidden="true" />
                    )}
                  </Button>
                </div>
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="step-up-enroll-totp-code">{t('stepUp.totpCodeLabel')}</Label>
                <Input
                  id="step-up-enroll-totp-code"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  placeholder="123456"
                  maxLength={6}
                  value={totpEnrollCode}
                  onChange={(e) => setTotpEnrollCode(e.target.value)}
                  className="font-mono tracking-widest"
                  required
                />
              </div>
              <div className="flex items-center gap-2">
                <Button
                  type="submit"
                  className="flex-1"
                  disabled={confirmTotpEnrollMutation.isPending}
                >
                  {confirmTotpEnrollMutation.isPending ? (
                    <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                  ) : null}
                  {t('stepUp.enrollTotpConfirmButton')}
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  onClick={() => setTotpEnrollData(null)}
                  disabled={confirmTotpEnrollMutation.isPending}
                >
                  {t('common.cancel')}
                </Button>
              </div>
            </form>
          ) : (
            <div className="flex flex-col gap-2">
              {methods.can_enroll_passkey && webAuthnSupported ? (
                <Button
                  type="button"
                  onClick={() => void handleInlinePasskeyEnroll()}
                  disabled={isEnrollingPasskey || startTotpEnrollMutation.isPending}
                  className="w-full"
                >
                  {isEnrollingPasskey ? (
                    <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                  ) : (
                    <Fingerprint className="size-4" aria-hidden="true" />
                  )}
                  {t('stepUp.enrollPasskeyButton')}
                </Button>
              ) : null}

              {methods.can_enroll_totp ? (
                <Button
                  type="button"
                  variant={methods.can_enroll_passkey && webAuthnSupported ? 'outline' : 'default'}
                  onClick={() => startTotpEnrollMutation.mutate()}
                  disabled={startTotpEnrollMutation.isPending || isEnrollingPasskey}
                  className="w-full"
                >
                  {startTotpEnrollMutation.isPending ? (
                    <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                  ) : (
                    <Smartphone className="size-4" aria-hidden="true" />
                  )}
                  {t('stepUp.enrollTotpButton')}
                </Button>
              ) : null}
            </div>
          )}
        </div>
      ) : (
        <>
          {availableTabs.length > 1 ? (
            <div className="flex flex-wrap gap-1.5" role="tablist">
              {availableTabs.map((tab) => (
                <Button
                  key={tab}
                  type="button"
                  size="sm"
                  role="tab"
                  aria-selected={activeTab === tab}
                  variant={activeTab === tab ? 'default' : 'outline'}
                  onClick={() => {
                    setError(null)
                    setSelectedMethod(tab)
                  }}
                >
                  {t(`stepUp.methods.${tab}`)}
                </Button>
              ))}
            </div>
          ) : null}

          {activeTab === 'passkey' ? (
            <div className="flex flex-col gap-3">
              <p className="text-sm text-muted-foreground">{t('stepUp.passkeyPrompt')}</p>
              <Button
                type="button"
                onClick={() => void handlePasskeyVerify()}
                disabled={isPasskeyBusy || verifyMutation.isPending}
                className="w-full"
              >
                {isPasskeyBusy || verifyMutation.isPending ? (
                  <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                ) : (
                  <Fingerprint className="size-4" aria-hidden="true" />
                )}
                {t('stepUp.passkeyButton')}
              </Button>
            </div>
          ) : null}

          {activeTab === 'totp' ? (
            <form onSubmit={handleTotpSubmit} className="flex flex-col gap-3">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="step-up-totp-code">{t('stepUp.totpCodeLabel')}</Label>
                <Input
                  id="step-up-totp-code"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  placeholder="123456"
                  maxLength={6}
                  required
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value)}
                  className="font-mono tracking-widest"
                />
              </div>
              <Button type="submit" disabled={verifyMutation.isPending} className="w-full">
                {verifyMutation.isPending ? (
                  <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                ) : (
                  <Smartphone className="size-4" aria-hidden="true" />
                )}
                {t('stepUp.verifyButton')}
              </Button>
            </form>
          ) : null}

          {activeTab === 'password' ? (
            <form onSubmit={handlePasswordSubmit} className="flex flex-col gap-3">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="step-up-password">{t('stepUp.passwordLabel')}</Label>
                <Input
                  id="step-up-password"
                  type="password"
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </div>
              <Button type="submit" disabled={verifyMutation.isPending} className="w-full">
                {verifyMutation.isPending ? (
                  <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                ) : (
                  <KeyRound className="size-4" aria-hidden="true" />
                )}
                {t('stepUp.verifyButton')}
              </Button>
            </form>
          ) : null}

          {activeTab === 'email_otp' ? (
            <div className="flex flex-col gap-3">
              {!emailChallengeId ? (
                <>
                  <p className="text-sm text-muted-foreground">{t('stepUp.emailOtpPrompt')}</p>
                  <Button
                    type="button"
                    onClick={() => sendEmailOtpMutation.mutate()}
                    disabled={sendEmailOtpMutation.isPending}
                    className="w-full"
                  >
                    {sendEmailOtpMutation.isPending ? (
                      <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                    ) : (
                      <Mail className="size-4" aria-hidden="true" />
                    )}
                    {t('stepUp.sendEmailCodeButton')}
                  </Button>
                </>
              ) : (
                <form onSubmit={handleEmailOtpSubmit} className="flex flex-col gap-3">
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="step-up-email-otp">{t('stepUp.emailOtpCodeLabel')}</Label>
                    <Input
                      id="step-up-email-otp"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      placeholder="123456"
                      maxLength={6}
                      required
                      value={emailCode}
                      onChange={(e) => setEmailCode(e.target.value)}
                      className="font-mono tracking-widest"
                    />
                  </div>
                  <div className="flex items-center gap-2">
                    <Button type="submit" disabled={verifyMutation.isPending} className="flex-1">
                      {verifyMutation.isPending ? (
                        <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                      ) : null}
                      {t('stepUp.verifyButton')}
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() => sendEmailOtpMutation.mutate()}
                      disabled={sendEmailOtpMutation.isPending}
                    >
                      {t('stepUp.resendCodeButton')}
                    </Button>
                  </div>
                </form>
              )}
            </div>
          ) : null}

          {activeTab === 'oauth' ? (
            <div className="flex flex-col gap-2">
              <p className="text-sm text-muted-foreground">{t('stepUp.oauthPrompt')}</p>
              {methods.oauth_reauth_providers.map((provider) => (
                <Button
                  key={provider}
                  type="button"
                  variant="outline"
                  className="w-full justify-center gap-2"
                  disabled={reauthMutation.isPending}
                  onClick={() => reauthMutation.mutate(provider)}
                >
                  <ProviderIcon provider={provider} className="size-4" />
                  {t('stepUp.reauthWithProvider', { provider })}
                </Button>
              ))}
            </div>
          ) : null}
        </>
      )}

      {onCancel ? (
        <>
          <Separator />
          <Button type="button" variant="ghost" onClick={onCancel} className="w-full">
            {t('common.cancel')}
          </Button>
        </>
      ) : null}
    </div>
  )
}
