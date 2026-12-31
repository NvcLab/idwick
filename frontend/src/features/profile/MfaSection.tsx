import { useMemo, useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Check,
  Copy,
  Download,
  Fingerprint,
  KeyRound,
  Loader2,
  Mail,
  RefreshCw,
  ShieldCheck,
  Smartphone,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from '@/components/ui/toast'
import { encode } from 'uqr'
import { isStepUpRequiredError, normalizeApiError, type NormalizedApiError } from '@/api/client'
import {
  disableTotp,
  getMfaStatus,
  regenerateBackupCodes,
  totpEnrollConfirm,
  totpEnrollStart,
  updateMfaPreferences,
} from '@/api/generated'
import { ProblemAlert } from '@/components/ProblemAlert'
import { SecretRevealField } from '@/components/security/SecretRevealField'
import { StepUpDialog } from '@/components/security/StepUpDialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { FieldHelp } from '@/components/ui/field-help'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Separator } from '@/components/ui/separator'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { useClipboard } from '@/hooks/useClipboard'

const MFA_STATUS_QUERY_KEY = ['profile-mfa-status'] as const

function LocalQrSvg({ value }: { value: string }) {
  const matrix = useMemo(() => encode(value, { ecc: 'M', border: 2 }), [value])

  return (
    <svg
      viewBox={`0 0 ${matrix.size} ${matrix.size}`}
      role="img"
      aria-label="TOTP QR Code"
      className="size-48 rounded-lg bg-white p-2 border shadow-xs"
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

export function MfaSection() {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const { isCopied, copy } = useClipboard()

  const [sectionError, setSectionError] = useState<NormalizedApiError | null>(null)
  const [enrollData, setEnrollData] = useState<{
    enrollment_token: string
    secret: string
    otpauth_uri: string
  } | null>(null)
  const [enrollCode, setEnrollCode] = useState('')
  const [enrollError, setEnrollError] = useState<NormalizedApiError | null>(null)

  const [disableDialogOpen, setDisableDialogOpen] = useState(false)
  const [disableCode, setDisableCode] = useState('')
  const [disableError, setDisableError] = useState<NormalizedApiError | null>(null)

  const [regenDialogOpen, setRegenDialogOpen] = useState(false)
  const [regenVerifyInput, setRegenVerifyInput] = useState('')
  const [regenError, setRegenError] = useState<NormalizedApiError | null>(null)

  const [oneTimeBackupCodes, setOneTimeBackupCodes] = useState<string[] | null>(null)
  const [stepUpPrompt, setStepUpPrompt] = useState<{
    action: 'disable' | 'regen'
    requiredAcr?: string | null
    maxAgeSecs?: number | null
  } | null>(null)

  const mfaQuery = useQuery({
    queryKey: MFA_STATUS_QUERY_KEY,
    queryFn: async ({ signal }) => {
      const res = await getMfaStatus({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  const updatePreferencesMutation = useMutation({
    mutationFn: async (body: {
      email_otp_enabled?: boolean
      webauthn_enabled?: boolean
      require_mfa_on_magic_link?: boolean
      require_mfa_after_passkey?: boolean
    }) => {
      const res = await updateMfaPreferences(body)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setSectionError(null)
      queryClient.setQueryData(MFA_STATUS_QUERY_KEY, data.mfa)
      toast.success(t('profile.mfa.updatedToast'))
      if (data.backup_codes && data.backup_codes.length > 0) {
        setOneTimeBackupCodes(data.backup_codes)
      }
    },
    onError: (err) => setSectionError(normalizeApiError(err)),
  })

  const startTotpMutation = useMutation({
    mutationFn: async () => {
      const res = await totpEnrollStart()
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setSectionError(null)
      setEnrollError(null)
      setEnrollCode('')
      setEnrollData({
        enrollment_token: data.enrollment_token,
        secret: data.secret,
        otpauth_uri: data.otpauth_uri,
      })
    },
    onError: (err) => setSectionError(normalizeApiError(err)),
  })

  const confirmTotpMutation = useMutation({
    mutationFn: async () => {
      if (!enrollData) return null
      const res = await totpEnrollConfirm({
        enrollment_token: enrollData.enrollment_token,
        code: enrollCode.trim(),
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      if (!data) return
      setEnrollError(null)
      setEnrollData(null)
      setEnrollCode('')
      queryClient.setQueryData(MFA_STATUS_QUERY_KEY, data.mfa)
      toast.success(t('profile.mfa.totpEnabledToast'))
      if (data.backup_codes.length > 0) {
        setOneTimeBackupCodes(data.backup_codes)
      }
    },
    onError: (err) => setEnrollError(normalizeApiError(err)),
  })

  const disableTotpMutation = useMutation({
    mutationFn: async () => {
      const trimmed = disableCode.trim()
      const isTotpDigits = /^\d{6}$/.test(trimmed.replace(/\s+/g, ''))
      const res = await disableTotp(isTotpDigits ? { code: trimmed } : { backup_code: trimmed })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setDisableError(null)
      setDisableCode('')
      setDisableDialogOpen(false)
      queryClient.setQueryData(MFA_STATUS_QUERY_KEY, data)
      toast.success(t('profile.mfa.totpDisabledToast'))
    },
    onError: (err) => {
      const normalized = normalizeApiError(err)
      if (isStepUpRequiredError(normalized)) {
        setStepUpPrompt({
          action: 'disable',
          requiredAcr: normalized.requiredAcr,
          maxAgeSecs: normalized.maxAgeSecs,
        })
        return
      }
      setDisableError(normalized)
    },
  })

  const regenerateBackupMutation = useMutation({
    mutationFn: async () => {
      const trimmed = regenVerifyInput.trim()
      const isTotpDigits = /^\d{6}$/.test(trimmed.replace(/\s+/g, ''))
      const isBackupShape = /^[A-Za-z0-9]{4}-[A-Za-z0-9]{4}$/.test(trimmed)
      const body = isTotpDigits
        ? { code: trimmed }
        : isBackupShape
          ? { backup_code: trimmed }
          : { password: regenVerifyInput }
      const res = await regenerateBackupCodes(body)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setRegenError(null)
      setRegenVerifyInput('')
      setRegenDialogOpen(false)
      void queryClient.invalidateQueries({ queryKey: MFA_STATUS_QUERY_KEY })
      void queryClient.invalidateQueries({ queryKey: ['account-workspace-summary'] })
      toast.success(t('profile.mfa.backupRegeneratedToast'))
      setOneTimeBackupCodes(data.backup_codes)
    },
    onError: (err) => {
      const normalized = normalizeApiError(err)
      if (isStepUpRequiredError(normalized)) {
        setStepUpPrompt({
          action: 'regen',
          requiredAcr: normalized.requiredAcr,
          maxAgeSecs: normalized.maxAgeSecs,
        })
        return
      }
      setRegenError(normalized)
    },
  })

  const handleDownloadBackupCodes = (codes: string[]) => {
    const content = [
      'idwick Two-Factor Authentication Backup Codes',
      'Each code can only be used once. Store them in a safe place.',
      '',
      ...codes,
      '',
    ].join('\n')
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'idwick-backup-codes.txt'
    a.click()
    URL.revokeObjectURL(url)
  }

  const handleEnrollSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (!enrollCode.trim()) return
    setEnrollError(null)
    confirmTotpMutation.mutate()
  }

  const handleDisableSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (!disableCode.trim()) return
    setDisableError(null)
    disableTotpMutation.mutate()
  }

  const handleRegenSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (!regenVerifyInput.trim()) return
    setRegenError(null)
    regenerateBackupMutation.mutate()
  }

  const status = mfaQuery.data

  return (
    <>
      <Card>
        <CardHeader className="flex flex-row items-start justify-between gap-4">
          <div className="flex flex-col gap-1">
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldCheck className="size-4 text-primary shrink-0" aria-hidden="true" />
              {t('profile.mfa.title')}
            </CardTitle>
            <CardDescription>{t('profile.mfa.subtitle')}</CardDescription>
          </div>
          {status ? (
            <Badge
              variant={status.enabled ? 'default' : 'secondary'}
              className="shrink-0 font-mono text-[11px]"
            >
              {status.enabled ? t('profile.mfa.enabledBadge') : t('profile.mfa.disabledBadge')}
            </Badge>
          ) : null}
        </CardHeader>

        <CardContent className="flex flex-col gap-4">
          <ProblemAlert
            error={sectionError ?? (mfaQuery.error ? normalizeApiError(mfaQuery.error) : null)}
          />

          {mfaQuery.isLoading || !status ? (
            <div className="flex flex-col gap-3">
              <Skeleton className="h-14 w-full rounded-lg" />
              <Skeleton className="h-14 w-full rounded-lg" />
              <Skeleton className="h-14 w-full rounded-lg" />
            </div>
          ) : (
            <>
              {/* 1. Authenticator App (TOTP) */}
              <div className="flex items-center justify-between gap-4 rounded-xl border bg-muted/20 p-3.5">
                <div className="flex items-start gap-3 min-w-0">
                  <Smartphone className="size-4 mt-0.5 text-primary shrink-0" aria-hidden="true" />
                  <div className="flex flex-col gap-0.5 min-w-0">
                    <div className="flex items-center gap-1.5">
                      <span className="text-sm font-medium">{t('profile.mfa.totpTitle')}</span>
                      <FieldHelp
                        label={t('profile.help.totpLabel')}
                        content={t('profile.help.totp')}
                      />
                    </div>
                    <span className="text-xs text-muted-foreground">
                      {t('profile.mfa.totpDesc')}
                    </span>
                  </div>
                </div>
                <Switch
                  aria-label={t('profile.mfa.totpTitle')}
                  checked={status.totp_enabled}
                  disabled={startTotpMutation.isPending}
                  onCheckedChange={(checked) => {
                    setSectionError(null)
                    if (checked) {
                      startTotpMutation.mutate()
                    } else {
                      setDisableError(null)
                      setDisableCode('')
                      setDisableDialogOpen(true)
                    }
                  }}
                />
              </div>

              {/* 2. Email 6-digit Code */}
              <div className="flex items-center justify-between gap-4 rounded-xl border bg-muted/20 p-3.5">
                <div className="flex items-start gap-3 min-w-0">
                  <Mail className="size-4 mt-0.5 text-primary shrink-0" aria-hidden="true" />
                  <div className="flex flex-col gap-0.5 min-w-0">
                    <span className="text-sm font-medium">{t('profile.mfa.emailOtpTitle')}</span>
                    <span className="text-xs text-muted-foreground">
                      {status.can_enable_email_otp || status.email_otp_enabled
                        ? t('profile.mfa.emailOtpDesc')
                        : t('profile.mfa.emailOtpRequirement')}
                    </span>
                  </div>
                </div>
                <Switch
                  aria-label={t('profile.mfa.emailOtpTitle')}
                  checked={status.email_otp_enabled}
                  disabled={
                    updatePreferencesMutation.isPending ||
                    (!status.email_otp_enabled && !status.can_enable_email_otp)
                  }
                  onCheckedChange={(checked) => {
                    setSectionError(null)
                    updatePreferencesMutation.mutate({ email_otp_enabled: checked })
                  }}
                />
              </div>

              {/* 3. Passkey (WebAuthn) */}
              <div className="flex items-center justify-between gap-4 rounded-xl border bg-muted/20 p-3.5">
                <div className="flex items-start gap-3 min-w-0">
                  <Fingerprint className="size-4 mt-0.5 text-primary shrink-0" aria-hidden="true" />
                  <div className="flex flex-col gap-0.5 min-w-0">
                    <span className="text-sm font-medium">{t('profile.mfa.webauthnTitle')}</span>
                    <span className="text-xs text-muted-foreground">
                      {status.can_enable_webauthn || status.webauthn_enabled
                        ? t('profile.mfa.webauthnDesc')
                        : t('profile.mfa.webauthnRequirement')}
                    </span>
                  </div>
                </div>
                <Switch
                  aria-label={t('profile.mfa.webauthnTitle')}
                  checked={status.webauthn_enabled}
                  disabled={
                    updatePreferencesMutation.isPending ||
                    (!status.webauthn_enabled && !status.can_enable_webauthn)
                  }
                  onCheckedChange={(checked) => {
                    setSectionError(null)
                    updatePreferencesMutation.mutate({ webauthn_enabled: checked })
                  }}
                />
              </div>

              {status.enabled ? (
                <>
                  <Separator />

                  {/* Additional 2FA Policy Toggles */}
                  <div className="flex flex-col gap-3">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                      {t('profile.mfa.policiesTitle')}
                    </h3>

                    <div className="flex items-center justify-between gap-4 rounded-xl border bg-background/60 p-3">
                      <div className="flex flex-col gap-0.5 min-w-0">
                        <span className="text-sm font-medium">
                          {t('profile.mfa.requireMagicLinkTitle')}
                        </span>
                        <span className="text-xs text-muted-foreground">
                          {t('profile.mfa.requireMagicLinkDesc')}
                        </span>
                      </div>
                      <Switch
                        aria-label={t('profile.mfa.requireMagicLinkTitle')}
                        checked={status.require_mfa_on_magic_link}
                        disabled={updatePreferencesMutation.isPending}
                        onCheckedChange={(checked) => {
                          setSectionError(null)
                          updatePreferencesMutation.mutate({ require_mfa_on_magic_link: checked })
                        }}
                      />
                    </div>

                    <div className="flex items-center justify-between gap-4 rounded-xl border bg-background/60 p-3">
                      <div className="flex flex-col gap-0.5 min-w-0">
                        <span className="text-sm font-medium">
                          {t('profile.mfa.requireAfterPasskeyTitle')}
                        </span>
                        <span className="text-xs text-muted-foreground">
                          {t('profile.mfa.requireAfterPasskeyDesc')}
                        </span>
                      </div>
                      <Switch
                        aria-label={t('profile.mfa.requireAfterPasskeyTitle')}
                        checked={status.require_mfa_after_passkey}
                        disabled={updatePreferencesMutation.isPending}
                        onCheckedChange={(checked) => {
                          setSectionError(null)
                          updatePreferencesMutation.mutate({ require_mfa_after_passkey: checked })
                        }}
                      />
                    </div>
                  </div>

                  <Separator />

                  {/* Single-use Backup Codes */}
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-muted/20 p-3.5">
                    <div className="flex items-start gap-3 min-w-0">
                      <KeyRound className="size-4 mt-0.5 text-primary shrink-0" aria-hidden="true" />
                      <div className="flex flex-col gap-0.5 min-w-0">
                        <div className="flex items-center gap-1.5">
                          <span className="text-sm font-medium">
                            {t('profile.mfa.backupCodesTitle')}
                          </span>
                          <FieldHelp
                            label={t('profile.help.backupCodesLabel')}
                            content={t('profile.help.backupCodes')}
                          />
                        </div>
                        <span className="text-xs text-muted-foreground tabular-nums">
                          {t('profile.mfa.backupCodesDesc', {
                            remaining: status.backup_codes_remaining,
                          })}
                        </span>
                      </div>
                    </div>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => {
                        setRegenError(null)
                        setRegenVerifyInput('')
                        setRegenDialogOpen(true)
                      }}
                    >
                      <RefreshCw className="size-3.5" aria-hidden="true" />
                      {t('profile.mfa.regenerateButton')}
                    </Button>
                  </div>
                </>
              ) : null}
            </>
          )}
        </CardContent>
      </Card>

      {/* TOTP Enrollment Dialog (100% Local SVG QR Code) */}
      <Dialog
        open={Boolean(enrollData)}
        onOpenChange={(open) => {
          if (!open) {
            setEnrollData(null)
            setEnrollCode('')
            setEnrollError(null)
          }
        }}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t('profile.mfa.enrollTitle')}</DialogTitle>
            <DialogDescription>{t('profile.mfa.enrollDesc')}</DialogDescription>
          </DialogHeader>

          {enrollData ? (
            <form onSubmit={handleEnrollSubmit} className="flex flex-col gap-4">
              <ProblemAlert error={enrollError} />

              <div className="flex justify-center py-1">
                <LocalQrSvg value={enrollData.otpauth_uri} />
              </div>

              <SecretRevealField
                label={t('profile.mfa.manualSecretLabel')}
                value={enrollData.secret}
                copyKey="mfa-secret"
              />

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="totp-enroll-code" className="text-xs font-medium">
                  {t('profile.mfa.confirmCodeLabel')}
                </Label>
                <Input
                  id="totp-enroll-code"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  placeholder="000000"
                  maxLength={8}
                  value={enrollCode}
                  onChange={(e) => setEnrollCode(e.target.value)}
                  dir="ltr"
                  translate="no"
                  className="h-10 font-mono tabular-nums text-center text-base tracking-[0.25em]"
                  required
                />
              </div>

              <Button
                type="submit"
                className="w-full"
                disabled={confirmTotpMutation.isPending || !enrollCode.trim()}
              >
                {confirmTotpMutation.isPending ? (
                  <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                ) : null}
                {t('profile.mfa.activateButton')}
              </Button>
            </form>
          ) : null}
        </DialogContent>
      </Dialog>

      {/* Disable TOTP Confirmation Dialog */}
      <Dialog open={disableDialogOpen} onOpenChange={setDisableDialogOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t('profile.mfa.disableTotpTitle')}</DialogTitle>
            <DialogDescription>{t('profile.mfa.disableTotpDesc')}</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleDisableSubmit} className="flex flex-col gap-4">
            <ProblemAlert error={disableError} />
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="totp-disable-code" className="text-xs font-medium">
                {t('login.mfa.totpLabel')}
              </Label>
              <Input
                id="totp-disable-code"
                type="text"
                autoComplete="one-time-code"
                placeholder="000000"
                value={disableCode}
                onChange={(e) => setDisableCode(e.target.value)}
                dir="ltr"
                translate="no"
                className="h-10 font-mono tabular-nums text-center tracking-widest"
                required
              />
            </div>
            <div className="flex justify-end gap-2">
              <Button
                type="button"
                variant="outline"
                onClick={() => setDisableDialogOpen(false)}
              >
                {t('common.cancel')}
              </Button>
              <Button
                type="submit"
                variant="destructive"
                disabled={disableTotpMutation.isPending || !disableCode.trim()}
              >
                {disableTotpMutation.isPending ? (
                  <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                ) : null}
                {t('profile.mfa.disableConfirmButton')}
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>

      {/* Regenerate Backup Codes Dialog */}
      <Dialog open={regenDialogOpen} onOpenChange={setRegenDialogOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t('profile.mfa.regenerateTitle')}</DialogTitle>
            <DialogDescription>{t('profile.mfa.regenerateDesc')}</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleRegenSubmit} className="flex flex-col gap-4">
            <ProblemAlert error={regenError} />
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="backup-regen-verify" className="text-xs font-medium">
                {t('profile.mfa.verifyInputLabel')}
              </Label>
              <Input
                id="backup-regen-verify"
                type="password"
                value={regenVerifyInput}
                onChange={(e) => setRegenVerifyInput(e.target.value)}
                className="h-10"
                required
              />
            </div>
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" onClick={() => setRegenDialogOpen(false)}>
                {t('common.cancel')}
              </Button>
              <Button
                type="submit"
                disabled={regenerateBackupMutation.isPending || !regenVerifyInput.trim()}
              >
                {regenerateBackupMutation.isPending ? (
                  <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                ) : null}
                {t('profile.mfa.regenerateButton')}
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>

      {/* One-Time Backup Codes Display Dialog */}
      <Dialog
        open={Boolean(oneTimeBackupCodes)}
        onOpenChange={(open) => {
          if (!open) setOneTimeBackupCodes(null)
        }}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t('profile.mfa.backupOneTimeTitle')}</DialogTitle>
            <DialogDescription>{t('profile.mfa.backupOneTimeDesc')}</DialogDescription>
          </DialogHeader>

          {oneTimeBackupCodes ? (
            <div className="flex flex-col gap-4">
              <div
                dir="ltr"
                translate="no"
                className="grid grid-cols-2 gap-2 rounded-xl border bg-muted/30 p-3 font-mono tabular-nums text-xs"
              >
                {oneTimeBackupCodes.map((code) => (
                  <div
                    key={code}
                    className="rounded-md bg-background px-2.5 py-1.5 text-center border select-all"
                  >
                    {code}
                  </div>
                ))}
              </div>
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="flex-1"
                  onClick={() => void copy('mfa-backup', oneTimeBackupCodes.join('\n'))}
                >
                  {isCopied('mfa-backup') ? (
                    <Check className="size-3.5" />
                  ) : (
                    <Copy className="size-3.5" />
                  )}
                  {isCopied('mfa-backup') ? t('common.copied') : t('profile.mfa.copyAll')}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="flex-1"
                  onClick={() => handleDownloadBackupCodes(oneTimeBackupCodes)}
                >
                  <Download className="size-3.5" aria-hidden="true" />
                  {t('profile.mfa.downloadTxt')}
                </Button>
              </div>
              <Button
                type="button"
                className="w-full"
                onClick={() => setOneTimeBackupCodes(null)}
              >
                {t('profile.mfa.savedDone')}
              </Button>
            </div>
          ) : null}
        </DialogContent>
      </Dialog>

      <StepUpDialog
        open={Boolean(stepUpPrompt)}
        requiredAcr={stepUpPrompt?.requiredAcr}
        maxAgeSecs={stepUpPrompt?.maxAgeSecs}
        returnTo="/profile/security"
        onOpenChange={(open) => {
          if (!open) setStepUpPrompt(null)
        }}
        onSuccess={() => {
          const action = stepUpPrompt?.action
          setStepUpPrompt(null)
          if (action === 'disable') {
            disableTotpMutation.mutate()
          } else if (action === 'regen') {
            regenerateBackupMutation.mutate()
          }
        }}
      />
    </>
  )
}
