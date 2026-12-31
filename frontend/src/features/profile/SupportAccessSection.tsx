import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Copy, KeyRound, ShieldAlert, Trash2, X } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from '@/components/ui/toast'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import {
  approveImpersonationRequest,
  denyImpersonationRequest,
  generateUserSupportCode,
  getProfileImpersonationStatus,
  revokeUserSupportCode,
  terminateImpersonationSession,
} from '@/api/generated'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { FieldHelp } from '@/components/ui/field-help'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useBranding } from '@/lib/branding-context'
import { formatDateTime } from '@/lib/format'

const PROFILE_IMPERSONATION_QUERY_KEY = ['profile-impersonation'] as const

const DURATION_OPTIONS = [15, 30, 45, 60] as const

interface SupportAccessSectionProps {
  /** When true, only renders urgent active support sessions / pending requests (for top of /profile). */
  alertsOnly?: boolean
  isImpersonated?: boolean
}

export function SupportAccessSection({
  alertsOnly = false,
  isImpersonated = false,
}: SupportAccessSectionProps) {
  const { t, i18n } = useTranslation()
  const { config } = useBranding()
  const queryClient = useQueryClient()
  const [error, setError] = useState<NormalizedApiError | null>(null)
  const [codes, setCodes] = useState<Record<string, string>>({})
  const [durationMins, setDurationMins] = useState<number>(15)
  const [generatedCode, setGeneratedCode] = useState<{
    code: string
    expiresAt: string
    durationMinutes: number
  } | null>(null)

  const mode = config?.impersonation_mode ?? 'disabled'

  const statusQuery = useQuery({
    queryKey: PROFILE_IMPERSONATION_QUERY_KEY,
    enabled: mode !== 'disabled' && !isImpersonated,
    refetchInterval: 10_000,
    queryFn: async ({ signal }) => {
      const res = await getProfileImpersonationStatus({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  const approveMutation = useMutation({
    mutationFn: async ({ requestId, code }: { requestId: string; code: string }) => {
      const res = await approveImpersonationRequest(requestId, {
        verification_code: code.trim(),
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      setError(null)
      toast.success(t('impersonation.profile.approvedToast'))
      void queryClient.invalidateQueries({ queryKey: PROFILE_IMPERSONATION_QUERY_KEY })
    },
    onError: (err) => setError(normalizeApiError(err)),
  })

  const denyMutation = useMutation({
    mutationFn: async (requestId: string) => {
      const res = await denyImpersonationRequest(requestId)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      setError(null)
      toast.success(t('impersonation.profile.deniedToast'))
      void queryClient.invalidateQueries({ queryKey: PROFILE_IMPERSONATION_QUERY_KEY })
    },
    onError: (err) => setError(normalizeApiError(err)),
  })

  const generateCodeMutation = useMutation({
    mutationFn: async (mins: number) => {
      const res = await generateUserSupportCode({ duration_minutes: mins })
      if (res.status !== 201) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setError(null)
      setGeneratedCode({
        code: data.code,
        expiresAt: data.expires_at,
        durationMinutes: data.duration_minutes,
      })
      toast.success(t('impersonation.profile.codeGeneratedToast'))
      void queryClient.invalidateQueries({ queryKey: PROFILE_IMPERSONATION_QUERY_KEY })
    },
    onError: (err) => setError(normalizeApiError(err)),
  })

  const revokeCodeMutation = useMutation({
    mutationFn: async () => {
      const res = await revokeUserSupportCode()
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      setError(null)
      setGeneratedCode(null)
      toast.success(t('impersonation.profile.codeRevokedToast'))
      void queryClient.invalidateQueries({ queryKey: PROFILE_IMPERSONATION_QUERY_KEY })
    },
    onError: (err) => setError(normalizeApiError(err)),
  })

  const terminateMutation = useMutation({
    mutationFn: async (sessionId: string) => {
      const res = await terminateImpersonationSession(sessionId)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      setError(null)
      toast.success(t('impersonation.profile.terminatedToast'))
      void queryClient.invalidateQueries({ queryKey: PROFILE_IMPERSONATION_QUERY_KEY })
    },
    onError: (err) => setError(normalizeApiError(err)),
  })

  if (mode === 'disabled' || isImpersonated) return null

  const data = statusQuery.data
  const activeSessions = data?.active_sessions ?? []
  const pendingRequests = data?.pending_requests ?? []
  const activeSupportCode = data?.active_support_code ?? null

  if (alertsOnly && activeSessions.length === 0 && pendingRequests.length === 0) {
    return null
  }

  return (
    <div className="flex flex-col gap-4">
      {error ? <ProblemAlert error={error} /> : null}

      {activeSessions.map((session) => {
        const actor = session.actor_display_name || session.actor_email || session.actor_user_id
        return (
          <Card key={session.session_id} className="border-destructive/50 bg-destructive/5">
            <CardHeader className="pb-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="size-4 text-destructive" aria-hidden="true" />
                  <CardTitle className="text-base text-destructive">
                    {t('impersonation.profile.activeSessionTitle')}
                  </CardTitle>
                </div>
                <Badge variant="destructive">{t('impersonation.profile.liveBadge')}</Badge>
              </div>
              <CardDescription>
                {t('impersonation.profile.activeSessionDesc', {
                  actor,
                  expiresAt: formatDateTime(session.expires_at, i18n.resolvedLanguage),
                })}
                {session.reason ? ` — "${session.reason}"` : ''}
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Button
                type="button"
                variant="destructive"
                size="sm"
                disabled={terminateMutation.isPending}
                onClick={() => terminateMutation.mutate(session.session_id)}
              >
                {t('impersonation.profile.terminateButton')}
              </Button>
            </CardContent>
          </Card>
        )
      })}

      {pendingRequests.map((req) => {
        const actor = req.actor_display_name || req.actor_email || req.actor_user_id
        const codeVal = codes[req.request_id] ?? ''
        return (
          <Card key={req.request_id} className="border-amber-500/40 bg-amber-500/5">
            <CardHeader className="pb-3">
              <CardTitle className="text-base">
                {t('impersonation.profile.pendingRequestTitle')}
              </CardTitle>
              <CardDescription>
                {t('impersonation.profile.pendingRequestDesc', {
                  actor,
                  duration: req.duration_minutes,
                  reason: req.reason,
                })}
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              <div className="flex flex-wrap items-end gap-2">
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor={`imp-code-${req.request_id}`} className="text-xs">
                    {t('impersonation.profile.codeInputLabel')}
                  </Label>
                  <Input
                    id={`imp-code-${req.request_id}`}
                    value={codeVal}
                    onChange={(e) =>
                      setCodes((prev) => ({ ...prev, [req.request_id]: e.target.value }))
                    }
                    placeholder="000000"
                    maxLength={6}
                    dir="ltr"
                    translate="no"
                    className="w-36 font-mono tabular-nums tracking-widest"
                  />
                </div>
                <Button
                  type="button"
                  size="sm"
                  disabled={approveMutation.isPending || codeVal.trim().length !== 6}
                  onClick={() =>
                    approveMutation.mutate({ requestId: req.request_id, code: codeVal })
                  }
                  className="gap-1.5"
                >
                  <Check className="size-3.5" aria-hidden="true" />
                  {t('impersonation.profile.approveButton')}
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={denyMutation.isPending}
                  onClick={() => denyMutation.mutate(req.request_id)}
                  className="gap-1.5"
                >
                  <X className="size-3.5" aria-hidden="true" />
                  {t('impersonation.profile.denyButton')}
                </Button>
              </div>
            </CardContent>
          </Card>
        )
      })}

      {!alertsOnly && mode === 'user_code' ? (
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <KeyRound className="size-4 text-muted-foreground" aria-hidden="true" />
              <CardTitle className="text-base">{t('impersonation.profile.supportCodeTitle')}</CardTitle>
              <FieldHelp
                label={t('profile.help.supportAccessLabel')}
                content={t('profile.help.supportAccess')}
              />
            </div>
            <CardDescription>{t('impersonation.profile.supportCodeDesc')}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            {generatedCode ? (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-primary/30 bg-primary/5 p-3">
                <div>
                  <p className="text-xs text-muted-foreground tabular-nums">
                    {t('impersonation.profile.oneTimeCodeHint', {
                      duration: generatedCode.durationMinutes,
                      expiresAt: formatDateTime(generatedCode.expiresAt, i18n.resolvedLanguage),
                    })}
                  </p>
                  <p
                    dir="ltr"
                    translate="no"
                    className="mt-1 font-mono tabular-nums text-lg font-semibold tracking-wider"
                  >
                    {generatedCode.code}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      void navigator.clipboard.writeText(generatedCode.code)
                      toast.success(t('common.copied'))
                    }}
                    className="gap-1.5"
                  >
                    <Copy className="size-3.5" aria-hidden="true" />
                    {t('common.copy')}
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={revokeCodeMutation.isPending}
                    onClick={() => revokeCodeMutation.mutate()}
                    className="gap-1.5"
                  >
                    <Trash2 className="size-3.5" aria-hidden="true" />
                    {t('impersonation.profile.revokeCodeButton')}
                  </Button>
                </div>
              </div>
            ) : activeSupportCode ? (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border p-3 text-sm">
                <span className="text-muted-foreground tabular-nums">
                  {t('impersonation.profile.activeCodeMetadata', {
                    duration: activeSupportCode.duration_minutes,
                    expiresAt: formatDateTime(activeSupportCode.expires_at, i18n.resolvedLanguage),
                  })}
                </span>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={revokeCodeMutation.isPending}
                  onClick={() => revokeCodeMutation.mutate()}
                >
                  {t('impersonation.profile.revokeCodeButton')}
                </Button>
              </div>
            ) : null}

            <div className="flex flex-wrap items-end gap-3">
              <div className="flex flex-col gap-1.5">
                <Label className="text-xs">{t('impersonation.durationLabel')}</Label>
                <Select
                  value={String(durationMins)}
                  onValueChange={(val) => setDurationMins(Number(val))}
                >
                  <SelectTrigger className="w-40">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {DURATION_OPTIONS.map((m) => (
                      <SelectItem key={m} value={String(m)}>
                        {t('impersonation.durationMinutes', { count: m })}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <Button
                type="button"
                size="sm"
                disabled={generateCodeMutation.isPending}
                onClick={() => generateCodeMutation.mutate(durationMins)}
              >
                {t('impersonation.profile.generateCodeButton')}
              </Button>
            </div>
          </CardContent>
        </Card>
      ) : null}
    </div>
  )
}
