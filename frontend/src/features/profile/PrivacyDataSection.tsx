import { useState, type FormEvent } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Download,
  Loader2,
  LogOut,
  ShieldAlert,
  Trash2,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router'
import {
  isStepUpRequiredError,
  normalizeApiError,
  type NormalizedApiError,
  type ProfileResponse,
} from '@/api/client'
import {
  cancelAccountDeletion,
  deleteAccount,
  exportProfileData,
  type PersonalDataExportResponse,
} from '@/api/generated'
import { ProblemAlert } from '@/components/ProblemAlert'
import { StepUpDialog } from '@/components/security/StepUpDialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Separator } from '@/components/ui/separator'
import { toast } from '@/components/ui/toast'
import { clearSessionQueries, PROFILE_QUERY_KEY, useLogout } from '@/hooks/useProfile'
import { useSessionGuard } from '@/hooks/useSessionGuard'
import { useBranding } from '@/lib/branding-context'
import { formatDateTime } from '@/lib/format'
import { broadcastSessionEvent, closeAllSseStreams } from '@/lib/session-guard'

function downloadExportBlob(payload: PersonalDataExportResponse): void {
  const json = JSON.stringify(payload, null, 2)
  const blob = new Blob([json], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = 'idwick-data-export.json'
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
}

interface PrivacyDataSectionProps {
  profile: ProfileResponse
}

export function PrivacyDataSection({ profile }: PrivacyDataSectionProps) {
  const { t } = useTranslation()
  const { config } = useBranding()
  const queryClient = useQueryClient()
  const navigate = useNavigate()

  const isImpersonated = Boolean(profile.impersonation)
  const dataExportEnabled = config.data_export_enabled
  const deletionMode = config.account_deletion_mode
  const graceDays = config.deletion_grace_period_days

  const [error, setError] = useState<NormalizedApiError | null>(null)
  const [deleteDialogOpen, setDeleteDialogOpen] = useState(false)
  const [confirmInput, setConfirmInput] = useState('')
  const [stepUpPrompt, setStepUpPrompt] = useState<{
    action: 'export' | 'delete'
    requiredAcr?: string
    maxAgeSecs?: number
  } | null>(null)

  const exportMutation = useMutation({
    mutationFn: async () => {
      const res = await exportProfileData()
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (payload) => {
      setError(null)
      downloadExportBlob(payload)
      toast.success(t('profile.privacy.exportSuccess'))
    },
    onError: (err) => {
      const normalized = normalizeApiError(err)
      if (isStepUpRequiredError(normalized)) {
        setStepUpPrompt({
          action: 'export',
          requiredAcr: normalized.requiredAcr ?? undefined,
          maxAgeSecs: normalized.maxAgeSecs ?? undefined,
        })
        return
      }
      setError(normalized)
    },
  })

  const deleteMutation = useMutation({
    mutationFn: async () => {
      const res = await deleteAccount({ confirm: confirmInput })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (result) => {
      setError(null)
      setDeleteDialogOpen(false)
      setConfirmInput('')
      if (result.deleted) {
        closeAllSseStreams()
        clearSessionQueries(queryClient)
        broadcastSessionEvent({ type: 'logout' })
        toast.success(t('profile.privacy.deletedImmediateToast'))
        void navigate('/login', { replace: true })
      } else {
        toast.success(t('profile.privacy.deletionScheduledToast'))
        void queryClient.invalidateQueries({ queryKey: PROFILE_QUERY_KEY })
      }
    },
    onError: (err) => {
      const normalized = normalizeApiError(err)
      if (isStepUpRequiredError(normalized)) {
        setStepUpPrompt({
          action: 'delete',
          requiredAcr: normalized.requiredAcr ?? undefined,
          maxAgeSecs: normalized.maxAgeSecs ?? undefined,
        })
        return
      }
      setDeleteDialogOpen(false)
      setError(normalized)
    },
  })

  const handleDeleteSubmit = (event: FormEvent) => {
    event.preventDefault()
    if (confirmInput !== 'DELETE' || deleteMutation.isPending) return
    deleteMutation.mutate()
  }

  return (
    <div className="flex flex-col gap-6">
      <ProblemAlert error={error} />

      {isImpersonated ? (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-xs text-amber-800 dark:text-amber-200">
          {t('profile.privacy.impersonationDisabledNotice')}
        </div>
      ) : null}

      {/* Personal Data Export Card */}
      <section className="rounded-xl border bg-card p-5 sm:p-6 flex flex-col gap-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex flex-col gap-1">
            <h2 className="text-base font-semibold tracking-tight">
              {t('profile.privacy.exportTitle')}
            </h2>
            <p className="text-sm text-muted-foreground text-pretty">
              {t('profile.privacy.exportDesc')}
            </p>
          </div>
          {!dataExportEnabled ? (
            <Badge variant="secondary" className="text-xs">
              {t('profile.privacy.disabledBadge')}
            </Badge>
          ) : null}
        </div>

        <p className="text-xs text-muted-foreground">{t('profile.privacy.exportDetails')}</p>

        <div>
          <Button
            type="button"
            variant="outline"
            disabled={!dataExportEnabled || isImpersonated || exportMutation.isPending}
            onClick={() => exportMutation.mutate()}
          >
            {exportMutation.isPending ? (
              <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            ) : (
              <Download className="size-4" aria-hidden="true" />
            )}
            {t('profile.privacy.exportButton')}
          </Button>
        </div>
      </section>

      {/* Danger Zone — Delete Account */}
      {deletionMode !== 'disabled' ? (
        <section className="rounded-xl border border-destructive/40 bg-destructive/5 p-5 sm:p-6 flex flex-col gap-4">
          <div className="flex items-start gap-3">
            <div className="mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-lg border border-destructive/30 bg-destructive/10 text-destructive">
              <AlertTriangle className="size-4" aria-hidden="true" />
            </div>
            <div className="flex flex-col gap-1 min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-base font-semibold tracking-tight text-destructive">
                  {t('profile.privacy.dangerZoneTitle')}
                </h2>
                <Badge variant="destructive" className="text-[11px]">
                  {deletionMode === 'immediate'
                    ? t('profile.privacy.modeBadgeImmediate')
                    : t('profile.privacy.modeBadgeGracePeriod', { days: graceDays })}
                </Badge>
              </div>
              <p className="text-sm text-muted-foreground text-pretty">
                {deletionMode === 'immediate'
                  ? t('profile.privacy.deleteDescImmediate')
                  : t('profile.privacy.deleteDescGracePeriod', { days: graceDays })}
              </p>
            </div>
          </div>

          <Separator className="bg-destructive/20" />

          <div>
            <Button
              type="button"
              variant="destructive"
              disabled={isImpersonated || deleteMutation.isPending}
              onClick={() => {
                setConfirmInput('')
                setDeleteDialogOpen(true)
              }}
            >
              <Trash2 className="size-4" aria-hidden="true" />
              {t('profile.privacy.deleteButton')}
            </Button>
          </div>
        </section>
      ) : null}

      <Dialog open={deleteDialogOpen} onOpenChange={setDeleteDialogOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="text-destructive">
              {t('profile.privacy.deleteDialogTitle')}
            </DialogTitle>
            <DialogDescription>
              {deletionMode === 'immediate'
                ? t('profile.privacy.deleteDialogDescImmediate')
                : t('profile.privacy.deleteDialogDescGracePeriod', { days: graceDays })}
            </DialogDescription>
          </DialogHeader>

          <form onSubmit={handleDeleteSubmit} className="flex flex-col gap-4">
            <div className="flex flex-col gap-2">
              <Label htmlFor="delete-account-confirm">
                {t('profile.privacy.deleteConfirmLabel')}
              </Label>
              <Input
                id="delete-account-confirm"
                value={confirmInput}
                onChange={(e) => setConfirmInput(e.target.value)}
                placeholder="DELETE"
                autoComplete="off"
                className="font-mono"
              />
            </div>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                disabled={deleteMutation.isPending}
                onClick={() => setDeleteDialogOpen(false)}
              >
                {t('common.cancel')}
              </Button>
              <Button
                type="submit"
                variant="destructive"
                disabled={confirmInput !== 'DELETE' || deleteMutation.isPending}
              >
                {deleteMutation.isPending ? (
                  <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                ) : (
                  <Trash2 className="size-4" aria-hidden="true" />
                )}
                {t('profile.privacy.deleteConfirmSubmit')}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <StepUpDialog
        open={Boolean(stepUpPrompt)}
        requiredAcr={stepUpPrompt?.requiredAcr}
        maxAgeSecs={stepUpPrompt?.maxAgeSecs}
        returnTo="/profile/privacy"
        onOpenChange={(open) => {
          if (!open) setStepUpPrompt(null)
        }}
        onSuccess={() => {
          const action = stepUpPrompt?.action
          setStepUpPrompt(null)
          if (action === 'export') {
            exportMutation.mutate()
          } else if (action === 'delete') {
            deleteMutation.mutate()
          }
        }}
      />
    </div>
  )
}

export function PendingDeletionScreen({ profile }: { profile: ProfileResponse }) {
  const { t, i18n } = useTranslation()
  const locale = i18n.resolvedLanguage
  const { config } = useBranding()
  const queryClient = useQueryClient()
  const logoutMutation = useLogout()
  useSessionGuard(true)

  const [error, setError] = useState<NormalizedApiError | null>(null)
  const [stepUpPrompt, setStepUpPrompt] = useState<{
    requiredAcr?: string
    maxAgeSecs?: number
  } | null>(null)

  const cancelMutation = useMutation({
    mutationFn: async () => {
      const res = await cancelAccountDeletion()
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (restored) => {
      setError(null)
      queryClient.setQueryData(PROFILE_QUERY_KEY, restored)
      toast.success(t('profile.privacy.deletionCancelledToast'))
    },
    onError: (err) => setError(normalizeApiError(err)),
  })

  const exportMutation = useMutation({
    mutationFn: async () => {
      const res = await exportProfileData()
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (payload) => {
      setError(null)
      downloadExportBlob(payload)
      toast.success(t('profile.privacy.exportSuccess'))
    },
    onError: (err) => {
      const normalized = normalizeApiError(err)
      if (isStepUpRequiredError(normalized)) {
        setStepUpPrompt({
          requiredAcr: normalized.requiredAcr ?? undefined,
          maxAgeSecs: normalized.maxAgeSecs ?? undefined,
        })
        return
      }
      setError(normalized)
    },
  })

  const scheduledFormatted = profile.scheduled_deletion_at
    ? formatDateTime(profile.scheduled_deletion_at, locale, true)
    : null

  return (
    <div className="min-h-screen bg-background flex items-center justify-center p-4 sm:p-6">
      <div className="w-full max-w-lg rounded-2xl border border-destructive/35 bg-card p-6 sm:p-8 shadow-sm flex flex-col gap-6">
        <div className="flex items-start gap-3.5">
          <div className="flex size-11 shrink-0 items-center justify-center rounded-xl border border-destructive/30 bg-destructive/10 text-destructive">
            <ShieldAlert className="size-5" aria-hidden="true" />
          </div>
          <div className="flex flex-col gap-1 min-w-0">
            <Badge variant="destructive" className="w-fit text-[11px] gap-1">
              <Clock className="size-3" aria-hidden="true" />
              {t('profile.privacy.pendingBadge')}
            </Badge>
            <h1 className="text-xl font-semibold tracking-tight">
              {t('profile.privacy.pendingTitle')}
            </h1>
            <p className="text-sm text-muted-foreground text-pretty">
              {t('profile.privacy.pendingSubtitle')}
            </p>
          </div>
        </div>

        <ProblemAlert error={error} />

        {scheduledFormatted ? (
          <div className="rounded-xl border border-destructive/25 bg-destructive/5 px-4 py-3 flex flex-col gap-1">
            <span className="text-xs font-medium text-muted-foreground">
              {t('profile.privacy.scheduledAtLabel')}
            </span>
            <span className="font-mono tabular-nums text-sm font-semibold text-destructive">
              {scheduledFormatted}
            </span>
          </div>
        ) : null}

        <p className="text-xs text-muted-foreground">
          {t('profile.privacy.pendingRestrictedNotice')}
        </p>

        <div className="flex flex-col gap-2.5">
          <Button
            type="button"
            className="w-full"
            disabled={cancelMutation.isPending}
            onClick={() => cancelMutation.mutate()}
          >
            {cancelMutation.isPending ? (
              <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            ) : (
              <CheckCircle2 className="size-4" aria-hidden="true" />
            )}
            {t('profile.privacy.cancelDeletionButton')}
          </Button>

          {config.data_export_enabled ? (
            <Button
              type="button"
              variant="outline"
              className="w-full"
              disabled={exportMutation.isPending}
              onClick={() => exportMutation.mutate()}
            >
              {exportMutation.isPending ? (
                <Loader2 className="size-4 animate-spin" aria-hidden="true" />
              ) : (
                <Download className="size-4" aria-hidden="true" />
              )}
              {t('profile.privacy.exportButton')}
            </Button>
          ) : null}

          <Button
            type="button"
            variant="ghost"
            className="w-full"
            disabled={logoutMutation.isPending}
            onClick={() => logoutMutation.mutate()}
          >
            <LogOut className="size-4" aria-hidden="true" />
            {t('common.signOut')}
          </Button>
        </div>
      </div>

      <StepUpDialog
        open={Boolean(stepUpPrompt)}
        requiredAcr={stepUpPrompt?.requiredAcr}
        maxAgeSecs={stepUpPrompt?.maxAgeSecs}
        returnTo="/profile"
        onOpenChange={(open) => {
          if (!open) setStepUpPrompt(null)
        }}
        onSuccess={() => {
          setStepUpPrompt(null)
          exportMutation.mutate()
        }}
      />
    </div>
  )
}
