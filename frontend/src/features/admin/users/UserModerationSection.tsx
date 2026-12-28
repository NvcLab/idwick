import { useState, type FormEvent } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Ban, CheckCircle2, Clock, Eye, EyeOff, ShieldBan, Trash2 } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from '@/components/ui/toast'
import {
  normalizeApiError,
  type AdminSuspendUserRequest,
  type NormalizedApiError,
} from '@/api/client'
import {
  adminCancelUserDeletion,
  adminExecuteUserDeletion,
  suspendUser,
  unsuspendUser,
} from '@/api/generated'
import { ConfirmDialog } from '@/components/feedback/ConfirmDialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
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
import { Textarea } from '@/components/ui/textarea'
import { formatDateTime } from '@/lib/format'
import { cn } from '@/lib/utils'

type DurationPreset = '1h' | '24h' | '7d' | '30d' | 'indefinite' | 'custom'

const DURATION_PRESET_SECS: Record<Exclude<DurationPreset, 'indefinite' | 'custom'>, number> = {
  '1h': 3600,
  '24h': 86_400,
  '7d': 7 * 86_400,
  '30d': 30 * 86_400,
}

const PRESET_OPTIONS: readonly { id: DurationPreset; labelKey: string }[] = [
  { id: '1h', labelKey: 'admin.users.moderation.preset1h' },
  { id: '24h', labelKey: 'admin.users.moderation.preset24h' },
  { id: '7d', labelKey: 'admin.users.moderation.preset7d' },
  { id: '30d', labelKey: 'admin.users.moderation.preset30d' },
  { id: 'indefinite', labelKey: 'admin.users.moderation.presetIndefinite' },
  { id: 'custom', labelKey: 'admin.users.moderation.presetCustom' },
]

interface UserModerationSectionProps {
  userId: string
  displayName: string
  isSelf: boolean
  status: string
  suspendedUntil?: string | null
  suspendedReason?: string | null
  suspendedReasonPublic: boolean
  suspendedAt?: string | null
  deletionRequestedAt?: string | null
  scheduledDeletionAt?: string | null
  onError: (err: NormalizedApiError | null) => void
  onUserDeleted?: () => void
}

export function UserModerationSection({
  userId,
  displayName,
  isSelf,
  status,
  suspendedUntil,
  suspendedReason,
  suspendedReasonPublic,
  suspendedAt,
  deletionRequestedAt,
  scheduledDeletionAt,
  onError,
  onUserDeleted,
}: UserModerationSectionProps) {
  const { t, i18n } = useTranslation()
  const locale = i18n.resolvedLanguage
  const queryClient = useQueryClient()

  const [dialogOpen, setDialogOpen] = useState(false)
  const [confirmUnsuspend, setConfirmUnsuspend] = useState(false)
  const [confirmCancelDeletion, setConfirmCancelDeletion] = useState(false)
  const [confirmExecuteDeletion, setConfirmExecuteDeletion] = useState(false)
  const [permanent, setPermanent] = useState(false)
  const [preset, setPreset] = useState<DurationPreset>('24h')
  const [customExpiresAt, setCustomExpiresAt] = useState('')
  const [reason, setReason] = useState('')
  const [showReasonToUser, setShowReasonToUser] = useState(false)
  const [localError, setLocalError] = useState<string | null>(null)

  const isModerated = status === 'suspended' || status === 'banned'
  const isPendingDeletion = status === 'pending_deletion'

  const resetDialogForm = () => {
    setPermanent(false)
    setPreset('24h')
    setCustomExpiresAt('')
    setReason('')
    setShowReasonToUser(false)
    setLocalError(null)
  }

  const suspendMutation = useMutation({
    mutationFn: async (body: AdminSuspendUserRequest) => {
      const res = await suspendUser(userId, body)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (updated) => {
      onError(null)
      setDialogOpen(false)
      resetDialogForm()
      toast.success(
        updated.status === 'banned'
          ? t('admin.users.moderation.bannedToast')
          : t('admin.users.moderation.suspendedToast'),
      )
      void queryClient.invalidateQueries({ queryKey: ['admin-users'] })
      void queryClient.invalidateQueries({ queryKey: ['admin-user-detail', userId] })
    },
    onError: (err) => {
      setDialogOpen(false)
      onError(normalizeApiError(err))
    },
  })

  const unsuspendMutation = useMutation({
    mutationFn: async () => {
      const res = await unsuspendUser(userId)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      onError(null)
      setConfirmUnsuspend(false)
      toast.success(t('admin.users.moderation.unsuspendedToast'))
      void queryClient.invalidateQueries({ queryKey: ['admin-users'] })
      void queryClient.invalidateQueries({ queryKey: ['admin-user-detail', userId] })
    },
    onError: (err) => {
      setConfirmUnsuspend(false)
      onError(normalizeApiError(err))
    },
  })

  const cancelDeletionMutation = useMutation({
    mutationFn: async () => {
      const res = await adminCancelUserDeletion(userId)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      onError(null)
      setConfirmCancelDeletion(false)
      toast.success(t('admin.users.moderation.deletionCancelledToast'))
      void queryClient.invalidateQueries({ queryKey: ['admin-users'] })
      void queryClient.invalidateQueries({ queryKey: ['admin-user-detail', userId] })
    },
    onError: (err) => {
      setConfirmCancelDeletion(false)
      onError(normalizeApiError(err))
    },
  })

  const executeDeletionMutation = useMutation({
    mutationFn: async () => {
      const res = await adminExecuteUserDeletion(userId)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      onError(null)
      setConfirmExecuteDeletion(false)
      toast.success(t('admin.users.moderation.deletionExecutedToast'))
      void queryClient.invalidateQueries({ queryKey: ['admin-users'] })
      onUserDeleted?.()
    },
    onError: (err) => {
      setConfirmExecuteDeletion(false)
      onError(normalizeApiError(err))
    },
  })

  const handleSubmit = (event: FormEvent) => {
    event.preventDefault()
    setLocalError(null)

    const trimmedReason = reason.trim()
    const payload: AdminSuspendUserRequest = {
      permanent,
      reason: trimmedReason ? trimmedReason : null,
      show_reason_to_user: Boolean(trimmedReason) && showReasonToUser,
    }

    if (!permanent) {
      if (preset === 'custom') {
        const parsed = new Date(customExpiresAt)
        if (!customExpiresAt || Number.isNaN(parsed.getTime()) || parsed.getTime() <= Date.now()) {
          setLocalError(t('admin.users.moderation.invalidCustomDate'))
          return
        }
        payload.expires_at = parsed.toISOString()
      } else if (preset !== 'indefinite') {
        payload.duration_secs = DURATION_PRESET_SECS[preset]
      }
    }

    suspendMutation.mutate(payload)
  }

  return (
    <>
      <Separator />

      <div className="flex flex-col gap-3 min-w-0">
        <div className="flex items-center justify-between gap-2">
          <p className="font-mono text-[11px] uppercase tracking-wider text-muted-foreground">
            {t('admin.users.moderation.heading')}
          </p>
          {status === 'pending_deletion' ? (
            <Badge
              variant="outline"
              className="text-[11px] gap-1 border-destructive/40 bg-destructive/10 text-destructive"
            >
              <Clock className="size-3" aria-hidden="true" />
              {t('admin.users.status.pending_deletion')}
            </Badge>
          ) : status === 'banned' ? (
            <Badge variant="destructive" className="text-[11px] gap-1">
              <Ban className="size-3" aria-hidden="true" />
              {t('admin.users.status.banned')}
            </Badge>
          ) : status === 'suspended' ? (
            <Badge
              variant="outline"
              className="text-[11px] gap-1 border-amber-500/40 bg-amber-500/12 text-amber-700 dark:text-amber-300"
            >
              <Clock className="size-3" aria-hidden="true" />
              {t('admin.users.status.suspended')}
            </Badge>
          ) : (
            <Badge
              variant="outline"
              className="text-[11px] border-success/30 bg-success/10 text-success"
            >
              {t('admin.users.status.active')}
            </Badge>
          )}
        </div>

        <div className="rounded-xl border bg-background/50 p-3.5 flex flex-col gap-2.5 text-xs">
          {isPendingDeletion ? (
            <div className="flex flex-col gap-2">
              <p className="text-muted-foreground">
                {t('admin.users.moderation.pendingDeletionSummary')}
              </p>
              {deletionRequestedAt ? (
                <div className="flex flex-wrap items-center justify-between gap-1 text-muted-foreground">
                  <span>{t('admin.users.moderation.deletionRequestedAtLabel')}</span>
                  <span className="font-mono text-foreground">
                    {formatDateTime(deletionRequestedAt, locale, true)}
                  </span>
                </div>
              ) : null}
              {scheduledDeletionAt ? (
                <div className="flex flex-wrap items-center justify-between gap-1 text-muted-foreground">
                  <span>{t('admin.users.moderation.scheduledDeletionAtLabel')}</span>
                  <span className="font-mono text-destructive font-medium">
                    {formatDateTime(scheduledDeletionAt, locale, true)}
                  </span>
                </div>
              ) : null}
            </div>
          ) : !isModerated ? (
            <p className="text-muted-foreground">{t('admin.users.moderation.activeSummary')}</p>
          ) : (
            <div className="flex flex-col gap-2">
              <div className="flex flex-wrap items-center justify-between gap-1 text-muted-foreground">
                <span>{t('admin.users.moderation.suspendedUntilLabel')}</span>
                <span className="font-mono text-foreground">
                  {status === 'banned'
                    ? t('admin.users.moderation.permanent')
                    : suspendedUntil
                      ? formatDateTime(suspendedUntil, locale, true)
                      : t('admin.users.moderation.indefinite')}
                </span>
              </div>

              {suspendedAt ? (
                <div className="flex flex-wrap items-center justify-between gap-1 text-muted-foreground">
                  <span>{t('admin.audit.timeColumn')}</span>
                  <span className="font-mono text-foreground">
                    {formatDateTime(suspendedAt, locale, true)}
                  </span>
                </div>
              ) : null}

              {suspendedReason ? (
                <div className="flex flex-col gap-1.5 pt-1 border-t border-border/60">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-muted-foreground">
                      {t('admin.users.moderation.reasonLabel')}
                    </span>
                    <Badge variant="outline" className="text-[10px] gap-1 font-normal">
                      {suspendedReasonPublic ? (
                        <>
                          <Eye className="size-2.5" aria-hidden="true" />
                          {t('admin.users.moderation.reasonVisibleToUser')}
                        </>
                      ) : (
                        <>
                          <EyeOff className="size-2.5" aria-hidden="true" />
                          {t('admin.users.moderation.reasonAdminOnly')}
                        </>
                      )}
                    </Badge>
                  </div>
                  <p className="rounded-md bg-muted/40 px-2.5 py-2 text-foreground break-words">
                    {suspendedReason}
                  </p>
                </div>
              ) : null}
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2 pt-1">
            {isPendingDeletion ? (
              <>
                <Button
                  type="button"
                  variant="default"
                  size="sm"
                  className="flex-1 h-8 justify-center"
                  disabled={cancelDeletionMutation.isPending}
                  onClick={() => setConfirmCancelDeletion(true)}
                >
                  <CheckCircle2 className="size-3.5 shrink-0" aria-hidden="true" />
                  {t('admin.users.moderation.cancelDeletionButton')}
                </Button>
                <Button
                  type="button"
                  variant="destructive"
                  size="sm"
                  className="flex-1 h-8 justify-center"
                  disabled={isSelf || executeDeletionMutation.isPending}
                  onClick={() => setConfirmExecuteDeletion(true)}
                >
                  <Trash2 className="size-3.5 shrink-0" aria-hidden="true" />
                  {t('admin.users.moderation.executeDeletionButton')}
                </Button>
              </>
            ) : (
              <>
                {isModerated ? (
                  <Button
                    type="button"
                    variant="default"
                    size="sm"
                    className="flex-1 h-8 justify-center"
                    disabled={unsuspendMutation.isPending}
                    onClick={() => setConfirmUnsuspend(true)}
                  >
                    <CheckCircle2 className="size-3.5 shrink-0" aria-hidden="true" />
                    {t('admin.users.moderation.unsuspendButton')}
                  </Button>
                ) : null}

                <Button
                  type="button"
                  variant={isModerated ? 'outline' : 'destructive'}
                  size="sm"
                  className="flex-1 h-8 justify-center"
                  disabled={isSelf || suspendMutation.isPending}
                  onClick={() => {
                    resetDialogForm()
                    setDialogOpen(true)
                  }}
                >
                  <ShieldBan className="size-3.5 shrink-0" aria-hidden="true" />
                  {isModerated
                    ? t('admin.users.moderation.updateModerationButton')
                    : t('admin.users.moderation.suspendButton')}
                </Button>
              </>
            )}
          </div>

          {isSelf ? (
            <p className="text-[11px] text-muted-foreground">
              {t('admin.users.moderation.selfModerationDisabled')}
            </p>
          ) : null}
        </div>
      </div>

      <Dialog
        open={dialogOpen}
        onOpenChange={(open) => {
          setDialogOpen(open)
          if (!open) setLocalError(null)
        }}
      >
        <DialogContent className="sm:max-w-md">
          <form onSubmit={handleSubmit} className="flex flex-col gap-4">
            <DialogHeader>
              <DialogTitle>{t('admin.users.moderation.dialogTitle')}</DialogTitle>
              <DialogDescription>
                {t('admin.users.moderation.dialogDescription', { name: displayName })}
              </DialogDescription>
            </DialogHeader>

            <div className="flex flex-col gap-2">
              <Label>{t('admin.users.moderation.modeLabel')}</Label>
              <div className="grid grid-cols-2 gap-2">
                <Button
                  type="button"
                  variant={!permanent ? 'default' : 'outline'}
                  size="sm"
                  onClick={() => setPermanent(false)}
                >
                  <Clock className="size-3.5" aria-hidden="true" />
                  {t('admin.users.moderation.modeTemporary')}
                </Button>
                <Button
                  type="button"
                  variant={permanent ? 'destructive' : 'outline'}
                  size="sm"
                  onClick={() => setPermanent(true)}
                >
                  <Ban className="size-3.5" aria-hidden="true" />
                  {t('admin.users.moderation.modePermanent')}
                </Button>
              </div>
            </div>

            {!permanent ? (
              <div className="flex flex-col gap-2">
                <Label>{t('admin.users.moderation.durationLabel')}</Label>
                <div className="grid grid-cols-3 gap-1.5">
                  {PRESET_OPTIONS.map((opt) => (
                    <Button
                      key={opt.id}
                      type="button"
                      size="xs"
                      variant={preset === opt.id ? 'default' : 'outline'}
                      onClick={() => {
                        setPreset(opt.id)
                        setLocalError(null)
                      }}
                    >
                      {t(opt.labelKey)}
                    </Button>
                  ))}
                </div>

                {preset === 'custom' ? (
                  <div className="flex flex-col gap-1.5 pt-1">
                    <Label htmlFor="moderation-custom-expires">
                      {t('admin.users.moderation.customExpiresLabel')}
                    </Label>
                    <Input
                      id="moderation-custom-expires"
                      type="datetime-local"
                      value={customExpiresAt}
                      onChange={(e) => {
                        setCustomExpiresAt(e.target.value)
                        setLocalError(null)
                      }}
                      required
                    />
                  </div>
                ) : null}
              </div>
            ) : null}

            <div className="flex flex-col gap-1.5">
              <div className="flex items-center justify-between">
                <Label htmlFor="moderation-reason">{t('admin.users.moderation.reasonLabel')}</Label>
                <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                  {reason.length}/500
                </span>
              </div>
              <Textarea
                id="moderation-reason"
                value={reason}
                onChange={(e) => setReason(e.target.value.slice(0, 500))}
                placeholder={t('admin.users.moderation.reasonPlaceholder')}
                maxLength={500}
                rows={3}
              />
            </div>

            <div className="flex items-start gap-2.5 rounded-lg border bg-muted/30 p-3">
              <Checkbox
                id="moderation-show-reason"
                checked={showReasonToUser}
                disabled={reason.trim().length === 0}
                onCheckedChange={(checked) => setShowReasonToUser(Boolean(checked))}
                className="mt-0.5"
              />
              <div className="flex flex-col gap-0.5 min-w-0">
                <Label
                  htmlFor="moderation-show-reason"
                  className={cn(
                    'text-xs font-medium',
                    reason.trim().length === 0 && 'text-muted-foreground',
                  )}
                >
                  {t('admin.users.moderation.showReasonLabel')}
                </Label>
                <p className="text-[11px] text-muted-foreground">
                  {t('admin.users.moderation.showReasonHint')}
                </p>
              </div>
            </div>

            {localError ? (
              <p className="text-xs text-destructive" role="alert">
                {localError}
              </p>
            ) : null}

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setDialogOpen(false)}
                disabled={suspendMutation.isPending}
              >
                {t('common.cancel')}
              </Button>
              <Button
                type="submit"
                variant="destructive"
                disabled={suspendMutation.isPending}
              >
                {permanent
                  ? t('admin.users.moderation.confirmBan')
                  : t('admin.users.moderation.confirmSuspend')}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={confirmUnsuspend}
        onOpenChange={setConfirmUnsuspend}
        title={t('admin.users.moderation.unsuspendConfirmTitle')}
        description={t('admin.users.moderation.unsuspendConfirmDesc', { name: displayName })}
        confirmLabel={t('admin.users.moderation.unsuspendButton')}
        cancelLabel={t('common.cancel')}
        variant="default"
        isPending={unsuspendMutation.isPending}
        onConfirm={() => unsuspendMutation.mutate()}
      />

      <ConfirmDialog
        open={confirmCancelDeletion}
        onOpenChange={setConfirmCancelDeletion}
        title={t('admin.users.moderation.cancelDeletionConfirmTitle')}
        description={t('admin.users.moderation.cancelDeletionConfirmDesc', { name: displayName })}
        confirmLabel={t('admin.users.moderation.cancelDeletionButton')}
        cancelLabel={t('common.cancel')}
        variant="default"
        isPending={cancelDeletionMutation.isPending}
        onConfirm={() => cancelDeletionMutation.mutate()}
      />

      <ConfirmDialog
        open={confirmExecuteDeletion}
        onOpenChange={setConfirmExecuteDeletion}
        title={t('admin.users.moderation.executeDeletionConfirmTitle')}
        description={t('admin.users.moderation.executeDeletionConfirmDesc', { name: displayName })}
        confirmLabel={t('admin.users.moderation.executeDeletionButton')}
        cancelLabel={t('common.cancel')}
        variant="destructive"
        isPending={executeDeletionMutation.isPending}
        onConfirm={() => executeDeletionMutation.mutate()}
      />
    </>
  )
}
