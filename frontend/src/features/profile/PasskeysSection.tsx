import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import {
  Cloud,
  Fingerprint,
  HardDrive,
  Info,
  Laptop,
  Loader2,
  MoreHorizontal,
  Pencil,
  Plus,
  Smartphone,
  Trash2,
  Usb,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from '@/components/ui/toast'
import { isStepUpRequiredError, normalizeApiError, type NormalizedApiError } from '@/api/client'
import {
  deletePasskey,
  finishPasskeyRegister,
  PASSKEYS_QUERY_KEY,
  renamePasskey,
  startPasskeyRegister,
  type PasskeyDto,
} from '@/api/passkeys'
import { ConfirmDialog } from '@/components/feedback/ConfirmDialog'
import { EmptyState } from '@/components/feedback/EmptyState'
import { ProblemAlert } from '@/components/ProblemAlert'
import { StepUpDialog } from '@/components/security/StepUpDialog'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { FieldHelp } from '@/components/ui/field-help'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Separator } from '@/components/ui/separator'
import { Skeleton } from '@/components/ui/skeleton'
import { formatDateTime, formatRelativeTime } from '@/lib/format'
import {
  isWebAuthnCancellationError,
  isWebAuthnSupported,
  performPasskeyRegistration,
  suggestPasskeyLabel,
} from '@/lib/webauthn'

interface PasskeysSectionProps {
  passkeys: PasskeyDto[] | undefined
  isLoading: boolean
  error: NormalizedApiError | null
  linkedIdentitiesCount: number
}

function PasskeyTransportIcon({ transports }: { transports: string[] }) {
  const lower = transports.map((item) => item.toLowerCase())
  if (lower.includes('usb')) {
    return <Usb className="size-4 text-primary shrink-0" aria-hidden="true" />
  }
  if (lower.includes('hybrid') || lower.includes('nfc') || lower.includes('ble')) {
    return <Smartphone className="size-4 text-primary shrink-0" aria-hidden="true" />
  }
  return <Laptop className="size-4 text-primary shrink-0" aria-hidden="true" />
}

export function PasskeysSection({
  passkeys,
  isLoading,
  error,
  linkedIdentitiesCount,
}: PasskeysSectionProps) {
  const { t, i18n } = useTranslation()
  const queryClient = useQueryClient()
  const locale = i18n.resolvedLanguage
  const webAuthnSupported = isWebAuthnSupported()

  const [actionError, setActionError] = useState<NormalizedApiError | null>(null)
  const [addOpen, setAddOpen] = useState(false)
  const [newLabel, setNewLabel] = useState('')
  const [isRegistering, setIsRegistering] = useState(false)
  const [addError, setAddError] = useState<NormalizedApiError | null>(null)

  const [renameTarget, setRenameTarget] = useState<PasskeyDto | null>(null)
  const [renameValue, setRenameValue] = useState('')
  const [renameError, setRenameError] = useState<NormalizedApiError | null>(null)

  const [deleteTarget, setDeleteTarget] = useState<PasskeyDto | null>(null)
  const [stepUpPrompt, setStepUpPrompt] = useState<{
    action: 'register' | 'delete'
    deleteId?: string
    requiredAcr?: string | null
    maxAgeSecs?: number | null
  } | null>(null)

  const renameMutation = useMutation({
    mutationFn: ({ id, label }: { id: string; label: string }) => renamePasskey(id, label),
    onSuccess: () => {
      setRenameError(null)
      setRenameTarget(null)
      toast.success(t('profile.passkeys.renamedToast'))
      void queryClient.invalidateQueries({ queryKey: PASSKEYS_QUERY_KEY })
      void queryClient.invalidateQueries({ queryKey: ['account-workspace-summary'] })
    },
    onError: (err) => setRenameError(normalizeApiError(err)),
  })

  const deleteMutation = useMutation({
    mutationFn: (id: string) => deletePasskey(id),
    onSuccess: () => {
      setActionError(null)
      setDeleteTarget(null)
      toast.success(t('profile.passkeys.deletedToast'))
      void queryClient.invalidateQueries({ queryKey: PASSKEYS_QUERY_KEY })
      void queryClient.invalidateQueries({ queryKey: ['account-workspace-summary'] })
    },
    onError: (err, id) => {
      const normalized = normalizeApiError(err)
      setDeleteTarget(null)
      if (isStepUpRequiredError(normalized)) {
        setStepUpPrompt({
          action: 'delete',
          deleteId: id,
          requiredAcr: normalized.requiredAcr,
          maxAgeSecs: normalized.maxAgeSecs,
        })
        return
      }
      setActionError(normalized)
    },
  })

  const openAddDialog = () => {
    setAddError(null)
    setNewLabel(suggestPasskeyLabel())
    setAddOpen(true)
  }

  const runPasskeyRegistration = async () => {
    setAddError(null)
    setIsRegistering(true)

    try {
      const trimmedLabel = newLabel.trim() || undefined
      const { challenge_id, options } = await startPasskeyRegister(trimmedLabel)
      const credential = await performPasskeyRegistration(options)
      await finishPasskeyRegister({
        challenge_id,
        label: trimmedLabel,
        credential,
      })
      setAddOpen(false)
      setNewLabel('')
      toast.success(t('profile.passkeys.addedToast'))
      void queryClient.invalidateQueries({ queryKey: PASSKEYS_QUERY_KEY })
      void queryClient.invalidateQueries({ queryKey: ['account-workspace-summary'] })
    } catch (err) {
      if (!isWebAuthnCancellationError(err)) {
        const normalized = normalizeApiError(err)
        if (isStepUpRequiredError(normalized)) {
          setStepUpPrompt({
            action: 'register',
            requiredAcr: normalized.requiredAcr,
            maxAgeSecs: normalized.maxAgeSecs,
          })
          return
        }
        setAddError(normalized)
      }
    } finally {
      setIsRegistering(false)
    }
  }

  const handleRegister = async (event: React.FormEvent) => {
    event.preventDefault()
    await runPasskeyRegistration()
  }

  const handleRenameSubmit = (event: React.FormEvent) => {
    event.preventDefault()
    if (!renameTarget) return
    const trimmed = renameValue.trim()
    if (!trimmed) return
    renameMutation.mutate({ id: renameTarget.id, label: trimmed })
  }

  const items = passkeys ?? []
  const isLastLoginMethod = linkedIdentitiesCount === 0 && items.length <= 1
  const activeError = actionError ?? error

  return (
    <div className="flex flex-col gap-5 min-w-0">
      <ProblemAlert error={activeError} />

      <div className="rounded-xl border bg-card overflow-hidden min-w-0">
        <div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between px-4 sm:px-6 py-4 sm:py-5 min-w-0">
          <div className="min-w-0 flex-1">
            <h2 className="flex items-center gap-2 text-base font-semibold tracking-tight">
              <Fingerprint className="size-4 text-primary shrink-0" aria-hidden="true" />
              <span>{t('profile.passkeys.title')}</span>
              <FieldHelp
                label={t('profile.help.passkeyLabel')}
                content={t('profile.help.passkey')}
              />
            </h2>
            <p className="mt-1 text-xs sm:text-sm text-muted-foreground text-pretty">
              {t('profile.passkeys.description')}
            </p>
          </div>

          {webAuthnSupported ? (
            <Button
              type="button"
              size="sm"
              onClick={openAddDialog}
              className="w-full sm:w-auto shrink-0 gap-1.5"
            >
              <Plus className="size-4 shrink-0" aria-hidden="true" />
              <span>{t('profile.passkeys.addButton')}</span>
            </Button>
          ) : null}
        </div>

        <Separator />

        {!webAuthnSupported ? (
          <div className="p-4 sm:p-6">
            <Alert>
              <Info className="size-4" aria-hidden="true" />
              <AlertTitle>{t('profile.passkeys.unsupportedTitle')}</AlertTitle>
              <AlertDescription>{t('profile.passkeys.unsupportedDesc')}</AlertDescription>
            </Alert>
          </div>
        ) : isLoading ? (
          <div className="p-4 sm:p-6 flex flex-col gap-3">
            <Skeleton className="h-16 w-full rounded-lg" />
            <Skeleton className="h-16 w-full rounded-lg" />
          </div>
        ) : items.length === 0 ? (
          <div className="p-4 sm:p-6">
            <EmptyState
              icon={<Fingerprint className="size-5" aria-hidden="true" />}
              title={t('profile.passkeys.emptyTitle')}
              description={t('profile.passkeys.emptyDesc')}
              action={
                <Button type="button" size="sm" onClick={openAddDialog} className="gap-1.5">
                  <Plus className="size-4 shrink-0" aria-hidden="true" />
                  <span>{t('profile.passkeys.addFirst')}</span>
                </Button>
              }
            />
          </div>
        ) : (
          <div className="divide-y divide-border/70">
            {items.map((pk) => {
              const displayLabel = pk.label?.trim() || t('profile.passkeys.unnamed')

              return (
                <div
                  key={pk.id}
                  className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between px-4 sm:px-6 py-4 min-w-0 transition-colors hover:bg-muted/20"
                >
                  <div className="flex items-start gap-3 min-w-0 flex-1">
                    <div className="mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-lg border bg-muted/40">
                      <PasskeyTransportIcon transports={pk.transports} />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2 min-w-0">
                        <span className="text-sm font-medium text-foreground truncate max-w-full">
                          {displayLabel}
                        </span>
                        {pk.backup_state ? (
                          <Badge
                            variant="outline"
                            className="border-success/35 bg-success/10 text-success gap-1 text-[11px]"
                          >
                            <Cloud className="size-3 shrink-0" aria-hidden="true" />
                            <span>{t('profile.passkeys.syncedBadge')}</span>
                          </Badge>
                        ) : (
                          <Badge variant="secondary" className="gap-1 text-[11px]">
                            <HardDrive className="size-3 shrink-0" aria-hidden="true" />
                            <span>{t('profile.passkeys.deviceBoundBadge')}</span>
                          </Badge>
                        )}
                      </div>

                      <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-muted-foreground tabular-nums">
                        <span title={formatDateTime(pk.created_at, locale, true)}>
                          {t('profile.passkeys.addedAt', {
                            date: formatRelativeTime(pk.created_at, locale),
                          })}
                        </span>
                        <span aria-hidden="true" className="text-border">
                          •
                        </span>
                        <span
                          title={
                            pk.last_used_at
                              ? formatDateTime(pk.last_used_at, locale, true)
                              : undefined
                          }
                        >
                          {pk.last_used_at
                            ? t('profile.passkeys.lastUsedAt', {
                                date: formatRelativeTime(pk.last_used_at, locale),
                              })
                            : t('profile.passkeys.neverUsed')}
                        </span>
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center justify-end shrink-0">
                    <DropdownMenu>
                      <DropdownMenuTrigger
                        render={
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-sm"
                            aria-label={t('common.actions')}
                            className="text-muted-foreground hover:text-foreground"
                          />
                        }
                      >
                        <MoreHorizontal className="size-4" aria-hidden="true" />
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end">
                        <DropdownMenuItem
                          onClick={() => {
                            setRenameError(null)
                            setRenameValue(pk.label ?? '')
                            setRenameTarget(pk)
                          }}
                        >
                          <Pencil className="size-4" aria-hidden="true" />
                          {t('profile.passkeys.renameButton')}
                        </DropdownMenuItem>
                        <DropdownMenuSeparator />
                        <DropdownMenuItem
                          variant="destructive"
                          disabled={isLastLoginMethod || deleteMutation.isPending}
                          title={
                            isLastLoginMethod ? t('profile.passkeys.lastMethodTooltip') : undefined
                          }
                          onClick={() => setDeleteTarget(pk)}
                        >
                          <Trash2 className="size-4" aria-hidden="true" />
                          {t('profile.passkeys.deleteButton')}
                        </DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </div>

      {/* Add Passkey Dialog */}
      <Dialog
        open={addOpen}
        onOpenChange={(open) => {
          if (!isRegistering) setAddOpen(open)
        }}
      >
        <DialogContent className="sm:max-w-md">
          <form onSubmit={(e) => void handleRegister(e)} className="flex flex-col gap-4">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <Fingerprint className="size-4 text-primary" aria-hidden="true" />
                <span>{t('profile.passkeys.addDialogTitle')}</span>
              </DialogTitle>
              <DialogDescription>{t('profile.passkeys.addDialogDesc')}</DialogDescription>
            </DialogHeader>

            <ProblemAlert error={addError} />

            <div className="flex flex-col gap-2">
              <Label htmlFor="passkey-new-label">{t('profile.passkeys.labelField')}</Label>
              <Input
                id="passkey-new-label"
                value={newLabel}
                onChange={(e) => setNewLabel(e.target.value)}
                maxLength={64}
                disabled={isRegistering}
                placeholder={t('profile.passkeys.labelPlaceholder')}
              />
            </div>

            <DialogFooter className="gap-2 sm:gap-2">
              <Button
                type="button"
                variant="outline"
                disabled={isRegistering}
                onClick={() => setAddOpen(false)}
              >
                {t('common.cancel')}
              </Button>
              <Button type="submit" disabled={isRegistering} className="gap-2">
                {isRegistering ? (
                  <>
                    <Loader2 className="size-4 animate-spin shrink-0" aria-hidden="true" />
                    <span>{t('profile.passkeys.waitingForAuthenticator')}</span>
                  </>
                ) : (
                  <>
                    <Fingerprint className="size-4 shrink-0" aria-hidden="true" />
                    <span>{t('profile.passkeys.addButton')}</span>
                  </>
                )}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Rename Passkey Dialog */}
      <Dialog
        open={Boolean(renameTarget)}
        onOpenChange={(open) => {
          if (!open && !renameMutation.isPending) {
            setRenameTarget(null)
            setRenameError(null)
          }
        }}
      >
        <DialogContent className="sm:max-w-md">
          <form onSubmit={handleRenameSubmit} className="flex flex-col gap-4">
            <DialogHeader>
              <DialogTitle>{t('profile.passkeys.renameDialogTitle')}</DialogTitle>
              <DialogDescription>{t('profile.passkeys.renameDialogDesc')}</DialogDescription>
            </DialogHeader>

            <ProblemAlert error={renameError} />

            <div className="flex flex-col gap-2">
              <Label htmlFor="passkey-rename-label">{t('profile.passkeys.labelField')}</Label>
              <Input
                id="passkey-rename-label"
                value={renameValue}
                onChange={(e) => setRenameValue(e.target.value)}
                maxLength={64}
                required
                disabled={renameMutation.isPending}
                placeholder={t('profile.passkeys.labelPlaceholder')}
              />
            </div>

            <DialogFooter className="gap-2 sm:gap-2">
              <Button
                type="button"
                variant="outline"
                disabled={renameMutation.isPending}
                onClick={() => setRenameTarget(null)}
              >
                {t('common.cancel')}
              </Button>
              <Button type="submit" disabled={renameMutation.isPending || !renameValue.trim()}>
                {t('common.save')}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Delete Passkey Confirm Dialog */}
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open && !deleteMutation.isPending) setDeleteTarget(null)
        }}
        title={t('profile.passkeys.deleteConfirmTitle')}
        description={t('profile.passkeys.deleteConfirmDesc', {
          name: deleteTarget?.label?.trim() || t('profile.passkeys.unnamed'),
        })}
        confirmLabel={t('profile.passkeys.deleteButton')}
        cancelLabel={t('common.cancel')}
        variant="destructive"
        isPending={deleteMutation.isPending}
        onConfirm={() => {
          if (deleteTarget) {
            deleteMutation.mutate(deleteTarget.id)
          }
        }}
      />

      <StepUpDialog
        open={Boolean(stepUpPrompt)}
        requiredAcr={stepUpPrompt?.requiredAcr}
        maxAgeSecs={stepUpPrompt?.maxAgeSecs}
        returnTo="/profile/security"
        onOpenChange={(open) => {
          if (!open) setStepUpPrompt(null)
        }}
        onSuccess={() => {
          const prompt = stepUpPrompt
          setStepUpPrompt(null)
          if (prompt?.action === 'delete' && prompt.deleteId) {
            deleteMutation.mutate(prompt.deleteId)
          } else if (prompt?.action === 'register') {
            void runPasskeyRegistration()
          }
        }}
      />
    </div>
  )
}
