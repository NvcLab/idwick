import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Ban,
  Check,
  Copy,
  KeyRound,
  Link as LinkIcon,
  Loader2,
  Mail,
  Plus,
  Ticket,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import {
  createAdminInvite,
  listAdminInvites,
  revokeAdminInvite,
  type AdminInviteDto,
  type CreateAdminInviteResponse,
} from '@/api/generated'
import { PageSkeleton } from '@/components/feedback/PageSkeleton'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Alert, AlertDescription } from '@/components/ui/alert'
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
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
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { toast } from '@/components/ui/toast'
import { useClipboard } from '@/hooks/useClipboard'
import { useBranding } from '@/lib/branding-context'

const ADMIN_INVITES_QUERY_KEY = ['admin-invites'] as const

const EXPIRY_PRESETS: Record<string, number | undefined> = {
  '24h': 24 * 60 * 60,
  '7d': 7 * 24 * 60 * 60,
  '30d': 30 * 24 * 60 * 60,
  never: undefined,
}

function inviteStatusVariant(
  status: string,
): 'default' | 'secondary' | 'destructive' | 'outline' {
  switch (status) {
    case 'active':
      return 'default'
    case 'used':
      return 'secondary'
    case 'revoked':
      return 'destructive'
    default:
      return 'outline'
  }
}

export function InvitesPage() {
  const { t, i18n } = useTranslation()
  const { config } = useBranding()
  const queryClient = useQueryClient()
  const clipboard = useClipboard()

  const [statusFilter, setStatusFilter] = useState<string>('all')
  const [actionError, setActionError] = useState<NormalizedApiError | null>(null)
  const [createOpen, setCreateOpen] = useState(false)
  const [createdReveal, setCreatedReveal] = useState<CreateAdminInviteResponse | null>(null)
  const [revokeTarget, setRevokeTarget] = useState<AdminInviteDto | null>(null)

  const [boundEmail, setBoundEmail] = useState('')
  const [maxUses, setMaxUses] = useState('1')
  const [expiryPreset, setExpiryPreset] = useState('7d')
  const [note, setNote] = useState('')
  const [sendEmail, setSendEmail] = useState(false)

  const canSendEmail = Boolean(config.email_verification_enabled)

  const invitesQuery = useQuery({
    queryKey: [...ADMIN_INVITES_QUERY_KEY, statusFilter],
    queryFn: async ({ signal }) => {
      const res = await listAdminInvites(
        {
          status: statusFilter === 'all' ? undefined : statusFilter,
          limit: 100,
          offset: 0,
        },
        { signal },
      )
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  const createMutation = useMutation({
    mutationFn: async () => {
      const parsedUses = Math.max(1, Math.min(1000, Number.parseInt(maxUses, 10) || 1))
      const trimmedEmail = boundEmail.trim()
      const res = await createAdminInvite({
        bound_email: trimmedEmail || null,
        max_uses: parsedUses,
        expires_in_secs: EXPIRY_PRESETS[expiryPreset] ?? null,
        note: note.trim() || null,
        send_email: Boolean(sendEmail && trimmedEmail && canSendEmail),
        locale: i18n.language,
      })
      if (res.status !== 201) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (created) => {
      setActionError(null)
      setCreateOpen(false)
      setBoundEmail('')
      setMaxUses('1')
      setExpiryPreset('7d')
      setNote('')
      setSendEmail(false)
      setCreatedReveal(created)
      void queryClient.invalidateQueries({ queryKey: ADMIN_INVITES_QUERY_KEY })
      toast.success(t('admin.invites.createdToast'))
    },
    onError: (err) => setActionError(normalizeApiError(err)),
  })

  const revokeMutation = useMutation({
    mutationFn: async (inviteId: string) => {
      const res = await revokeAdminInvite(inviteId)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      setActionError(null)
      setRevokeTarget(null)
      void queryClient.invalidateQueries({ queryKey: ADMIN_INVITES_QUERY_KEY })
      toast.success(t('admin.invites.revokedToast'))
    },
    onError: (err) => {
      setRevokeTarget(null)
      setActionError(normalizeApiError(err))
    },
  })

  const handleCreateSubmit = (e: FormEvent) => {
    e.preventDefault()
    createMutation.mutate()
  }

  const formatDate = (iso?: string | null) => {
    if (!iso) return '—'
    const date = new Date(iso)
    if (Number.isNaN(date.getTime())) return iso
    return date.toLocaleString(i18n.language)
  }

  if (invitesQuery.isLoading) {
    return <PageSkeleton />
  }

  const items = invitesQuery.data?.items ?? []

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{t('admin.invites.title')}</h1>
          <p className="mt-1 text-sm text-muted-foreground">{t('admin.invites.subtitle')}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Select
            value={statusFilter}
            onValueChange={(v) => {
              if (v) setStatusFilter(v)
            }}
          >
            <SelectTrigger className="w-36" aria-label={t('admin.invites.filterLabel')}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t('admin.invites.filters.all')}</SelectItem>
              <SelectItem value="active">{t('admin.invites.statuses.active')}</SelectItem>
              <SelectItem value="used">{t('admin.invites.statuses.used')}</SelectItem>
              <SelectItem value="expired">{t('admin.invites.statuses.expired')}</SelectItem>
              <SelectItem value="revoked">{t('admin.invites.statuses.revoked')}</SelectItem>
            </SelectContent>
          </Select>

          <Button type="button" onClick={() => setCreateOpen(true)}>
            <Plus className="size-4" aria-hidden="true" />
            {t('admin.invites.createButton')}
          </Button>
        </div>
      </div>

      <ProblemAlert
        error={actionError ?? (invitesQuery.error ? normalizeApiError(invitesQuery.error) : null)}
      />

      <div className="rounded-xl border bg-card overflow-hidden">
        {items.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-2 px-6 py-12 text-center">
            <Ticket className="size-8 text-muted-foreground/60" aria-hidden="true" />
            <p className="text-sm font-medium">{t('admin.invites.emptyTitle')}</p>
            <p className="text-xs text-muted-foreground max-w-sm">
              {t('admin.invites.emptySubtitle')}
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('admin.invites.columns.prefix')}</TableHead>
                  <TableHead>{t('admin.invites.columns.status')}</TableHead>
                  <TableHead>{t('admin.invites.columns.boundEmail')}</TableHead>
                  <TableHead>{t('admin.invites.columns.uses')}</TableHead>
                  <TableHead>{t('admin.invites.columns.expires')}</TableHead>
                  <TableHead>{t('admin.invites.columns.note')}</TableHead>
                  <TableHead>{t('admin.invites.columns.created')}</TableHead>
                  <TableHead className="text-right">{t('admin.invites.columns.actions')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((invite) => (
                  <TableRow key={invite.id}>
                    <TableCell className="font-mono text-xs">{invite.code_prefix}…</TableCell>
                    <TableCell>
                      <Badge variant={inviteStatusVariant(invite.status)} className="text-xs">
                        {t(`admin.invites.statuses.${invite.status}`, {
                          defaultValue: invite.status,
                        })}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-xs">
                      {invite.bound_email ?? (
                        <span className="text-muted-foreground">{t('admin.invites.anyEmail')}</span>
                      )}
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {invite.uses_count} / {invite.max_uses}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground whitespace-nowrap">
                      {invite.expires_at ? formatDate(invite.expires_at) : t('admin.invites.never')}
                    </TableCell>
                    <TableCell className="text-xs max-w-[180px] truncate" title={invite.note ?? ''}>
                      {invite.note ?? '—'}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground whitespace-nowrap">
                      {formatDate(invite.created_at)}
                    </TableCell>
                    <TableCell className="text-right">
                      {invite.status === 'active' ? (
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          className="text-destructive hover:text-destructive"
                          onClick={() => setRevokeTarget(invite)}
                        >
                          <Ban className="size-3.5" aria-hidden="true" />
                          {t('admin.invites.revokeButton')}
                        </Button>
                      ) : (
                        <span className="text-xs text-muted-foreground">—</span>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </div>

      {/* Create Invite Dialog */}
      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t('admin.invites.createTitle')}</DialogTitle>
            <DialogDescription>{t('admin.invites.createDesc')}</DialogDescription>
          </DialogHeader>

          <form onSubmit={handleCreateSubmit} className="flex flex-col gap-4">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="invite-bound-email">{t('admin.invites.boundEmailLabel')}</Label>
              <Input
                id="invite-bound-email"
                type="email"
                placeholder="invitee@example.com"
                value={boundEmail}
                onChange={(e) => {
                  setBoundEmail(e.target.value)
                  if (!e.target.value.trim()) setSendEmail(false)
                }}
              />
              <p className="text-xs text-muted-foreground">{t('admin.invites.boundEmailHint')}</p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="invite-max-uses">{t('admin.invites.maxUsesLabel')}</Label>
                <Input
                  id="invite-max-uses"
                  type="number"
                  min={1}
                  max={1000}
                  value={maxUses}
                  onChange={(e) => setMaxUses(e.target.value)}
                  required
                />
              </div>

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="invite-expiry">{t('admin.invites.expiresLabel')}</Label>
                <Select
                  value={expiryPreset}
                  onValueChange={(v) => {
                    if (v) setExpiryPreset(v)
                  }}
                >
                  <SelectTrigger id="invite-expiry" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="24h">{t('admin.invites.expiryPresets.24h')}</SelectItem>
                    <SelectItem value="7d">{t('admin.invites.expiryPresets.7d')}</SelectItem>
                    <SelectItem value="30d">{t('admin.invites.expiryPresets.30d')}</SelectItem>
                    <SelectItem value="never">{t('admin.invites.expiryPresets.never')}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="invite-note">{t('admin.invites.noteLabel')}</Label>
              <Input
                id="invite-note"
                maxLength={255}
                placeholder={t('admin.invites.notePlaceholder')}
                value={note}
                onChange={(e) => setNote(e.target.value)}
              />
            </div>

            <div className="flex items-start gap-2.5 rounded-lg border bg-muted/30 p-3">
              <Checkbox
                id="invite-send-email"
                checked={sendEmail}
                disabled={!canSendEmail || boundEmail.trim().length === 0}
                onCheckedChange={(checked) => setSendEmail(Boolean(checked))}
                className="mt-0.5"
              />
              <div className="flex flex-col gap-0.5">
                <Label htmlFor="invite-send-email" className="text-xs font-medium">
                  {t('admin.invites.sendEmailLabel')}
                </Label>
                <p className="text-[11px] text-muted-foreground">
                  {canSendEmail
                    ? t('admin.invites.sendEmailHint')
                    : t('admin.invites.sendEmailDisabledHint')}
                </p>
              </div>
            </div>

            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setCreateOpen(false)}>
                {t('common.cancel')}
              </Button>
              <Button type="submit" disabled={createMutation.isPending}>
                {createMutation.isPending ? (
                  <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                ) : (
                  <Ticket className="size-4" aria-hidden="true" />
                )}
                {t('admin.invites.createButton')}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* One-Time Invite Code Reveal Dialog */}
      <Dialog open={Boolean(createdReveal)} onOpenChange={(open) => !open && setCreatedReveal(null)}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <KeyRound className="size-4 text-primary" aria-hidden="true" />
              {t('admin.invites.revealTitle')}
            </DialogTitle>
            <DialogDescription>{t('admin.invites.revealWarning')}</DialogDescription>
          </DialogHeader>

          {createdReveal ? (
            <div className="flex flex-col gap-4">
              {createdReveal.email_queued ? (
                <Alert>
                  <Mail className="size-4" aria-hidden="true" />
                  <AlertDescription>
                    {t('admin.invites.emailQueuedNotice', {
                      email: createdReveal.invite.bound_email ?? '',
                    })}
                  </AlertDescription>
                </Alert>
              ) : null}

              <div className="flex flex-col gap-1.5">
                <Label className="text-xs">{t('admin.invites.codeLabel')}</Label>
                <div className="flex gap-2">
                  <Input
                    readOnly
                    value={createdReveal.code}
                    className="font-mono text-xs"
                  />
                  <Button
                    type="button"
                    variant="secondary"
                    onClick={() =>
                      void clipboard.copy('invite-code', createdReveal.code, t('common.copied'))
                    }
                  >
                    {clipboard.isCopied('invite-code') ? (
                      <Check className="size-4" aria-hidden="true" />
                    ) : (
                      <Copy className="size-4" aria-hidden="true" />
                    )}
                    {t('common.copy')}
                  </Button>
                </div>
              </div>

              <div className="flex flex-col gap-1.5">
                <Label className="text-xs flex items-center gap-1.5">
                  <LinkIcon className="size-3.5" aria-hidden="true" />
                  {t('admin.invites.linkLabel')}
                </Label>
                <div className="flex gap-2">
                  <Input
                    readOnly
                    value={createdReveal.invite_url}
                    className="font-mono text-xs"
                  />
                  <Button
                    type="button"
                    variant="secondary"
                    onClick={() =>
                      void clipboard.copy('invite-url', createdReveal.invite_url, t('common.copied'))
                    }
                  >
                    {clipboard.isCopied('invite-url') ? (
                      <Check className="size-4" aria-hidden="true" />
                    ) : (
                      <Copy className="size-4" aria-hidden="true" />
                    )}
                    {t('common.copy')}
                  </Button>
                </div>
              </div>
            </div>
          ) : null}

          <DialogFooter>
            <Button type="button" onClick={() => setCreatedReveal(null)}>
              {t('common.done')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Revoke Confirmation Dialog */}
      <AlertDialog
        open={Boolean(revokeTarget)}
        onOpenChange={(open) => !open && setRevokeTarget(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('admin.invites.revokeConfirmTitle')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('admin.invites.revokeConfirmDesc', {
                prefix: revokeTarget?.code_prefix ?? '',
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('common.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => revokeTarget && revokeMutation.mutate(revokeTarget.id)}
              disabled={revokeMutation.isPending}
            >
              {revokeMutation.isPending ? (
                <Loader2 className="size-4 animate-spin" aria-hidden="true" />
              ) : null}
              {t('admin.invites.revokeButton')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
