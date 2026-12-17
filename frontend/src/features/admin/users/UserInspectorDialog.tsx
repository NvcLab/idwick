import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  Laptop,
  Shield,
  ShieldOff,
  Smartphone,
  Tablet,
  Trash2,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { api, normalizeApiError, type NormalizedApiError } from '@/api/client'
import { ConfirmDialog } from '@/components/feedback/ConfirmDialog'
import { EmptyState } from '@/components/feedback/EmptyState'
import { CopyButton, PulseDot } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Badge } from '@/components/ui/badge'
import { Button, buttonVariants } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Separator } from '@/components/ui/separator'
import { Skeleton } from '@/components/ui/skeleton'
import { useClipboard } from '@/hooks/useClipboard'
import { formatDateTime } from '@/lib/format'
import { safeHttpsUrl } from '@/lib/security'
import { parseUserAgent } from '@/lib/user-agent'
import { cn } from '@/lib/utils'

function DeviceIcon({ device }: { device: 'desktop' | 'mobile' | 'tablet' }) {
  if (device === 'mobile') return <Smartphone className="size-3.5" aria-hidden="true" />
  if (device === 'tablet') return <Tablet className="size-3.5" aria-hidden="true" />
  return <Laptop className="size-3.5" aria-hidden="true" />
}

interface UserInspectorDialogProps {
  userId: string | null
  onClose: () => void
}

export function UserInspectorDialog({ userId, onClose }: UserInspectorDialogProps) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const clipboard = useClipboard()
  const [actionError, setActionError] = useState<NormalizedApiError | null>(null)
  const [confirmRevoke, setConfirmRevoke] = useState(false)

  const detailQuery = useQuery({
    queryKey: ['admin-user-detail', userId],
    enabled: Boolean(userId),
    queryFn: async () => {
      if (!userId) return null
      const res = await api.GET('/api/v1/admin/users/{id}', {
        params: { path: { id: userId } },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
  })

  const roleMutation = useMutation({
    mutationFn: async ({ id, role }: { id: string; role: 'admin' | 'user' }) => {
      const res = await api.PATCH('/api/v1/admin/users/{id}/role', {
        params: { path: { id } },
        body: { role },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: () => {
      setActionError(null)
      toast.success(t('admin.users.roleUpdated'))
      void queryClient.invalidateQueries({ queryKey: ['admin-users'] })
      void queryClient.invalidateQueries({ queryKey: ['admin-user-detail', userId] })
    },
    onError: (err) => setActionError(normalizeApiError(err)),
  })

  const revokeAllMutation = useMutation({
    mutationFn: async (id: string) => {
      const res = await api.POST('/api/v1/admin/users/{id}/revoke-sessions', {
        params: { path: { id } },
      })
      if (res.error) {
        throw normalizeApiError(res.error, res.response.status)
      }
    },
    onSuccess: () => {
      setActionError(null)
      setConfirmRevoke(false)
      toast.success(t('admin.users.sessionsRevoked'))
      void queryClient.invalidateQueries({ queryKey: ['admin-user-detail', userId] })
    },
    onError: (err) => {
      setConfirmRevoke(false)
      setActionError(normalizeApiError(err))
    },
  })

  const detail = detailQuery.data
  const displayName =
    detail?.user.display_name || detail?.user.username || detail?.user.email || t('common.user')
  const avatarSrc = safeHttpsUrl(detail?.user.avatar_url)

  const activeError =
    actionError ?? (detailQuery.error ? normalizeApiError(detailQuery.error) : null)

  return (
    <>
      <Dialog
        open={Boolean(userId)}
        onOpenChange={(open) => {
          if (!open) {
            setActionError(null)
            onClose()
          }
        }}
      >
        <DialogContent className="sm:max-w-xl max-h-[90dvh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{t('admin.users.inspectTitle')}</DialogTitle>
            <DialogDescription className="flex items-center gap-1.5">
              <code className="font-mono text-xs truncate" translate="no">
                {userId}
              </code>
              {userId ? (
                <CopyButton
                  copied={clipboard.isCopied('uid')}
                  onCopy={() => void clipboard.copy('uid', userId, t('common.copied'))}
                  variant="ghost"
                  size="icon-xs"
                  ariaLabel={t('common.copy')}
                />
              ) : null}
            </DialogDescription>
          </DialogHeader>

          <ProblemAlert error={activeError} />

          {detailQuery.isLoading ? (
            <div className="flex flex-col gap-3 py-2">
              <Skeleton className="h-20 w-full rounded-xl" />
              <Skeleton className="h-24 w-full rounded-xl" />
            </div>
          ) : detail ? (
            <div className="flex flex-col gap-4">
              <div className="flex flex-col gap-3 rounded-xl border bg-muted/30 p-4">
                <div className="flex items-center gap-3 min-w-0">
                  <Avatar className="size-12 ring-1 ring-border">
                    {avatarSrc ? <AvatarImage src={avatarSrc} alt={displayName} /> : null}
                    <AvatarFallback className="text-sm font-medium">
                      {displayName.slice(0, 2).toUpperCase()}
                    </AvatarFallback>
                  </Avatar>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold truncate">{displayName}</span>
                      <Badge
                        variant={detail.user.role === 'admin' ? 'default' : 'secondary'}
                        className="text-[11px]"
                      >
                        {t(`admin.users.role.${detail.user.role}`, {
                          defaultValue: detail.user.role,
                        })}
                      </Badge>
                    </div>
                    {detail.user.email ? (
                      <p className="text-xs text-muted-foreground truncate mt-0.5">
                        {detail.user.email}
                      </p>
                    ) : null}
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 pt-1 border-t border-border/60">
                  <Link
                    to={`/admin/audit?user_id=${encodeURIComponent(detail.user.id)}`}
                    onClick={onClose}
                    className={cn(
                      buttonVariants({ variant: 'secondary', size: 'sm' }),
                      'active:scale-[0.98] transition-[transform,background-color] duration-150',
                    )}
                  >
                    <Activity className="size-3.5 text-primary" aria-hidden="true" />
                    {t('admin.users.viewAudit')}
                  </Link>

                  {detail.user.role === 'admin' ? (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={roleMutation.isPending}
                      onClick={() => roleMutation.mutate({ id: detail.user.id, role: 'user' })}
                    >
                      <ShieldOff className="size-3.5" aria-hidden="true" />
                      {t('admin.users.demote')}
                    </Button>
                  ) : (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={roleMutation.isPending}
                      onClick={() => roleMutation.mutate({ id: detail.user.id, role: 'admin' })}
                    >
                      <Shield className="size-3.5" aria-hidden="true" />
                      {t('admin.users.promote')}
                    </Button>
                  )}

                  <Button
                    type="button"
                    variant="destructive"
                    size="sm"
                    disabled={revokeAllMutation.isPending || detail.sessions.length === 0}
                    onClick={() => setConfirmRevoke(true)}
                  >
                    <Trash2 className="size-3.5" aria-hidden="true" />
                    {t('admin.users.revokeSessions')}
                  </Button>
                </div>
              </div>

              <Separator />

              <div className="flex flex-col gap-2.5">
                <p className="text-xs font-medium text-muted-foreground">
                  {t('admin.users.sessionsHeading')} ({detail.sessions.length})
                </p>

                {detail.sessions.length === 0 ? (
                  <EmptyState
                    icon={<Laptop className="size-4" aria-hidden="true" />}
                    title={t('admin.users.noSessions')}
                    className="py-6"
                  />
                ) : (
                  <div className="flex flex-col gap-2">
                    {detail.sessions.map((session) => {
                      const parsed = parseUserAgent(session.user_agent)
                      const isActive = !session.revoked_at
                      return (
                        <div
                          key={session.id}
                          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-background/50 px-3 py-2.5 text-xs"
                        >
                          <div className="flex items-start gap-2.5 min-w-0 flex-1">
                            <div className="mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-md border bg-card text-muted-foreground">
                              <DeviceIcon device={parsed.device} />
                            </div>
                            <div className="min-w-0 flex-1">
                              <p className="font-medium truncate">
                                {parsed.summary ??
                                  session.user_agent ??
                                  t('profile.unknownBrowser')}
                              </p>
                              <div className="mt-0.5 flex flex-wrap items-center gap-x-3 text-muted-foreground">
                                <code className="font-mono" translate="no">
                                  {session.ip_address || '—'}
                                </code>
                                <span className="tabular-nums">
                                  {formatDateTime(session.expires_at)}
                                </span>
                              </div>
                            </div>
                          </div>
                          <Badge
                            variant={isActive ? 'secondary' : 'destructive'}
                            className={cn(
                              'gap-1.5 text-[10px]',
                              isActive && 'bg-success/15 text-success border-success/25',
                            )}
                          >
                            {isActive ? <PulseDot color="success" /> : null}
                            {isActive
                              ? t('admin.users.sessionActive')
                              : t('admin.users.sessionRevoked')}
                          </Badge>
                        </div>
                      )
                    })}
                  </div>
                )}
              </div>
            </div>
          ) : null}

          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose}>
              {t('common.close')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={confirmRevoke}
        onOpenChange={setConfirmRevoke}
        title={t('admin.users.revokeSessions')}
        description={t('admin.users.revokeConfirm', { name: displayName })}
        confirmLabel={t('admin.users.revokeSessions')}
        cancelLabel={t('common.cancel')}
        isPending={revokeAllMutation.isPending}
        onConfirm={() => {
          if (detail) revokeAllMutation.mutate(detail.user.id)
        }}
      />
    </>
  )
}
