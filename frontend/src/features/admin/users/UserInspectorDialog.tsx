import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  Ban,
  Clock,
  Fingerprint,
  Laptop,
  MapPin,
  Shield,
  ShieldOff,
  Smartphone,
  Tablet,
  Trash2,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'
import { toast } from '@/components/ui/toast'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import { getUserDetail, revokeUserSessions, updateUserRole } from '@/api/generated'
import { ConfirmDialog } from '@/components/feedback/ConfirmDialog'
import { EmptyState } from '@/components/feedback/EmptyState'
import { CopyButton } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { UserModerationSection } from '@/features/admin/users/UserModerationSection'
import { UserPersonalAccessTokensSection } from '@/features/admin/users/UserPersonalAccessTokensSection'
import { UserRolesAndImpersonationSection } from '@/features/admin/users/UserRolesAndImpersonationSection'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Badge } from '@/components/ui/badge'
import { Button, buttonVariants } from '@/components/ui/button'
import { Separator } from '@/components/ui/separator'
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import { Skeleton } from '@/components/ui/skeleton'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { useClipboard } from '@/hooks/useClipboard'
import { useProfile } from '@/hooks/useProfile'
import { formatDateTime, formatRelativeTime } from '@/lib/format'
import { normalizeLocationLabel } from '@/lib/location'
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
  const { t, i18n } = useTranslation()
  const queryClient = useQueryClient()
  const clipboard = useClipboard()
  const currentProfile = useProfile()
  const [actionError, setActionError] = useState<NormalizedApiError | null>(null)
  const [confirmRevoke, setConfirmRevoke] = useState(false)
  const locale = i18n.resolvedLanguage

  const detailQuery = useQuery({
    queryKey: ['admin-user-detail', userId],
    enabled: Boolean(userId),
    queryFn: async ({ signal }) => {
      if (!userId) return null
      const res = await getUserDetail(userId, { signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  const roleMutation = useMutation({
    mutationFn: async ({ id, role }: { id: string; role: 'admin' | 'user' }) => {
      const res = await updateUserRole(id, { role })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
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
      const res = await revokeUserSessions(id)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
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
  const passkeyCount =
    detail && 'passkey_count' in detail.user && typeof detail.user.passkey_count === 'number'
      ? detail.user.passkey_count
      : null
  const displayName =
    detail?.user.display_name || detail?.user.username || detail?.user.email || t('common.user')
  const avatarSrc = safeHttpsUrl(detail?.user.avatar_url)

  const activeError =
    actionError ?? (detailQuery.error ? normalizeApiError(detailQuery.error) : null)

  return (
    <>
      <Sheet
        open={Boolean(userId)}
        onOpenChange={(open) => {
          if (!open) {
            setActionError(null)
            onClose()
          }
        }}
      >
        <SheetContent side="right" className="w-full sm:max-w-lg p-0 flex flex-col">
          <SheetHeader className="p-4 sm:p-6 pb-4 border-b">
            {detail ? (
              <div className="flex items-start gap-3 pe-8 min-w-0">
                <Avatar className="size-11 shrink-0 border border-border bg-secondary">
                  {avatarSrc ? <AvatarImage src={avatarSrc} alt={displayName} /> : null}
                  <AvatarFallback className="text-sm font-medium">
                    {displayName.slice(0, 2).toUpperCase()}
                  </AvatarFallback>
                </Avatar>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2 min-w-0">
                    <SheetTitle className="truncate text-base">{displayName}</SheetTitle>
                    <Badge
                      variant={detail.user.role === 'admin' ? 'default' : 'secondary'}
                      className={cn(
                        'text-[11px] shrink-0',
                        detail.user.role === 'admin' &&
                          'bg-primary/14 text-primary border border-primary/25 hover:bg-primary/14',
                      )}
                    >
                      {t(`admin.users.role.${detail.user.role}`, {
                        defaultValue: detail.user.role,
                      })}
                    </Badge>
                    {detail.status === 'banned' ? (
                      <Badge variant="destructive" className="text-[11px] shrink-0 gap-1">
                        <Ban className="size-3" aria-hidden="true" />
                        {t('admin.users.status.banned')}
                      </Badge>
                    ) : detail.status === 'suspended' ? (
                      <Badge
                        variant="outline"
                        className="text-[11px] shrink-0 gap-1 border-amber-500/40 bg-amber-500/12 text-amber-700 dark:text-amber-300"
                      >
                        <Clock className="size-3" aria-hidden="true" />
                        {t('admin.users.status.suspended')}
                      </Badge>
                    ) : null}
                    {passkeyCount !== null ? (
                      <Badge variant="outline" className="text-[11px] shrink-0 gap-1 font-mono">
                        <Fingerprint className="size-3 text-primary" aria-hidden="true" />
                        <span>{t('admin.users.passkeyCount', { count: passkeyCount })}</span>
                      </Badge>
                    ) : null}
                  </div>
                  {detail.user.email ? (
                    <p className="text-xs text-muted-foreground truncate mt-0.5">
                      {detail.user.email}
                    </p>
                  ) : null}
                  <SheetDescription className="mt-1.5 flex items-center gap-1.5 min-w-0">
                    <code
                      dir="ltr"
                      className="rounded border bg-muted/40 px-1.5 py-0.5 font-mono text-[11px] truncate max-w-full"
                      translate="no"
                    >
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
                  </SheetDescription>
                </div>
              </div>
            ) : (
              <>
                <SheetTitle className="pe-8">{t('admin.users.inspectTitle')}</SheetTitle>
                <SheetDescription className="flex items-center gap-1.5 pe-8 min-w-0">
                  <code dir="ltr" className="font-mono text-xs truncate" translate="no">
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
                </SheetDescription>
              </>
            )}
          </SheetHeader>

          <div className="flex-1 overflow-y-auto overscroll-contain overflow-x-hidden p-4 sm:p-6 flex flex-col gap-5 min-w-0">
            <ProblemAlert error={activeError} />

            {detailQuery.isLoading ? (
              <div className="flex flex-col gap-3">
                <Skeleton className="h-24 w-full rounded-xl" />
                <Skeleton className="h-32 w-full rounded-xl" />
              </div>
            ) : detail ? (
              <>
                {/* Structured 2+1 Action Bar */}
                <div className="flex flex-col gap-2">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    <Link
                      to={`/admin/audit?user_id=${encodeURIComponent(detail.user.id)}`}
                      onClick={onClose}
                      className={cn(
                        buttonVariants({ variant: 'secondary', size: 'sm' }),
                        'h-9 w-full justify-center active:scale-[0.98] transition-[transform,background-color] duration-150',
                      )}
                    >
                      <Activity className="size-3.5 text-primary shrink-0" aria-hidden="true" />
                      <span className="truncate">{t('admin.users.viewAudit')}</span>
                    </Link>

                    {detail.user.role === 'admin' ? (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        className="h-9 w-full justify-center"
                        disabled={roleMutation.isPending}
                        onClick={() => roleMutation.mutate({ id: detail.user.id, role: 'user' })}
                      >
                        <ShieldOff className="size-3.5 shrink-0" aria-hidden="true" />
                        <span className="truncate">{t('admin.users.demote')}</span>
                      </Button>
                    ) : (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        className="h-9 w-full justify-center"
                        disabled={roleMutation.isPending}
                        onClick={() => roleMutation.mutate({ id: detail.user.id, role: 'admin' })}
                      >
                        <Shield className="size-3.5 shrink-0" aria-hidden="true" />
                        <span className="truncate">{t('admin.users.promote')}</span>
                      </Button>
                    )}
                  </div>

                  <Button
                    type="button"
                    variant="destructive"
                    size="sm"
                    className="h-9 w-full justify-center"
                    disabled={revokeAllMutation.isPending || detail.sessions.length === 0}
                    onClick={() => setConfirmRevoke(true)}
                  >
                    <Trash2 className="size-3.5 shrink-0" aria-hidden="true" />
                    {t('admin.users.revokeSessions')}
                  </Button>
                </div>

                <Separator />

                {/* Sessions List */}
                <div className="flex flex-col gap-3 min-w-0">
                  <div className="flex items-center justify-between">
                    <p className="font-mono text-[11px] uppercase tracking-wider text-muted-foreground">
                      {t('admin.users.sessionsHeading')}
                    </p>
                    <span className="font-mono text-xs text-muted-foreground tabular-nums">
                      {detail.sessions.length}
                    </span>
                  </div>

                  {detail.sessions.length === 0 ? (
                    <EmptyState
                      icon={<Laptop className="size-4" aria-hidden="true" />}
                      title={t('admin.users.noSessions')}
                      className="py-6"
                    />
                  ) : (
                    <div className="divide-y rounded-xl border bg-background/50 overflow-hidden">
                      {detail.sessions.map((session) => {
                        const parsed = parseUserAgent(session.user_agent)
                        const isActive =
                          !session.revoked_at &&
                          new Date(session.expires_at).getTime() > detailQuery.dataUpdatedAt
                        return (
                          <div
                            key={session.id}
                            className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 px-3.5 py-3 text-xs min-w-0"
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
                                <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-muted-foreground">
                                  <code className="font-mono break-all" translate="no">
                                    {session.ip_address || '—'}
                                  </code>
                                  {normalizeLocationLabel(session.location) ? (
                                    <>
                                      <span aria-hidden="true" className="text-border">
                                        ·
                                      </span>
                                      <span
                                        className="inline-flex items-center gap-1"
                                        title={t('profile.sessions.locationTooltip')}
                                      >
                                        <MapPin className="size-3 shrink-0" aria-hidden="true" />
                                        <span>{normalizeLocationLabel(session.location)}</span>
                                      </span>
                                    </>
                                  ) : null}
                                  <span aria-hidden="true" className="text-border">
                                    ·
                                  </span>
                                  <Tooltip>
                                    <TooltipTrigger
                                      render={
                                        <span className="cursor-default tabular-nums">
                                          {formatRelativeTime(session.expires_at, locale)}
                                        </span>
                                      }
                                    />
                                    <TooltipContent>
                                      {formatDateTime(session.expires_at, locale, true)}
                                    </TooltipContent>
                                  </Tooltip>
                                </div>
                              </div>
                            </div>
                            <span
                              className={cn(
                                'inline-flex shrink-0 self-start sm:self-center items-center gap-1.5 rounded-full px-2 py-0.5 text-[10px] font-medium',
                                isActive
                                  ? 'bg-success/12 text-success'
                                  : 'bg-destructive/12 text-destructive',
                              )}
                            >
                              <span
                                className={cn(
                                  'size-1.5 rounded-full',
                                  isActive ? 'bg-success' : 'bg-destructive',
                                )}
                                aria-hidden="true"
                              />
                              {isActive
                                ? t('admin.users.sessionActive')
                                : t('admin.users.sessionRevoked')}
                            </span>
                          </div>
                        )
                      })}
                    </div>
                  )}
                </div>

                <UserModerationSection
                  userId={detail.user.id}
                  displayName={displayName}
                  isSelf={currentProfile.data?.id === detail.user.id}
                  status={detail.status}
                  suspendedUntil={detail.suspended_until}
                  suspendedReason={detail.suspended_reason}
                  suspendedReasonPublic={Boolean(detail.suspended_reason_public)}
                  suspendedAt={detail.suspended_at}
                  deletionRequestedAt={detail.deletion_requested_at}
                  scheduledDeletionAt={detail.scheduled_deletion_at}
                  onError={setActionError}
                  onUserDeleted={onClose}
                />

                <UserRolesAndImpersonationSection
                  userId={detail.user.id}
                  onError={setActionError}
                  onImpersonationStarted={onClose}
                />

                <UserPersonalAccessTokensSection
                  userId={detail.user.id}
                  onError={setActionError}
                />
              </>
            ) : null}
          </div>
        </SheetContent>
      </Sheet>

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
