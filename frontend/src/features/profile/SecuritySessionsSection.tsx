import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Bot,
  ChevronDown,
  Clock,
  Fingerprint,
  Globe,
  KeyRound,
  Laptop,
  Link2,
  Mail,
  MapPin,
  ShieldCheck,
  Smartphone,
  Tablet,
  Trash2,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from '@/components/ui/toast'
import { normalizeApiError, type NormalizedApiError, type SessionDto } from '@/api/client'
import { listSessions, revokeOtherSessionsAlias, revokeSession } from '@/api/generated'
import { ConfirmDialog } from '@/components/feedback/ConfirmDialog'
import { EmptyState } from '@/components/feedback/EmptyState'
import { CopyButton } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { FieldHelp } from '@/components/ui/field-help'
import { Separator } from '@/components/ui/separator'
import { Skeleton } from '@/components/ui/skeleton'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { useClipboard } from '@/hooks/useClipboard'
import { formatDateTime, formatRelativeTime } from '@/lib/format'
import { normalizeLocationLabel } from '@/lib/location'
import { parseUserAgent } from '@/lib/user-agent'
import { cn } from '@/lib/utils'

type DeviceKind = 'desktop' | 'mobile' | 'tablet' | 'bot' | 'unknown'

function DeviceIcon({ device }: { device: DeviceKind }) {
  if (device === 'mobile') return <Smartphone className="size-4" aria-hidden="true" />
  if (device === 'tablet') return <Tablet className="size-4" aria-hidden="true" />
  if (device === 'bot') return <Bot className="size-4" aria-hidden="true" />
  if (device === 'unknown') return <Globe className="size-4" aria-hidden="true" />
  return <Laptop className="size-4" aria-hidden="true" />
}

interface AuthMethodMeta {
  labelKey: string
  icon: typeof KeyRound
}

function resolveAuthMethod(amr: readonly string[] | undefined): AuthMethodMeta | null {
  if (!amr || amr.length === 0) return null
  const set = new Set(amr.map((v) => v.toLowerCase()))
  const hasMfa = set.has('mfa') || set.has('totp')
  if (set.has('hwk')) {
    return {
      labelKey: hasMfa ? 'profile.sessions.methodPasskeyMfa' : 'profile.sessions.methodPasskey',
      icon: Fingerprint,
    }
  }
  if (set.has('pwd')) {
    return {
      labelKey: hasMfa ? 'profile.sessions.methodPasswordMfa' : 'profile.sessions.methodPassword',
      icon: hasMfa ? ShieldCheck : KeyRound,
    }
  }
  if (set.has('fed') || set.has('oauth')) {
    return {
      labelKey: hasMfa ? 'profile.sessions.methodOAuthMfa' : 'profile.sessions.methodOAuth',
      icon: Link2,
    }
  }
  if (set.has('otp')) {
    return {
      labelKey: 'profile.sessions.methodEmail',
      icon: Mail,
    }
  }
  return null
}

function buildDeviceTitle(session: SessionDto, unknownLabel: string): string {
  const browser = session.browser?.trim()
  const os = session.os?.trim()
  if (browser && os) return `${browser} · ${os}`
  if (browser) return browser
  if (os) return os
  const fallback = parseUserAgent(session.user_agent)
  if (fallback.summary) return fallback.summary
  return unknownLabel
}

export function SecuritySessionsSection() {
  const { t, i18n } = useTranslation()
  const queryClient = useQueryClient()
  const clipboard = useClipboard()
  const [actionError, setActionError] = useState<NormalizedApiError | null>(null)
  const [revokeTarget, setRevokeTarget] = useState<SessionDto | null>(null)
  const [confirmRevokeAll, setConfirmRevokeAll] = useState(false)
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({})

  const toggleDetails = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }))
  }

  const sessionsQuery = useQuery({
    queryKey: ['sessions'],
    queryFn: async ({ signal }) => {
      const res = await listSessions({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data.sessions
    },
  })

  const revokeMutation = useMutation({
    mutationFn: async (sessionId: string) => {
      const res = await revokeSession(sessionId)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
    },
    onSuccess: () => {
      setActionError(null)
      setRevokeTarget(null)
      toast.success(t('profile.sessionRevoked'))
      void queryClient.invalidateQueries({ queryKey: ['sessions'] })
      void queryClient.invalidateQueries({ queryKey: ['account-workspace-summary'] })
    },
    onError: (err) => {
      setRevokeTarget(null)
      setActionError(normalizeApiError(err))
    },
  })

  const revokeOthersMutation = useMutation({
    mutationFn: async () => {
      const res = await revokeOtherSessionsAlias()
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
    },
    onSuccess: () => {
      setActionError(null)
      setConfirmRevokeAll(false)
      toast.success(t('profile.otherSessionsRevoked'))
      void queryClient.invalidateQueries({ queryKey: ['sessions'] })
      void queryClient.invalidateQueries({ queryKey: ['account-workspace-summary'] })
    },
    onError: (err) => {
      setConfirmRevokeAll(false)
      setActionError(normalizeApiError(err))
    },
  })

  const sessions = sessionsQuery.data ?? []
  const currentSession = sessions.find((s) => s.is_current) ?? null
  const otherSessions = sessions.filter((s) => !s.is_current)
  const activeError =
    actionError ?? (sessionsQuery.error ? normalizeApiError(sessionsQuery.error) : null)

  const renderSessionCard = (session: SessionDto) => {
    const locale = i18n.resolvedLanguage
    const deviceKind: DeviceKind = session.device_type ?? 'unknown'
    const title = buildDeviceTitle(session, t('profile.unknownBrowser'))
    const authMethod = resolveAuthMethod(session.amr)
    const MethodIcon = authMethod?.icon
    const isExpanded = Boolean(expandedIds[session.id])
    const lastSeen = session.last_seen_at ?? session.created_at

    return (
      <div
        key={session.id}
        className="flex flex-col gap-3 px-4 sm:px-6 py-4 transition-colors hover:bg-muted/20 min-w-0"
      >
        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3 min-w-0">
          <div className="flex items-start gap-3.5 min-w-0 flex-1">
            <div
              className={cn(
                'mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-lg border',
                session.is_current
                  ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                  : 'border-border bg-muted/40 text-muted-foreground',
              )}
            >
              <DeviceIcon device={deviceKind} />
            </div>

            <div className="min-w-0 flex-1 space-y-1.5">
              <div className="flex flex-wrap items-center gap-1.5 sm:gap-2 min-w-0">
                <span className="text-sm font-medium text-foreground break-words">
                  {title}
                </span>
                {session.is_current ? (
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/12 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-400 shrink-0">
                    <span className="size-1.5 rounded-full bg-emerald-500" aria-hidden="true" />
                    {t('profile.thisDevice')}
                  </span>
                ) : null}
                {authMethod && MethodIcon ? (
                  <Badge
                    variant="secondary"
                    className="gap-1 px-2 py-0.5 text-[11px] font-normal shrink-0"
                  >
                    <MethodIcon className="size-3 text-muted-foreground" aria-hidden="true" />
                    {t(authMethod.labelKey)}
                  </Badge>
                ) : null}
              </div>

              {/* Metadata row: IP + Last active + Signed in + Expires */}
              <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-muted-foreground min-w-0">
                <code
                  dir="ltr"
                  className="font-mono text-[11px] text-foreground/85 break-all"
                  translate="no"
                >
                  {session.ip_address || '—'}
                </code>

                {normalizeLocationLabel(session.location) ? (
                  <>
                    <span aria-hidden="true" className="text-border">
                      ·
                    </span>
                    <Tooltip>
                      <TooltipTrigger
                        render={
                          <span className="inline-flex items-center gap-1 cursor-default text-foreground/85">
                            <MapPin
                              className="size-3 shrink-0 text-muted-foreground/75"
                              aria-hidden="true"
                            />
                            <span>{normalizeLocationLabel(session.location)}</span>
                          </span>
                        }
                      />
                      <TooltipContent>{t('profile.sessions.locationTooltip')}</TooltipContent>
                    </Tooltip>
                  </>
                ) : null}

                <span aria-hidden="true" className="text-border">
                  ·
                </span>

                <Tooltip>
                  <TooltipTrigger
                    render={
                      <span className="inline-flex items-center gap-1 cursor-default tabular-nums">
                        <Clock className="size-3 shrink-0 text-muted-foreground/75" aria-hidden="true" />
                        {t('profile.sessions.lastActive', {
                          relative: formatRelativeTime(lastSeen, locale),
                        })}
                      </span>
                    }
                  />
                  <TooltipContent>{formatDateTime(lastSeen, locale, true)}</TooltipContent>
                </Tooltip>

                <span aria-hidden="true" className="text-border hidden sm:inline">
                  ·
                </span>

                <Tooltip>
                  <TooltipTrigger
                    render={
                      <span className="cursor-default tabular-nums">
                        {t('profile.sessions.signedIn', {
                          relative: formatRelativeTime(session.created_at, locale),
                        })}
                      </span>
                    }
                  />
                  <TooltipContent>{formatDateTime(session.created_at, locale, true)}</TooltipContent>
                </Tooltip>

                <span aria-hidden="true" className="text-border hidden sm:inline">
                  ·
                </span>

                <Tooltip>
                  <TooltipTrigger
                    render={
                      <span className="cursor-default tabular-nums">
                        {t('profile.expiresRelative', {
                          relative: formatRelativeTime(session.expires_at, locale),
                        })}
                      </span>
                    }
                  />
                  <TooltipContent>{formatDateTime(session.expires_at, locale, true)}</TooltipContent>
                </Tooltip>
              </div>
            </div>
          </div>

          {/* Actions: Expand Details + Revoke */}
          <div className="flex items-center justify-end gap-2 w-full sm:w-auto shrink-0 sm:self-center">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              aria-expanded={isExpanded}
              onClick={() => toggleDetails(session.id)}
              className="h-9 sm:h-8 flex-1 sm:flex-none px-2.5 text-xs text-muted-foreground hover:text-foreground"
            >
              <span>{t('profile.sessions.details')}</span>
              <ChevronDown
                className={cn(
                  'size-3.5 transition-transform duration-150',
                  isExpanded && 'rotate-180',
                )}
                aria-hidden="true"
              />
            </Button>

            {!session.is_current ? (
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={revokeMutation.isPending}
                onClick={() => setRevokeTarget(session)}
                className="h-9 sm:h-8 flex-1 sm:flex-none text-xs text-muted-foreground hover:border-destructive/40 hover:bg-destructive/10 hover:text-destructive shrink-0"
              >
                <Trash2 className="size-3.5" aria-hidden="true" />
                {t('profile.revoke')}
              </Button>
            ) : null}
          </div>
        </div>

        {/* Expandable Technical Details */}
        {isExpanded ? (
          <div className="sm:ms-12.5 rounded-lg border bg-muted/30 p-3 text-xs space-y-2 min-w-0">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-muted-foreground">{t('profile.sessions.sessionId')}</span>
              <div className="flex items-center gap-1.5 min-w-0">
                <code
                  dir="ltr"
                  className="font-mono text-[11px] text-foreground break-all"
                  translate="no"
                >
                  {session.id}
                </code>
                <CopyButton
                  copied={clipboard.isCopied(`sess-${session.id}`)}
                  onCopy={() =>
                    void clipboard.copy(`sess-${session.id}`, session.id, t('common.copied'))
                  }
                  variant="ghost"
                  size="icon-xs"
                  ariaLabel={t('common.copy')}
                  className="shrink-0"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-1 border-t border-border/60">
              <div className="min-w-0">
                <p className="text-[11px] text-muted-foreground">
                  {t('profile.sessions.signedInLabel')}
                </p>
                <p className="font-mono text-[11px] tabular-nums text-foreground">
                  {formatDateTime(session.created_at, locale, true)}
                </p>
              </div>
              <div className="min-w-0">
                <p className="text-[11px] text-muted-foreground">
                  {t('profile.sessions.lastActiveLabel')}
                </p>
                <p className="font-mono text-[11px] tabular-nums text-foreground">
                  {formatDateTime(lastSeen, locale, true)}
                </p>
              </div>
              <div className="min-w-0">
                <p className="text-[11px] text-muted-foreground">
                  {t('profile.sessions.expiresLabel')}
                </p>
                <p className="font-mono text-[11px] tabular-nums text-foreground">
                  {formatDateTime(session.expires_at, locale, true)}
                </p>
              </div>
            </div>

            {session.amr && session.amr.length > 0 ? (
              <div className="flex flex-wrap items-center gap-1.5 pt-1 border-t border-border/60">
                <span className="text-[11px] text-muted-foreground">AMR:</span>
                {session.amr.map((tag) => (
                  <code
                    key={tag}
                    dir="ltr"
                    className="rounded bg-background border px-1.5 py-0.5 font-mono text-[10px] text-foreground"
                    translate="no"
                  >
                    {tag}
                  </code>
                ))}
              </div>
            ) : null}

            {session.user_agent ? (
              <div className="pt-1 border-t border-border/60 min-w-0">
                <p className="text-[11px] text-muted-foreground mb-0.5">User-Agent</p>
                <code
                  dir="ltr"
                  className="block font-mono text-[11px] text-muted-foreground break-all leading-relaxed"
                  translate="no"
                >
                  {session.user_agent}
                </code>
              </div>
            ) : null}
          </div>
        ) : null}
      </div>
    )
  }

  return (
    <>
      <div className="rounded-xl border bg-card overflow-hidden min-w-0">
        <div className="p-4 sm:p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="min-w-0">
            <h2 className="flex items-center gap-2 text-base font-semibold tracking-tight">
              <span>{t('profile.sessionsTitle')}</span>
              <FieldHelp
                label={t('profile.help.activeSessionsLabel')}
                content={t('profile.help.activeSessions')}
              />
            </h2>
            <p className="mt-1 text-xs text-muted-foreground text-pretty">
              {t('profile.sessionsDesc')}
            </p>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={otherSessions.length === 0 || revokeOthersMutation.isPending}
            onClick={() => setConfirmRevokeAll(true)}
            className="h-10 sm:h-8 w-full sm:w-auto sm:self-center shrink-0 hover:border-destructive/40 hover:text-destructive transition-colors"
          >
            <Trash2 className="size-3.5" aria-hidden="true" />
            {t('profile.revokeOthers')}
          </Button>
        </div>

        {activeError ? (
          <div className="px-4 sm:px-6 pb-4">
            <ProblemAlert error={activeError} />
          </div>
        ) : null}

        <Separator />

        {sessionsQuery.isLoading ? (
          <div className="p-4 sm:p-6 flex flex-col gap-3">
            <Skeleton className="h-20 w-full rounded-lg" />
            <Skeleton className="h-20 w-full rounded-lg" />
          </div>
        ) : sessions.length === 0 ? (
          <EmptyState
            icon={<Laptop className="size-5" aria-hidden="true" />}
            title={t('profile.noSessions')}
          />
        ) : (
          <div className="divide-y divide-border">
            {currentSession ? (
              <div>
                <div className="px-4 sm:px-6 pt-3 pb-1 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                  {t('profile.currentSessionHeading')}
                </div>
                {renderSessionCard(currentSession)}
              </div>
            ) : null}

            {otherSessions.length > 0 ? (
              <div>
                <div className="px-4 sm:px-6 pt-3 pb-1 text-[11px] font-medium uppercase tracking-wider text-muted-foreground tabular-nums">
                  {t('profile.otherSessionsHeading')} ({otherSessions.length})
                </div>
                <div className="divide-y divide-border/60">
                  {otherSessions.map(renderSessionCard)}
                </div>
              </div>
            ) : null}
          </div>
        )}
      </div>

      <ConfirmDialog
        open={revokeTarget !== null}
        onOpenChange={(open) => {
          if (!open) setRevokeTarget(null)
        }}
        title={t('profile.confirmRevokeTitle')}
        description={t('profile.confirmRevokeDesc')}
        confirmLabel={t('profile.revoke')}
        cancelLabel={t('common.cancel')}
        variant="destructive"
        isPending={revokeMutation.isPending}
        onConfirm={() => {
          if (revokeTarget) revokeMutation.mutate(revokeTarget.id)
        }}
      />

      <ConfirmDialog
        open={confirmRevokeAll}
        onOpenChange={setConfirmRevokeAll}
        title={t('profile.confirmRevokeOthersTitle')}
        description={t('profile.confirmRevokeOthersDesc', { count: otherSessions.length })}
        confirmLabel={t('profile.revokeOthers')}
        cancelLabel={t('common.cancel')}
        variant="destructive"
        isPending={revokeOthersMutation.isPending}
        onConfirm={() => revokeOthersMutation.mutate()}
      />
    </>
  )
}
