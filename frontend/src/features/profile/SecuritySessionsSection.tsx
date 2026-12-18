import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Laptop, Smartphone, Tablet, Trash2 } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { api, normalizeApiError, type NormalizedApiError, type SessionDto } from '@/api/client'
import { ConfirmDialog } from '@/components/feedback/ConfirmDialog'
import { EmptyState } from '@/components/feedback/EmptyState'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Button } from '@/components/ui/button'
import { Separator } from '@/components/ui/separator'
import { Skeleton } from '@/components/ui/skeleton'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { formatDateTime, formatRelativeTime } from '@/lib/format'
import { parseUserAgent } from '@/lib/user-agent'

function DeviceIcon({ device }: { device: 'desktop' | 'mobile' | 'tablet' }) {
  if (device === 'mobile') return <Smartphone className="size-4" aria-hidden="true" />
  if (device === 'tablet') return <Tablet className="size-4" aria-hidden="true" />
  return <Laptop className="size-4" aria-hidden="true" />
}

export function SecuritySessionsSection() {
  const { t, i18n } = useTranslation()
  const queryClient = useQueryClient()
  const [actionError, setActionError] = useState<NormalizedApiError | null>(null)
  const [revokeTarget, setRevokeTarget] = useState<SessionDto | null>(null)
  const [confirmRevokeAll, setConfirmRevokeAll] = useState(false)

  const sessionsQuery = useQuery({
    queryKey: ['sessions'],
    queryFn: async () => {
      const res = await api.GET('/api/v1/sessions')
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data.sessions
    },
  })

  const revokeMutation = useMutation({
    mutationFn: async (sessionId: string) => {
      const res = await api.DELETE('/api/v1/sessions/{id}', {
        params: { path: { id: sessionId } },
      })
      if (res.error) {
        throw normalizeApiError(res.error, res.response.status)
      }
    },
    onSuccess: () => {
      setActionError(null)
      setRevokeTarget(null)
      toast.success(t('profile.sessionRevoked'))
      void queryClient.invalidateQueries({ queryKey: ['sessions'] })
    },
    onError: (err) => {
      setRevokeTarget(null)
      setActionError(normalizeApiError(err))
    },
  })

  const revokeOthersMutation = useMutation({
    mutationFn: async () => {
      const res = await api.DELETE('/api/v1/sessions')
      if (res.error) {
        throw normalizeApiError(res.error, res.response.status)
      }
    },
    onSuccess: () => {
      setActionError(null)
      setConfirmRevokeAll(false)
      toast.success(t('profile.otherSessionsRevoked'))
      void queryClient.invalidateQueries({ queryKey: ['sessions'] })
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

  const renderSessionRow = (session: SessionDto) => {
    const parsed = parseUserAgent(session.user_agent)
    const locale = i18n.resolvedLanguage
    return (
      <div
        key={session.id}
        className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 sm:px-6 py-4 transition-colors hover:bg-muted/20"
      >
        <div className="flex items-start gap-3.5 min-w-0 flex-1">
          <div
            className={`mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-lg border ${
              session.is_current
                ? 'border-success/30 bg-success/10 text-success'
                : 'border-border bg-muted/40 text-muted-foreground'
            }`}
          >
            <DeviceIcon device={parsed.device} />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-medium text-foreground truncate">
                {parsed.summary ?? session.user_agent ?? t('profile.unknownBrowser')}
              </span>
              {session.is_current ? (
                <span className="inline-flex items-center gap-1.5 rounded-full bg-success/12 px-2 py-0.5 text-[11px] font-medium text-success">
                  <span className="size-1.5 rounded-full bg-success" aria-hidden="true" />
                  {t('profile.thisDevice')}
                </span>
              ) : null}
            </div>
            {parsed.summary && session.user_agent ? (
              <p
                className="mt-0.5 truncate text-xs text-muted-foreground/75 max-w-[460px]"
                title={session.user_agent}
              >
                {session.user_agent}
              </p>
            ) : null}
            <div className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-xs text-muted-foreground min-w-0">
              <code className="font-mono break-all" translate="no">
                {session.ip_address || '—'}
              </code>
              <span aria-hidden="true" className="text-border">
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

        {!session.is_current ? (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            disabled={revokeMutation.isPending}
            onClick={() => setRevokeTarget(session)}
            className="text-muted-foreground hover:bg-destructive/10 hover:text-destructive shrink-0"
          >
            <Trash2 className="size-3.5" aria-hidden="true" />
            {t('profile.revoke')}
          </Button>
        ) : null}
      </div>
    )
  }

  return (
    <>
      <div className="rounded-xl border bg-card overflow-hidden">
        <div className="p-4 sm:p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold tracking-tight">{t('profile.sessionsTitle')}</h2>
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
            className="w-full sm:w-auto sm:self-center shrink-0 hover:border-destructive/40 hover:text-destructive transition-colors"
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
            <Skeleton className="h-16 w-full rounded-lg" />
            <Skeleton className="h-16 w-full rounded-lg" />
          </div>
        ) : sessions.length === 0 ? (
          <div className="p-4 sm:p-6">
            <EmptyState
              icon={<Laptop className="size-4" aria-hidden="true" />}
              title={t('profile.noSessions')}
            />
          </div>
        ) : (
          <div>
            {currentSession ? (
              <div>
                <div className="bg-muted/30 px-4 sm:px-6 py-2 text-[11px] font-medium text-muted-foreground">
                  {t('profile.currentDeviceHeading')}
                </div>
                {renderSessionRow(currentSession)}
              </div>
            ) : null}

            {otherSessions.length > 0 ? (
              <>
                <Separator />
                <div className="bg-muted/30 px-4 sm:px-6 py-2 text-[11px] font-medium text-muted-foreground">
                  {t('profile.otherDevicesHeading', { count: otherSessions.length })}
                </div>
                <div className="divide-y">{otherSessions.map(renderSessionRow)}</div>
              </>
            ) : currentSession ? (
              <div className="border-t bg-muted/15 px-4 sm:px-6 py-3 text-xs text-muted-foreground">
                {t('profile.noOtherSessions')}
              </div>
            ) : null}
          </div>
        )}
      </div>

      <ConfirmDialog
        open={Boolean(revokeTarget)}
        onOpenChange={(open) => {
          if (!open) setRevokeTarget(null)
        }}
        title={t('profile.revokeSessionTitle')}
        description={t('profile.revokeSessionDesc', {
          ip: revokeTarget?.ip_address || '—',
        })}
        confirmLabel={t('profile.revoke')}
        cancelLabel={t('common.cancel')}
        isPending={revokeMutation.isPending}
        onConfirm={() => {
          if (revokeTarget) {
            revokeMutation.mutate(revokeTarget.id)
          }
        }}
      />

      <ConfirmDialog
        open={confirmRevokeAll}
        onOpenChange={setConfirmRevokeAll}
        title={t('profile.revokeOthersTitle')}
        description={t('profile.revokeOthersDesc', { count: otherSessions.length })}
        confirmLabel={t('profile.revokeOthers')}
        cancelLabel={t('common.cancel')}
        isPending={revokeOthersMutation.isPending}
        onConfirm={() => revokeOthersMutation.mutate()}
      />
    </>
  )
}
