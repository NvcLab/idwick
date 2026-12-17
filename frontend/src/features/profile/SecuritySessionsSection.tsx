import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Laptop, Shield, Trash2 } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { api, normalizeApiError, type NormalizedApiError, type SessionDto } from '@/api/client'
import { ConfirmDialog } from '@/components/feedback/ConfirmDialog'
import { EmptyState } from '@/components/feedback/EmptyState'
import { StaggerGroup, StaggerItem } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { formatDateTime } from '@/lib/format'

export function SecuritySessionsSection() {
  const { t } = useTranslation()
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
  const otherSessionsCount = sessions.filter((s) => !s.is_current).length
  const activeError =
    actionError ?? (sessionsQuery.error ? normalizeApiError(sessionsQuery.error) : null)

  return (
    <>
      <Card className="rounded-xl">
        <CardHeader className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <Shield className="size-4 text-primary" aria-hidden="true" />
              {t('profile.sessionsTitle')}
            </CardTitle>
            <CardDescription>{t('profile.sessionsDesc')}</CardDescription>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={otherSessionsCount === 0 || revokeOthersMutation.isPending}
            onClick={() => setConfirmRevokeAll(true)}
            className="self-start sm:self-center shrink-0"
          >
            <Trash2 className="size-3.5" aria-hidden="true" />
            {t('profile.revokeOthers')}
          </Button>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <ProblemAlert error={activeError} />

          {sessionsQuery.isLoading ? (
            <div className="flex flex-col gap-2.5">
              <Skeleton className="h-16 w-full rounded-xl" />
              <Skeleton className="h-16 w-full rounded-xl" />
            </div>
          ) : sessions.length === 0 ? (
            <EmptyState
              icon={<Laptop className="size-4" aria-hidden="true" />}
              title={t('profile.noSessions')}
            />
          ) : (
            <StaggerGroup className="flex flex-col gap-2.5">
              {sessions.map((session) => (
                <StaggerItem key={session.id}>
                  <div
                    className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 ${
                      session.is_current
                        ? 'border-primary/30 bg-primary/[0.04]'
                        : 'bg-background/50'
                    }`}
                  >
                    <div className="flex items-start gap-3 min-w-0 flex-1">
                      <div className="mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-lg border bg-card text-muted-foreground">
                        <Laptop className="size-4" aria-hidden="true" />
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-medium truncate">
                            {session.user_agent || t('profile.unknownBrowser')}
                          </span>
                          {session.is_current ? (
                            <Badge className="text-[11px] bg-success/15 text-success border-success/25 hover:bg-success/15">
                              {t('profile.currentSession')}
                            </Badge>
                          ) : null}
                        </div>
                        <div className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-muted-foreground">
                          <code className="font-mono" translate="no">
                            {session.ip_address || '—'}
                          </code>
                          <span className="tabular-nums">
                            {t('profile.expiresAt', {
                              date: formatDateTime(session.expires_at),
                            })}
                          </span>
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
                        className="text-muted-foreground hover:text-destructive shrink-0"
                      >
                        <Trash2 className="size-3.5" aria-hidden="true" />
                        {t('profile.revoke')}
                      </Button>
                    ) : null}
                  </div>
                </StaggerItem>
              ))}
            </StaggerGroup>
          )}
        </CardContent>
      </Card>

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
        description={t('profile.revokeOthersDesc', { count: otherSessionsCount })}
        confirmLabel={t('profile.revokeOthers')}
        cancelLabel={t('common.cancel')}
        isPending={revokeOthersMutation.isPending}
        onConfirm={() => revokeOthersMutation.mutate()}
      />
    </>
  )
}
