import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { KeyRound, MapPin, Trash2 } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import {
  adminListUserTokens,
  adminRevokeUserToken,
  type PersonalAccessTokenDto,
} from '@/api/generated'
import { ConfirmDialog } from '@/components/feedback/ConfirmDialog'
import { EmptyState } from '@/components/feedback/EmptyState'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { toast } from '@/components/ui/toast'
import { formatDateTime, formatRelativeTime } from '@/lib/format'
import { normalizeLocationLabel } from '@/lib/location'
import { cn } from '@/lib/utils'

interface UserPersonalAccessTokensSectionProps {
  userId: string
  onError: (err: NormalizedApiError | null) => void
}

export function UserPersonalAccessTokensSection({
  userId,
  onError,
}: UserPersonalAccessTokensSectionProps) {
  const { t, i18n } = useTranslation()
  const locale = i18n.language
  const queryClient = useQueryClient()
  const [revokeTarget, setRevokeTarget] = useState<PersonalAccessTokenDto | null>(null)

  const queryKey = ['admin-user-tokens', userId] as const

  const tokensQuery = useQuery({
    queryKey,
    queryFn: async ({ signal }) => {
      const res = await adminListUserTokens(userId, { signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data.tokens
    },
  })

  const revokeMutation = useMutation({
    mutationFn: async (tokenId: string) => {
      const res = await adminRevokeUserToken(userId, tokenId)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      onError(null)
      setRevokeTarget(null)
      void queryClient.invalidateQueries({ queryKey })
      toast.success(t('admin.users.tokens.revokedToast'))
    },
    onError: (err) => {
      setRevokeTarget(null)
      onError(normalizeApiError(err))
    },
  })

  const tokens = tokensQuery.data ?? []

  return (
    <div className="flex flex-col gap-2.5 min-w-0">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-xs font-medium uppercase tracking-wider text-muted-foreground flex items-center gap-1.5">
          <KeyRound className="size-3.5" aria-hidden="true" />
          <span>{t('admin.users.tokens.title')}</span>
        </h3>
        <span className="text-xs text-muted-foreground tabular-nums">{tokens.length}</span>
      </div>

      {tokens.length === 0 ? (
        <EmptyState
          icon={<KeyRound className="size-4" aria-hidden="true" />}
          title={t('admin.users.tokens.empty')}
          className="py-5"
        />
      ) : (
        <div className="divide-y rounded-xl border bg-background/50 overflow-hidden">
          {tokens.map((tok) => {
            const loc = normalizeLocationLabel(tok.last_used_location)
            return (
              <div
                key={tok.id}
                className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 px-3.5 py-3 text-xs min-w-0"
              >
                <div className="flex flex-col gap-1 min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-medium truncate">{tok.name}</span>
                    <code className="font-mono text-[11px] text-muted-foreground" translate="no">
                      {tok.token_prefix}…
                    </code>
                    <span
                      className={cn(
                        'inline-flex items-center rounded-full px-1.5 py-0.5 text-[10px] font-medium',
                        tok.status === 'active'
                          ? 'bg-success/12 text-success'
                          : 'bg-destructive/12 text-destructive',
                      )}
                    >
                      {t(`profile.tokens.status.${tok.status}`, { defaultValue: tok.status })}
                    </span>
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {tok.scopes.map((scope) => (
                      <Badge
                        key={scope}
                        variant="secondary"
                        className="font-mono text-[10px] px-1.5 py-0"
                        translate="no"
                      >
                        {scope}
                      </Badge>
                    ))}
                  </div>
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-muted-foreground">
                    <span>
                      {tok.expires_at
                        ? formatDateTime(tok.expires_at, locale, false)
                        : t('profile.tokens.neverExpires')}
                    </span>
                    <span aria-hidden="true" className="text-border">
                      ·
                    </span>
                    <span>
                      {tok.last_used_at
                        ? formatRelativeTime(tok.last_used_at, locale)
                        : t('profile.tokens.neverUsed')}
                    </span>
                    {loc ? (
                      <>
                        <span aria-hidden="true" className="text-border">
                          ·
                        </span>
                        <span className="inline-flex items-center gap-1">
                          <MapPin className="size-3 shrink-0" aria-hidden="true" />
                          <span>{loc}</span>
                        </span>
                      </>
                    ) : null}
                  </div>
                </div>

                {tok.status === 'active' ? (
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    disabled={revokeMutation.isPending}
                    onClick={() => setRevokeTarget(tok)}
                    className="shrink-0 self-start sm:self-center text-destructive hover:text-destructive"
                  >
                    <Trash2 className="size-3.5" aria-hidden="true" />
                    {t('profile.tokens.revoke')}
                  </Button>
                ) : null}
              </div>
            )
          })}
        </div>
      )}

      <ConfirmDialog
        open={Boolean(revokeTarget)}
        onOpenChange={(open) => {
          if (!open) setRevokeTarget(null)
        }}
        title={t('admin.users.tokens.revokeTitle')}
        description={t('admin.users.tokens.revokeConfirm', { name: revokeTarget?.name ?? '' })}
        confirmLabel={t('profile.tokens.revoke')}
        cancelLabel={t('common.cancel')}
        isPending={revokeMutation.isPending}
        onConfirm={() => {
          if (revokeTarget) revokeMutation.mutate(revokeTarget.id)
        }}
      />
    </div>
  )
}
