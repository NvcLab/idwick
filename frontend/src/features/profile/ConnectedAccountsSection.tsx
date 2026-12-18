import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, Link2, Plus, Unlink } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { api, normalizeApiError, type NormalizedApiError, type ProfileResponse } from '@/api/client'
import { ProviderIcon } from '@/components/branding/ProviderIcon'
import { ConfirmDialog } from '@/components/feedback/ConfirmDialog'
import { EmptyState } from '@/components/feedback/EmptyState'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Separator } from '@/components/ui/separator'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { PROFILE_QUERY_KEY } from '@/hooks/useProfile'
import { formatDateTime, formatRelativeTime } from '@/lib/format'

interface ConnectedAccountsSectionProps {
  profile: ProfileResponse
  initialError?: NormalizedApiError | null
  passkeysCount?: number
}

export function ConnectedAccountsSection({
  profile,
  initialError = null,
  passkeysCount = 0,
}: ConnectedAccountsSectionProps) {
  const { t, i18n } = useTranslation()
  const queryClient = useQueryClient()
  const [actionError, setActionError] = useState<NormalizedApiError | null>(initialError)
  const [unlinkTarget, setUnlinkTarget] = useState<{
    id: string
    provider: string
    providerUserId: string
  } | null>(null)

  const providersQuery = useQuery({
    queryKey: ['auth-providers'],
    queryFn: async () => {
      const res = await api.GET('/api/v1/auth/providers')
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data.providers
    },
  })

  const linkMutation = useMutation({
    mutationFn: async (provider: string) => {
      const res = await api.POST('/api/v1/profile/identities/{provider}/link', {
        params: { path: { provider } },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setActionError(null)
      window.location.assign(data.authorization_url)
    },
    onError: (err) => setActionError(normalizeApiError(err)),
  })

  const unlinkMutation = useMutation({
    mutationFn: async (identityId: string) => {
      const res = await api.DELETE('/api/v1/profile/identities/{identity_id}', {
        params: { path: { identity_id: identityId } },
      })
      if (res.error) {
        throw normalizeApiError(res.error, res.response.status)
      }
    },
    onSuccess: () => {
      setActionError(null)
      setUnlinkTarget(null)
      toast.success(t('profile.identityUnlinked'))
      void queryClient.invalidateQueries({ queryKey: PROFILE_QUERY_KEY })
    },
    onError: (err) => {
      setUnlinkTarget(null)
      setActionError(normalizeApiError(err))
    },
  })

  const linkedProviderNames = new Set(
    profile.identities.map((id) => id.provider.trim().toLowerCase()),
  )
  const isLastIdentity = profile.identities.length <= 1 && passkeysCount === 0
  const locale = i18n.resolvedLanguage

  return (
    <>
      <div className="rounded-xl border bg-card overflow-hidden">
        <div className="p-4 sm:p-6">
          <h2 className="text-base font-semibold tracking-tight">{t('profile.identitiesTitle')}</h2>
          <p className="mt-1 text-xs text-muted-foreground text-pretty">
            {t('profile.identitiesDesc')}
          </p>
        </div>

        {actionError ? (
          <div className="px-4 sm:px-6 pb-4">
            <ProblemAlert error={actionError} />
          </div>
        ) : null}

        <Separator />

        {profile.identities.length === 0 ? (
          <div className="p-4 sm:p-6">
            <EmptyState
              icon={<Link2 className="size-4" aria-hidden="true" />}
              title={t('profile.noIdentities')}
            />
          </div>
        ) : (
          <div className="divide-y">
            {profile.identities.map((identity) => {
              const unlinkButton = (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  disabled={isLastIdentity || unlinkMutation.isPending}
                  onClick={() =>
                    setUnlinkTarget({
                      id: identity.id,
                      provider: identity.provider,
                      providerUserId: identity.provider_user_id,
                    })
                  }
                  className="shrink-0 text-muted-foreground hover:bg-destructive/10 hover:text-destructive"
                >
                  <Unlink className="size-3.5" aria-hidden="true" />
                  {t('profile.unlinkIdentity')}
                </Button>
              )

              return (
                <div
                  key={identity.id}
                  className="flex flex-col sm:flex-row sm:flex-wrap sm:items-center justify-between gap-3 px-4 sm:px-6 py-4 transition-colors hover:bg-muted/20"
                >
                  <div className="flex items-center gap-3.5 min-w-0">
                    <div className="flex size-9 shrink-0 items-center justify-center rounded-lg border bg-muted/35">
                      <ProviderIcon provider={identity.provider} className="size-4" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-medium capitalize" translate="no">
                          {identity.provider}
                        </span>
                        <span className="inline-flex items-center gap-1 text-[11px] font-medium text-success">
                          <CheckCircle2 className="size-3" aria-hidden="true" />
                          {t('profile.connectedBadge')}
                        </span>
                      </div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-xs text-muted-foreground min-w-0">
                        <code className="font-mono truncate max-w-full sm:max-w-[200px]" translate="no">
                          {identity.provider_user_id}
                        </code>
                        <span aria-hidden="true" className="text-border">
                          ·
                        </span>
                        <Tooltip>
                          <TooltipTrigger
                            render={
                              <span className="cursor-default tabular-nums">
                                {t('profile.linkedAt', {
                                  date: formatRelativeTime(identity.linked_at, locale),
                                })}
                              </span>
                            }
                          />
                          <TooltipContent>
                            {formatDateTime(identity.linked_at, locale, true)}
                          </TooltipContent>
                        </Tooltip>
                      </div>
                    </div>
                  </div>

                  {isLastIdentity ? (
                    <Tooltip>
                      <TooltipTrigger
                        render={<span className="inline-flex">{unlinkButton}</span>}
                      />
                      <TooltipContent>{t('profile.lastIdentityHint')}</TooltipContent>
                    </Tooltip>
                  ) : (
                    unlinkButton
                  )}
                </div>
              )
            })}
          </div>
        )}

        {providersQuery.data && providersQuery.data.length > 0 ? (
          <>
            <Separator />
            <div className="bg-muted/25 px-4 sm:px-6 py-2.5 text-[11px] font-medium text-muted-foreground">
              {t('profile.availableProviders')}
            </div>
            <div className="divide-y">
              {providersQuery.data.map((provider) => {
                const alreadyLinked = linkedProviderNames.has(provider.id.trim().toLowerCase())
                return (
                  <div
                    key={provider.id}
                    className="flex flex-wrap items-center justify-between gap-3 px-4 sm:px-6 py-3.5"
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <ProviderIcon provider={provider.id} className="size-4" />
                      <span className="text-sm font-medium truncate">{provider.display_name}</span>
                    </div>
                    {alreadyLinked ? (
                      <Badge
                        variant="outline"
                        className="text-[11px] text-muted-foreground shrink-0"
                      >
                        {t('profile.connectedBadge')}
                      </Badge>
                    ) : (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={linkMutation.isPending}
                        onClick={() => linkMutation.mutate(provider.id)}
                        className="shrink-0 active:scale-[0.98] transition-[transform,background-color] duration-150"
                      >
                        <Plus className="size-3.5" aria-hidden="true" />
                        {t('profile.linkProvider', { provider: provider.display_name })}
                      </Button>
                    )}
                  </div>
                )
              })}
            </div>
          </>
        ) : null}
      </div>

      <ConfirmDialog
        open={Boolean(unlinkTarget)}
        onOpenChange={(open) => {
          if (!open) setUnlinkTarget(null)
        }}
        title={t('profile.unlinkConfirmTitle')}
        description={t('profile.unlinkConfirmDesc', {
          provider: unlinkTarget?.provider ?? '',
        })}
        confirmLabel={t('profile.unlinkIdentity')}
        cancelLabel={t('common.cancel')}
        isPending={unlinkMutation.isPending}
        onConfirm={() => {
          if (unlinkTarget) {
            unlinkMutation.mutate(unlinkTarget.id)
          }
        }}
      />
    </>
  )
}
