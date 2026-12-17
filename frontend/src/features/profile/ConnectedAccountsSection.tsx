import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, Link2, Plus, Unlink } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { api, normalizeApiError, type NormalizedApiError, type ProfileResponse } from '@/api/client'
import { ProviderIcon } from '@/components/branding/ProviderIcon'
import { ConfirmDialog } from '@/components/feedback/ConfirmDialog'
import { EmptyState } from '@/components/feedback/EmptyState'
import { StaggerGroup, StaggerItem } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Separator } from '@/components/ui/separator'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { PROFILE_QUERY_KEY } from '@/hooks/useProfile'
import { formatDateTime } from '@/lib/format'

interface ConnectedAccountsSectionProps {
  profile: ProfileResponse
  initialError?: NormalizedApiError | null
}

export function ConnectedAccountsSection({
  profile,
  initialError = null,
}: ConnectedAccountsSectionProps) {
  const { t } = useTranslation()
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
  const isLastIdentity = profile.identities.length <= 1

  return (
    <>
      <Card className="rounded-xl">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Link2 className="size-4 text-primary" aria-hidden="true" />
            {t('profile.identitiesTitle')}
          </CardTitle>
          <CardDescription>{t('profile.identitiesDesc')}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-5">
          <ProblemAlert error={actionError} />

          {profile.identities.length === 0 ? (
            <EmptyState
              icon={<Link2 className="size-4" aria-hidden="true" />}
              title={t('profile.noIdentities')}
            />
          ) : (
            <StaggerGroup className="flex flex-col gap-2.5">
              {profile.identities.map((identity) => {
                const unlinkButton = (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={isLastIdentity || unlinkMutation.isPending}
                    onClick={() =>
                      setUnlinkTarget({
                        id: identity.id,
                        provider: identity.provider,
                        providerUserId: identity.provider_user_id,
                      })
                    }
                    className="shrink-0"
                  >
                    <Unlink className="size-3.5" aria-hidden="true" />
                    {t('profile.unlinkIdentity')}
                  </Button>
                )

                return (
                  <StaggerItem key={identity.id}>
                    <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-background/50 px-4 py-3">
                      <div className="flex items-center gap-3 min-w-0">
                        <div className="flex size-9 shrink-0 items-center justify-center rounded-lg border bg-card">
                          <ProviderIcon provider={identity.provider} className="size-4" />
                        </div>
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-medium capitalize" translate="no">
                              {identity.provider}
                            </span>
                            <Badge
                              variant="secondary"
                              className="text-[11px] bg-success/12 text-success border-success/20"
                            >
                              <CheckCircle2 className="size-3" aria-hidden="true" />
                              {t('profile.connectedBadge')}
                            </Badge>
                          </div>
                          <div className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-muted-foreground">
                            <code className="font-mono truncate max-w-[200px]" translate="no">
                              {identity.provider_user_id}
                            </code>
                            <span className="tabular-nums">
                              {t('profile.linkedAt', {
                                date: formatDateTime(identity.linked_at),
                              })}
                            </span>
                          </div>
                        </div>
                      </div>

                      {isLastIdentity ? (
                        <Tooltip>
                          <TooltipTrigger render={<span className="inline-flex">{unlinkButton}</span>} />
                          <TooltipContent>{t('profile.lastIdentityHint')}</TooltipContent>
                        </Tooltip>
                      ) : (
                        unlinkButton
                      )}
                    </div>
                  </StaggerItem>
                )
              })}
            </StaggerGroup>
          )}

          {providersQuery.data && providersQuery.data.length > 0 ? (
            <>
              <Separator />
              <div className="flex flex-col gap-3">
                <p className="text-xs font-medium text-muted-foreground">
                  {t('profile.availableProviders')}
                </p>
                <div className="grid gap-2.5 sm:grid-cols-2">
                  {providersQuery.data.map((provider) => {
                    const alreadyLinked = linkedProviderNames.has(
                      provider.id.trim().toLowerCase(),
                    )
                    return (
                      <div
                        key={provider.id}
                        className="flex items-center justify-between gap-3 rounded-xl border bg-card px-3.5 py-2.5"
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <ProviderIcon provider={provider.id} className="size-4" />
                          <span className="text-sm font-medium truncate">
                            {provider.display_name}
                          </span>
                        </div>
                        {alreadyLinked ? (
                          <Badge variant="outline" className="text-[11px] text-muted-foreground shrink-0">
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
              </div>
            </>
          ) : null}
        </CardContent>
      </Card>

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
