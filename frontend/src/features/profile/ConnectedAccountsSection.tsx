import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, Link2, Loader2, Mail, Plus, Unlink } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from '@/components/ui/toast'
import { normalizeApiError, type NormalizedApiError, type ProfileResponse } from '@/api/client'
import {
  profileEmailIdentityLinkConfirm,
  profileEmailIdentityLinkStart,
  startLinkIdentity,
  unlinkIdentity,
} from '@/api/generated'
import { authProvidersQueryOptions } from '@/lib/bootstrap-queries'
import { useBranding } from '@/lib/branding-context'
import { ProviderIcon } from '@/components/branding/ProviderIcon'
import { ConfirmDialog } from '@/components/feedback/ConfirmDialog'
import { EmptyState } from '@/components/feedback/EmptyState'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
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
  const { config } = useBranding()
  const queryClient = useQueryClient()
  const [actionError, setActionError] = useState<NormalizedApiError | null>(initialError)
  const [unlinkTarget, setUnlinkTarget] = useState<{
    id: string
    provider: string
    providerUserId: string
  } | null>(null)

  const [emailDialogOpen, setEmailDialogOpen] = useState(false)
  const [linkEmail, setLinkEmail] = useState('')
  const [emailChallenge, setEmailChallenge] = useState<{
    challengeId: string
    email: string
    expiresInSecs: number
  } | null>(null)
  const [emailOtpCode, setEmailOtpCode] = useState('')
  const [emailDialogError, setEmailDialogError] = useState<NormalizedApiError | null>(null)

  const providersQuery = useQuery(authProvidersQueryOptions)

  const openEmailDialog = () => {
    setLinkEmail(profile.email ?? '')
    setEmailChallenge(null)
    setEmailOtpCode('')
    setEmailDialogError(null)
    setEmailDialogOpen(true)
  }

  const startEmailLinkMutation = useMutation({
    mutationFn: async (targetEmail: string) => {
      const normalizedEmail = targetEmail.trim()
      const res = await profileEmailIdentityLinkStart({
        email: normalizedEmail,
        locale: i18n.language,
      })
      if (res.status !== 202) {
        throw normalizeApiError(res.data, res.status)
      }
      return {
        challengeId: res.data.challenge_id,
        email: normalizedEmail,
        expiresInSecs: res.data.expires_in_secs,
      }
    },
    onSuccess: (data) => {
      setEmailDialogError(null)
      setEmailOtpCode('')
      setEmailChallenge(data)
    },
    onError: (err) => setEmailDialogError(normalizeApiError(err)),
  })

  const confirmEmailLinkMutation = useMutation({
    mutationFn: async () => {
      if (!emailChallenge) {
        throw {
          status: 400,
          code: 'email_link_invalid',
          title: t('profile.emailLink.dialogTitle'),
          detail: t('errors.email_link_invalid'),
        } satisfies NormalizedApiError
      }
      const res = await profileEmailIdentityLinkConfirm({
        challenge_id: emailChallenge.challengeId,
        code: emailOtpCode.trim(),
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (updatedProfile) => {
      const linkedAddress = emailChallenge?.email ?? linkEmail.trim()
      setEmailDialogError(null)
      setEmailDialogOpen(false)
      setEmailChallenge(null)
      setEmailOtpCode('')
      queryClient.setQueryData(PROFILE_QUERY_KEY, updatedProfile)
      void queryClient.invalidateQueries({ queryKey: PROFILE_QUERY_KEY })
      void queryClient.invalidateQueries({ queryKey: ['account-workspace-summary'] })
      toast.success(t('profile.emailLink.linkedSuccess', { email: linkedAddress }))
    },
    onError: (err) => {
      const normalized = normalizeApiError(err)
      setEmailDialogError(normalized)
      if (
        normalized.code === 'email_link_invalid' ||
        normalized.status === 401 ||
        normalized.status === 429
      ) {
        setEmailOtpCode('')
      }
    },
  })

  const handleEmailStartSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (!linkEmail.trim() || startEmailLinkMutation.isPending) return
    setEmailDialogError(null)
    startEmailLinkMutation.mutate(linkEmail)
  }

  const handleEmailConfirmSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (!emailOtpCode.trim() || confirmEmailLinkMutation.isPending) return
    setEmailDialogError(null)
    confirmEmailLinkMutation.mutate()
  }

  const linkMutation = useMutation({
    mutationFn: async (provider: string) => {
      const res = await startLinkIdentity(provider)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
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
      const res = await unlinkIdentity(identityId)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
    },
    onSuccess: () => {
      setActionError(null)
      setUnlinkTarget(null)
      toast.success(t('profile.identityUnlinked'))
      void queryClient.invalidateQueries({ queryKey: PROFILE_QUERY_KEY })
      void queryClient.invalidateQueries({ queryKey: ['account-workspace-summary'] })
    },
    onError: (err) => {
      setUnlinkTarget(null)
      setActionError(normalizeApiError(err))
    },
  })

  const linkedProviderNames = new Set(
    profile.identities.map((id) => id.provider.trim().toLowerCase()),
  )
  const canLinkEmail = Boolean(config.email_verification_enabled && !profile.impersonation)
  const emailAlreadyLinked = linkedProviderNames.has('email')
  const hasAvailableProviders =
    canLinkEmail || Boolean(providersQuery.data && providersQuery.data.length > 0)
  const isLastIdentity = profile.identities.length <= 1 && passkeysCount === 0
  const locale = i18n.resolvedLanguage

  return (
    <>
      <div className="rounded-xl border bg-card overflow-hidden min-w-0">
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
                  className="w-full sm:w-auto shrink-0 text-muted-foreground hover:bg-destructive/10 hover:text-destructive"
                >
                  <Unlink className="size-3.5" aria-hidden="true" />
                  {t('profile.unlinkIdentity')}
                </Button>
              )

              return (
                <div
                  key={identity.id}
                  className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 sm:px-6 py-4 transition-colors hover:bg-muted/20 min-w-0"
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
                        <code
                          dir="ltr"
                          className="font-mono truncate max-w-full sm:max-w-[200px]"
                          translate="no"
                        >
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
                        render={<span className="inline-flex w-full sm:w-auto">{unlinkButton}</span>}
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

        {hasAvailableProviders ? (
          <>
            <Separator />
            <div className="bg-muted/25 px-4 sm:px-6 py-2.5 text-[11px] font-medium text-muted-foreground">
              {t('profile.availableProviders')}
            </div>
            <div className="divide-y">
              {canLinkEmail ? (
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 sm:px-6 py-3.5 min-w-0">
                  <div className="flex items-center gap-3 min-w-0">
                    <ProviderIcon provider="email" className="size-4 shrink-0" />
                    <div className="min-w-0">
                      <span className="block text-sm font-medium truncate">
                        {t('profile.emailLink.providerLabel')}
                      </span>
                      <span className="block text-xs text-muted-foreground truncate">
                        {t('profile.emailLink.providerHint')}
                      </span>
                    </div>
                  </div>
                  {emailAlreadyLinked ? (
                    <Badge
                      variant="outline"
                      className="w-fit text-[11px] text-muted-foreground shrink-0"
                    >
                      {t('profile.connectedBadge')}
                    </Badge>
                  ) : (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={openEmailDialog}
                      className="w-full sm:w-auto shrink-0 active:scale-[0.98] transition-[transform,background-color] duration-150"
                    >
                      <Plus className="size-3.5" aria-hidden="true" />
                      {t('profile.emailLink.button')}
                    </Button>
                  )}
                </div>
              ) : null}
              {(providersQuery.data ?? []).map((provider) => {
                const alreadyLinked = linkedProviderNames.has(provider.id.trim().toLowerCase())
                return (
                  <div
                    key={provider.id}
                    className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 sm:px-6 py-3.5 min-w-0"
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <ProviderIcon provider={provider.id} className="size-4 shrink-0" />
                      <span className="text-sm font-medium truncate">{provider.display_name}</span>
                    </div>
                    {alreadyLinked ? (
                      <Badge
                        variant="outline"
                        className="w-fit text-[11px] text-muted-foreground shrink-0"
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
                        className="w-full sm:w-auto shrink-0 active:scale-[0.98] transition-[transform,background-color] duration-150"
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

      <Dialog
        open={emailDialogOpen}
        onOpenChange={(open) => {
          setEmailDialogOpen(open)
          if (!open) {
            setEmailChallenge(null)
            setEmailOtpCode('')
            setEmailDialogError(null)
          }
        }}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Mail className="size-4 text-primary shrink-0" aria-hidden="true" />
              {t('profile.emailLink.dialogTitle')}
            </DialogTitle>
            <DialogDescription>
              {emailChallenge
                ? t('profile.emailLink.codeSentDesc', {
                    email: emailChallenge.email,
                    minutes: Math.max(1, Math.round(emailChallenge.expiresInSecs / 60)),
                  })
                : t('profile.emailLink.dialogDesc')}
            </DialogDescription>
          </DialogHeader>

          <ProblemAlert error={emailDialogError} />

          {!emailChallenge ? (
            <form onSubmit={handleEmailStartSubmit} className="flex flex-col gap-4">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="link-email-address">{t('profile.emailLink.emailLabel')}</Label>
                <Input
                  id="link-email-address"
                  type="email"
                  autoComplete="email"
                  required
                  placeholder="name@example.com"
                  value={linkEmail}
                  onChange={(e) => setLinkEmail(e.target.value)}
                  disabled={startEmailLinkMutation.isPending}
                />
              </div>
              <DialogFooter>
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => setEmailDialogOpen(false)}
                >
                  {t('common.cancel')}
                </Button>
                <Button
                  type="submit"
                  disabled={startEmailLinkMutation.isPending || !linkEmail.trim()}
                >
                  {startEmailLinkMutation.isPending ? (
                    <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                  ) : null}
                  {t('profile.emailLink.sendCodeButton')}
                </Button>
              </DialogFooter>
            </form>
          ) : (
            <form onSubmit={handleEmailConfirmSubmit} className="flex flex-col gap-4">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="link-email-otp">{t('profile.emailLink.codeLabel')}</Label>
                <Input
                  id="link-email-otp"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={6}
                  required
                  placeholder="000000"
                  value={emailOtpCode}
                  onChange={(e) => setEmailOtpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  disabled={confirmEmailLinkMutation.isPending}
                  dir="ltr"
                  translate="no"
                  className="font-mono tabular-nums text-center text-base tracking-[0.25em]"
                />
              </div>
              <div className="flex items-center justify-between gap-2 text-xs">
                <button
                  type="button"
                  onClick={() => {
                    setEmailChallenge(null)
                    setEmailOtpCode('')
                    setEmailDialogError(null)
                  }}
                  className="text-muted-foreground hover:text-foreground transition-colors cursor-pointer"
                >
                  {t('profile.emailLink.changeEmail')}
                </button>
                <button
                  type="button"
                  disabled={startEmailLinkMutation.isPending}
                  onClick={() => {
                    setEmailDialogError(null)
                    startEmailLinkMutation.mutate(emailChallenge.email)
                  }}
                  className="font-medium text-primary hover:underline disabled:opacity-50 cursor-pointer"
                >
                  {t('profile.emailLink.resendCode')}
                </button>
              </div>
              <DialogFooter>
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => setEmailDialogOpen(false)}
                >
                  {t('common.cancel')}
                </Button>
                <Button
                  type="submit"
                  disabled={confirmEmailLinkMutation.isPending || emailOtpCode.trim().length !== 6}
                >
                  {confirmEmailLinkMutation.isPending ? (
                    <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                  ) : null}
                  {t('profile.emailLink.confirmButton')}
                </Button>
              </DialogFooter>
            </form>
          )}
        </DialogContent>
      </Dialog>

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
