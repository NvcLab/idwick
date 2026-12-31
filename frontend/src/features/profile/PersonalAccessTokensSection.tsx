import { type FormEvent, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  KeyRound,
  Loader2,
  MapPin,
  Plus,
  Trash2,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { isStepUpRequiredError, normalizeApiError, type NormalizedApiError } from '@/api/client'
import {
  createProfileToken,
  listProfileTokens,
  type PersonalAccessTokenDto,
  revokeAllProfileTokens,
  revokeProfileToken,
} from '@/api/generated'
import { ConfirmDialog } from '@/components/feedback/ConfirmDialog'
import { EmptyState } from '@/components/feedback/EmptyState'
import { PageSkeleton } from '@/components/feedback/PageSkeleton'
import { ProblemAlert } from '@/components/ProblemAlert'
import { SecretRevealField } from '@/components/security/SecretRevealField'
import { StepUpDialog } from '@/components/security/StepUpDialog'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { FieldHelp } from '@/components/ui/field-help'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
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
import { toast } from '@/components/ui/toast'
import { formatDateTime, formatRelativeTime } from '@/lib/format'
import { normalizeLocationLabel } from '@/lib/location'
import { cn } from '@/lib/utils'

const PROFILE_TOKENS_QUERY_KEY = ['profile-tokens'] as const
const EXPIRY_PRESETS = [7, 30, 90, 365] as const

interface PendingCreatePayload {
  name: string
  scopes: string[]
  expires_in_days: number | null
}

function statusBadgeClass(status: string): string {
  if (status === 'active') return 'bg-success/12 text-success border-success/20'
  if (status === 'expired') return 'bg-warning/15 text-warning-foreground border-warning/25'
  return 'bg-destructive/12 text-destructive border-destructive/20'
}

export function PersonalAccessTokensSection({
  isImpersonated = false,
}: {
  isImpersonated?: boolean
}) {
  const { t, i18n } = useTranslation()
  const locale = i18n.language
  const queryClient = useQueryClient()

  const [actionError, setActionError] = useState<NormalizedApiError | null>(null)
  const [createOpen, setCreateOpen] = useState(false)
  const [tokenName, setTokenName] = useState('')
  const [selectedScopes, setSelectedScopes] = useState<string[]>(['profile'])
  const [expiryValue, setExpiryValue] = useState<string>('30')
  const [revealedToken, setRevealedToken] = useState<{
    name: string
    plaintext: string
  } | null>(null)
  const [revokeTarget, setRevokeTarget] = useState<PersonalAccessTokenDto | null>(null)
  const [revokeAllOpen, setRevokeAllOpen] = useState(false)
  const [stepUpPrompt, setStepUpPrompt] = useState<{
    requiredAcr?: string
    maxAgeSecs?: number
    payload: PendingCreatePayload
  } | null>(null)

  const tokensQuery = useQuery({
    queryKey: PROFILE_TOKENS_QUERY_KEY,
    queryFn: async ({ signal }) => {
      const res = await listProfileTokens({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  const createMutation = useMutation({
    mutationFn: async (payload: PendingCreatePayload) => {
      const res = await createProfileToken({
        name: payload.name,
        scopes: payload.scopes,
        expires_in_days: payload.expires_in_days,
      })
      if (res.status !== 201) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (created) => {
      setActionError(null)
      setCreateOpen(false)
      setTokenName('')
      setSelectedScopes(['profile'])
      setRevealedToken({
        name: created.token.name,
        plaintext: created.plaintext_token,
      })
      void queryClient.invalidateQueries({ queryKey: PROFILE_TOKENS_QUERY_KEY })
      toast.success(t('profile.tokens.createdToast'))
    },
    onError: (err, variables) => {
      const normalized = normalizeApiError(err)
      if (isStepUpRequiredError(normalized)) {
        setStepUpPrompt({
          requiredAcr: normalized.requiredAcr ?? undefined,
          maxAgeSecs: normalized.maxAgeSecs ?? undefined,
          payload: variables,
        })
        return
      }
      setActionError(normalized)
    },
  })

  const revokeMutation = useMutation({
    mutationFn: async (id: string) => {
      const res = await revokeProfileToken(id)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      setActionError(null)
      setRevokeTarget(null)
      void queryClient.invalidateQueries({ queryKey: PROFILE_TOKENS_QUERY_KEY })
      toast.success(t('profile.tokens.revokedToast'))
    },
    onError: (err) => {
      setRevokeTarget(null)
      setActionError(normalizeApiError(err))
    },
  })

  const revokeAllMutation = useMutation({
    mutationFn: async () => {
      const res = await revokeAllProfileTokens()
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setActionError(null)
      setRevokeAllOpen(false)
      void queryClient.invalidateQueries({ queryKey: PROFILE_TOKENS_QUERY_KEY })
      toast.success(t('profile.tokens.revokedAllToast', { count: data.revoked_count }))
    },
    onError: (err) => {
      setRevokeAllOpen(false)
      setActionError(normalizeApiError(err))
    },
  })

  if (tokensQuery.isLoading) {
    return <PageSkeleton />
  }

  const data = tokensQuery.data
  const tokens = data?.tokens ?? []
  const activeTokens = tokens.filter((item) => item.status === 'active')
  const maxTtlDays = data?.max_ttl_days ?? 365
  const expiryOptions = EXPIRY_PRESETS.filter((days) => days <= maxTtlDays)
  if (expiryOptions.length === 0) {
    expiryOptions.push(maxTtlDays as (typeof EXPIRY_PRESETS)[number])
  }

  const handleOpenCreate = () => {
    setActionError(null)
    setTokenName('')
    const defaultScope = data?.available_scopes.includes('profile')
      ? ['profile']
      : data?.available_scopes.slice(0, 1) ?? []
    setSelectedScopes(defaultScope)
    setExpiryValue(String(expiryOptions.includes(30) ? 30 : expiryOptions[0]))
    setCreateOpen(true)
  }

  const toggleScope = (scope: string, checked: boolean) => {
    setSelectedScopes((prev) => {
      if (checked) {
        return prev.includes(scope) ? prev : [...prev, scope]
      }
      return prev.filter((item) => item !== scope)
    })
  }

  const handleCreateSubmit = (e: FormEvent) => {
    e.preventDefault()
    const trimmedName = tokenName.trim()
    if (!trimmedName || selectedScopes.length === 0) return
    const expiresInDays = expiryValue === 'never' ? null : Number(expiryValue)
    createMutation.mutate({
      name: trimmedName,
      scopes: selectedScopes,
      expires_in_days: expiresInDays,
    })
  }

  return (
    <div className="flex flex-col gap-4 min-w-0">
      <ProblemAlert
        error={actionError ?? (tokensQuery.error ? normalizeApiError(tokensQuery.error) : null)}
      />

      <Card>
        <CardHeader className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
          <div className="flex flex-col gap-1 min-w-0">
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyRound className="size-4 text-primary shrink-0" aria-hidden="true" />
              <span>{t('profile.tokens.title')}</span>
              <FieldHelp
                label={t('profile.help.patLabel')}
                content={t('profile.help.pat')}
              />
            </CardTitle>
            <CardDescription>{t('profile.tokens.description')}</CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {activeTokens.length > 0 ? (
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={isImpersonated || revokeAllMutation.isPending}
                onClick={() => setRevokeAllOpen(true)}
              >
                <Trash2 className="size-3.5" aria-hidden="true" />
                {t('profile.tokens.revokeAll')}
              </Button>
            ) : null}
            <Button
              type="button"
              size="sm"
              disabled={isImpersonated || !data?.enabled}
              onClick={handleOpenCreate}
            >
              <Plus className="size-3.5" aria-hidden="true" />
              {t('profile.tokens.createButton')}
            </Button>
          </div>
        </CardHeader>

        <CardContent className="flex flex-col gap-4">
          {data && !data.enabled ? (
            <Alert>
              <AlertTriangle className="size-4" aria-hidden="true" />
              <AlertTitle>{t('profile.tokens.disabledTitle')}</AlertTitle>
              <AlertDescription>{t('profile.tokens.disabledDesc')}</AlertDescription>
            </Alert>
          ) : null}

          {tokens.length === 0 ? (
            <EmptyState
              icon={<KeyRound className="size-5" aria-hidden="true" />}
              title={t('profile.tokens.emptyTitle')}
              description={t('profile.tokens.emptyDesc')}
            />
          ) : (
            <div className="divide-y rounded-xl border bg-background/50 overflow-hidden">
              {tokens.map((tok) => {
                const loc = normalizeLocationLabel(tok.last_used_location)
                return (
                  <div
                    key={tok.id}
                    className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 py-3.5 min-w-0"
                  >
                    <div className="flex flex-col gap-1.5 min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2 min-w-0">
                        <span className="font-medium text-sm truncate">{tok.name}</span>
                        <code
                          dir="ltr"
                          translate="no"
                          className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground"
                        >
                          {tok.token_prefix}…
                        </code>
                        <Badge
                          variant="outline"
                          className={cn('text-[10px] font-medium', statusBadgeClass(tok.status))}
                        >
                          {t(`profile.tokens.status.${tok.status}`, { defaultValue: tok.status })}
                        </Badge>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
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

                      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-muted-foreground">
                        <span>
                          {tok.expires_at
                            ? t('profile.tokens.expiresAt', {
                                date: formatDateTime(tok.expires_at, locale, false),
                              })
                            : t('profile.tokens.neverExpires')}
                        </span>
                        <span aria-hidden="true" className="text-border">
                          ·
                        </span>
                        <span>
                          {tok.last_used_at
                            ? t('profile.tokens.lastUsed', {
                                time: formatRelativeTime(tok.last_used_at, locale),
                              })
                            : t('profile.tokens.neverUsed')}
                        </span>
                        {tok.last_used_ip ? (
                          <>
                            <span aria-hidden="true" className="text-border">
                              ·
                            </span>
                            <code className="font-mono text-[11px]" translate="no">
                              {tok.last_used_ip}
                            </code>
                          </>
                        ) : null}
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
                        disabled={isImpersonated || revokeMutation.isPending}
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
        </CardContent>
      </Card>

      {/* Create PAT Dialog */}
      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="sm:max-w-lg max-h-[90dvh] overflow-y-auto overscroll-contain">
          <DialogHeader>
            <DialogTitle>{t('profile.tokens.createTitle')}</DialogTitle>
            <DialogDescription>{t('profile.tokens.createDesc')}</DialogDescription>
          </DialogHeader>

          <form onSubmit={handleCreateSubmit} className="flex flex-col gap-4">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="pat-name">{t('profile.tokens.nameLabel')}</Label>
              <Input
                id="pat-name"
                maxLength={100}
                required
                placeholder={t('profile.tokens.namePlaceholder')}
                value={tokenName}
                onChange={(e) => setTokenName(e.target.value)}
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="pat-expiry">{t('profile.tokens.expiryLabel')}</Label>
              <Select
                value={expiryValue}
                onValueChange={(v) => {
                  if (v) setExpiryValue(v)
                }}
              >
                <SelectTrigger id="pat-expiry">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {expiryOptions.map((days) => (
                    <SelectItem key={days} value={String(days)}>
                      {t('profile.tokens.expiryDays', { days })}
                    </SelectItem>
                  ))}
                  {data?.allow_non_expiring ? (
                    <SelectItem value="never">{t('profile.tokens.neverExpires')}</SelectItem>
                  ) : null}
                </SelectContent>
              </Select>
            </div>

            <div className="flex flex-col gap-2">
              <Label>{t('profile.tokens.scopesLabel')}</Label>
              <p className="text-xs text-muted-foreground">{t('profile.tokens.scopesHint')}</p>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 rounded-lg border bg-muted/20 p-3 max-h-48 overflow-y-auto">
                {(data?.available_scopes ?? []).map((scope) => {
                  const checked = selectedScopes.includes(scope)
                  return (
                    <label
                      key={scope}
                      className="flex items-center gap-2 text-xs cursor-pointer select-none"
                    >
                      <Checkbox
                        checked={checked}
                        onCheckedChange={(val) => toggleScope(scope, Boolean(val))}
                      />
                      <code className="font-mono" translate="no">
                        {scope}
                      </code>
                    </label>
                  )
                })}
              </div>
              {selectedScopes.length === 0 ? (
                <p className="text-xs text-destructive" role="alert">
                  {t('profile.tokens.scopesRequired')}
                </p>
              ) : null}
            </div>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                disabled={createMutation.isPending}
                onClick={() => setCreateOpen(false)}
              >
                {t('common.cancel')}
              </Button>
              <Button
                type="submit"
                disabled={
                  !tokenName.trim() || selectedScopes.length === 0 || createMutation.isPending
                }
              >
                {createMutation.isPending ? (
                  <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                ) : null}
                {t('profile.tokens.createSubmit')}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* One-time plaintext token reveal dialog */}
      <Dialog
        open={Boolean(revealedToken)}
        onOpenChange={(open) => {
          if (!open) setRevealedToken(null)
        }}
      >
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{t('profile.tokens.revealTitle')}</DialogTitle>
            <DialogDescription>
              {t('profile.tokens.revealDesc', { name: revealedToken?.name ?? '' })}
            </DialogDescription>
          </DialogHeader>

          <Alert variant="destructive">
            <AlertTriangle className="size-4" aria-hidden="true" />
            <AlertTitle>{t('profile.tokens.revealWarningTitle')}</AlertTitle>
            <AlertDescription>{t('profile.tokens.revealWarningDesc')}</AlertDescription>
          </Alert>

          {revealedToken ? (
            <SecretRevealField
              value={revealedToken.plaintext}
              copyKey="pat-plaintext"
              label={t('profile.tokens.tokenSecretLabel')}
              defaultRevealed
            />
          ) : null}

          <DialogFooter>
            <Button type="button" onClick={() => setRevealedToken(null)}>
              {t('common.done')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={Boolean(revokeTarget)}
        onOpenChange={(open) => {
          if (!open) setRevokeTarget(null)
        }}
        title={t('profile.tokens.revokeTitle')}
        description={t('profile.tokens.revokeConfirm', { name: revokeTarget?.name ?? '' })}
        confirmLabel={t('profile.tokens.revoke')}
        cancelLabel={t('common.cancel')}
        isPending={revokeMutation.isPending}
        onConfirm={() => {
          if (revokeTarget) revokeMutation.mutate(revokeTarget.id)
        }}
      />

      <ConfirmDialog
        open={revokeAllOpen}
        onOpenChange={setRevokeAllOpen}
        title={t('profile.tokens.revokeAllTitle')}
        description={t('profile.tokens.revokeAllConfirm', { count: activeTokens.length })}
        confirmLabel={t('profile.tokens.revokeAll')}
        cancelLabel={t('common.cancel')}
        isPending={revokeAllMutation.isPending}
        onConfirm={() => revokeAllMutation.mutate()}
      />

      <StepUpDialog
        open={Boolean(stepUpPrompt)}
        requiredAcr={stepUpPrompt?.requiredAcr}
        maxAgeSecs={stepUpPrompt?.maxAgeSecs}
        returnTo="/profile/security"
        onOpenChange={(open) => {
          if (!open) setStepUpPrompt(null)
        }}
        onSuccess={() => {
          const payload = stepUpPrompt?.payload
          setStepUpPrompt(null)
          if (payload) {
            createMutation.mutate(payload)
          }
        }}
      />
    </div>
  )
}
