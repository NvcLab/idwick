import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Check,
  Copy,
  KeyRound,
  Loader2,
  Plus,
  RotateCcw,
  Save,
  ShieldAlert,
  Trash2,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import {
  createDcrToken,
  deleteAdminGovernanceSettings,
  listDcrTokens,
  revokeDcrToken,
  upsertAdminGovernanceSettings,
  type AdminDcrTokenDto,
  type AdminGovernanceSettingsResponse,
} from '@/api/generated'
import { ProblemAlert } from '@/components/ProblemAlert'
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { FieldHelp } from '@/components/ui/field-help'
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
import { Switch } from '@/components/ui/switch'
import { toast } from '@/components/ui/toast'
import { UI_CONFIG_QUERY_KEY } from '@/lib/bootstrap-queries'
import { cn } from '@/lib/utils'

const ADMIN_GOVERNANCE_SETTINGS_QUERY_KEY = ['admin-governance-settings'] as const
const ADMIN_DCR_TOKENS_QUERY_KEY = ['admin-dcr-tokens'] as const

type DcrModeValue = 'disabled' | 'initial_access_token' | 'open'
type TtlPreset = '24h' | '7d' | '30d' | 'custom' | 'never'

function formatTimestamp(iso?: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString()
}

function statusBadgeVariant(status: string): 'default' | 'secondary' | 'destructive' | 'outline' {
  switch (status) {
    case 'active':
      return 'default'
    case 'revoked':
      return 'destructive'
    case 'expired':
    case 'used':
      return 'secondary'
    default:
      return 'outline'
  }
}

export function McpDcrSettingsSection({
  current,
  onError,
}: {
  current: AdminGovernanceSettingsResponse
  onError: (err: NormalizedApiError | null) => void
}) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()

  const initialMode: DcrModeValue =
    current.mcp_dcr_mode === 'initial_access_token' || current.mcp_dcr_mode === 'open'
      ? current.mcp_dcr_mode
      : 'disabled'

  const [dcrMode, setDcrMode] = useState<DcrModeValue>(initialMode)
  const [maxActiveClients, setMaxActiveClients] = useState(
    String(current.mcp_dcr_max_active_clients),
  )
  const [idleTtlDays, setIdleTtlDays] = useState(String(current.mcp_dcr_idle_ttl_days))
  const [rateLimitPerHour, setRateLimitPerHour] = useState(
    String(current.mcp_dcr_rate_limit_per_hour),
  )
  const [prmEnabled, setPrmEnabled] = useState(current.mcp_protected_resource_metadata_enabled)
  const [resetDialogOpen, setResetDialogOpen] = useState(false)

  // Initial Access Tokens state
  const [createOpen, setCreateOpen] = useState(false)
  const [tokenName, setTokenName] = useState('')
  const [ttlPreset, setTtlPreset] = useState<TtlPreset>('7d')
  const [customHours, setCustomHours] = useState('48')
  const [maxUses, setMaxUses] = useState('1')
  const [tokenFormError, setTokenFormError] = useState<NormalizedApiError | null>(null)
  const [revealedToken, setRevealedToken] = useState<{ name: string; value: string } | null>(null)
  const [copiedToken, setCopiedToken] = useState(false)
  const [revokeTarget, setRevokeTarget] = useState<AdminDcrTokenDto | null>(null)

  const parsedMaxActive = /^\d+$/.test(maxActiveClients.trim())
    ? Number(maxActiveClients.trim())
    : NaN
  const isMaxActiveValid =
    Number.isInteger(parsedMaxActive) && parsedMaxActive >= 1 && parsedMaxActive <= 10_000

  const parsedIdleTtl = /^\d+$/.test(idleTtlDays.trim()) ? Number(idleTtlDays.trim()) : NaN
  const isIdleTtlValid =
    Number.isInteger(parsedIdleTtl) && parsedIdleTtl >= 1 && parsedIdleTtl <= 365

  const parsedRateLimit = /^\d+$/.test(rateLimitPerHour.trim())
    ? Number(rateLimitPerHour.trim())
    : NaN
  const isRateLimitValid =
    Number.isInteger(parsedRateLimit) && parsedRateLimit >= 1 && parsedRateLimit <= 1000

  const tokensQuery = useQuery({
    queryKey: ADMIN_DCR_TOKENS_QUERY_KEY,
    queryFn: async ({ signal }) => {
      const res = await listDcrTokens({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data.tokens
    },
  })

  const saveMutation = useMutation({
    mutationFn: async () => {
      const res = await upsertAdminGovernanceSettings({
        registration_mode: current.registration_mode,
        allowed_email_domains: current.allowed_email_domains,
        allow_existing_users_outside_domains: current.allow_existing_users_outside_domains,
        sensitive_action_max_age_secs: current.sensitive_action_max_age_secs,
        security_alerts_enabled: current.security_alerts_enabled,
        security_alerts_revoke_link_ttl_secs: current.security_alerts_revoke_link_ttl_secs,
        security_alerts_cooldown_secs: current.security_alerts_cooldown_secs,
        privacy_data_export_enabled: current.privacy_data_export_enabled,
        privacy_account_deletion_mode: current.privacy_account_deletion_mode,
        privacy_deletion_grace_period_days: current.privacy_deletion_grace_period_days,
        pat_enabled: current.pat_enabled,
        pat_max_active_per_user: current.pat_max_active_per_user,
        pat_max_ttl_days: current.pat_max_ttl_days,
        pat_allow_non_expiring: current.pat_allow_non_expiring,
        pat_custom_scopes: current.pat_custom_scopes,
        mcp_dcr_mode: dcrMode,
        mcp_dcr_max_active_clients: parsedMaxActive,
        mcp_dcr_idle_ttl_days: parsedIdleTtl,
        mcp_dcr_rate_limit_per_hour: parsedRateLimit,
        mcp_protected_resource_metadata_enabled: prmEnabled,
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (saved) => {
      onError(null)
      queryClient.setQueryData(ADMIN_GOVERNANCE_SETTINGS_QUERY_KEY, saved)
      void queryClient.invalidateQueries({ queryKey: UI_CONFIG_QUERY_KEY })
      toast.success(t('admin.settings.mcp.saved'))
    },
    onError: (err) => onError(normalizeApiError(err)),
  })

  const resetMutation = useMutation({
    mutationFn: async () => {
      const res = await deleteAdminGovernanceSettings()
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (reverted) => {
      onError(null)
      setResetDialogOpen(false)
      queryClient.setQueryData(ADMIN_GOVERNANCE_SETTINGS_QUERY_KEY, reverted)
      void queryClient.invalidateQueries({ queryKey: UI_CONFIG_QUERY_KEY })
      toast.success(t('admin.settings.registration.resetSuccess'))
    },
    onError: (err) => {
      setResetDialogOpen(false)
      onError(normalizeApiError(err))
    },
  })

  const createTokenMutation = useMutation({
    mutationFn: async () => {
      let ttlSeconds: number | null = null
      if (ttlPreset === '24h') ttlSeconds = 86_400
      else if (ttlPreset === '7d') ttlSeconds = 7 * 86_400
      else if (ttlPreset === '30d') ttlSeconds = 30 * 86_400
      else if (ttlPreset === 'custom') {
        const hrs = Number(customHours.trim())
        ttlSeconds = Number.isFinite(hrs) && hrs > 0 ? Math.round(hrs * 3600) : 86_400
      }

      const trimmedUses = maxUses.trim()
      const parsedUses = trimmedUses ? Number(trimmedUses) : null

      const res = await createDcrToken({
        name: tokenName.trim(),
        max_uses: parsedUses,
        ttl_seconds: ttlSeconds,
      })
      if (res.status !== 201) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (created) => {
      setCreateOpen(false)
      setTokenFormError(null)
      setTokenName('')
      setMaxUses('1')
      setTtlPreset('7d')
      setCopiedToken(false)
      setRevealedToken({ name: created.metadata.name, value: created.token })
      void queryClient.invalidateQueries({ queryKey: ADMIN_DCR_TOKENS_QUERY_KEY })
      toast.success(t('admin.settings.mcp.tokens.createdToast'))
    },
    onError: (err) => setTokenFormError(normalizeApiError(err)),
  })

  const revokeTokenMutation = useMutation({
    mutationFn: async (tokenId: string) => {
      const res = await revokeDcrToken(tokenId)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      setRevokeTarget(null)
      void queryClient.invalidateQueries({ queryKey: ADMIN_DCR_TOKENS_QUERY_KEY })
      toast.success(t('admin.settings.mcp.tokens.revokedToast'))
    },
    onError: (err) => {
      setRevokeTarget(null)
      onError(normalizeApiError(err))
    },
  })

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (!isMaxActiveValid || !isIdleTtlValid || !isRateLimitValid) return
    saveMutation.mutate()
  }

  const handleCopyToken = async () => {
    if (!revealedToken) return
    try {
      await navigator.clipboard.writeText(revealedToken.value)
      setCopiedToken(true)
      setTimeout(() => setCopiedToken(false), 2000)
    } catch {
      toast.error(t('common.copyFailed', { defaultValue: 'Failed to copy' }))
    }
  }

  const modeOptions: { value: DcrModeValue; title: string; desc: string }[] = [
    {
      value: 'disabled',
      title: t('admin.settings.mcp.modes.disabled.title'),
      desc: t('admin.settings.mcp.modes.disabled.desc'),
    },
    {
      value: 'initial_access_token',
      title: t('admin.settings.mcp.modes.initialAccessToken.title'),
      desc: t('admin.settings.mcp.modes.initialAccessToken.desc'),
    },
    {
      value: 'open',
      title: t('admin.settings.mcp.modes.open.title'),
      desc: t('admin.settings.mcp.modes.open.desc'),
    },
  ]

  return (
    <div className="flex flex-col gap-6">
      <form
        onSubmit={handleSubmit}
        className="rounded-xl border bg-card p-5 sm:p-6 flex flex-col gap-5"
      >
        <div className="flex flex-col gap-1">
          <h2 className="text-base font-semibold tracking-tight">
            {t('admin.settings.mcp.title')}
          </h2>
          <p className="text-sm text-muted-foreground">{t('admin.settings.mcp.subtitle')}</p>
        </div>

        <div className="flex flex-col gap-2">
          <div className="flex items-center gap-1.5">
            <Label>{t('admin.settings.mcp.dcrModeLabel')}</Label>
            <FieldHelp
              label={t('admin.settings.help.dcrModeLabel')}
              content={t('admin.settings.help.dcrMode')}
            />
          </div>
          <div className="grid grid-cols-1 gap-2.5">
            {modeOptions.map((opt) => {
              const selected = dcrMode === opt.value
              return (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => setDcrMode(opt.value)}
                  className={cn(
                    'flex flex-col gap-1 rounded-lg border p-3.5 text-start transition-colors cursor-pointer',
                    selected
                      ? 'border-primary bg-primary/5 ring-1 ring-primary/30'
                      : 'border-border hover:bg-muted/40',
                  )}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-medium">{opt.title}</span>
                    <code className="text-[11px] font-mono text-muted-foreground" translate="no">
                      {opt.value}
                    </code>
                  </div>
                  <p className="text-xs text-muted-foreground leading-relaxed">{opt.desc}</p>
                </button>
              )
            })}
          </div>
        </div>

        <div className="flex items-center justify-between gap-4 rounded-lg border bg-muted/20 p-3.5">
          <div className="flex flex-col gap-0.5">
            <Label htmlFor="mcp-prm-enabled" className="text-sm font-medium">
              {t('admin.settings.mcp.prmEnabledLabel')}
            </Label>
            <p className="text-xs text-muted-foreground">
              {t('admin.settings.mcp.prmEnabledHint')}
            </p>
          </div>
          <Switch
            id="mcp-prm-enabled"
            checked={prmEnabled}
            onCheckedChange={setPrmEnabled}
          />
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="mcp-max-clients">{t('admin.settings.mcp.maxActiveClientsLabel')}</Label>
            <Input
              id="mcp-max-clients"
              type="number"
              min={1}
              max={10000}
              value={maxActiveClients}
              onChange={(e) => setMaxActiveClients(e.target.value)}
              className="font-mono text-sm"
            />
            {!isMaxActiveValid ? (
              <p className="text-xs text-destructive">
                {t('admin.settings.mcp.maxActiveClientsInvalid')}
              </p>
            ) : null}
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="mcp-idle-ttl">{t('admin.settings.mcp.idleTtlDaysLabel')}</Label>
            <Input
              id="mcp-idle-ttl"
              type="number"
              min={1}
              max={365}
              value={idleTtlDays}
              onChange={(e) => setIdleTtlDays(e.target.value)}
              className="font-mono text-sm"
            />
            {!isIdleTtlValid ? (
              <p className="text-xs text-destructive">
                {t('admin.settings.mcp.idleTtlDaysInvalid')}
              </p>
            ) : null}
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="mcp-rate-limit">{t('admin.settings.mcp.rateLimitLabel')}</Label>
            <Input
              id="mcp-rate-limit"
              type="number"
              min={1}
              max={1000}
              value={rateLimitPerHour}
              onChange={(e) => setRateLimitPerHour(e.target.value)}
              className="font-mono text-sm"
            />
            {!isRateLimitValid ? (
              <p className="text-xs text-destructive">
                {t('admin.settings.mcp.rateLimitInvalid')}
              </p>
            ) : null}
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={current.source !== 'database' || resetMutation.isPending}
            onClick={() => setResetDialogOpen(true)}
          >
            <RotateCcw className="size-3.5" aria-hidden="true" />
            {t('admin.settings.resetToConfig')}
          </Button>
          <Button
            type="submit"
            size="sm"
            disabled={
              saveMutation.isPending || !isMaxActiveValid || !isIdleTtlValid || !isRateLimitValid
            }
          >
            {saveMutation.isPending ? (
              <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <Save className="size-3.5" aria-hidden="true" />
            )}
            {t('common.save')}
          </Button>
        </div>
      </form>

      {/* RFC 7591 Initial Access Tokens Management */}
      <div className="rounded-xl border bg-card p-5 sm:p-6 flex flex-col gap-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex flex-col gap-1">
            <h3 className="text-base font-semibold tracking-tight flex items-center gap-2">
              <KeyRound className="size-4 text-primary" aria-hidden="true" />
              <span>{t('admin.settings.mcp.tokens.title')}</span>
              <FieldHelp
                label={t('admin.settings.help.initialAccessTokenLabel')}
                content={t('admin.settings.help.initialAccessToken')}
              />
            </h3>
            <p className="text-sm text-muted-foreground">
              {t('admin.settings.mcp.tokens.subtitle')}
            </p>
          </div>
          <Button
            type="button"
            size="sm"
            onClick={() => {
              setTokenFormError(null)
              setCreateOpen(true)
            }}
          >
            <Plus className="size-3.5" aria-hidden="true" />
            {t('admin.settings.mcp.tokens.createButton')}
          </Button>
        </div>

        {tokensQuery.isLoading ? (
          <div className="flex items-center gap-2 text-sm text-muted-foreground py-4">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            {t('common.loading')}
          </div>
        ) : tokensQuery.error ? (
          <ProblemAlert error={normalizeApiError(tokensQuery.error)} />
        ) : (tokensQuery.data?.length ?? 0) === 0 ? (
          <p className="text-sm text-muted-foreground py-4 text-center border border-dashed rounded-lg">
            {t('admin.settings.mcp.tokens.empty')}
          </p>
        ) : (
          <div className="divide-y rounded-lg border">
            {tokensQuery.data?.map((tok) => (
              <div
                key={tok.id}
                className="flex flex-wrap items-center justify-between gap-3 p-3.5"
              >
                <div className="flex flex-col gap-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium text-sm truncate">{tok.name}</span>
                    <Badge variant={statusBadgeVariant(tok.status)} className="text-[11px]">
                      {t(`admin.settings.mcp.tokens.status.${tok.status}`, {
                        defaultValue: tok.status,
                      })}
                    </Badge>
                    <code
                      className="text-[11px] font-mono text-muted-foreground bg-muted/50 px-1.5 py-0.5 rounded"
                      translate="no"
                    >
                      {tok.token_prefix}…
                    </code>
                  </div>
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
                    <span>
                      {t('admin.settings.mcp.tokens.usesLabel')}:{' '}
                      <strong className="font-mono text-foreground">
                        {tok.uses_count}
                        {tok.max_uses != null ? ` / ${tok.max_uses}` : ' / ∞'}
                      </strong>
                    </span>
                    <span>
                      {t('admin.settings.mcp.tokens.expiresLabel')}:{' '}
                      {tok.expires_at
                        ? formatTimestamp(tok.expires_at)
                        : t('admin.settings.mcp.tokens.neverExpires')}
                    </span>
                    {tok.last_used_at ? (
                      <span>
                        {t('admin.settings.mcp.tokens.lastUsedLabel')}:{' '}
                        {formatTimestamp(tok.last_used_at)}
                      </span>
                    ) : null}
                  </div>
                </div>
                {tok.status === 'active' ? (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="text-destructive hover:text-destructive"
                    onClick={() => setRevokeTarget(tok)}
                  >
                    <Trash2 className="size-3.5" aria-hidden="true" />
                    {t('admin.settings.mcp.tokens.revokeButton')}
                  </Button>
                ) : null}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Create Initial Access Token Dialog */}
      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t('admin.settings.mcp.tokens.createTitle')}</DialogTitle>
            <DialogDescription>{t('admin.settings.mcp.tokens.createDesc')}</DialogDescription>
          </DialogHeader>
          <ProblemAlert error={tokenFormError} />
          <form
            className="flex flex-col gap-4"
            onSubmit={(e) => {
              e.preventDefault()
              if (!tokenName.trim()) return
              createTokenMutation.mutate()
            }}
          >
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="dcr-token-name">{t('admin.settings.mcp.tokens.nameLabel')}</Label>
              <Input
                id="dcr-token-name"
                value={tokenName}
                onChange={(e) => setTokenName(e.target.value)}
                placeholder={t('admin.settings.mcp.tokens.namePlaceholder')}
                maxLength={100}
                required
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="dcr-token-ttl">{t('admin.settings.mcp.tokens.ttlLabel')}</Label>
                <Select
                  value={ttlPreset}
                  onValueChange={(v) => {
                    if (v) setTtlPreset(v as TtlPreset)
                  }}
                >
                  <SelectTrigger id="dcr-token-ttl">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="24h">{t('admin.settings.mcp.tokens.ttl24h')}</SelectItem>
                    <SelectItem value="7d">{t('admin.settings.mcp.tokens.ttl7d')}</SelectItem>
                    <SelectItem value="30d">{t('admin.settings.mcp.tokens.ttl30d')}</SelectItem>
                    <SelectItem value="custom">
                      {t('admin.settings.mcp.tokens.ttlCustom')}
                    </SelectItem>
                    <SelectItem value="never">
                      {t('admin.settings.mcp.tokens.neverExpires')}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="dcr-token-max-uses">
                  {t('admin.settings.mcp.tokens.maxUsesLabel')}
                </Label>
                <Input
                  id="dcr-token-max-uses"
                  type="number"
                  min={1}
                  max={1000}
                  value={maxUses}
                  onChange={(e) => setMaxUses(e.target.value)}
                  placeholder={t('admin.settings.mcp.tokens.maxUsesPlaceholder')}
                  className="font-mono text-sm"
                />
              </div>
            </div>

            {ttlPreset === 'custom' ? (
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="dcr-token-custom-hours">
                  {t('admin.settings.mcp.tokens.customHoursLabel')}
                </Label>
                <Input
                  id="dcr-token-custom-hours"
                  type="number"
                  min={1}
                  max={8760}
                  value={customHours}
                  onChange={(e) => setCustomHours(e.target.value)}
                  className="font-mono text-sm"
                />
              </div>
            ) : null}

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setCreateOpen(false)}
                disabled={createTokenMutation.isPending}
              >
                {t('common.cancel')}
              </Button>
              <Button
                type="submit"
                disabled={createTokenMutation.isPending || !tokenName.trim()}
              >
                {createTokenMutation.isPending ? (
                  <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
                ) : null}
                {t('admin.settings.mcp.tokens.createButton')}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* One-Time Copy Secret Dialog */}
      <Dialog open={revealedToken !== null} onOpenChange={(o) => !o && setRevealedToken(null)}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <ShieldAlert className="size-4 text-primary" aria-hidden="true" />
              {t('admin.settings.mcp.tokens.revealedTitle')}
            </DialogTitle>
            <DialogDescription>{t('admin.settings.mcp.tokens.revealedDesc')}</DialogDescription>
          </DialogHeader>
          {revealedToken ? (
            <div className="flex flex-col gap-3">
              <div className="flex items-center gap-2 rounded-lg border bg-muted/40 p-3">
                <code className="flex-1 font-mono text-xs break-all select-all" translate="no">
                  {revealedToken.value}
                </code>
                <Button type="button" variant="outline" size="sm" onClick={handleCopyToken}>
                  {copiedToken ? (
                    <Check className="size-3.5 text-primary" aria-hidden="true" />
                  ) : (
                    <Copy className="size-3.5" aria-hidden="true" />
                  )}
                  {copiedToken ? t('common.copied') : t('common.copy')}
                </Button>
              </div>
            </div>
          ) : null}
          <DialogFooter>
            <Button type="button" onClick={() => setRevealedToken(null)}>
              {t('common.done', { defaultValue: 'Done' })}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Revoke Token Confirmation */}
      <AlertDialog
        open={revokeTarget !== null}
        onOpenChange={(o) => !o && setRevokeTarget(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('admin.settings.mcp.tokens.revokeTitle')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('admin.settings.mcp.tokens.revokeDesc', { name: revokeTarget?.name ?? '' })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={revokeTokenMutation.isPending}>
              {t('common.cancel')}
            </AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              disabled={revokeTokenMutation.isPending}
              onClick={() => {
                if (revokeTarget) revokeTokenMutation.mutate(revokeTarget.id)
              }}
            >
              {t('admin.settings.mcp.tokens.revokeButton')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Reset to Config Confirmation */}
      <AlertDialog open={resetDialogOpen} onOpenChange={setResetDialogOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('admin.settings.resetConfirmTitle')}</AlertDialogTitle>
            <AlertDialogDescription>{t('admin.settings.resetConfirmDesc')}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={resetMutation.isPending}>
              {t('common.cancel')}
            </AlertDialogCancel>
            <AlertDialogAction
              onClick={() => resetMutation.mutate()}
              disabled={resetMutation.isPending}
            >
              {resetMutation.isPending ? (
                <Loader2 className="size-4 animate-spin" aria-hidden="true" />
              ) : null}
              {t('admin.settings.resetToConfig')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
