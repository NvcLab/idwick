import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Bell,
  Cpu,
  Database,
  KeyRound,
  Loader2,
  Plus,
  RotateCcw,
  Save,
  Shield,
  ShieldCheck,
  X,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import {
  deleteAdminGovernanceSettings,
  getAdminGovernanceSettings,
  upsertAdminGovernanceSettings,
  type AdminGovernanceSettingsResponse,
} from '@/api/generated'
import { PageSkeleton } from '@/components/feedback/PageSkeleton'
import { McpDcrSettingsSection } from '@/features/admin/settings/McpDcrSettingsSection'
import { PageHeader } from '@/components/layout/PagePrimitives'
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
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Separator } from '@/components/ui/separator'
import { Switch } from '@/components/ui/switch'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { toast } from '@/components/ui/toast'
import { UI_CONFIG_QUERY_KEY } from '@/lib/bootstrap-queries'

const ADMIN_GOVERNANCE_SETTINGS_QUERY_KEY = ['admin-governance-settings'] as const

function RegistrationGovernanceForm({
  current,
  onError,
}: {
  current: AdminGovernanceSettingsResponse
  onError: (err: NormalizedApiError | null) => void
}) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()

  const [registrationMode, setRegistrationMode] = useState(current.registration_mode)
  const [domains, setDomains] = useState<string[]>(current.allowed_email_domains)
  const [domainInput, setDomainInput] = useState('')
  const [allowExistingOutside, setAllowExistingOutside] = useState(
    current.allow_existing_users_outside_domains,
  )
  const [resetDialogOpen, setResetDialogOpen] = useState(false)

  const addDomainsFromInput = () => {
    const parts = domainInput
      .split(/[\s,;]+/)
      .map((item) => item.trim().toLowerCase())
      .filter((item) => item.length > 0)
    if (parts.length === 0) return
    setDomains((prev) => {
      const next = [...prev]
      for (const domain of parts) {
        if (!next.includes(domain)) {
          next.push(domain)
        }
      }
      return next
    })
    setDomainInput('')
  }

  const removeDomain = (target: string) => {
    setDomains((prev) => prev.filter((item) => item !== target))
  }

  const saveMutation = useMutation({
    mutationFn: async (effectiveDomains: string[]) => {
      const res = await upsertAdminGovernanceSettings({
        registration_mode: registrationMode,
        allowed_email_domains: effectiveDomains,
        allow_existing_users_outside_domains: allowExistingOutside,
        sensitive_action_max_age_secs: current.sensitive_action_max_age_secs,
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
      toast.success(t('admin.settings.registration.saved'))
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

  const handleSave = (e: FormEvent) => {
    e.preventDefault()
    const pendingParts = domainInput
      .split(/[\s,;]+/)
      .map((item) => item.trim().toLowerCase())
      .filter((item) => item.length > 0)
    const mergedDomains = [...domains]
    for (const part of pendingParts) {
      if (!mergedDomains.includes(part)) {
        mergedDomains.push(part)
      }
    }
    if (pendingParts.length > 0) {
      setDomains(mergedDomains)
      setDomainInput('')
    }
    saveMutation.mutate(mergedDomains)
  }

  return (
    <>
      <form
        onSubmit={handleSave}
        className="rounded-xl border bg-card p-5 sm:p-6 flex flex-col gap-5"
      >
        <div className="flex flex-col gap-1.5">
          <div className="flex items-center gap-1.5">
            <Label htmlFor="governance-registration-mode">
              {t('admin.settings.registration.modeLabel')}
            </Label>
            <FieldHelp
              label={t('admin.settings.help.inviteOnlyLabel')}
              content={t('admin.settings.help.inviteOnly')}
            />
          </div>
          <Select
            value={registrationMode}
            onValueChange={(value) => {
              if (value) setRegistrationMode(value)
            }}
          >
            <SelectTrigger id="governance-registration-mode" className="w-full sm:max-w-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="open">
                {t('admin.settings.registration.modes.open')}
              </SelectItem>
              <SelectItem value="invite_only">
                {t('admin.settings.registration.modes.invite_only')}
              </SelectItem>
              <SelectItem value="closed">
                {t('admin.settings.registration.modes.closed')}
              </SelectItem>
            </SelectContent>
          </Select>
          <p className="text-xs text-muted-foreground">
            {t(`admin.settings.registration.modeHints.${registrationMode}`, {
              defaultValue: t('admin.settings.registration.modeHints.open'),
            })}
          </p>
        </div>

        <Separator />

        <div className="flex flex-col gap-2">
          <div>
            <Label htmlFor="governance-domain-input">
              {t('admin.settings.registration.allowedDomainsLabel')}
            </Label>
            <p className="mt-0.5 text-xs text-muted-foreground">
              {t('admin.settings.registration.allowedDomainsHint')}
            </p>
          </div>

          <div className="flex flex-col sm:flex-row gap-2">
            <Input
              id="governance-domain-input"
              placeholder={t('admin.settings.registration.allowedDomainsPlaceholder')}
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault()
                  addDomainsFromInput()
                }
              }}
              className="flex-1 font-mono text-sm"
            />
            <Button
              type="button"
              variant="secondary"
              onClick={addDomainsFromInput}
              disabled={domainInput.trim().length === 0}
            >
              <Plus className="size-4" aria-hidden="true" />
              {t('admin.settings.registration.addDomain')}
            </Button>
          </div>

          {domains.length > 0 ? (
            <div className="flex flex-wrap gap-1.5 pt-1">
              {domains.map((domain) => (
                <Badge
                  key={domain}
                  variant="secondary"
                  className="font-mono text-xs gap-1 ps-2.5 pe-1 py-1"
                >
                  <span>{domain}</span>
                  <button
                    type="button"
                    onClick={() => removeDomain(domain)}
                    aria-label={t('admin.settings.registration.removeDomain', { domain })}
                    className="inline-flex size-4 items-center justify-center rounded-sm text-muted-foreground hover:bg-muted hover:text-foreground cursor-pointer"
                  >
                    <X className="size-3" aria-hidden="true" />
                  </button>
                </Badge>
              ))}
            </div>
          ) : (
            <p className="text-xs italic text-muted-foreground">
              {t('admin.settings.registration.allowedDomainsEmpty')}
            </p>
          )}
        </div>

        <Separator />

        <div className="flex items-center justify-between gap-4">
          <div className="flex flex-col gap-0.5">
            <Label htmlFor="governance-allow-existing" className="text-sm font-medium">
              {t('admin.settings.registration.allowExistingLabel')}
            </Label>
            <p className="text-xs text-muted-foreground">
              {t('admin.settings.registration.allowExistingHint')}
            </p>
          </div>
          <Switch
            id="governance-allow-existing"
            checked={allowExistingOutside}
            onCheckedChange={setAllowExistingOutside}
          />
        </div>

        <Separator />

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            {current.source === 'database' ? (
              <Button
                type="button"
                variant="outline"
                onClick={() => setResetDialogOpen(true)}
                disabled={resetMutation.isPending || saveMutation.isPending}
              >
                <RotateCcw className="size-4" aria-hidden="true" />
                {t('admin.settings.resetToConfig')}
              </Button>
            ) : null}
          </div>

          <Button type="submit" disabled={saveMutation.isPending || resetMutation.isPending}>
            {saveMutation.isPending ? (
              <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            ) : (
              <Save className="size-4" aria-hidden="true" />
            )}
            {t('common.save')}
          </Button>
        </div>
      </form>

      <AlertDialog open={resetDialogOpen} onOpenChange={setResetDialogOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('admin.settings.resetConfirmTitle')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('admin.settings.resetConfirmDesc')}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('common.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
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
    </>
  )
}

const STEP_UP_MAX_AGE_PRESETS = [0, 300, 900, 3600] as const

function SecurityStepUpForm({
  current,
  onError,
}: {
  current: AdminGovernanceSettingsResponse
  onError: (err: NormalizedApiError | null) => void
}) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()

  const [maxAgeSecs, setMaxAgeSecs] = useState(String(current.sensitive_action_max_age_secs))
  const [resetDialogOpen, setResetDialogOpen] = useState(false)

  const parsedValue = /^\d+$/.test(maxAgeSecs.trim()) ? Number(maxAgeSecs.trim()) : NaN
  const isValid = Number.isInteger(parsedValue) && parsedValue >= 0 && parsedValue <= 86400

  const saveMutation = useMutation({
    mutationFn: async (secs: number) => {
      const res = await upsertAdminGovernanceSettings({
        registration_mode: current.registration_mode,
        allowed_email_domains: current.allowed_email_domains,
        allow_existing_users_outside_domains: current.allow_existing_users_outside_domains,
        sensitive_action_max_age_secs: secs,
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (saved) => {
      onError(null)
      queryClient.setQueryData(ADMIN_GOVERNANCE_SETTINGS_QUERY_KEY, saved)
      toast.success(t('admin.settings.security.saved'))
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
      toast.success(t('admin.settings.registration.resetSuccess'))
    },
    onError: (err) => {
      setResetDialogOpen(false)
      onError(normalizeApiError(err))
    },
  })

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (!isValid) return
    saveMutation.mutate(parsedValue)
  }

  return (
    <>
      <form
        onSubmit={handleSubmit}
        className="rounded-xl border bg-card p-5 sm:p-6 flex flex-col gap-5"
      >
        <div className="flex flex-col gap-1.5">
          <div className="flex items-center gap-1.5">
            <Label htmlFor="governance-sensitive-max-age">
              {t('admin.settings.security.sensitiveMaxAgeLabel')}
            </Label>
            <FieldHelp
              label={t('admin.settings.help.stepUpAuthLabel')}
              content={t('admin.settings.help.stepUpAuth')}
            />
          </div>
          <p className="text-xs text-muted-foreground">
            {t('admin.settings.security.sensitiveMaxAgeHint')}
          </p>

          <div className="flex flex-wrap gap-1.5 pt-1">
            {STEP_UP_MAX_AGE_PRESETS.map((preset) => (
              <Button
                key={preset}
                type="button"
                size="sm"
                variant={parsedValue === preset ? 'default' : 'outline'}
                onClick={() => setMaxAgeSecs(String(preset))}
              >
                {t(`admin.settings.security.presets.${preset}`)}
              </Button>
            ))}
          </div>

          <div className="flex items-center gap-2 pt-2 max-w-xs">
            <Input
              id="governance-sensitive-max-age"
              type="number"
              min={0}
              max={86400}
              step={1}
              value={maxAgeSecs}
              onChange={(e) => setMaxAgeSecs(e.target.value)}
              className="font-mono"
            />
            <span className="text-xs text-muted-foreground shrink-0">
              {t('admin.settings.security.secondsUnit')}
            </span>
          </div>
          {!isValid ? (
            <p className="text-xs text-destructive">
              {t('admin.settings.security.invalidRange')}
            </p>
          ) : null}
        </div>

        <Separator />

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            {current.source === 'database' ? (
              <Button
                type="button"
                variant="outline"
                onClick={() => setResetDialogOpen(true)}
                disabled={resetMutation.isPending || saveMutation.isPending}
              >
                <RotateCcw className="size-4" aria-hidden="true" />
                {t('admin.settings.resetToConfig')}
              </Button>
            ) : null}
          </div>

          <Button
            type="submit"
            disabled={!isValid || saveMutation.isPending || resetMutation.isPending}
          >
            {saveMutation.isPending ? (
              <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            ) : (
              <Save className="size-4" aria-hidden="true" />
            )}
            {t('common.save')}
          </Button>
        </div>
      </form>

      <AlertDialog open={resetDialogOpen} onOpenChange={setResetDialogOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('admin.settings.resetConfirmTitle')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('admin.settings.resetConfirmDesc')}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('common.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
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
    </>
  )
}

const REVOKE_LINK_TTL_PRESETS = [3600, 86400, 604800] as const
const ALERT_COOLDOWN_PRESETS = [0, 300, 900, 3600] as const

function SecurityAlertsForm({
  current,
  onError,
}: {
  current: AdminGovernanceSettingsResponse
  onError: (err: NormalizedApiError | null) => void
}) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()

  const [enabled, setEnabled] = useState(current.security_alerts_enabled)
  const [revokeLinkTtlSecs, setRevokeLinkTtlSecs] = useState(
    String(current.security_alerts_revoke_link_ttl_secs),
  )
  const [cooldownSecs, setCooldownSecs] = useState(String(current.security_alerts_cooldown_secs))
  const [resetDialogOpen, setResetDialogOpen] = useState(false)

  const parsedTtl = /^\d+$/.test(revokeLinkTtlSecs.trim()) ? Number(revokeLinkTtlSecs.trim()) : NaN
  const parsedCooldown = /^\d+$/.test(cooldownSecs.trim()) ? Number(cooldownSecs.trim()) : NaN
  const isTtlValid = Number.isInteger(parsedTtl) && parsedTtl >= 300 && parsedTtl <= 604800
  const isCooldownValid =
    Number.isInteger(parsedCooldown) && parsedCooldown >= 0 && parsedCooldown <= 86400
  const isValid = isTtlValid && isCooldownValid

  const saveMutation = useMutation({
    mutationFn: async () => {
      const res = await upsertAdminGovernanceSettings({
        registration_mode: current.registration_mode,
        allowed_email_domains: current.allowed_email_domains,
        allow_existing_users_outside_domains: current.allow_existing_users_outside_domains,
        sensitive_action_max_age_secs: current.sensitive_action_max_age_secs,
        security_alerts_enabled: enabled,
        security_alerts_revoke_link_ttl_secs: parsedTtl,
        security_alerts_cooldown_secs: parsedCooldown,
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (saved) => {
      onError(null)
      queryClient.setQueryData(ADMIN_GOVERNANCE_SETTINGS_QUERY_KEY, saved)
      toast.success(t('admin.settings.alerts.saved'))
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
      toast.success(t('admin.settings.registration.resetSuccess'))
    },
    onError: (err) => {
      setResetDialogOpen(false)
      onError(normalizeApiError(err))
    },
  })

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (!isValid) return
    saveMutation.mutate()
  }

  return (
    <>
      <form
        onSubmit={handleSubmit}
        className="rounded-xl border bg-card p-5 sm:p-6 flex flex-col gap-5"
      >
        <div className="flex items-start justify-between gap-4">
          <div className="flex flex-col gap-1">
            <Label htmlFor="governance-alerts-enabled" className="cursor-pointer">
              {t('admin.settings.alerts.enabledLabel')}
            </Label>
            <p className="text-xs text-muted-foreground">
              {t('admin.settings.alerts.enabledHint')}
            </p>
          </div>
          <Switch
            id="governance-alerts-enabled"
            checked={enabled}
            onCheckedChange={setEnabled}
          />
        </div>

        <Separator />

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="governance-alerts-revoke-ttl">
            {t('admin.settings.alerts.revokeLinkTtlLabel')}
          </Label>
          <p className="text-xs text-muted-foreground">
            {t('admin.settings.alerts.revokeLinkTtlHint')}
          </p>
          <div className="flex flex-wrap gap-1.5 pt-1">
            {REVOKE_LINK_TTL_PRESETS.map((preset) => (
              <Button
                key={preset}
                type="button"
                size="sm"
                variant={parsedTtl === preset ? 'default' : 'outline'}
                onClick={() => setRevokeLinkTtlSecs(String(preset))}
              >
                {t(`admin.settings.alerts.ttlPresets.${preset}`)}
              </Button>
            ))}
          </div>
          <div className="flex items-center gap-2 pt-2 max-w-xs">
            <Input
              id="governance-alerts-revoke-ttl"
              type="number"
              min={300}
              max={604800}
              step={1}
              value={revokeLinkTtlSecs}
              onChange={(e) => setRevokeLinkTtlSecs(e.target.value)}
              className="font-mono"
            />
            <span className="text-xs text-muted-foreground shrink-0">
              {t('admin.settings.security.secondsUnit')}
            </span>
          </div>
          {!isTtlValid ? (
            <p className="text-xs text-destructive">
              {t('admin.settings.alerts.invalidTtlRange')}
            </p>
          ) : null}
        </div>

        <Separator />

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="governance-alerts-cooldown">
            {t('admin.settings.alerts.cooldownLabel')}
          </Label>
          <p className="text-xs text-muted-foreground">
            {t('admin.settings.alerts.cooldownHint')}
          </p>
          <div className="flex flex-wrap gap-1.5 pt-1">
            {ALERT_COOLDOWN_PRESETS.map((preset) => (
              <Button
                key={preset}
                type="button"
                size="sm"
                variant={parsedCooldown === preset ? 'default' : 'outline'}
                onClick={() => setCooldownSecs(String(preset))}
              >
                {t(`admin.settings.security.presets.${preset}`)}
              </Button>
            ))}
          </div>
          <div className="flex items-center gap-2 pt-2 max-w-xs">
            <Input
              id="governance-alerts-cooldown"
              type="number"
              min={0}
              max={86400}
              step={1}
              value={cooldownSecs}
              onChange={(e) => setCooldownSecs(e.target.value)}
              className="font-mono"
            />
            <span className="text-xs text-muted-foreground shrink-0">
              {t('admin.settings.security.secondsUnit')}
            </span>
          </div>
          {!isCooldownValid ? (
            <p className="text-xs text-destructive">
              {t('admin.settings.security.invalidRange')}
            </p>
          ) : null}
        </div>

        <Separator />

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            {current.source === 'database' ? (
              <Button
                type="button"
                variant="outline"
                onClick={() => setResetDialogOpen(true)}
                disabled={resetMutation.isPending || saveMutation.isPending}
              >
                <RotateCcw className="size-4" aria-hidden="true" />
                {t('admin.settings.resetToConfig')}
              </Button>
            ) : null}
          </div>

          <Button
            type="submit"
            disabled={!isValid || saveMutation.isPending || resetMutation.isPending}
          >
            {saveMutation.isPending ? (
              <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            ) : (
              <Save className="size-4" aria-hidden="true" />
            )}
            {t('common.save')}
          </Button>
        </div>
      </form>

      <AlertDialog open={resetDialogOpen} onOpenChange={setResetDialogOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('admin.settings.resetConfirmTitle')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('admin.settings.resetConfirmDesc')}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('common.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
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
    </>
  )
}

function PrivacySettingsForm({
  current,
  onError,
}: {
  current: AdminGovernanceSettingsResponse
  onError: (err: NormalizedApiError | null) => void
}) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()

  const [dataExportEnabled, setDataExportEnabled] = useState(current.privacy_data_export_enabled)
  const [deletionMode, setDeletionMode] = useState(current.privacy_account_deletion_mode)
  const [gracePeriodDays, setGracePeriodDays] = useState(
    String(current.privacy_deletion_grace_period_days),
  )
  const [resetDialogOpen, setResetDialogOpen] = useState(false)

  const parsedDays = /^\d+$/.test(gracePeriodDays.trim()) ? Number(gracePeriodDays.trim()) : NaN
  const isDaysValid = Number.isInteger(parsedDays) && parsedDays >= 1 && parsedDays <= 90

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
        privacy_data_export_enabled: dataExportEnabled,
        privacy_account_deletion_mode: deletionMode,
        privacy_deletion_grace_period_days: parsedDays,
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
      toast.success(t('admin.settings.privacy.saved'))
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

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (!isDaysValid) return
    saveMutation.mutate()
  }

  return (
    <>
      <form
        onSubmit={handleSubmit}
        className="rounded-xl border bg-card p-5 sm:p-6 flex flex-col gap-5"
      >
        <div className="flex items-start justify-between gap-4">
          <div className="flex flex-col gap-1">
            <Label htmlFor="governance-privacy-export" className="cursor-pointer">
              {t('admin.settings.privacy.dataExportLabel')}
            </Label>
            <p className="text-xs text-muted-foreground">
              {t('admin.settings.privacy.dataExportHint')}
            </p>
          </div>
          <Switch
            id="governance-privacy-export"
            checked={dataExportEnabled}
            onCheckedChange={setDataExportEnabled}
          />
        </div>

        <Separator />

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="governance-privacy-deletion-mode">
            {t('admin.settings.privacy.deletionModeLabel')}
          </Label>
          <p className="text-xs text-muted-foreground">
            {t('admin.settings.privacy.deletionModeHint')}
          </p>
          <div className="pt-1 max-w-sm">
            <Select value={deletionMode} onValueChange={(v) => setDeletionMode(v ?? 'disabled')}>
              <SelectTrigger id="governance-privacy-deletion-mode">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="disabled">
                  {t('admin.settings.privacy.modes.disabled')}
                </SelectItem>
                <SelectItem value="grace_period">
                  {t('admin.settings.privacy.modes.grace_period')}
                </SelectItem>
                <SelectItem value="immediate">
                  {t('admin.settings.privacy.modes.immediate')}
                </SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>

        {deletionMode === 'grace_period' ? (
          <>
            <Separator />
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="governance-privacy-grace-days">
                {t('admin.settings.privacy.gracePeriodLabel')}
              </Label>
              <p className="text-xs text-muted-foreground">
                {t('admin.settings.privacy.gracePeriodHint')}
              </p>
              <div className="flex items-center gap-2 pt-1 max-w-xs">
                <Input
                  id="governance-privacy-grace-days"
                  type="number"
                  min={1}
                  max={90}
                  step={1}
                  value={gracePeriodDays}
                  onChange={(e) => setGracePeriodDays(e.target.value)}
                  className="font-mono"
                />
                <span className="text-xs text-muted-foreground shrink-0">
                  {t('admin.settings.privacy.daysUnit')}
                </span>
              </div>
              {!isDaysValid ? (
                <p className="text-xs text-destructive" role="alert">
                  {t('admin.settings.privacy.gracePeriodInvalid')}
                </p>
              ) : null}
            </div>
          </>
        ) : null}

        <Separator />

        <div className="flex flex-wrap items-center justify-between gap-3">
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

          <Button type="submit" disabled={!isDaysValid || saveMutation.isPending}>
            {saveMutation.isPending ? (
              <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            ) : (
              <Save className="size-4" aria-hidden="true" />
            )}
            {t('common.save')}
          </Button>
        </div>
      </form>

      <AlertDialog open={resetDialogOpen} onOpenChange={setResetDialogOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('admin.settings.resetConfirmTitle')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('admin.settings.resetConfirmDesc')}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('common.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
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
    </>
  )
}

const PAT_SCOPE_PATTERN = /^[a-z0-9:._-]{1,64}$/

function PatSettingsForm({
  current,
  onError,
}: {
  current: AdminGovernanceSettingsResponse
  onError: (err: NormalizedApiError | null) => void
}) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()

  const [enabled, setEnabled] = useState(current.pat_enabled)
  const [maxActive, setMaxActive] = useState(String(current.pat_max_active_per_user))
  const [maxTtlDays, setMaxTtlDays] = useState(String(current.pat_max_ttl_days))
  const [allowNonExpiring, setAllowNonExpiring] = useState(current.pat_allow_non_expiring)
  const [customScopes, setCustomScopes] = useState<string[]>(current.pat_custom_scopes)
  const [scopeInput, setScopeInput] = useState('')
  const [scopeInputError, setScopeInputError] = useState<string | null>(null)
  const [resetDialogOpen, setResetDialogOpen] = useState(false)

  const parsedMaxActive = /^\d+$/.test(maxActive.trim()) ? Number(maxActive.trim()) : NaN
  const isMaxActiveValid =
    Number.isInteger(parsedMaxActive) && parsedMaxActive >= 1 && parsedMaxActive <= 500
  const parsedMaxTtl = /^\d+$/.test(maxTtlDays.trim()) ? Number(maxTtlDays.trim()) : NaN
  const isMaxTtlValid =
    Number.isInteger(parsedMaxTtl) && parsedMaxTtl >= 1 && parsedMaxTtl <= 3650

  const addCustomScope = () => {
    const trimmed = scopeInput.trim()
    if (!trimmed) return
    if (!PAT_SCOPE_PATTERN.test(trimmed)) {
      setScopeInputError(t('admin.settings.pat.scopeInvalid'))
      return
    }
    setScopeInputError(null)
    if (!customScopes.includes(trimmed)) {
      setCustomScopes((prev) => [...prev, trimmed])
    }
    setScopeInput('')
  }

  const removeCustomScope = (scope: string) => {
    setCustomScopes((prev) => prev.filter((item) => item !== scope))
  }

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
        pat_enabled: enabled,
        pat_max_active_per_user: parsedMaxActive,
        pat_max_ttl_days: parsedMaxTtl,
        pat_allow_non_expiring: allowNonExpiring,
        pat_custom_scopes: customScopes,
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
      toast.success(t('admin.settings.pat.saved'))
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

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (!isMaxActiveValid || !isMaxTtlValid) return
    saveMutation.mutate()
  }

  return (
    <>
      <form
        onSubmit={handleSubmit}
        className="rounded-xl border bg-card p-5 sm:p-6 flex flex-col gap-5"
      >
        <div className="flex items-start justify-between gap-4">
          <div className="flex flex-col gap-1">
            <div className="flex items-center gap-1.5">
              <Label htmlFor="governance-pat-enabled" className="cursor-pointer">
                {t('admin.settings.pat.enabledLabel')}
              </Label>
              <FieldHelp
                label={t('admin.settings.help.patLabel')}
                content={t('admin.settings.help.pat')}
              />
            </div>
            <p className="text-xs text-muted-foreground">
              {t('admin.settings.pat.enabledHint')}
            </p>
          </div>
          <Switch
            id="governance-pat-enabled"
            checked={enabled}
            onCheckedChange={setEnabled}
          />
        </div>

        <Separator />

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="governance-pat-max-active">
              {t('admin.settings.pat.maxActiveLabel')}
            </Label>
            <Input
              id="governance-pat-max-active"
              type="number"
              min={1}
              max={500}
              step={1}
              value={maxActive}
              onChange={(e) => setMaxActive(e.target.value)}
              className="font-mono"
            />
            {!isMaxActiveValid ? (
              <p className="text-xs text-destructive" role="alert">
                {t('admin.settings.pat.maxActiveInvalid')}
              </p>
            ) : null}
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="governance-pat-max-ttl">
              {t('admin.settings.pat.maxTtlLabel')}
            </Label>
            <Input
              id="governance-pat-max-ttl"
              type="number"
              min={1}
              max={3650}
              step={1}
              value={maxTtlDays}
              onChange={(e) => setMaxTtlDays(e.target.value)}
              className="font-mono"
            />
            {!isMaxTtlValid ? (
              <p className="text-xs text-destructive" role="alert">
                {t('admin.settings.pat.maxTtlInvalid')}
              </p>
            ) : null}
          </div>
        </div>

        <Separator />

        <div className="flex items-start justify-between gap-4">
          <div className="flex flex-col gap-1">
            <Label htmlFor="governance-pat-non-expiring" className="cursor-pointer">
              {t('admin.settings.pat.allowNonExpiringLabel')}
            </Label>
            <p className="text-xs text-muted-foreground">
              {t('admin.settings.pat.allowNonExpiringHint')}
            </p>
          </div>
          <Switch
            id="governance-pat-non-expiring"
            checked={allowNonExpiring}
            onCheckedChange={setAllowNonExpiring}
          />
        </div>

        <Separator />

        <div className="flex flex-col gap-2">
          <Label htmlFor="governance-pat-custom-scope">
            {t('admin.settings.pat.customScopesLabel')}
          </Label>
          <p className="text-xs text-muted-foreground">
            {t('admin.settings.pat.customScopesHint')}
          </p>
          <div className="flex items-center gap-2">
            <Input
              id="governance-pat-custom-scope"
              placeholder={t('admin.settings.pat.customScopePlaceholder')}
              value={scopeInput}
              onChange={(e) => {
                setScopeInput(e.target.value)
                if (scopeInputError) setScopeInputError(null)
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault()
                  addCustomScope()
                }
              }}
              className="font-mono text-xs"
            />
            <Button type="button" variant="outline" size="sm" onClick={addCustomScope}>
              <Plus className="size-3.5" aria-hidden="true" />
              {t('common.add')}
            </Button>
          </div>
          {scopeInputError ? (
            <p className="text-xs text-destructive" role="alert">
              {scopeInputError}
            </p>
          ) : null}
          {customScopes.length > 0 ? (
            <div className="flex flex-wrap gap-1.5 pt-1">
              {customScopes.map((scope) => (
                <Badge key={scope} variant="secondary" className="gap-1 font-mono text-xs pe-1">
                  <span translate="no">{scope}</span>
                  <button
                    type="button"
                    onClick={() => removeCustomScope(scope)}
                    aria-label={t('common.remove')}
                    className="rounded-full p-0.5 hover:bg-muted-foreground/20"
                  >
                    <X className="size-3" aria-hidden="true" />
                  </button>
                </Badge>
              ))}
            </div>
          ) : null}
        </div>

        <Separator />

        <div className="flex flex-wrap items-center justify-between gap-3">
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
            disabled={!isMaxActiveValid || !isMaxTtlValid || saveMutation.isPending}
          >
            {saveMutation.isPending ? (
              <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            ) : (
              <Save className="size-4" aria-hidden="true" />
            )}
            {t('common.save')}
          </Button>
        </div>
      </form>

      <AlertDialog open={resetDialogOpen} onOpenChange={setResetDialogOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('admin.settings.resetConfirmTitle')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('admin.settings.resetConfirmDesc')}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('common.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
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
    </>
  )
}

export function AdminSettingsPage() {
  const { t } = useTranslation()
  const [actionError, setActionError] = useState<NormalizedApiError | null>(null)

  const settingsQuery = useQuery({
    queryKey: ADMIN_GOVERNANCE_SETTINGS_QUERY_KEY,
    queryFn: async ({ signal }) => {
      const res = await getAdminGovernanceSettings({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  if (settingsQuery.isLoading) {
    return <PageSkeleton />
  }

  const current = settingsQuery.data

  return (
    <div className="flex flex-col gap-6 max-w-3xl min-w-0">
      <PageHeader
        title={t('admin.settings.title')}
        subtitle={t('admin.settings.subtitle')}
        badge={
          current ? (
            <Badge
              variant={current.source === 'database' ? 'default' : 'secondary'}
              className="font-mono text-xs"
            >
              {t('admin.settings.sourceLabel')}:{' '}
              {current.source === 'database'
                ? t('admin.settings.sourceDatabase')
                : t('admin.settings.sourceConfig')}
            </Badge>
          ) : null
        }
      />

      <ProblemAlert
        error={
          actionError ?? (settingsQuery.error ? normalizeApiError(settingsQuery.error) : null)
        }
      />

      <Tabs defaultValue="registration" className="min-w-0">
        <TabsList className="w-full max-w-full overflow-x-auto no-scrollbar justify-start">
          <TabsTrigger value="registration">
            <Shield className="size-3.5" aria-hidden="true" />
            {t('admin.settings.tabs.registration')}
          </TabsTrigger>
          <TabsTrigger value="security">
            <ShieldCheck className="size-3.5" aria-hidden="true" />
            {t('admin.settings.tabs.security')}
          </TabsTrigger>
          <TabsTrigger value="alerts">
            <Bell className="size-3.5" aria-hidden="true" />
            {t('admin.settings.tabs.alerts')}
          </TabsTrigger>
          <TabsTrigger value="privacy">
            <Database className="size-3.5" aria-hidden="true" />
            {t('admin.settings.tabs.privacy')}
          </TabsTrigger>
          <TabsTrigger value="tokens">
            <KeyRound className="size-3.5" aria-hidden="true" />
            {t('admin.settings.tabs.pat')}
          </TabsTrigger>
          <TabsTrigger value="mcp">
            <Cpu className="size-3.5" aria-hidden="true" />
            {t('admin.settings.tabs.mcp')}
          </TabsTrigger>
        </TabsList>

        <TabsContent value="registration" className="mt-4">
          {current ? (
            <RegistrationGovernanceForm
              key={`reg-${current.source}-${current.updated_at ?? 'cfg'}-${settingsQuery.dataUpdatedAt}`}
              current={current}
              onError={setActionError}
            />
          ) : null}
        </TabsContent>

        <TabsContent value="security" className="mt-4">
          {current ? (
            <SecurityStepUpForm
              key={`sec-${current.source}-${current.updated_at ?? 'cfg'}-${settingsQuery.dataUpdatedAt}`}
              current={current}
              onError={setActionError}
            />
          ) : null}
        </TabsContent>

        <TabsContent value="alerts" className="mt-4">
          {current ? (
            <SecurityAlertsForm
              key={`alerts-${current.source}-${current.updated_at ?? 'cfg'}-${settingsQuery.dataUpdatedAt}`}
              current={current}
              onError={setActionError}
            />
          ) : null}
        </TabsContent>

        <TabsContent value="privacy" className="mt-4">
          {current ? (
            <PrivacySettingsForm
              key={`privacy-${current.source}-${current.updated_at ?? 'cfg'}-${settingsQuery.dataUpdatedAt}`}
              current={current}
              onError={setActionError}
            />
          ) : null}
        </TabsContent>

        <TabsContent value="tokens" className="mt-4">
          {current ? (
            <PatSettingsForm
              key={`pat-${current.source}-${current.updated_at ?? 'cfg'}-${settingsQuery.dataUpdatedAt}`}
              current={current}
              onError={setActionError}
            />
          ) : null}
        </TabsContent>

        <TabsContent value="mcp" className="mt-4">
          {current ? (
            <McpDcrSettingsSection
              key={`mcp-${current.source}-${current.updated_at ?? 'cfg'}-${settingsQuery.dataUpdatedAt}`}
              current={current}
              onError={setActionError}
            />
          ) : null}
        </TabsContent>
      </Tabs>
    </div>
  )
}
