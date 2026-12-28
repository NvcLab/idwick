import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Loader2, Plus, RotateCcw, Save, Shield, X } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import {
  deleteAdminGovernanceSettings,
  getAdminGovernanceSettings,
  upsertAdminGovernanceSettings,
  type AdminGovernanceSettingsResponse,
} from '@/api/generated'
import { PageSkeleton } from '@/components/feedback/PageSkeleton'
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
          <Label htmlFor="governance-registration-mode">
            {t('admin.settings.registration.modeLabel')}
          </Label>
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
                  className="font-mono text-xs gap-1 pl-2.5 pr-1 py-1"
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
    <div className="flex flex-col gap-6 max-w-3xl">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{t('admin.settings.title')}</h1>
          <p className="mt-1 text-sm text-muted-foreground">{t('admin.settings.subtitle')}</p>
        </div>
        {current ? (
          <Badge
            variant={current.source === 'database' ? 'default' : 'secondary'}
            className="font-mono text-xs"
          >
            {t('admin.settings.sourceLabel')}:{' '}
            {current.source === 'database'
              ? t('admin.settings.sourceDatabase')
              : t('admin.settings.sourceConfig')}
          </Badge>
        ) : null}
      </div>

      <ProblemAlert
        error={
          actionError ?? (settingsQuery.error ? normalizeApiError(settingsQuery.error) : null)
        }
      />

      <Tabs defaultValue="registration">
        <TabsList>
          <TabsTrigger value="registration">
            <Shield className="size-3.5" aria-hidden="true" />
            {t('admin.settings.tabs.registration')}
          </TabsTrigger>
        </TabsList>

        <TabsContent value="registration" className="mt-4">
          {current ? (
            <RegistrationGovernanceForm
              key={`${current.source}-${current.updated_at ?? 'cfg'}-${settingsQuery.dataUpdatedAt}`}
              current={current}
              onError={setActionError}
            />
          ) : null}
        </TabsContent>
      </Tabs>
    </div>
  )
}
