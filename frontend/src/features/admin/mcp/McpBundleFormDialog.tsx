import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { ChevronDown, Loader2 } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type { NormalizedApiError } from '@/api/client'
import type { AdminMcpBundleDto, AdminMcpServerDto } from '@/api/generated'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { FieldHelp } from '@/components/ui/field-help'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import {
  COMMON_ROLE_SUGGESTIONS,
  COMMON_STEP_UP_TOOL_SUGGESTIONS,
  COMMON_TOOL_GLOB_SUGGESTIONS,
  slugifyMcpName,
} from '@/features/admin/mcp/mcp-presets'
import { PatternChipInput } from '@/features/admin/mcp/PatternChipInput'
import { cn } from '@/lib/utils'

export interface McpBundleFormValues {
  name: string
  slug: string
  description: string
  enabled: boolean
  server_ids: string[]
  allowed_roles: string[]
  allow_tools: string[]
  deny_tools: string[]
  step_up_tools: string[]
}

interface McpBundleFormDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  bundle: AdminMcpBundleDto | null
  servers: AdminMcpServerDto[]
  isPending: boolean
  error: NormalizedApiError | null
  onSubmit: (values: McpBundleFormValues) => void
}

export function McpBundleFormDialog({
  open,
  onOpenChange,
  bundle,
  servers,
  isPending,
  error,
  onSubmit,
}: McpBundleFormDialogProps) {
  const { t } = useTranslation()
  const isEditing = Boolean(bundle)

  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [slugTouched, setSlugTouched] = useState(false)
  const [description, setDescription] = useState('')
  const [enabled, setEnabled] = useState(true)
  const [serverIds, setServerIds] = useState<string[]>([])
  const [allowedRoles, setAllowedRoles] = useState<string[]>([])
  const [allowTools, setAllowTools] = useState<string[]>([])
  const [denyTools, setDenyTools] = useState<string[]>([])
  const [stepUpTools, setStepUpTools] = useState<string[]>([])
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [validationError, setValidationError] = useState<string | null>(null)

  useEffect(() => {
    if (!open) return
    setValidationError(null)
    if (bundle) {
      setName(bundle.name)
      setSlug(bundle.slug)
      setSlugTouched(true)
      setDescription(bundle.description ?? '')
      setEnabled(bundle.enabled)
      setServerIds(bundle.server_ids ?? [])
      setAllowedRoles(bundle.allowed_roles ?? [])
      setAllowTools(bundle.allow_tools ?? [])
      setDenyTools(bundle.deny_tools ?? [])
      setStepUpTools(bundle.step_up_tools ?? [])
      const hasAdvanced =
        (bundle.allow_tools?.length ?? 0) > 0 ||
        (bundle.deny_tools?.length ?? 0) > 0 ||
        (bundle.step_up_tools?.length ?? 0) > 0
      setAdvancedOpen(hasAdvanced)
    } else {
      setName('')
      setSlug('')
      setSlugTouched(false)
      setDescription('')
      setEnabled(true)
      setServerIds([])
      setAllowedRoles([])
      setAllowTools([])
      setDenyTools([])
      setStepUpTools([])
      setAdvancedOpen(false)
    }
  }, [open, bundle])

  const activeAdvancedCount = useMemo(() => {
    let count = 0
    if (allowTools.length > 0) count += 1
    if (denyTools.length > 0) count += 1
    if (stepUpTools.length > 0) count += 1
    return count
  }, [allowTools.length, denyTools.length, stepUpTools.length])

  const toggleServer = (id: string) => {
    setServerIds((prev) => (prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]))
  }

  const handleSubmit = (event: FormEvent) => {
    event.preventDefault()
    const trimmedName = name.trim()
    const trimmedSlug = slug.trim().toLowerCase()

    if (!trimmedName) {
      setValidationError(t('admin.mcp.bundles.validation.nameRequired'))
      return
    }
    if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(trimmedSlug)) {
      setValidationError(t('admin.mcp.bundles.validation.slugInvalid'))
      return
    }

    setValidationError(null)
    onSubmit({
      name: trimmedName,
      slug: trimmedSlug,
      description: description.trim(),
      enabled,
      server_ids: serverIds,
      allowed_roles: allowedRoles,
      allow_tools: allowTools,
      deny_tools: denyTools,
      step_up_tools: stepUpTools,
    })
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-2xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>
            {isEditing
              ? t('admin.mcp.bundles.editTitle')
              : t('admin.mcp.bundles.createTitle')}
          </DialogTitle>
          <DialogDescription>
            {isEditing
              ? t('admin.mcp.bundles.editDescription')
              : t('admin.mcp.bundles.createDescription')}
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={handleSubmit} className="flex flex-col gap-5">
          {error ? <ProblemAlert error={error} /> : null}
          {validationError ? (
            <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
              {validationError}
            </div>
          ) : null}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="mcp-bundle-name">{t('admin.mcp.bundles.fields.name')}</Label>
              <Input
                id="mcp-bundle-name"
                value={name}
                onChange={(event) => {
                  const next = event.target.value
                  setName(next)
                  if (!isEditing && !slugTouched) {
                    setSlug(slugifyMcpName(next))
                  }
                }}
                placeholder={t('admin.mcp.bundles.fields.namePlaceholder')}
                required
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <div className="flex items-center gap-1.5">
                <Label htmlFor="mcp-bundle-slug">{t('admin.mcp.bundles.fields.slug')}</Label>
                <FieldHelp
                  label={t('admin.mcp.help.accessBundlesLabel')}
                  content={t('admin.mcp.help.accessBundles')}
                />
              </div>
              <Input
                id="mcp-bundle-slug"
                value={slug}
                onChange={(event) => {
                  setSlugTouched(true)
                  setSlug(event.target.value)
                }}
                placeholder="engineering-read"
                dir="ltr"
                className="font-mono text-xs"
                required
              />
            </div>
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="mcp-bundle-desc">{t('admin.mcp.bundles.fields.description')}</Label>
            <Textarea
              id="mcp-bundle-desc"
              value={description}
              onChange={(event) => setDescription(event.target.value)}
              placeholder={t('admin.mcp.bundles.fields.descriptionPlaceholder')}
              rows={2}
              className="text-xs"
            />
          </div>

          <div className="flex items-center justify-between gap-3 rounded-xl border bg-muted/20 px-3.5 py-2.5">
            <div className="flex items-center gap-1.5">
              <Label htmlFor="mcp-bundle-enabled" className="text-xs font-medium cursor-pointer">
                {t('admin.mcp.bundles.fields.enabled')}
              </Label>
              <FieldHelp
                label={t('admin.mcp.help.killSwitchLabel')}
                content={t('admin.mcp.help.killSwitch')}
              />
            </div>
            <Switch
              id="mcp-bundle-enabled"
              checked={enabled}
              onCheckedChange={setEnabled}
            />
          </div>

          {/* Server checkboxes */}
          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between gap-2">
              <Label>{t('admin.mcp.bundles.fields.servers')}</Label>
              <span className="text-[11px] text-muted-foreground">
                {t('admin.mcp.bundles.fields.serversSelectedCount', { count: serverIds.length })}
              </span>
            </div>

            {servers.length === 0 ? (
              <p className="rounded-lg border border-dashed px-3 py-2.5 text-xs text-muted-foreground">
                {t('admin.mcp.bundles.fields.noServersAvailable')}
              </p>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {servers.map((srv) => {
                  const checked = serverIds.includes(srv.id)
                  return (
                    <label
                      key={srv.id}
                      htmlFor={`bundle-server-${srv.id}`}
                      className={cn(
                        'flex items-center gap-2.5 rounded-lg border px-3 py-2 text-xs transition-colors cursor-pointer',
                        checked
                          ? 'border-primary/40 bg-primary/8'
                          : 'border-border/80 bg-card hover:bg-muted/40',
                      )}
                    >
                      <Checkbox
                        id={`bundle-server-${srv.id}`}
                        checked={checked}
                        onCheckedChange={() => toggleServer(srv.id)}
                      />
                      <div className="flex flex-col min-w-0 flex-1">
                        <span className="truncate font-medium text-foreground">{srv.name}</span>
                        <code
                          dir="ltr"
                          className="truncate font-mono text-[11px] text-muted-foreground"
                          translate="no"
                        >
                          {srv.slug}
                        </code>
                      </div>
                      {!srv.enabled ? (
                        <Badge variant="outline" className="text-[10px] text-muted-foreground">
                          {t('admin.mcp.status.disabled')}
                        </Badge>
                      ) : null}
                    </label>
                  )
                })}
              </div>
            )}
          </div>

          {/* Allowed Roles */}
          <div className="flex flex-col gap-1.5">
            <div className="flex items-center gap-1.5">
              <Label htmlFor="mcp-bundle-roles">{t('admin.mcp.bundles.fields.allowedRoles')}</Label>
              <FieldHelp
                label={t('admin.mcp.help.allowedRolesLabel')}
                content={t('admin.mcp.help.allowedRoles')}
              />
            </div>
            <PatternChipInput
              id="mcp-bundle-roles"
              value={allowedRoles}
              onChange={setAllowedRoles}
              placeholder="developer"
              addLabel={t('admin.mcp.chips.add')}
              removeLabel={(item) => t('admin.mcp.chips.remove', { item })}
              suggestions={COMMON_ROLE_SUGGESTIONS}
              suggestionsLabel={t('admin.mcp.chips.quickAdd')}
              emptyHint={t('admin.mcp.bundles.fields.allowedRolesEmpty')}
            />
          </div>

          {/* Collapsible Advanced Settings */}
          <div className="rounded-xl border bg-muted/15 overflow-hidden">
            <button
              type="button"
              onClick={() => setAdvancedOpen((prev) => !prev)}
              aria-expanded={advancedOpen}
              className="flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-start hover:bg-muted/40 transition-colors cursor-pointer"
            >
              <div className="flex items-center gap-2 min-w-0">
                <span className="text-xs font-semibold text-foreground">
                  {t('admin.mcp.advanced.title')}
                </span>
                {activeAdvancedCount > 0 ? (
                  <Badge variant="secondary" className="h-5 px-1.5 font-mono text-[10px]">
                    {t('admin.mcp.advanced.activeCount', { count: activeAdvancedCount })}
                  </Badge>
                ) : null}
              </div>
              <ChevronDown
                className={cn(
                  'size-4 shrink-0 text-muted-foreground transition-transform duration-150',
                  advancedOpen && 'rotate-180',
                )}
                aria-hidden="true"
              />
            </button>

            {advancedOpen ? (
              <div className="flex flex-col gap-4 border-t px-3.5 py-3.5">
                <div className="flex flex-col gap-1.5">
                  <div className="flex items-center gap-1.5">
                    <Label htmlFor="mcp-bundle-allow-tools">
                      {t('admin.mcp.bundles.fields.allowTools')}
                    </Label>
                    <FieldHelp
                      label={t('admin.mcp.help.toolGlobsLabel')}
                      content={t('admin.mcp.help.toolGlobs')}
                    />
                  </div>
                  <PatternChipInput
                    id="mcp-bundle-allow-tools"
                    value={allowTools}
                    onChange={setAllowTools}
                    placeholder="github__read_*"
                    addLabel={t('admin.mcp.chips.add')}
                    removeLabel={(item) => t('admin.mcp.chips.remove', { item })}
                    suggestions={COMMON_TOOL_GLOB_SUGGESTIONS}
                    suggestionsLabel={t('admin.mcp.chips.quickAdd')}
                    emptyHint={t('admin.mcp.bundles.fields.allowToolsEmpty')}
                  />
                </div>

                <div className="flex flex-col gap-1.5">
                  <div className="flex items-center gap-1.5">
                    <Label htmlFor="mcp-bundle-deny-tools">
                      {t('admin.mcp.bundles.fields.denyTools')}
                    </Label>
                    <FieldHelp
                      label={t('admin.mcp.help.toolGlobsLabel')}
                      content={t('admin.mcp.help.toolGlobs')}
                    />
                  </div>
                  <PatternChipInput
                    id="mcp-bundle-deny-tools"
                    value={denyTools}
                    onChange={setDenyTools}
                    placeholder="*__delete_*"
                    addLabel={t('admin.mcp.chips.add')}
                    removeLabel={(item) => t('admin.mcp.chips.remove', { item })}
                    suggestions={['delete_*', 'drop_*', 'revoke_*', '*']}
                    suggestionsLabel={t('admin.mcp.chips.quickAdd')}
                    emptyHint={t('admin.mcp.bundles.fields.denyToolsEmpty')}
                  />
                </div>

                <div className="flex flex-col gap-1.5">
                  <div className="flex items-center gap-1.5">
                    <Label htmlFor="mcp-bundle-stepup-tools">
                      {t('admin.mcp.bundles.fields.stepUpTools')}
                    </Label>
                    <FieldHelp
                      label={t('admin.mcp.help.stepUpToolsLabel')}
                      content={t('admin.mcp.help.stepUpTools')}
                    />
                  </div>
                  <PatternChipInput
                    id="mcp-bundle-stepup-tools"
                    value={stepUpTools}
                    onChange={setStepUpTools}
                    placeholder="delete_*"
                    addLabel={t('admin.mcp.chips.add')}
                    removeLabel={(item) => t('admin.mcp.chips.remove', { item })}
                    suggestions={COMMON_STEP_UP_TOOL_SUGGESTIONS}
                    suggestionsLabel={t('admin.mcp.chips.quickAdd')}
                    emptyHint={t('admin.mcp.bundles.fields.stepUpToolsEmpty')}
                  />
                </div>
              </div>
            ) : null}
          </div>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => onOpenChange(false)}
              disabled={isPending}
            >
              {t('common.cancel')}
            </Button>
            <Button type="submit" disabled={isPending}>
              {isPending ? <Loader2 className="size-4 animate-spin" aria-hidden="true" /> : null}
              <span>
                {isEditing ? t('common.save') : t('admin.mcp.bundles.createSubmit')}
              </span>
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
