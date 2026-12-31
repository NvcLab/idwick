import { useEffect, useMemo, useState, type FormEvent } from 'react'
import {
  Activity,
  BookOpen,
  ChevronDown,
  Cloud,
  ExternalLink,
  FolderKanban,
  GitBranch,
  Loader2,
  Sliders,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type { NormalizedApiError } from '@/api/client'
import type { AdminMcpServerDto } from '@/api/generated'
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
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import {
  COMMON_ROLE_SUGGESTIONS,
  COMMON_TOOL_GLOB_SUGGESTIONS,
  getMcpPresetById,
  MCP_AUTH_TYPES,
  MCP_SERVER_PRESETS,
  slugifyMcpName,
  type McpAuthType,
  type McpPresetCategory,
  type McpServerPreset,
} from '@/features/admin/mcp/mcp-presets'
import { PatternChipInput } from '@/features/admin/mcp/PatternChipInput'
import { cn } from '@/lib/utils'

export interface McpServerFormValues {
  name: string
  slug: string
  upstream_url: string
  auth_type: McpAuthType
  bearer_token: string
  header_name: string
  header_value: string
  clear_credentials: boolean
  enabled: boolean
  timeout_secs: number
  allowed_roles: string[]
  allowed_tools: string[]
  denied_tools: string[]
}

interface McpServerFormDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  server: AdminMcpServerDto | null
  isPending: boolean
  error: NormalizedApiError | null
  onSubmit: (values: McpServerFormValues) => void
}

function PresetIcon({ category }: { category: McpPresetCategory }) {
  switch (category) {
    case 'code':
      return <GitBranch className="size-4 text-primary" aria-hidden="true" />
    case 'pm':
      return <FolderKanban className="size-4 text-primary" aria-hidden="true" />
    case 'docs':
      return <BookOpen className="size-4 text-primary" aria-hidden="true" />
    case 'observability':
      return <Activity className="size-4 text-primary" aria-hidden="true" />
    case 'infra':
      return <Cloud className="size-4 text-primary" aria-hidden="true" />
    default:
      return <Sliders className="size-4 text-primary" aria-hidden="true" />
  }
}

function parseAuthType(raw: string | undefined): McpAuthType {
  if (raw && (MCP_AUTH_TYPES as readonly string[]).includes(raw)) {
    return raw as McpAuthType
  }
  return 'none'
}

export function McpServerFormDialog({
  open,
  onOpenChange,
  server,
  isPending,
  error,
  onSubmit,
}: McpServerFormDialogProps) {
  const { t } = useTranslation()
  const isEditing = Boolean(server)

  const [selectedPresetId, setSelectedPresetId] = useState<string>('custom')
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [slugTouched, setSlugTouched] = useState(false)
  const [upstreamUrl, setUpstreamUrl] = useState('')
  const [authType, setAuthType] = useState<McpAuthType>('bearer_static')
  const [bearerToken, setBearerToken] = useState('')
  const [headerName, setHeaderName] = useState('')
  const [headerValue, setHeaderValue] = useState('')
  const [clearCredentials, setClearCredentials] = useState(false)
  const [enabled, setEnabled] = useState(true)
  const [timeoutSecs, setTimeoutSecs] = useState('30')
  const [allowedRoles, setAllowedRoles] = useState<string[]>([])
  const [allowedTools, setAllowedTools] = useState<string[]>([])
  const [deniedTools, setDeniedTools] = useState<string[]>([])
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [validationError, setValidationError] = useState<string | null>(null)

  useEffect(() => {
    if (!open) return
    setValidationError(null)
    if (server) {
      setSelectedPresetId('custom')
      setName(server.name)
      setSlug(server.slug)
      setSlugTouched(true)
      setUpstreamUrl(server.upstream_url)
      setAuthType(parseAuthType(server.auth_type))
      setBearerToken('')
      setHeaderName('')
      setHeaderValue('')
      setClearCredentials(false)
      setEnabled(server.enabled)
      setTimeoutSecs(String(server.timeout_secs || 30))
      setAllowedRoles(server.allowed_roles ?? [])
      setAllowedTools(server.allowed_tools ?? [])
      setDeniedTools(server.denied_tools ?? [])
      const hasAdvanced =
        server.timeout_secs !== 30 ||
        (server.allowed_roles?.length ?? 0) > 0 ||
        (server.allowed_tools?.length ?? 0) > 0 ||
        (server.denied_tools?.length ?? 0) > 0
      setAdvancedOpen(hasAdvanced)
    } else {
      setSelectedPresetId('custom')
      setName('')
      setSlug('')
      setSlugTouched(false)
      setUpstreamUrl('')
      setAuthType('bearer_static')
      setBearerToken('')
      setHeaderName('')
      setHeaderValue('')
      setClearCredentials(false)
      setEnabled(true)
      setTimeoutSecs('30')
      setAllowedRoles([])
      setAllowedTools([])
      setDeniedTools([])
      setAdvancedOpen(false)
    }
  }, [open, server])

  const selectedPreset = useMemo<McpServerPreset | undefined>(
    () => getMcpPresetById(selectedPresetId),
    [selectedPresetId],
  )

  const handleSelectPreset = (preset: McpServerPreset) => {
    setSelectedPresetId(preset.id)
    setValidationError(null)
    if (preset.id === 'custom') {
      setName('')
      setSlug('')
      setSlugTouched(false)
      setUpstreamUrl('')
      setAuthType(preset.recommendedAuthType)
    } else {
      setName(preset.name)
      setSlug(preset.slug)
      setSlugTouched(true)
      setUpstreamUrl(preset.upstreamUrl)
      setAuthType(preset.recommendedAuthType)
    }
    setBearerToken('')
    setHeaderName('')
    setHeaderValue('')
  }

  const activeAdvancedCount = useMemo(() => {
    let count = 0
    const parsedTimeout = Number.parseInt(timeoutSecs, 10)
    if (!Number.isNaN(parsedTimeout) && parsedTimeout !== 30) count += 1
    if (allowedRoles.length > 0) count += 1
    if (allowedTools.length > 0) count += 1
    if (deniedTools.length > 0) count += 1
    return count
  }, [timeoutSecs, allowedRoles.length, allowedTools.length, deniedTools.length])

  const toolSuggestions = useMemo(() => {
    if (selectedPreset && selectedPreset.id !== 'custom') {
      return Array.from(
        new Set([...selectedPreset.suggestedToolPatterns, ...COMMON_TOOL_GLOB_SUGGESTIONS]),
      )
    }
    return COMMON_TOOL_GLOB_SUGGESTIONS
  }, [selectedPreset])

  const handleSubmit = (event: FormEvent) => {
    event.preventDefault()
    const trimmedName = name.trim()
    const trimmedSlug = slug.trim().toLowerCase()
    const trimmedUrl = upstreamUrl.trim()

    if (!trimmedName) {
      setValidationError(t('admin.mcp.servers.validation.nameRequired'))
      return
    }
    if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(trimmedSlug)) {
      setValidationError(t('admin.mcp.servers.validation.slugInvalid'))
      return
    }
    if (!/^https?:\/\/.+/.test(trimmedUrl)) {
      setValidationError(t('admin.mcp.servers.validation.urlInvalid'))
      return
    }
    if (authType === 'bearer_static' && !isEditing && !bearerToken.trim()) {
      setValidationError(t('admin.mcp.servers.validation.bearerRequired'))
      return
    }
    if (authType === 'header_static' && !isEditing && (!headerName.trim() || !headerValue.trim())) {
      setValidationError(t('admin.mcp.servers.validation.headerRequired'))
      return
    }
    const parsedTimeout = Number.parseInt(timeoutSecs, 10)
    if (Number.isNaN(parsedTimeout) || parsedTimeout < 1 || parsedTimeout > 300) {
      setValidationError(t('admin.mcp.servers.validation.timeoutInvalid'))
      return
    }

    setValidationError(null)
    onSubmit({
      name: trimmedName,
      slug: trimmedSlug,
      upstream_url: trimmedUrl,
      auth_type: authType,
      bearer_token: bearerToken.trim(),
      header_name: headerName.trim(),
      header_value: headerValue.trim(),
      clear_credentials: clearCredentials,
      enabled,
      timeout_secs: parsedTimeout,
      allowed_roles: allowedRoles,
      allowed_tools: allowedTools,
      denied_tools: deniedTools,
    })
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-2xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>
            {isEditing
              ? t('admin.mcp.servers.editTitle')
              : t('admin.mcp.servers.createTitle')}
          </DialogTitle>
          <DialogDescription>
            {isEditing
              ? t('admin.mcp.servers.editDescription')
              : t('admin.mcp.servers.createDescription')}
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={handleSubmit} className="flex flex-col gap-5">
          {error ? <ProblemAlert error={error} /> : null}
          {validationError ? (
            <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
              {validationError}
            </div>
          ) : null}

          {/* External MCP Presets (create mode only) */}
          {!isEditing ? (
            <div className="flex flex-col gap-2">
              <Label>{t('admin.mcp.presets.pickerLabel')}</Label>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                {MCP_SERVER_PRESETS.map((preset) => {
                  const active = selectedPresetId === preset.id
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      onClick={() => handleSelectPreset(preset)}
                      className={cn(
                        'flex flex-col items-start gap-1 rounded-xl border p-2.5 text-start transition-colors cursor-pointer',
                        active
                          ? 'border-primary bg-primary/8'
                          : 'border-border/80 bg-card hover:bg-muted/50',
                      )}
                    >
                      <div className="flex w-full items-center justify-between gap-1.5">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <PresetIcon category={preset.category} />
                          <span className="truncate text-xs font-medium text-foreground">
                            {t(preset.titleKey)}
                          </span>
                        </div>
                      </div>
                      <span className="line-clamp-2 text-[11px] leading-snug text-muted-foreground">
                        {t(preset.summaryKey)}
                      </span>
                    </button>
                  )
                })}
              </div>

              {selectedPreset ? (
                <div className="flex items-start justify-between gap-2 rounded-lg border border-border/70 bg-muted/35 px-3 py-2 text-xs text-muted-foreground">
                  <p className="leading-relaxed">{t(selectedPreset.setupHintKey)}</p>
                  {selectedPreset.docsUrl ? (
                    <a
                      href={selectedPreset.docsUrl}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="inline-flex shrink-0 items-center gap-1 text-primary hover:underline"
                    >
                      <span>{t('admin.mcp.presets.docsLink')}</span>
                      <ExternalLink className="size-3" aria-hidden="true" />
                    </a>
                  ) : null}
                </div>
              ) : null}
            </div>
          ) : null}

          {/* Basic Settings */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="mcp-server-name">{t('admin.mcp.servers.fields.name')}</Label>
              <Input
                id="mcp-server-name"
                value={name}
                onChange={(event) => {
                  const nextName = event.target.value
                  setName(nextName)
                  if (!isEditing && !slugTouched) {
                    setSlug(slugifyMcpName(nextName))
                  }
                }}
                placeholder={t('admin.mcp.servers.fields.namePlaceholder')}
                required
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <div className="flex items-center gap-1.5">
                <Label htmlFor="mcp-server-slug">{t('admin.mcp.servers.fields.slug')}</Label>
                <FieldHelp
                  label={t('admin.mcp.help.slugLabel')}
                  content={t('admin.mcp.help.slug')}
                />
              </div>
              <Input
                id="mcp-server-slug"
                value={slug}
                onChange={(event) => {
                  setSlugTouched(true)
                  setSlug(event.target.value)
                }}
                placeholder="github"
                dir="ltr"
                className="font-mono text-xs"
                required
              />
            </div>
          </div>

          <div className="flex flex-col gap-1.5">
            <div className="flex items-center gap-1.5">
              <Label htmlFor="mcp-server-url">{t('admin.mcp.servers.fields.upstreamUrl')}</Label>
              <FieldHelp
                label={t('admin.mcp.help.streamableHttpLabel')}
                content={t('admin.mcp.help.streamableHttp')}
              />
            </div>
            <Input
              id="mcp-server-url"
              type="url"
              value={upstreamUrl}
              onChange={(event) => setUpstreamUrl(event.target.value)}
              placeholder="https://mcp.example.com/mcp"
              dir="ltr"
              className="font-mono text-xs"
              required
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 items-start">
            <div className="flex flex-col gap-1.5">
              <div className="flex items-center gap-1.5">
                <Label htmlFor="mcp-server-auth">{t('admin.mcp.servers.fields.authType')}</Label>
                <FieldHelp
                  label={t('admin.mcp.help.authModeLabel')}
                  content={t('admin.mcp.help.authMode')}
                />
              </div>
              <Select
                value={authType}
                onValueChange={(next) => {
                  if (next) setAuthType(parseAuthType(next))
                }}
              >
                <SelectTrigger id="mcp-server-auth" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {MCP_AUTH_TYPES.map((mode) => (
                    <SelectItem key={mode} value={mode}>
                      {t(`admin.mcp.authTypes.${mode}`)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <div className="flex items-center justify-between gap-3 rounded-xl border bg-muted/20 px-3.5 py-2.5 sm:mt-5">
              <div className="flex items-center gap-1.5 min-w-0">
                <Label htmlFor="mcp-server-enabled" className="text-xs font-medium cursor-pointer">
                  {t('admin.mcp.servers.fields.enabled')}
                </Label>
                <FieldHelp
                  label={t('admin.mcp.help.killSwitchLabel')}
                  content={t('admin.mcp.help.killSwitch')}
                />
              </div>
              <Switch
                id="mcp-server-enabled"
                checked={enabled}
                onCheckedChange={setEnabled}
              />
            </div>
          </div>

          {/* Auth-specific credential inputs */}
          {authType === 'bearer_static' ? (
            <div className="flex flex-col gap-2 rounded-xl border bg-muted/15 p-3.5">
              <div className="flex items-center justify-between gap-2">
                <Label htmlFor="mcp-server-bearer">
                  {t('admin.mcp.servers.fields.bearerToken')}
                </Label>
                {isEditing && server?.has_credentials ? (
                  <Badge variant="secondary" className="text-[10px]">
                    {t('admin.mcp.servers.credentialsStored')}
                  </Badge>
                ) : null}
              </div>
              <Input
                id="mcp-server-bearer"
                type="password"
                autoComplete="new-password"
                value={bearerToken}
                onChange={(event) => {
                  setBearerToken(event.target.value)
                  if (event.target.value) setClearCredentials(false)
                }}
                placeholder={
                  isEditing
                    ? t('admin.mcp.servers.fields.secretKeepExisting')
                    : t('admin.mcp.servers.fields.bearerPlaceholder')
                }
                dir="ltr"
                className="font-mono text-xs"
              />
              {isEditing && server?.has_credentials ? (
                <div className="flex items-center gap-2 pt-1">
                  <Checkbox
                    id="mcp-server-clear-creds"
                    checked={clearCredentials}
                    onCheckedChange={(checked) => {
                      const next = Boolean(checked)
                      setClearCredentials(next)
                      if (next) setBearerToken('')
                    }}
                  />
                  <Label
                    htmlFor="mcp-server-clear-creds"
                    className="text-xs font-normal text-muted-foreground cursor-pointer"
                  >
                    {t('admin.mcp.servers.fields.clearCredentials')}
                  </Label>
                </div>
              ) : null}
            </div>
          ) : null}

          {authType === 'header_static' ? (
            <div className="flex flex-col gap-3 rounded-xl border bg-muted/15 p-3.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-foreground">
                  {t('admin.mcp.servers.fields.customHeaderGroup')}
                </span>
                {isEditing && server?.has_credentials ? (
                  <Badge variant="secondary" className="text-[10px]">
                    {t('admin.mcp.servers.credentialsStored')}
                  </Badge>
                ) : null}
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="mcp-server-header-name">
                    {t('admin.mcp.servers.fields.headerName')}
                  </Label>
                  <Input
                    id="mcp-server-header-name"
                    value={headerName}
                    onChange={(event) => {
                      setHeaderName(event.target.value)
                      if (event.target.value) setClearCredentials(false)
                    }}
                    placeholder="X-API-Key"
                    dir="ltr"
                    className="font-mono text-xs"
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="mcp-server-header-value">
                    {t('admin.mcp.servers.fields.headerValue')}
                  </Label>
                  <Input
                    id="mcp-server-header-value"
                    type="password"
                    autoComplete="new-password"
                    value={headerValue}
                    onChange={(event) => {
                      setHeaderValue(event.target.value)
                      if (event.target.value) setClearCredentials(false)
                    }}
                    placeholder={
                      isEditing
                        ? t('admin.mcp.servers.fields.secretKeepExisting')
                        : t('admin.mcp.servers.fields.headerValuePlaceholder')
                    }
                    dir="ltr"
                    className="font-mono text-xs"
                  />
                </div>
              </div>
              {isEditing && server?.has_credentials ? (
                <div className="flex items-center gap-2">
                  <Checkbox
                    id="mcp-server-clear-header-creds"
                    checked={clearCredentials}
                    onCheckedChange={(checked) => {
                      const next = Boolean(checked)
                      setClearCredentials(next)
                      if (next) {
                        setHeaderName('')
                        setHeaderValue('')
                      }
                    }}
                  />
                  <Label
                    htmlFor="mcp-server-clear-header-creds"
                    className="text-xs font-normal text-muted-foreground cursor-pointer"
                  >
                    {t('admin.mcp.servers.fields.clearCredentials')}
                  </Label>
                </div>
              ) : null}
            </div>
          ) : null}

          {authType === 'oauth_delegated' ? (
            <div className="rounded-xl border border-primary/20 bg-primary/5 px-3.5 py-2.5 text-xs text-muted-foreground leading-relaxed">
              {t('admin.mcp.servers.oauthDelegatedHint')}
            </div>
          ) : null}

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
                <div className="flex flex-col gap-1.5 max-w-xs">
                  <Label htmlFor="mcp-server-timeout">
                    {t('admin.mcp.servers.fields.timeoutSecs')}
                  </Label>
                  <Input
                    id="mcp-server-timeout"
                    type="number"
                    min={1}
                    max={300}
                    value={timeoutSecs}
                    onChange={(event) => setTimeoutSecs(event.target.value)}
                    dir="ltr"
                    className="font-mono text-xs"
                  />
                </div>

                <div className="flex flex-col gap-1.5">
                  <div className="flex items-center gap-1.5">
                    <Label htmlFor="mcp-server-roles">
                      {t('admin.mcp.servers.fields.allowedRoles')}
                    </Label>
                    <FieldHelp
                      label={t('admin.mcp.help.allowedRolesLabel')}
                      content={t('admin.mcp.help.allowedRoles')}
                    />
                  </div>
                  <PatternChipInput
                    id="mcp-server-roles"
                    value={allowedRoles}
                    onChange={setAllowedRoles}
                    placeholder="developer"
                    addLabel={t('admin.mcp.chips.add')}
                    removeLabel={(item) => t('admin.mcp.chips.remove', { item })}
                    suggestions={COMMON_ROLE_SUGGESTIONS}
                    suggestionsLabel={t('admin.mcp.chips.quickAdd')}
                    emptyHint={t('admin.mcp.servers.fields.allowedRolesEmpty')}
                  />
                </div>

                <div className="flex flex-col gap-1.5">
                  <div className="flex items-center gap-1.5">
                    <Label htmlFor="mcp-server-allow-tools">
                      {t('admin.mcp.servers.fields.allowedTools')}
                    </Label>
                    <FieldHelp
                      label={t('admin.mcp.help.toolGlobsLabel')}
                      content={t('admin.mcp.help.toolGlobs')}
                    />
                  </div>
                  <PatternChipInput
                    id="mcp-server-allow-tools"
                    value={allowedTools}
                    onChange={setAllowedTools}
                    placeholder="read_*"
                    addLabel={t('admin.mcp.chips.add')}
                    removeLabel={(item) => t('admin.mcp.chips.remove', { item })}
                    suggestions={toolSuggestions}
                    suggestionsLabel={t('admin.mcp.chips.quickAdd')}
                    emptyHint={t('admin.mcp.servers.fields.allowedToolsEmpty')}
                  />
                </div>

                <div className="flex flex-col gap-1.5">
                  <div className="flex items-center gap-1.5">
                    <Label htmlFor="mcp-server-deny-tools">
                      {t('admin.mcp.servers.fields.deniedTools')}
                    </Label>
                    <FieldHelp
                      label={t('admin.mcp.help.toolGlobsLabel')}
                      content={t('admin.mcp.help.toolGlobs')}
                    />
                  </div>
                  <PatternChipInput
                    id="mcp-server-deny-tools"
                    value={deniedTools}
                    onChange={setDeniedTools}
                    placeholder="delete_*"
                    addLabel={t('admin.mcp.chips.add')}
                    removeLabel={(item) => t('admin.mcp.chips.remove', { item })}
                    suggestions={['delete_*', 'drop_*', 'revoke_*', '*']}
                    suggestionsLabel={t('admin.mcp.chips.quickAdd')}
                    emptyHint={t('admin.mcp.servers.fields.deniedToolsEmpty')}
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
                {isEditing ? t('common.save') : t('admin.mcp.servers.createSubmit')}
              </span>
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
