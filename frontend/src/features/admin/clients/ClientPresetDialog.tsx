import { useMemo, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import {
  Activity,
  ArrowLeft,
  ArrowRight,
  BookOpen,
  Container,
  ExternalLink,
  FolderKanban,
  GitBranch,
  Image,
  Search,
  Shield,
  Sparkles,
  X,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import {
  normalizeApiError,
  type AdminClientPresetDto,
  type NormalizedApiError,
  type RenderAdminClientPresetResponse,
} from '@/api/client'
import { listClientPresets, renderClientPreset } from '@/api/generated'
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
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { filterPresets, validatePresetAppUrl } from '@/features/admin/clients/preset-utils'

export interface SelectedOidcPresetPayload {
  preset: AdminClientPresetDto
  rendered: RenderAdminClientPresetResponse
  appUrl: string
  enabledOptionalRedirects: string[]
}

export interface SelectedForwardAuthPresetPayload {
  preset: AdminClientPresetDto
  rendered: RenderAdminClientPresetResponse
}

interface ClientPresetDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  onApplyOidcPreset: (payload: SelectedOidcPresetPayload) => void
  onShowForwardAuthGuide: (payload: SelectedForwardAuthPresetPayload) => void
}

function PresetCategoryIcon({ category }: { category: string }) {
  switch (category) {
    case 'observability':
      return <Activity className="size-4 text-primary" aria-hidden="true" />
    case 'git':
      return <GitBranch className="size-4 text-primary" aria-hidden="true" />
    case 'files':
      return <FolderKanban className="size-4 text-primary" aria-hidden="true" />
    case 'media':
      return <Image className="size-4 text-primary" aria-hidden="true" />
    case 'docs':
      return <BookOpen className="size-4 text-primary" aria-hidden="true" />
    case 'containers':
      return <Container className="size-4 text-primary" aria-hidden="true" />
    default:
      return <Shield className="size-4 text-primary" aria-hidden="true" />
  }
}

export function ClientPresetDialog({
  open,
  onOpenChange,
  onApplyOidcPreset,
  onShowForwardAuthGuide,
}: ClientPresetDialogProps) {
  const { t } = useTranslation()
  const [search, setSearch] = useState('')
  const [selectedPreset, setSelectedPreset] = useState<AdminClientPresetDto | null>(null)
  const [appUrl, setAppUrl] = useState('')
  const [enabledOptionalIds, setEnabledOptionalIds] = useState<string[]>([])
  const [validationErrorKey, setValidationErrorKey] = useState<string | null>(null)
  const [apiError, setApiError] = useState<NormalizedApiError | null>(null)

  const presetsQuery = useQuery({
    queryKey: ['admin-client-presets'],
    enabled: open,
    queryFn: async ({ signal }) => {
      const res = await listClientPresets({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  const renderMutation = useMutation({
    mutationFn: async (vars: {
      preset: AdminClientPresetDto
      normalizedUrl: string
      optionalIds: string[]
    }) => {
      const res = await renderClientPreset(vars.preset.id, {
        app_url: vars.normalizedUrl,
        enabled_optional_redirects: vars.optionalIds,
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return { ...vars, rendered: res.data }
    },
    onSuccess: ({ preset, normalizedUrl, optionalIds, rendered }) => {
      resetDialogState()
      onOpenChange(false)
      if (preset.kind === 'forward_auth') {
        onShowForwardAuthGuide({ preset, rendered })
      } else {
        onApplyOidcPreset({
          preset,
          rendered,
          appUrl: normalizedUrl,
          enabledOptionalRedirects: optionalIds,
        })
      }
    },
    onError: (err) => {
      setApiError(normalizeApiError(err))
    },
  })

  const resetDialogState = () => {
    setSearch('')
    setSelectedPreset(null)
    setAppUrl('')
    setEnabledOptionalIds([])
    setValidationErrorKey(null)
    setApiError(null)
  }

  const handleOpenChange = (nextOpen: boolean) => {
    if (!nextOpen) {
      resetDialogState()
    }
    onOpenChange(nextOpen)
  }

  const filteredPresets = useMemo(
    () => filterPresets(presetsQuery.data?.presets ?? [], search),
    [presetsQuery.data?.presets, search],
  )

  const handleSelectPreset = (preset: AdminClientPresetDto) => {
    setSelectedPreset(preset)
    setAppUrl('')
    setEnabledOptionalIds(
      preset.optional_redirect_uris.filter((opt) => opt.default_enabled).map((opt) => opt.id),
    )
    setValidationErrorKey(null)
    setApiError(null)
  }

  const handleSubmit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (!selectedPreset) return
    const check = validatePresetAppUrl(appUrl)
    if (!check.ok) {
      setValidationErrorKey(check.errorKey)
      return
    }
    setValidationErrorKey(null)
    setApiError(null)
    renderMutation.mutate({
      preset: selectedPreset,
      normalizedUrl: check.normalized,
      optionalIds: enabledOptionalIds,
    })
  }

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent className="sm:max-w-2xl max-h-[90dvh] overflow-y-auto overscroll-contain">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Sparkles className="size-4 text-primary" aria-hidden="true" />
            <span>
              {selectedPreset
                ? t('admin.clients.presets.configureTitle', { name: selectedPreset.name })
                : t('admin.clients.presets.pickerTitle')}
            </span>
          </DialogTitle>
          <DialogDescription>
            {selectedPreset
              ? selectedPreset.description
              : t('admin.clients.presets.pickerSubtitle')}
          </DialogDescription>
        </DialogHeader>

        <ProblemAlert
          error={apiError ?? (presetsQuery.error ? normalizeApiError(presetsQuery.error) : null)}
        />

        {!selectedPreset ? (
          <div className="flex flex-col gap-4 min-w-0">
            <div className="relative">
              <Search
                className="pointer-events-none absolute start-3 top-1/2 -translate-y-1/2 size-4 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t('admin.clients.presets.searchPlaceholder')}
                className="ps-9 pe-8"
              />
              {search ? (
                <button
                  type="button"
                  onClick={() => setSearch('')}
                  aria-label={t('common.clear')}
                  className="absolute end-2.5 top-1/2 -translate-y-1/2 rounded-sm p-0.5 text-muted-foreground hover:text-foreground cursor-pointer"
                >
                  <X className="size-3.5" aria-hidden="true" />
                </button>
              ) : null}
            </div>

            {presetsQuery.isLoading ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {Array.from({ length: 6 }).map((_, idx) => (
                  <Skeleton key={idx} className="h-28 rounded-xl" />
                ))}
              </div>
            ) : filteredPresets.length === 0 ? (
              <p className="py-8 text-center text-sm text-muted-foreground">
                {t('admin.clients.presets.noMatches')}
              </p>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {filteredPresets.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => handleSelectPreset(preset)}
                    className="group flex flex-col justify-between gap-2.5 rounded-xl border bg-background p-3.5 text-start transition-colors hover:border-primary/50 hover:bg-muted/35 cursor-pointer"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <div className="flex size-8 shrink-0 items-center justify-center rounded-lg border bg-muted/40">
                          <PresetCategoryIcon category={preset.category} />
                        </div>
                        <div className="min-w-0">
                          <p className="text-sm font-semibold text-foreground truncate">
                            {preset.name}
                          </p>
                          <p className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                            {t(`admin.clients.presets.categories.${preset.category}`, {
                              defaultValue: preset.category,
                            })}
                          </p>
                        </div>
                      </div>
                      <Badge
                        variant={preset.kind === 'forward_auth' ? 'secondary' : 'outline'}
                        className="text-[10px] shrink-0"
                      >
                        {preset.kind === 'forward_auth'
                          ? t('admin.clients.presets.forwardAuthBadge')
                          : preset.is_public
                            ? t('admin.clients.public')
                            : t('admin.clients.confidential')}
                      </Badge>
                    </div>
                    <p className="text-xs text-muted-foreground leading-relaxed line-clamp-2">
                      {preset.description}
                    </p>
                  </button>
                ))}
              </div>
            )}
          </div>
        ) : (
          <form className="flex flex-col gap-4 min-w-0" onSubmit={handleSubmit}>
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border bg-muted/25 px-3.5 py-2.5">
              <div className="flex items-center gap-2">
                <PresetCategoryIcon category={selectedPreset.category} />
                <span className="text-sm font-medium">{selectedPreset.name}</span>
                {selectedPreset.kind === 'oidc_client' ? (
                  <Badge variant="secondary" className="font-mono text-[10px]" translate="no">
                    {selectedPreset.signing_algorithm}
                  </Badge>
                ) : null}
              </div>
              <a
                href={selectedPreset.docs_url}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground hover:text-primary transition-colors"
              >
                <span>{t('admin.clients.presets.upstreamDocs')}</span>
                <ExternalLink className="size-3" aria-hidden="true" />
              </a>
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="preset_app_url">{t('admin.clients.presets.appUrlLabel')}</Label>
              <Input
                id="preset_app_url"
                type="url"
                value={appUrl}
                onChange={(e) => {
                  setAppUrl(e.target.value)
                  if (validationErrorKey) setValidationErrorKey(null)
                }}
                placeholder={selectedPreset.example_app_url}
                className="font-mono text-xs"
              />
              <p className="text-xs text-muted-foreground">
                {t('admin.clients.presets.appUrlHint', { example: selectedPreset.example_app_url })}
              </p>
              {validationErrorKey ? (
                <p className="text-xs text-destructive">
                  {t(`admin.clients.presets.validation.${validationErrorKey}`)}
                </p>
              ) : null}
            </div>

            {selectedPreset.optional_redirect_uris.length > 0 ? (
              <div className="flex flex-col gap-2 rounded-xl border bg-muted/20 p-3">
                <p className="text-xs font-medium text-foreground">
                  {t('admin.clients.presets.optionalRedirectsTitle')}
                </p>
                {selectedPreset.optional_redirect_uris.map((opt) => {
                  const checked = enabledOptionalIds.includes(opt.id)
                  const inputId = `preset-opt-${opt.id}`
                  return (
                    <label
                      key={opt.id}
                      htmlFor={inputId}
                      className="flex items-start gap-2.5 rounded-lg px-2 py-1.5 cursor-pointer hover:bg-muted/40"
                    >
                      <Checkbox
                        id={inputId}
                        checked={checked}
                        className="mt-0.5"
                        onCheckedChange={(nextChecked) => {
                          setEnabledOptionalIds((prev) =>
                            nextChecked
                              ? [...prev.filter((id) => id !== opt.id), opt.id]
                              : prev.filter((id) => id !== opt.id),
                          )
                        }}
                      />
                      <div className="flex flex-col gap-0.5 min-w-0">
                        <span className="text-xs font-medium text-foreground">{opt.label}</span>
                        <code
                          dir="ltr"
                          className="font-mono text-[11px] text-muted-foreground break-all"
                          translate="no"
                        >
                          {opt.uri}
                        </code>
                      </div>
                    </label>
                  )
                })}
              </div>
            ) : null}

            <DialogFooter className="flex flex-col-reverse sm:flex-row sm:justify-between gap-2">
              <Button
                type="button"
                variant="outline"
                disabled={renderMutation.isPending}
                onClick={() => {
                  setSelectedPreset(null)
                  setValidationErrorKey(null)
                  setApiError(null)
                }}
              >
                <ArrowLeft className="size-3.5 rtl:rotate-180" aria-hidden="true" />
                {t('admin.clients.presets.backToCatalog')}
              </Button>
              <Button type="submit" disabled={renderMutation.isPending}>
                <span>
                  {renderMutation.isPending
                    ? t('common.loading')
                    : selectedPreset.kind === 'forward_auth'
                      ? t('admin.clients.presets.generateForwardAuth')
                      : t('admin.clients.presets.continueToForm')}
                </span>
                <ArrowRight className="size-3.5 rtl:rotate-180" aria-hidden="true" />
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}
