import '@/lib/zod-config'
import { useEffect, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { zodResolver } from '@hookform/resolvers/zod'
import { Bot, ChevronDown, Globe, Server, Smartphone } from 'lucide-react'
import { Controller, useForm, useWatch } from 'react-hook-form'
import { useTranslation } from 'react-i18next'
import { z } from 'zod'
import type { AdminClientDto, NormalizedApiError } from '@/api/client'
import { getAdminGovernanceSettings } from '@/api/generated'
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
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Textarea } from '@/components/ui/textarea'
import {
  countActiveAdvancedSettings,
  deduplicateScopes,
  DEFAULT_ALLOWED_SCOPES,
  getGuidedClientTemplate,
  GUIDED_CLIENT_TEMPLATES,
  MAX_AGE_PRESETS,
  resolveMaxAgePreset,
  type GuidedClientTemplateId,
} from '@/features/admin/clients/client-form-utils'
import {
  DEFAULT_ALLOWED_GRANTS,
  GRANT_AUTHORIZATION_CODE,
  GRANT_CLIENT_CREDENTIALS,
  normalizeSigningAlgorithm,
  OAUTH_GRANTS,
  parseLines,
  SIGNING_ALGORITHMS,
} from '@/features/admin/clients/client-utils'
import { isValidOAuthRedirectUri } from '@/features/admin/clients/preset-utils'
import { ScopeSelector } from '@/features/admin/clients/ScopeSelector'
import { UriListInput } from '@/features/admin/clients/UriListInput'
import { cn } from '@/lib/utils'

const clientFormSchema = z
  .object({
    client_id: z.string().trim().min(1, 'clientIdRequired').max(128),
    name: z.string().trim().min(1, 'nameRequired').max(255),
    is_public: z.boolean(),
    allowed_grants: z.array(z.string()).min(1, 'grantsRequired'),
    signing_algorithm: z.enum(SIGNING_ALGORITHMS),
    redirect_uris: z.string().optional(),
    post_logout_redirect_uris: z.string().optional(),
    allowed_scopes: z.array(z.string().trim().min(1)).min(1, 'scopesRequired'),
    backchannel_logout_uri: z.string().optional(),
    backchannel_logout_session_required: z.boolean(),
    require_pushed_authorization_requests: z.boolean(),
    allow_pat_introspection: z.boolean(),
    allowed_resources: z.string().optional(),
    default_max_age_secs: z
      .string()
      .optional()
      .refine((v) => !v || !v.trim() || /^\d+$/.test(v.trim()), 'invalidMaxAge'),
    default_acr_value: z.enum(['none', 'urn:idwick:aal:1', 'urn:idwick:aal:2']),
  })
  .superRefine((data, ctx) => {
    const parsedRedirects = parseLines(data.redirect_uris)
    if (
      data.allowed_grants.includes(GRANT_AUTHORIZATION_CODE) &&
      parsedRedirects.length === 0
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['redirect_uris'],
        message: 'redirectUrisRequired',
      })
      return
    }
    if (parsedRedirects.some((uri) => !isValidOAuthRedirectUri(uri))) {
      ctx.addIssue({
        code: 'custom',
        path: ['redirect_uris'],
        message: 'invalidRedirectUri',
      })
    }
    const parsedPostLogout = parseLines(data.post_logout_redirect_uris)
    if (parsedPostLogout.some((uri) => !isValidOAuthRedirectUri(uri))) {
      ctx.addIssue({
        code: 'custom',
        path: ['post_logout_redirect_uris'],
        message: 'invalidRedirectUri',
      })
    }
  })

export type ClientFormValues = z.infer<typeof clientFormSchema>

interface ClientFormDialogProps {
  open: boolean
  editingClient: AdminClientDto | null
  initialValues?: Partial<ClientFormValues> | null
  error: NormalizedApiError | null
  isPending: boolean
  onOpenChange: (open: boolean) => void
  onSubmit: (values: ClientFormValues) => void
}

function GuidedTemplateIcon({
  id,
  active,
}: {
  id: GuidedClientTemplateId
  active: boolean
}) {
  const cls = cn('size-4 shrink-0', active ? 'text-primary' : 'text-muted-foreground')
  switch (id) {
    case 'web-spa':
      return <Globe className={cls} aria-hidden="true" />
    case 'backend-m2m':
      return <Server className={cls} aria-hidden="true" />
    case 'mobile-cli':
      return <Smartphone className={cls} aria-hidden="true" />
    case 'mcp-ai':
      return <Bot className={cls} aria-hidden="true" />
  }
}

export function ClientFormDialog({
  open,
  editingClient,
  initialValues,
  error,
  isPending,
  onOpenChange,
  onSubmit,
}: ClientFormDialogProps) {
  const { t } = useTranslation()
  const [selectedTemplate, setSelectedTemplate] = useState<GuidedClientTemplateId | null>(null)
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [customMaxAgeMode, setCustomMaxAgeMode] = useState(false)

  const governanceQuery = useQuery({
    queryKey: ['admin-governance-settings'] as const,
    enabled: open,
    staleTime: 60_000,
    queryFn: async ({ signal }) => {
      const res = await getAdminGovernanceSettings({ signal })
      if (res.status !== 200) {
        return null
      }
      return res.data
    },
  })

  const governanceCustomScopes = governanceQuery.data?.pat_custom_scopes ?? []

  const form = useForm<ClientFormValues>({
    resolver: zodResolver(clientFormSchema),
    defaultValues: {
      client_id: '',
      name: '',
      is_public: true,
      allowed_grants: [...DEFAULT_ALLOWED_GRANTS],
      signing_algorithm: 'EdDSA',
      redirect_uris: '',
      post_logout_redirect_uris: '',
      allowed_scopes: [...DEFAULT_ALLOWED_SCOPES],
      backchannel_logout_uri: '',
      backchannel_logout_session_required: false,
      require_pushed_authorization_requests: false,
      allow_pat_introspection: false,
      allowed_resources: '',
      default_max_age_secs: '',
      default_acr_value: 'none',
    },
  })

  const isPublic = useWatch({ control: form.control, name: 'is_public' })
  const allowedGrants = useWatch({ control: form.control, name: 'allowed_grants' })
  const postLogoutRedirectUris = useWatch({
    control: form.control,
    name: 'post_logout_redirect_uris',
  })
  const backchannelLogoutUri = useWatch({
    control: form.control,
    name: 'backchannel_logout_uri',
  })
  const backchannelLogoutSessionRequired = useWatch({
    control: form.control,
    name: 'backchannel_logout_session_required',
  })
  const requirePar = useWatch({
    control: form.control,
    name: 'require_pushed_authorization_requests',
  })
  const allowPatIntrospection = useWatch({
    control: form.control,
    name: 'allow_pat_introspection',
  })
  const allowedResources = useWatch({
    control: form.control,
    name: 'allowed_resources',
  })
  const defaultMaxAgeSecs = useWatch({
    control: form.control,
    name: 'default_max_age_secs',
  })
  const defaultAcrValue = useWatch({
    control: form.control,
    name: 'default_acr_value',
  })

  const requiresRedirectUris = allowedGrants.includes(GRANT_AUTHORIZATION_CODE)
  const activeAdvancedCount = countActiveAdvancedSettings({
    post_logout_redirect_uris: postLogoutRedirectUris,
    backchannel_logout_uri: backchannelLogoutUri,
    backchannel_logout_session_required: backchannelLogoutSessionRequired,
    require_pushed_authorization_requests: requirePar,
    allow_pat_introspection: isPublic ? false : allowPatIntrospection,
    allowed_resources: allowedResources,
    default_max_age_secs: defaultMaxAgeSecs,
    default_acr_value: defaultAcrValue,
  })

  useEffect(() => {
    if (!open) return
    if (editingClient) {
      const initialGrants =
        editingClient.allowed_grants.length > 0
          ? editingClient.is_public
            ? editingClient.allowed_grants.filter((g) => g !== GRANT_CLIENT_CREDENTIALS)
            : [...editingClient.allowed_grants]
          : [...DEFAULT_ALLOWED_GRANTS]
      const initialMaxAge =
        editingClient.default_max_age_secs !== null &&
        editingClient.default_max_age_secs !== undefined
          ? String(editingClient.default_max_age_secs)
          : ''
      const initialAcr: ClientFormValues['default_acr_value'] =
        editingClient.default_acr_values.includes('urn:idwick:aal:2')
          ? 'urn:idwick:aal:2'
          : editingClient.default_acr_values.includes('urn:idwick:aal:1')
            ? 'urn:idwick:aal:1'
            : 'none'
      const resetValues: ClientFormValues = {
        client_id: editingClient.client_id,
        name: editingClient.name,
        is_public: editingClient.is_public,
        allowed_grants: initialGrants,
        signing_algorithm: normalizeSigningAlgorithm(editingClient.signing_algorithm),
        redirect_uris: editingClient.redirect_uris.join('\n'),
        post_logout_redirect_uris: editingClient.post_logout_redirect_uris.join('\n'),
        allowed_scopes: deduplicateScopes(editingClient.allowed_scopes),
        backchannel_logout_uri: editingClient.backchannel_logout_uri ?? '',
        backchannel_logout_session_required: editingClient.backchannel_logout_session_required,
        require_pushed_authorization_requests: editingClient.require_pushed_authorization_requests,
        allow_pat_introspection: editingClient.is_public
          ? false
          : editingClient.allow_pat_introspection,
        allowed_resources: (editingClient.allowed_resources ?? []).join('\n'),
        default_max_age_secs: initialMaxAge,
        default_acr_value: initialAcr,
      }
      form.reset(resetValues)
      setSelectedTemplate(null)
      setCustomMaxAgeMode(resolveMaxAgePreset(initialMaxAge) === 'custom')
      setAdvancedOpen(countActiveAdvancedSettings(resetValues) > 0)
    } else {
      const resetValues: ClientFormValues = {
        client_id: initialValues?.client_id ?? '',
        name: initialValues?.name ?? '',
        is_public: initialValues?.is_public ?? true,
        allowed_grants: initialValues?.allowed_grants ?? [...DEFAULT_ALLOWED_GRANTS],
        signing_algorithm: initialValues?.signing_algorithm ?? 'EdDSA',
        redirect_uris: initialValues?.redirect_uris ?? '',
        post_logout_redirect_uris: initialValues?.post_logout_redirect_uris ?? '',
        allowed_scopes:
          initialValues?.allowed_scopes && initialValues.allowed_scopes.length > 0
            ? deduplicateScopes(initialValues.allowed_scopes)
            : [...DEFAULT_ALLOWED_SCOPES],
        backchannel_logout_uri: initialValues?.backchannel_logout_uri ?? '',
        backchannel_logout_session_required:
          initialValues?.backchannel_logout_session_required ?? false,
        require_pushed_authorization_requests:
          initialValues?.require_pushed_authorization_requests ?? false,
        allow_pat_introspection: initialValues?.allow_pat_introspection ?? false,
        allowed_resources: initialValues?.allowed_resources ?? '',
        default_max_age_secs: initialValues?.default_max_age_secs ?? '',
        default_acr_value: initialValues?.default_acr_value ?? 'none',
      }
      form.reset(resetValues)
      setSelectedTemplate(null)
      setCustomMaxAgeMode(resolveMaxAgePreset(resetValues.default_max_age_secs) === 'custom')
      setAdvancedOpen(countActiveAdvancedSettings(resetValues) > 0)
    }
  }, [open, editingClient, initialValues, form])

  const applyGuidedTemplate = (id: GuidedClientTemplateId) => {
    const template = getGuidedClientTemplate(id)
    setSelectedTemplate(id)
    form.setValue('is_public', template.is_public, { shouldDirty: true })
    form.setValue('allowed_grants', [...template.allowed_grants], {
      shouldDirty: true,
      shouldValidate: true,
    })
    form.setValue('allowed_scopes', [...template.allowed_scopes], {
      shouldDirty: true,
      shouldValidate: true,
    })
    form.setValue('signing_algorithm', template.signing_algorithm, { shouldDirty: true })
    form.setValue(
      'require_pushed_authorization_requests',
      template.require_pushed_authorization_requests,
      { shouldDirty: true },
    )
    if (template.is_public) {
      form.setValue('allow_pat_introspection', false, { shouldDirty: true })
    }
    if (template.require_pushed_authorization_requests) {
      setAdvancedOpen(true)
    }
  }

  const fieldError = (key: keyof ClientFormValues) => {
    const err = form.formState.errors[key]
    if (!err?.message) return null
    return (
      <p className="text-xs text-destructive">
        {t(`admin.clients.validation.${err.message}`, {
          defaultValue: t('errors.validation_error'),
        })}
      </p>
    )
  }

  const resolvedMaxAgePreset = customMaxAgeMode
    ? 'custom'
    : resolveMaxAgePreset(defaultMaxAgeSecs)

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-xl max-h-[90dvh] overflow-y-auto overscroll-contain">
        <DialogHeader>
          <DialogTitle>
            {editingClient ? t('admin.clients.editTitle') : t('admin.clients.createTitle')}
          </DialogTitle>
          <DialogDescription className="break-all">
            {editingClient ? editingClient.client_id : t('admin.clients.subtitle')}
          </DialogDescription>
        </DialogHeader>

        <ProblemAlert error={error} />

        <form className="flex flex-col gap-4 min-w-0" onSubmit={form.handleSubmit(onSubmit)}>
          {/* Guided Creation Cards (Create mode only) */}
          {!editingClient ? (
            <div className="flex flex-col gap-2">
              <div className="flex items-center justify-between gap-2">
                <Label>{t('admin.clients.guided.title')}</Label>
                <span className="text-[11px] text-muted-foreground">
                  {t('admin.clients.guided.subtitle')}
                </span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {GUIDED_CLIENT_TEMPLATES.map((tpl) => {
                  const active = selectedTemplate === tpl.id
                  return (
                    <button
                      key={tpl.id}
                      type="button"
                      onClick={() => applyGuidedTemplate(tpl.id)}
                      aria-pressed={active}
                      className={cn(
                        'flex flex-col items-start gap-1 rounded-xl border p-2.5 text-start transition-[border-color,background-color] duration-150 cursor-pointer',
                        active
                          ? 'border-primary bg-primary/[0.06] ring-1 ring-primary/25'
                          : 'bg-background hover:bg-muted/40',
                      )}
                    >
                      <div className="flex items-center gap-2">
                        <GuidedTemplateIcon id={tpl.id} active={active} />
                        <span className="text-xs font-semibold">
                          {t(`admin.clients.guided.cards.${tpl.id}.title`)}
                        </span>
                      </div>
                      <span className="text-[11px] text-muted-foreground leading-snug">
                        {t(`admin.clients.guided.cards.${tpl.id}.desc`)}
                      </span>
                    </button>
                  )
                })}
              </div>
            </div>
          ) : null}

          {/* Application Type Picker (Create only) */}
          {!editingClient ? (
            <div className="flex flex-col gap-1.5">
              <div className="flex items-center gap-1.5">
                <Label>{t('admin.clients.type')}</Label>
                <FieldHelp
                  label={t('admin.clients.help.clientTypeLabel')}
                  content={t('admin.clients.help.clientType')}
                />
              </div>
              <Controller
                control={form.control}
                name="is_public"
                render={({ field }) => (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    <button
                      type="button"
                      onClick={() => {
                        field.onChange(true)
                        setSelectedTemplate(null)
                        const current = form.getValues('allowed_grants')
                        if (current.includes(GRANT_CLIENT_CREDENTIALS)) {
                          form.setValue(
                            'allowed_grants',
                            current.filter((g) => g !== GRANT_CLIENT_CREDENTIALS),
                            { shouldValidate: true },
                          )
                        }
                        form.setValue('allow_pat_introspection', false)
                      }}
                      aria-pressed={field.value}
                      className={cn(
                        'flex flex-col items-start gap-1.5 rounded-xl border p-3 text-start transition-[border-color,background-color] duration-150 cursor-pointer',
                        field.value
                          ? 'border-primary bg-primary/[0.06]'
                          : 'bg-background hover:bg-muted/40',
                      )}
                    >
                      <div className="flex items-center gap-2">
                        <Globe
                          className={cn(
                            'size-4',
                            field.value ? 'text-primary' : 'text-muted-foreground',
                          )}
                          aria-hidden="true"
                        />
                        <span className="text-xs font-semibold">{t('admin.clients.public')}</span>
                      </div>
                      <span className="text-[11px] text-muted-foreground leading-snug">
                        {t('admin.clients.publicCardDesc')}
                      </span>
                    </button>

                    <button
                      type="button"
                      onClick={() => {
                        field.onChange(false)
                        setSelectedTemplate(null)
                      }}
                      aria-pressed={!field.value}
                      className={cn(
                        'flex flex-col items-start gap-1.5 rounded-xl border p-3 text-start transition-[border-color,background-color] duration-150 cursor-pointer',
                        !field.value
                          ? 'border-primary bg-primary/[0.06]'
                          : 'bg-background hover:bg-muted/40',
                      )}
                    >
                      <div className="flex items-center gap-2">
                        <Server
                          className={cn(
                            'size-4',
                            !field.value ? 'text-primary' : 'text-muted-foreground',
                          )}
                          aria-hidden="true"
                        />
                        <span className="text-xs font-semibold">
                          {t('admin.clients.confidential')}
                        </span>
                      </div>
                      <span className="text-[11px] text-muted-foreground leading-snug">
                        {t('admin.clients.confidentialCardDesc')}
                      </span>
                    </button>
                  </div>
                )}
              />
            </div>
          ) : null}

          {/* Core Identity Fields */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 min-w-0">
            <div className="flex flex-col gap-1.5 min-w-0">
              <Label htmlFor="client_id">{t('admin.clients.clientId')}</Label>
              <Input
                id="client_id"
                disabled={Boolean(editingClient)}
                placeholder="my-web-app"
                className="font-mono"
                aria-invalid={Boolean(form.formState.errors.client_id)}
                {...form.register('client_id')}
              />
              {fieldError('client_id')}
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="client_name">{t('admin.clients.name')}</Label>
              <Input
                id="client_name"
                placeholder="My Web App"
                aria-invalid={Boolean(form.formState.errors.name)}
                {...form.register('name')}
              />
              {fieldError('name')}
            </div>
          </div>

          {/* Allowed Grants & PKCE */}
          <div className="flex flex-col gap-2">
            <div className="flex items-center gap-1.5">
              <Label>{t('admin.clients.allowedGrants')}</Label>
              <FieldHelp
                label={t('admin.clients.help.allowedGrantsLabel')}
                content={t('admin.clients.help.allowedGrants')}
              />
            </div>
            <Controller
              control={form.control}
              name="allowed_grants"
              render={({ field }) => (
                <div className="grid grid-cols-1 gap-2 rounded-xl border bg-muted/20 p-3">
                  {OAUTH_GRANTS.map((grant) => {
                    const isM2m = grant === GRANT_CLIENT_CREDENTIALS
                    const isAuthCode = grant === GRANT_AUTHORIZATION_CODE
                    const disabled = isM2m && isPublic
                    const checked = !disabled && field.value.includes(grant)
                    const inputId = `grant-${grant}`
                    return (
                      <div
                        key={grant}
                        className={cn(
                          'flex items-start gap-2.5 rounded-lg px-2 py-1.5 text-sm transition-colors',
                          disabled ? 'opacity-50' : 'hover:bg-muted/40',
                        )}
                      >
                        <Checkbox
                          id={inputId}
                          checked={checked}
                          disabled={disabled}
                          className="mt-0.5"
                          onCheckedChange={(nextChecked) => {
                            if (disabled) return
                            const updated = nextChecked
                              ? [...field.value.filter((g) => g !== grant), grant]
                              : field.value.filter((g) => g !== grant)
                            field.onChange(updated)
                          }}
                        />
                        <div className="flex flex-col gap-0.5 min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <label
                              htmlFor={inputId}
                              className={cn(
                                'text-xs font-medium leading-tight text-foreground',
                                disabled ? 'cursor-not-allowed' : 'cursor-pointer',
                              )}
                            >
                              {t(`admin.clients.grants.${grant}`)}
                            </label>
                            {isAuthCode ? (
                              <FieldHelp
                                label={t('admin.clients.help.pkceLabel')}
                                content={t('admin.clients.help.pkce')}
                              />
                            ) : null}
                          </div>
                          <span
                            className="font-mono text-[11px] text-muted-foreground break-all"
                            translate="no"
                          >
                            {grant}
                          </span>
                          {disabled ? (
                            <span className="text-[11px] text-muted-foreground">
                              {t('admin.clients.confidentialOnly')}
                            </span>
                          ) : null}
                        </div>
                      </div>
                    )
                  })}
                </div>
              )}
            />
            {fieldError('allowed_grants')}
          </div>

          {/* Signing Algorithm */}
          <div className="flex flex-col gap-1.5">
            <div className="flex items-center gap-1.5">
              <Label htmlFor="signing_algorithm">{t('admin.clients.signingAlgorithm')}</Label>
              <FieldHelp
                label={t('admin.clients.help.signingAlgorithmLabel')}
                content={t('admin.clients.help.signingAlgorithm')}
              />
            </div>
            <Controller
              control={form.control}
              name="signing_algorithm"
              render={({ field }) => (
                <Select
                  value={field.value}
                  onValueChange={(val) => {
                    if (val) {
                      field.onChange(normalizeSigningAlgorithm(val))
                    }
                  }}
                >
                  <SelectTrigger id="signing_algorithm" className="w-full font-mono">
                    <SelectValue>{field.value}</SelectValue>
                  </SelectTrigger>
                  <SelectContent align="start" alignItemWithTrigger={false}>
                    <SelectGroup>
                      {SIGNING_ALGORITHMS.map((alg) => (
                        <SelectItem key={alg} value={alg} className="font-mono">
                          {alg}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              )}
            />
          </div>

          {/* Dynamic Redirect URIs List Builder */}
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="redirect_uris">{t('admin.clients.redirectUris')}</Label>
            <Controller
              control={form.control}
              name="redirect_uris"
              render={({ field }) => (
                <UriListInput
                  id="redirect_uris"
                  value={field.value}
                  onChange={field.onChange}
                  placeholder="https://app.example.com/callback"
                  addLabel={t('admin.clients.addUrl')}
                  invalid={Boolean(form.formState.errors.redirect_uris)}
                  minRows={requiresRedirectUris ? 1 : 0}
                />
              )}
            />
            <p className="text-xs text-muted-foreground">
              {requiresRedirectUris
                ? t('admin.clients.redirectUrisNativeHint')
                : t('admin.clients.redirectUrisOptionalHint')}
            </p>
            {fieldError('redirect_uris')}
          </div>

          {/* OIDC Scope Checkboxes */}
          <div className="flex flex-col gap-1.5">
            <Label>{t('admin.clients.allowedScopes')}</Label>
            <Controller
              control={form.control}
              name="allowed_scopes"
              render={({ field }) => (
                <ScopeSelector
                  value={field.value}
                  governanceScopes={governanceCustomScopes}
                  onChange={field.onChange}
                  invalid={Boolean(form.formState.errors.allowed_scopes)}
                />
              )}
            />
            {fieldError('allowed_scopes')}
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
                  {t('admin.clients.advanced.title')}
                </span>
                {activeAdvancedCount > 0 ? (
                  <Badge variant="secondary" className="h-5 px-1.5 font-mono text-[10px]">
                    {t('admin.clients.advanced.activeCount', { count: activeAdvancedCount })}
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
                {/* Post-Logout Redirect URIs */}
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="post_logout_redirect_uris">
                    {t('admin.clients.postLogoutRedirectUris')}
                  </Label>
                  <Controller
                    control={form.control}
                    name="post_logout_redirect_uris"
                    render={({ field }) => (
                      <UriListInput
                        id="post_logout_redirect_uris"
                        value={field.value}
                        onChange={field.onChange}
                        placeholder="https://app.example.com"
                        addLabel={t('admin.clients.addUrl')}
                        invalid={Boolean(form.formState.errors.post_logout_redirect_uris)}
                      />
                    )}
                  />
                  {fieldError('post_logout_redirect_uris')}
                </div>

                {/* Back-Channel Logout */}
                <div className="flex flex-col gap-1.5">
                  <div className="flex items-center gap-1.5">
                    <Label htmlFor="backchannel_logout_uri">
                      {t('admin.clients.backchannelLogoutUri')}
                    </Label>
                    <FieldHelp
                      label={t('admin.clients.help.backchannelLogoutLabel')}
                      content={t('admin.clients.help.backchannelLogout')}
                    />
                  </div>
                  <Input
                    id="backchannel_logout_uri"
                    type="url"
                    dir="ltr"
                    className="font-mono text-xs"
                    placeholder="https://app.example.com/oidc/backchannel-logout"
                    {...form.register('backchannel_logout_uri')}
                  />
                </div>

                <Controller
                  control={form.control}
                  name="backchannel_logout_session_required"
                  render={({ field }) => (
                    <div className="flex items-center gap-2">
                      <Checkbox
                        id="backchannel_logout_session_required"
                        checked={field.value}
                        onCheckedChange={(checked) => field.onChange(Boolean(checked))}
                      />
                      <Label
                        htmlFor="backchannel_logout_session_required"
                        className="text-xs font-normal cursor-pointer"
                      >
                        {t('admin.clients.backchannelLogoutSessionRequired')}
                      </Label>
                    </div>
                  )}
                />

                {/* PAR */}
                <Controller
                  control={form.control}
                  name="require_pushed_authorization_requests"
                  render={({ field }) => (
                    <div className="flex items-center gap-2">
                      <Checkbox
                        id="require_pushed_authorization_requests"
                        checked={field.value}
                        onCheckedChange={(checked) => field.onChange(Boolean(checked))}
                      />
                      <Label
                        htmlFor="require_pushed_authorization_requests"
                        className="text-xs font-normal cursor-pointer"
                      >
                        {t('admin.clients.requirePushedAuthorizationRequests')}
                      </Label>
                      <FieldHelp
                        label={t('admin.clients.help.parLabel')}
                        content={t('admin.clients.help.par')}
                      />
                    </div>
                  )}
                />

                {/* PAT Introspection */}
                <Controller
                  control={form.control}
                  name="allow_pat_introspection"
                  render={({ field }) => (
                    <div className="flex items-center gap-2">
                      <Checkbox
                        id="allow_pat_introspection"
                        disabled={isPublic}
                        checked={!isPublic && field.value}
                        onCheckedChange={(checked) => {
                          if (!isPublic) field.onChange(Boolean(checked))
                        }}
                      />
                      <Label
                        htmlFor="allow_pat_introspection"
                        className={cn(
                          'text-xs font-normal',
                          isPublic ? 'text-muted-foreground cursor-not-allowed' : 'cursor-pointer',
                        )}
                      >
                        {t('admin.clients.allowPatIntrospection')}
                      </Label>
                      <FieldHelp
                        label={t('admin.clients.help.patIntrospectionLabel')}
                        content={t('admin.clients.help.patIntrospection')}
                      />
                    </div>
                  )}
                />

                {/* Allowed Resources (RFC 8707) */}
                <div className="flex flex-col gap-1.5 min-w-0">
                  <div className="flex items-center gap-1.5">
                    <Label htmlFor="allowed_resources">{t('admin.clients.allowedResources')}</Label>
                    <FieldHelp
                      label={t('admin.clients.help.allowedResourcesLabel')}
                      content={t('admin.clients.help.allowedResources')}
                    />
                  </div>
                  <Textarea
                    id="allowed_resources"
                    rows={2}
                    dir="ltr"
                    placeholder={t('admin.clients.allowedResourcesPlaceholder')}
                    className="font-mono text-xs"
                    {...form.register('allowed_resources')}
                  />
                  <p className="text-[11px] text-muted-foreground">
                    {t('admin.clients.allowedResourcesHint')}
                  </p>
                </div>

                {/* Default Max Age Presets */}
                <div className="flex flex-col gap-2 min-w-0">
                  <div className="flex items-center gap-1.5">
                    <Label htmlFor="default_max_age_secs">
                      {t('admin.clients.defaultMaxAgeSecs')}
                    </Label>
                    <FieldHelp
                      label={t('admin.clients.help.defaultMaxAgeLabel')}
                      content={t('admin.clients.help.defaultMaxAge')}
                    />
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {MAX_AGE_PRESETS.map((preset) => {
                      const active = resolvedMaxAgePreset === preset
                      return (
                        <Button
                          key={preset}
                          type="button"
                          size="sm"
                          variant={active ? 'default' : 'outline'}
                          className="h-7 px-2.5 text-xs"
                          onClick={() => {
                            setCustomMaxAgeMode(false)
                            form.setValue('default_max_age_secs', preset === 'none' ? '' : preset, {
                              shouldDirty: true,
                              shouldValidate: true,
                            })
                          }}
                        >
                          {t(`admin.clients.maxAgePresets.${preset}`)}
                        </Button>
                      )
                    })}
                    <Button
                      type="button"
                      size="sm"
                      variant={resolvedMaxAgePreset === 'custom' ? 'default' : 'outline'}
                      className="h-7 px-2.5 text-xs"
                      onClick={() => setCustomMaxAgeMode(true)}
                    >
                      {t('admin.clients.maxAgePresets.custom')}
                    </Button>
                  </div>
                  {resolvedMaxAgePreset === 'custom' ? (
                    <Input
                      id="default_max_age_secs"
                      type="number"
                      min={0}
                      step={1}
                      placeholder={t('admin.clients.defaultMaxAgePlaceholder')}
                      className="font-mono text-xs max-w-44"
                      {...form.register('default_max_age_secs')}
                    />
                  ) : null}
                  {fieldError('default_max_age_secs')}
                </div>

                {/* Default ACR (AAL1 / AAL2) */}
                <div className="flex flex-col gap-1.5">
                  <div className="flex items-center gap-1.5">
                    <Label htmlFor="default_acr_value">
                      {t('admin.clients.defaultAcrValues')}
                    </Label>
                    <FieldHelp
                      label={t('admin.clients.help.defaultAcrLabel')}
                      content={t('admin.clients.help.defaultAcr')}
                    />
                  </div>
                  <Controller
                    control={form.control}
                    name="default_acr_value"
                    render={({ field }) => (
                      <Select
                        value={field.value}
                        onValueChange={(value) => {
                          if (value) field.onChange(value)
                        }}
                      >
                        <SelectTrigger id="default_acr_value" className="w-full font-mono text-xs">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="none">
                            {t('admin.clients.defaultAcrOptions.none')}
                          </SelectItem>
                          <SelectItem value="urn:idwick:aal:1">
                            {t('admin.clients.defaultAcrOptions.aal1')}
                          </SelectItem>
                          <SelectItem value="urn:idwick:aal:2">
                            {t('admin.clients.defaultAcrOptions.aal2')}
                          </SelectItem>
                        </SelectContent>
                      </Select>
                    )}
                  />
                </div>
              </div>
            ) : null}
          </div>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              disabled={isPending}
              onClick={() => onOpenChange(false)}
            >
              {t('common.cancel')}
            </Button>
            <Button type="submit" disabled={isPending}>
              {isPending ? t('common.loading') : t('common.save')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
