import '@/lib/zod-config'
import { useEffect } from 'react'
import { zodResolver } from '@hookform/resolvers/zod'
import { Globe, Server } from 'lucide-react'
import { Controller, useForm, useWatch } from 'react-hook-form'
import { useTranslation } from 'react-i18next'
import { z } from 'zod'
import type { AdminClientDto, NormalizedApiError } from '@/api/client'
import { ProblemAlert } from '@/components/ProblemAlert'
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
  DEFAULT_ALLOWED_GRANTS,
  GRANT_AUTHORIZATION_CODE,
  GRANT_CLIENT_CREDENTIALS,
  normalizeSigningAlgorithm,
  OAUTH_GRANTS,
  parseLines,
  SIGNING_ALGORITHMS,
} from '@/features/admin/clients/client-utils'
import { isValidOAuthRedirectUri } from '@/features/admin/clients/preset-utils'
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
    allowed_scopes: z.string().trim().min(1, 'scopesRequired'),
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
      allowed_scopes: 'openid profile email',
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
  const requiresRedirectUris = allowedGrants.includes(GRANT_AUTHORIZATION_CODE)

  useEffect(() => {
    if (!open) return
    if (editingClient) {
      const initialGrants =
        editingClient.allowed_grants.length > 0
          ? editingClient.is_public
            ? editingClient.allowed_grants.filter((g) => g !== GRANT_CLIENT_CREDENTIALS)
            : [...editingClient.allowed_grants]
          : [...DEFAULT_ALLOWED_GRANTS]
      form.reset({
        client_id: editingClient.client_id,
        name: editingClient.name,
        is_public: editingClient.is_public,
        allowed_grants: initialGrants,
        signing_algorithm: normalizeSigningAlgorithm(editingClient.signing_algorithm),
        redirect_uris: editingClient.redirect_uris.join('\n'),
        post_logout_redirect_uris: editingClient.post_logout_redirect_uris.join('\n'),
        allowed_scopes: editingClient.allowed_scopes.join(' '),
        backchannel_logout_uri: editingClient.backchannel_logout_uri ?? '',
        backchannel_logout_session_required: editingClient.backchannel_logout_session_required,
        require_pushed_authorization_requests: editingClient.require_pushed_authorization_requests,
        allow_pat_introspection: editingClient.is_public
          ? false
          : editingClient.allow_pat_introspection,
        allowed_resources: (editingClient.allowed_resources ?? []).join('\n'),
        default_max_age_secs:
          editingClient.default_max_age_secs !== null &&
          editingClient.default_max_age_secs !== undefined
            ? String(editingClient.default_max_age_secs)
            : '',
        default_acr_value: editingClient.default_acr_values.includes('urn:idwick:aal:2')
          ? 'urn:idwick:aal:2'
          : editingClient.default_acr_values.includes('urn:idwick:aal:1')
            ? 'urn:idwick:aal:1'
            : 'none',
      })
    } else {
      form.reset({
        client_id: initialValues?.client_id ?? '',
        name: initialValues?.name ?? '',
        is_public: initialValues?.is_public ?? true,
        allowed_grants: initialValues?.allowed_grants ?? [...DEFAULT_ALLOWED_GRANTS],
        signing_algorithm: initialValues?.signing_algorithm ?? 'EdDSA',
        redirect_uris: initialValues?.redirect_uris ?? '',
        post_logout_redirect_uris: initialValues?.post_logout_redirect_uris ?? '',
        allowed_scopes: initialValues?.allowed_scopes ?? 'openid profile email',
        backchannel_logout_uri: initialValues?.backchannel_logout_uri ?? '',
        backchannel_logout_session_required:
          initialValues?.backchannel_logout_session_required ?? false,
        require_pushed_authorization_requests:
          initialValues?.require_pushed_authorization_requests ?? false,
        allow_pat_introspection: initialValues?.allow_pat_introspection ?? false,
        allowed_resources: initialValues?.allowed_resources ?? '',
        default_max_age_secs: initialValues?.default_max_age_secs ?? '',
        default_acr_value: initialValues?.default_acr_value ?? 'none',
      })
    }
  }, [open, editingClient, initialValues, form])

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

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg max-h-[90dvh] overflow-y-auto overscroll-contain">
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
          {/* Auth0-style Visual Application Type Picker (Create only) */}
          {!editingClient ? (
            <div className="flex flex-col gap-1.5">
              <Label>{t('admin.clients.type')}</Label>
              <Controller
                control={form.control}
                name="is_public"
                render={({ field }) => (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    <button
                      type="button"
                      onClick={() => {
                        field.onChange(true)
                        const current = form.getValues('allowed_grants')
                        if (current.includes(GRANT_CLIENT_CREDENTIALS)) {
                          form.setValue(
                            'allowed_grants',
                            current.filter((g) => g !== GRANT_CLIENT_CREDENTIALS),
                            { shouldValidate: true },
                          )
                        }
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
                      onClick={() => field.onChange(false)}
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

          <div className="flex flex-col gap-2">
            <Label>{t('admin.clients.allowedGrants')}</Label>
            <Controller
              control={form.control}
              name="allowed_grants"
              render={({ field }) => (
                <div className="grid grid-cols-1 gap-2 rounded-xl border bg-muted/20 p-3">
                  {OAUTH_GRANTS.map((grant) => {
                    const isM2m = grant === GRANT_CLIENT_CREDENTIALS
                    const disabled = isM2m && isPublic
                    const checked = !disabled && field.value.includes(grant)
                    const inputId = `grant-${grant}`
                    return (
                      <label
                        key={grant}
                        htmlFor={inputId}
                        className={cn(
                          'flex items-start gap-2.5 rounded-lg px-2 py-1.5 text-sm transition-colors',
                          disabled ? 'opacity-50 cursor-not-allowed' : 'cursor-pointer hover:bg-muted/40',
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
                        <div className="flex flex-col gap-0.5 min-w-0">
                          <span className="text-xs font-medium leading-tight text-foreground">
                            {t(`admin.clients.grants.${grant}`)}
                          </span>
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
                      </label>
                    )
                  })}
                </div>
              )}
            />
            {fieldError('allowed_grants')}
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="signing_algorithm">{t('admin.clients.signingAlgorithm')}</Label>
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

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="redirect_uris">{t('admin.clients.redirectUris')}</Label>
            <Textarea
              id="redirect_uris"
              rows={3}
              className="font-mono text-xs"
              placeholder={'https://app.example.com/callback\napp.immich:///oauth-callback'}
              aria-invalid={Boolean(form.formState.errors.redirect_uris)}
              {...form.register('redirect_uris')}
            />
            <p className="text-xs text-muted-foreground">
              {requiresRedirectUris
                ? t('admin.clients.redirectUrisNativeHint')
                : t('admin.clients.redirectUrisOptionalHint')}
            </p>
            {fieldError('redirect_uris')}
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="post_logout_redirect_uris">
              {t('admin.clients.postLogoutRedirectUris')}
            </Label>
            <Textarea
              id="post_logout_redirect_uris"
              rows={2}
              className="font-mono text-xs"
              placeholder="https://app.example.com"
              {...form.register('post_logout_redirect_uris')}
            />
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="allowed_scopes">{t('admin.clients.allowedScopes')}</Label>
            <Input
              id="allowed_scopes"
              className="font-mono text-xs"
              placeholder="openid profile email"
              aria-invalid={Boolean(form.formState.errors.allowed_scopes)}
              {...form.register('allowed_scopes')}
            />
            {fieldError('allowed_scopes')}
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="backchannel_logout_uri">
              {t('admin.clients.backchannelLogoutUri')}
            </Label>
            <Input
              id="backchannel_logout_uri"
              type="url"
              className="font-mono text-xs"
              placeholder="https://app.example.com/oidc/backchannel-logout"
              {...form.register('backchannel_logout_uri')}
            />
          </div>

          <div className="flex items-center gap-2">
            <input
              id="backchannel_logout_session_required"
              type="checkbox"
              className="h-4 w-4 rounded border-input accent-primary"
              {...form.register('backchannel_logout_session_required')}
            />
            <Label htmlFor="backchannel_logout_session_required" className="text-xs font-normal">
              {t('admin.clients.backchannelLogoutSessionRequired')}
            </Label>
          </div>

          <div className="flex items-center gap-2">
            <input
              id="require_pushed_authorization_requests"
              type="checkbox"
              className="h-4 w-4 rounded border-input accent-primary"
              {...form.register('require_pushed_authorization_requests')}
            />
            <Label
              htmlFor="require_pushed_authorization_requests"
              className="text-xs font-normal"
            >
              {t('admin.clients.requirePushedAuthorizationRequests')}
            </Label>
          </div>

          <div className="flex items-center gap-2">
            <input
              id="allow_pat_introspection"
              type="checkbox"
              disabled={isPublic}
              className="h-4 w-4 rounded border-input accent-primary disabled:opacity-50"
              {...form.register('allow_pat_introspection')}
            />
            <Label
              htmlFor="allow_pat_introspection"
              className={cn('text-xs font-normal', isPublic && 'text-muted-foreground')}
            >
              {t('admin.clients.allowPatIntrospection')}
            </Label>
          </div>

          <div className="flex flex-col gap-1.5 min-w-0">
            <Label htmlFor="allowed_resources">{t('admin.clients.allowedResources')}</Label>
            <Textarea
              id="allowed_resources"
              rows={2}
              placeholder={t('admin.clients.allowedResourcesPlaceholder')}
              className="font-mono text-xs"
              {...form.register('allowed_resources')}
            />
            <p className="text-[11px] text-muted-foreground">
              {t('admin.clients.allowedResourcesHint')}
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 min-w-0">
            <div className="flex flex-col gap-1.5 min-w-0">
              <Label htmlFor="default_max_age_secs">
                {t('admin.clients.defaultMaxAgeSecs')}
              </Label>
              <Input
                id="default_max_age_secs"
                type="number"
                min={0}
                step={1}
                placeholder={t('admin.clients.defaultMaxAgePlaceholder')}
                className="font-mono text-xs"
                {...form.register('default_max_age_secs')}
              />
              {fieldError('default_max_age_secs')}
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="default_acr_value">{t('admin.clients.defaultAcrValues')}</Label>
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
