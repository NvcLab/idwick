import { useEffect } from 'react'
import { zodResolver } from '@hookform/resolvers/zod'
import { Globe, Server } from 'lucide-react'
import { Controller, useForm } from 'react-hook-form'
import { useTranslation } from 'react-i18next'
import { z } from 'zod'
import type { AdminClientDto, NormalizedApiError } from '@/api/client'
import { ProblemAlert } from '@/components/ProblemAlert'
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
import { Textarea } from '@/components/ui/textarea'
import { cn } from '@/lib/utils'

const clientFormSchema = z.object({
  client_id: z.string().trim().min(1, 'clientIdRequired').max(128),
  name: z.string().trim().min(1, 'nameRequired').max(255),
  is_public: z.boolean(),
  redirect_uris: z.string().trim().min(1, 'redirectUrisRequired'),
  post_logout_redirect_uris: z.string().optional(),
  allowed_scopes: z.string().trim().min(1, 'scopesRequired'),
  backchannel_logout_uri: z.string().optional(),
})

export type ClientFormValues = z.infer<typeof clientFormSchema>

interface ClientFormDialogProps {
  open: boolean
  editingClient: AdminClientDto | null
  error: NormalizedApiError | null
  isPending: boolean
  onOpenChange: (open: boolean) => void
  onSubmit: (values: ClientFormValues) => void
}

export function ClientFormDialog({
  open,
  editingClient,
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
      redirect_uris: '',
      post_logout_redirect_uris: '',
      allowed_scopes: 'openid profile email',
      backchannel_logout_uri: '',
    },
  })

  useEffect(() => {
    if (!open) return
    if (editingClient) {
      form.reset({
        client_id: editingClient.client_id,
        name: editingClient.name,
        is_public: editingClient.is_public,
        redirect_uris: editingClient.redirect_uris.join('\n'),
        post_logout_redirect_uris: editingClient.post_logout_redirect_uris.join('\n'),
        allowed_scopes: editingClient.allowed_scopes.join(' '),
        backchannel_logout_uri: editingClient.backchannel_logout_uri ?? '',
      })
    } else {
      form.reset({
        client_id: '',
        name: '',
        is_public: true,
        redirect_uris: '',
        post_logout_redirect_uris: '',
        allowed_scopes: 'openid profile email',
        backchannel_logout_uri: '',
      })
    }
  }, [open, editingClient, form])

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
      <DialogContent className="sm:max-w-lg max-h-[90dvh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>
            {editingClient ? t('admin.clients.editTitle') : t('admin.clients.createTitle')}
          </DialogTitle>
          <DialogDescription className="break-all">
            {editingClient ? editingClient.client_id : t('admin.clients.subtitle')}
          </DialogDescription>
        </DialogHeader>

        <ProblemAlert error={error} />

        <form className="flex flex-col gap-4" onSubmit={form.handleSubmit(onSubmit)}>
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
                      onClick={() => field.onChange(true)}
                      aria-pressed={field.value}
                      className={cn(
                        'flex flex-col items-start gap-1.5 rounded-xl border p-3 text-left transition-[border-color,background-color] duration-150 cursor-pointer',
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
                        'flex flex-col items-start gap-1.5 rounded-xl border p-3 text-left transition-[border-color,background-color] duration-150 cursor-pointer',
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

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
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

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="redirect_uris">{t('admin.clients.redirectUris')}</Label>
            <Textarea
              id="redirect_uris"
              rows={3}
              className="font-mono text-xs"
              placeholder="https://app.example.com/callback"
              aria-invalid={Boolean(form.formState.errors.redirect_uris)}
              {...form.register('redirect_uris')}
            />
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
