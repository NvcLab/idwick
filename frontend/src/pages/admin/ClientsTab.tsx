import { useEffect, useRef, useState } from 'react'
import { zodResolver } from '@hookform/resolvers/zod'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Check,
  Code2,
  Copy,
  KeyRound,
  Pencil,
  Plus,
  RefreshCw,
  Trash2,
} from 'lucide-react'
import { useForm } from 'react-hook-form'
import { useTranslation } from 'react-i18next'
import { z } from 'zod'
import {
  api,
  normalizeApiError,
  type AdminClientDto,
  type NormalizedApiError,
} from '@/api/client'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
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
import { Switch } from '@/components/ui/switch'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Textarea } from '@/components/ui/textarea'
import { useBranding } from '@/lib/branding-context'

const clientFormSchema = z.object({
  client_id: z.string().min(2).max(128),
  name: z.string().max(128).optional(),
  redirect_uris: z.string().min(1),
  post_logout_redirect_uris: z.string().optional(),
  allowed_scopes: z.string().optional(),
  is_public: z.boolean(),
  backchannel_logout_uri: z.string().optional(),
})

type ClientFormValues = z.infer<typeof clientFormSchema>

function splitLines(raw: string | undefined): string[] {
  return (raw ?? '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean)
}

function splitScopes(raw: string | undefined): string[] {
  return (raw ?? '')
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

type ConfirmAction =
  | { kind: 'delete'; clientId: string }
  | { kind: 'rotate'; clientId: string }

export function ClientsTab() {
  const { t } = useTranslation()
  const { config } = useBranding()
  const queryClient = useQueryClient()

  const [error, setError] = useState<NormalizedApiError | null>(null)
  const [editing, setEditing] = useState<AdminClientDto | null>(null)
  const [formOpen, setFormOpen] = useState(false)
  const [snippetClient, setSnippetClient] = useState<AdminClientDto | null>(null)
  const [confirmAction, setConfirmAction] = useState<ConfirmAction | null>(null)
  const [oneTimeSecret, setOneTimeSecret] = useState<{
    clientId: string
    secret: string
  } | null>(null)
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const copyTimerRef = useRef<number | null>(null)

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current)
      }
    }
  }, [])

  const copyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value)
      setCopiedKey(key)
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current)
      }
      copyTimerRef.current = window.setTimeout(
        () => setCopiedKey((prev) => (prev === key ? null : prev)),
        2000,
      )
    } catch {
      // Ignore clipboard failures in restricted environments
    }
  }

  const clientsQuery = useQuery({
    queryKey: ['admin-clients'],
    queryFn: async () => {
      const res = await api.GET('/api/v1/admin/clients')
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data.clients
    },
  })

  const form = useForm<ClientFormValues>({
    resolver: zodResolver(clientFormSchema),
    defaultValues: {
      client_id: '',
      name: '',
      redirect_uris: '',
      post_logout_redirect_uris: '',
      allowed_scopes: 'openid profile email',
      is_public: true,
      backchannel_logout_uri: '',
    },
  })

  const openCreate = () => {
    setEditing(null)
    setError(null)
    form.reset({
      client_id: '',
      name: '',
      redirect_uris: '',
      post_logout_redirect_uris: '',
      allowed_scopes: 'openid profile email',
      is_public: true,
      backchannel_logout_uri: '',
    })
    setFormOpen(true)
  }

  const openEdit = (client: AdminClientDto) => {
    setEditing(client)
    setError(null)
    form.reset({
      client_id: client.client_id,
      name: client.name,
      redirect_uris: client.redirect_uris.join('\n'),
      post_logout_redirect_uris: client.post_logout_redirect_uris.join('\n'),
      allowed_scopes: client.allowed_scopes.join(' '),
      is_public: client.is_public,
      backchannel_logout_uri: client.backchannel_logout_uri ?? '',
    })
    setFormOpen(true)
  }

  const saveMutation = useMutation({
    mutationFn: async (values: ClientFormValues) => {
      const redirect_uris = splitLines(values.redirect_uris)
      const post_logout_redirect_uris = splitLines(values.post_logout_redirect_uris)
      const allowed_scopes = splitScopes(values.allowed_scopes)
      const bcl = values.backchannel_logout_uri?.trim() || null

      if (editing) {
        const res = await api.PATCH('/api/v1/admin/clients/{client_id}', {
          params: { path: { client_id: editing.client_id } },
          body: {
            name: values.name?.trim() ?? '',
            redirect_uris,
            post_logout_redirect_uris,
            allowed_scopes,
            backchannel_logout_uri: bcl,
          },
        })
        if (res.error || !res.data) {
          throw normalizeApiError(res.error, res.response.status)
        }
        return { secret: null as string | null, clientId: editing.client_id }
      } else {
        const res = await api.POST('/api/v1/admin/clients', {
          body: {
            client_id: values.client_id.trim(),
            name: values.name?.trim() ?? '',
            redirect_uris,
            post_logout_redirect_uris,
            allowed_scopes,
            is_public: values.is_public,
            backchannel_logout_uri: bcl,
          },
        })
        if (res.error || !res.data) {
          throw normalizeApiError(res.error, res.response.status)
        }
        return {
          secret: res.data.client_secret ?? null,
          clientId: res.data.client.client_id,
        }
      }
    },
    onSuccess: ({ secret, clientId }) => {
      setError(null)
      setFormOpen(false)
      void queryClient.invalidateQueries({ queryKey: ['admin-clients'] })
      if (secret) {
        setOneTimeSecret({ clientId, secret })
      }
    },
    onError: (err) => setError(normalizeApiError(err)),
  })

  const rotateSecretMutation = useMutation({
    mutationFn: async (clientId: string) => {
      const res = await api.POST('/api/v1/admin/clients/{client_id}/rotate-secret', {
        params: { path: { client_id: clientId } },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setError(null)
      setConfirmAction(null)
      setOneTimeSecret({ clientId: data.client_id, secret: data.client_secret })
      void queryClient.invalidateQueries({ queryKey: ['admin-clients'] })
    },
    onError: (err) => {
      setConfirmAction(null)
      setError(normalizeApiError(err))
    },
  })

  const deleteMutation = useMutation({
    mutationFn: async (clientId: string) => {
      const res = await api.DELETE('/api/v1/admin/clients/{client_id}', {
        params: { path: { client_id: clientId } },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: () => {
      setError(null)
      setConfirmAction(null)
      void queryClient.invalidateQueries({ queryKey: ['admin-clients'] })
    },
    onError: (err) => {
      setConfirmAction(null)
      setError(normalizeApiError(err))
    },
  })

  const isPublic = form.watch('is_public')

  const envSnippet = (client: AdminClientDto) =>
    [
      `OIDC_ISSUER=${config.issuer}`,
      `OIDC_DISCOVERY_URL=${config.oidc_discovery_url}`,
      `OIDC_CLIENT_ID=${client.client_id}`,
      ...(client.is_public ? [] : ['OIDC_CLIENT_SECRET=<your-client-secret>']),
      `OIDC_REDIRECT_URI=${client.redirect_uris[0] ?? 'https://app.example.com/callback'}`,
      `OIDC_SCOPES="${client.allowed_scopes.join(' ')}"`,
    ].join('\n')

  const jsonSnippet = (client: AdminClientDto) =>
    JSON.stringify(
      {
        issuer: config.issuer,
        discovery_url: config.oidc_discovery_url,
        client_id: client.client_id,
        token_endpoint_auth_method: client.is_public ? 'none' : 'client_secret_basic',
        pkce: 'S256',
        redirect_uris: client.redirect_uris,
        scopes: client.allowed_scopes,
      },
      null,
      2,
    )

  return (
    <div className="flex flex-col gap-4">
      <ProblemAlert
        error={error ?? (clientsQuery.error ? normalizeApiError(clientsQuery.error) : null)}
      />

      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-4">
          <CardTitle>{t('admin.clients.title')}</CardTitle>
          <div className="flex items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void clientsQuery.refetch()}
            >
              <RefreshCw data-icon="inline-start" aria-hidden="true" />
              {t('common.refresh')}
            </Button>
            <Button type="button" size="sm" onClick={openCreate}>
              <Plus data-icon="inline-start" aria-hidden="true" />
              {t('admin.clients.newClient')}
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {clientsQuery.isLoading ? (
            <p className="text-sm text-muted-foreground py-6 text-center">
              {t('common.loading')}
            </p>
          ) : (clientsQuery.data ?? []).length === 0 ? (
            <p className="text-sm text-muted-foreground py-6 text-center">
              {t('admin.clients.empty')}
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('admin.clients.clientId')}</TableHead>
                  <TableHead>{t('admin.clients.name')}</TableHead>
                  <TableHead>{t('admin.clients.type')}</TableHead>
                  <TableHead>Scopes</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(clientsQuery.data ?? []).map((client) => (
                  <TableRow key={client.client_id}>
                    <TableCell className="font-mono text-xs font-medium" translate="no">
                      {client.client_id}
                    </TableCell>
                    <TableCell>{client.name || '—'}</TableCell>
                    <TableCell>
                      <Badge variant={client.is_public ? 'secondary' : 'outline'}>
                        {client.is_public
                          ? t('admin.clients.public')
                          : t('admin.clients.confidential')}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-wrap gap-1">
                        {client.allowed_scopes.map((sc) => (
                          <Badge
                            key={sc}
                            variant="outline"
                            className="font-mono text-[11px]"
                            translate="no"
                          >
                            {sc}
                          </Badge>
                        ))}
                      </div>
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="inline-flex items-center gap-1">
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon"
                          aria-label={`${t('admin.clients.quickCopy')} ${client.client_id}`}
                          title={t('admin.clients.quickCopy')}
                          onClick={() => setSnippetClient(client)}
                        >
                          <Code2 aria-hidden="true" />
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon"
                          aria-label={`${t('admin.clients.editClient')} ${client.client_id}`}
                          title={t('admin.clients.editClient')}
                          onClick={() => openEdit(client)}
                        >
                          <Pencil aria-hidden="true" />
                        </Button>
                        {!client.is_public ? (
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon"
                            aria-label={`${t('admin.clients.rotateSecret')} ${client.client_id}`}
                            title={t('admin.clients.rotateSecret')}
                            disabled={rotateSecretMutation.isPending}
                            onClick={() =>
                              setConfirmAction({ kind: 'rotate', clientId: client.client_id })
                            }
                          >
                            <KeyRound aria-hidden="true" />
                          </Button>
                        ) : null}
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon"
                          className="text-destructive hover:text-destructive"
                          aria-label={`${t('common.delete')} ${client.client_id}`}
                          title={t('common.delete')}
                          disabled={deleteMutation.isPending}
                          onClick={() =>
                            setConfirmAction({ kind: 'delete', clientId: client.client_id })
                          }
                        >
                          <Trash2 aria-hidden="true" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* Create / Edit Client Dialog */}
      <Dialog open={formOpen} onOpenChange={setFormOpen}>
        <DialogContent className="sm:max-w-lg max-h-[85vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>
              {editing ? t('admin.clients.editClient') : t('admin.clients.newClient')}
            </DialogTitle>
          </DialogHeader>
          <form
            onSubmit={form.handleSubmit((vals) => saveMutation.mutate(vals))}
            className="flex flex-col gap-3"
          >
            <div className="flex flex-col gap-1">
              <Label htmlFor="client_id">{t('admin.clients.clientId')}</Label>
              <Input
                id="client_id"
                disabled={Boolean(editing)}
                autoComplete="off"
                spellCheck={false}
                placeholder="my-web-app"
                {...form.register('client_id')}
              />
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="client_name">{t('admin.clients.name')}</Label>
              <Input
                id="client_name"
                autoComplete="off"
                placeholder="My Web App"
                {...form.register('name')}
              />
            </div>
            {!editing ? (
              <div className="flex items-center justify-between rounded-md border p-3">
                <div>
                  <Label htmlFor="is_public">{t('admin.clients.public')}</Label>
                  <p className="text-xs text-muted-foreground">
                    {isPublic
                      ? t('admin.clients.public')
                      : t('admin.clients.confidential')}
                  </p>
                </div>
                <Switch
                  id="is_public"
                  checked={isPublic}
                  onCheckedChange={(checked) => form.setValue('is_public', checked)}
                />
              </div>
            ) : null}
            <div className="flex flex-col gap-1">
              <Label htmlFor="redirect_uris">{t('admin.clients.redirectUris')}</Label>
              <Textarea
                id="redirect_uris"
                rows={3}
                spellCheck={false}
                placeholder="https://app.example.com/callback"
                {...form.register('redirect_uris')}
              />
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="post_logout_redirect_uris">
                {t('admin.clients.postLogoutUris')}
              </Label>
              <Textarea
                id="post_logout_redirect_uris"
                rows={2}
                spellCheck={false}
                placeholder="https://app.example.com"
                {...form.register('post_logout_redirect_uris')}
              />
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="allowed_scopes">{t('admin.clients.allowedScopes')}</Label>
              <Input
                id="allowed_scopes"
                autoComplete="off"
                spellCheck={false}
                placeholder="openid profile email"
                {...form.register('allowed_scopes')}
              />
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="bcl_uri">{t('admin.clients.backchannelLogoutUri')}</Label>
              <Input
                id="bcl_uri"
                type="url"
                autoComplete="off"
                spellCheck={false}
                placeholder="https://app.example.com/oidc/backchannel-logout"
                {...form.register('backchannel_logout_uri')}
              />
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setFormOpen(false)}>
                {t('common.cancel')}
              </Button>
              <Button type="submit" disabled={saveMutation.isPending}>
                {saveMutation.isPending ? t('common.saving') : t('common.save')}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Destructive Action Confirmation Dialog */}
      <Dialog
        open={Boolean(confirmAction)}
        onOpenChange={(open) => {
          if (!open) setConfirmAction(null)
        }}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>
              {confirmAction?.kind === 'rotate'
                ? t('admin.clients.rotateSecret')
                : t('common.delete')}
            </DialogTitle>
            <DialogDescription>
              {confirmAction?.kind === 'rotate'
                ? t('common.confirmRotateSecret', { client: confirmAction.clientId })
                : confirmAction
                  ? t('common.confirmDeleteClient', { client: confirmAction.clientId })
                  : null}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => setConfirmAction(null)}
            >
              {t('common.cancel')}
            </Button>
            <Button
              type="button"
              variant="destructive"
              disabled={deleteMutation.isPending || rotateSecretMutation.isPending}
              onClick={() => {
                if (!confirmAction) return
                if (confirmAction.kind === 'delete') {
                  deleteMutation.mutate(confirmAction.clientId)
                } else {
                  rotateSecretMutation.mutate(confirmAction.clientId)
                }
              }}
            >
              {t('common.confirm')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Quick Copy Integration Snippets Dialog */}
      <Dialog
        open={Boolean(snippetClient)}
        onOpenChange={(open) => {
          if (!open) setSnippetClient(null)
        }}
      >
        <DialogContent className="w-[calc(100vw-2rem)] sm:max-w-xl max-h-[85vh] overflow-y-auto">
          <DialogHeader className="min-w-0 pr-6">
            <DialogTitle className="truncate">
              {t('admin.clients.quickCopy')} —{' '}
              <span translate="no">{snippetClient?.client_id}</span>
            </DialogTitle>
          </DialogHeader>
          {snippetClient ? (
            <div className="flex flex-col gap-4 min-w-0">
              <div className="flex flex-col gap-1.5 min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <Label>{t('admin.clients.discoveryUrl')}</Label>
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    onClick={() => void copyText('discovery', config.oidc_discovery_url)}
                  >
                    {copiedKey === 'discovery' ? (
                      <Check data-icon="inline-start" aria-hidden="true" />
                    ) : (
                      <Copy data-icon="inline-start" aria-hidden="true" />
                    )}
                    {copiedKey === 'discovery' ? t('common.copied') : t('common.copy')}
                  </Button>
                </div>
                <pre
                  className="w-full max-w-full rounded-md border bg-muted p-2.5 text-xs font-mono whitespace-pre-wrap break-all overflow-x-auto"
                  translate="no"
                >
                  {config.oidc_discovery_url}
                </pre>
              </div>

              <div className="flex flex-col gap-1.5 min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <Label>{t('admin.clients.envSnippet')}</Label>
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    onClick={() => void copyText('env', envSnippet(snippetClient))}
                  >
                    {copiedKey === 'env' ? (
                      <Check data-icon="inline-start" aria-hidden="true" />
                    ) : (
                      <Copy data-icon="inline-start" aria-hidden="true" />
                    )}
                    {copiedKey === 'env' ? t('common.copied') : t('common.copy')}
                  </Button>
                </div>
                <pre
                  className="w-full max-w-full rounded-md border bg-muted p-2.5 text-xs font-mono whitespace-pre-wrap break-all overflow-x-auto"
                  translate="no"
                >
                  {envSnippet(snippetClient)}
                </pre>
              </div>

              <div className="flex flex-col gap-1.5 min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <Label>{t('admin.clients.jsonSnippet')}</Label>
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    onClick={() => void copyText('json', jsonSnippet(snippetClient))}
                  >
                    {copiedKey === 'json' ? (
                      <Check data-icon="inline-start" aria-hidden="true" />
                    ) : (
                      <Copy data-icon="inline-start" aria-hidden="true" />
                    )}
                    {copiedKey === 'json' ? t('common.copied') : t('common.copy')}
                  </Button>
                </div>
                <pre
                  className="w-full max-w-full rounded-md border bg-muted p-2.5 text-xs font-mono whitespace-pre-wrap break-words overflow-x-auto max-h-64"
                  translate="no"
                >
                  {jsonSnippet(snippetClient)}
                </pre>
              </div>
            </div>
          ) : null}
        </DialogContent>
      </Dialog>

      {/* One-Time Client Secret Dialog */}
      <Dialog
        open={Boolean(oneTimeSecret)}
        onOpenChange={(open) => {
          if (!open) setOneTimeSecret(null)
        }}
      >
        <DialogContent className="sm:max-w-lg max-h-[85vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{t('admin.clients.secretOnceTitle')}</DialogTitle>
            <DialogDescription translate="no">
              {oneTimeSecret?.clientId}
            </DialogDescription>
          </DialogHeader>
          {oneTimeSecret ? (
            <div className="flex flex-col gap-3">
              <Alert variant="destructive">
                <AlertTitle>{t('admin.clients.secretOnceTitle')}</AlertTitle>
                <AlertDescription>{t('admin.clients.secretOnceWarning')}</AlertDescription>
              </Alert>
              <div className="flex items-center gap-2">
                <Input
                  readOnly
                  aria-label={t('admin.clients.secretOnceTitle')}
                  value={oneTimeSecret.secret}
                  className="font-mono text-xs"
                />
                <Button
                  type="button"
                  variant="secondary"
                  size="icon"
                  aria-label={t('common.copy')}
                  onClick={() => void copyText('secret', oneTimeSecret.secret)}
                >
                  {copiedKey === 'secret' ? (
                    <Check aria-hidden="true" />
                  ) : (
                    <Copy aria-hidden="true" />
                  )}
                </Button>
              </div>
            </div>
          ) : null}
        </DialogContent>
      </Dialog>
    </div>
  )
}
