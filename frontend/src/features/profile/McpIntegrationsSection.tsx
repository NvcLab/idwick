import { useMemo, useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Blocks,
  Check,
  ChevronDown,
  Copy,
  KeyRound,
  Link2,
  Loader2,
  Unlink,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import {
  deleteProfileMcpConnection,
  listProfileMcpConnections,
  upsertProfileMcpConnection,
  type ProfileMcpConnectionDto,
} from '@/api/generated'
import { ConfirmDialog } from '@/components/feedback/ConfirmDialog'
import { EmptyState } from '@/components/feedback/EmptyState'
import { PageSkeleton } from '@/components/feedback/PageSkeleton'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { toast } from '@/components/ui/toast'
import {
  buildMcpClientSnippets,
  buildMcpEndpointUrl,
} from '@/features/admin/mcp/mcp-presets'
import { useClipboard } from '@/hooks/useClipboard'
import { useBranding } from '@/lib/branding-context'
import { formatDateTime } from '@/lib/format'
import { cn } from '@/lib/utils'

const PROFILE_MCP_QUERY_KEY = ['profile-mcp-connections'] as const

export function McpIntegrationsSection({
  isImpersonated = false,
}: {
  isImpersonated?: boolean
}) {
  const { t } = useTranslation()
  const { config } = useBranding()
  const queryClient = useQueryClient()
  const clipboard = useClipboard()

  const [pageError, setPageError] = useState<NormalizedApiError | null>(null)
  const [connectTarget, setConnectTarget] = useState<ProfileMcpConnectionDto | null>(null)
  const [disconnectTarget, setDisconnectTarget] = useState<ProfileMcpConnectionDto | null>(null)
  const [dialogError, setDialogError] = useState<NormalizedApiError | null>(null)

  // Connect form state
  const [accessToken, setAccessToken] = useState('')
  const [externalLabel, setExternalLabel] = useState('')
  const [refreshToken, setRefreshToken] = useState('')
  const [tokenUrl, setTokenUrl] = useState('')
  const [clientId, setClientId] = useState('')
  const [clientSecret, setClientSecret] = useState('')
  const [expiresAt, setExpiresAt] = useState('')
  const [advancedOpen, setAdvancedOpen] = useState(false)

  const endpointUrl = useMemo(() => buildMcpEndpointUrl(config.issuer), [config.issuer])
  const snippets = useMemo(() => buildMcpClientSnippets(config.issuer), [config.issuer])

  const connectionsQuery = useQuery({
    queryKey: PROFILE_MCP_QUERY_KEY,
    queryFn: async ({ signal }) => {
      const res = await listProfileMcpConnections({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data.items
    },
  })

  const openConnectDialog = (conn: ProfileMcpConnectionDto) => {
    setConnectTarget(conn)
    setDialogError(null)
    setAccessToken('')
    setExternalLabel(conn.external_account_label ?? '')
    setRefreshToken('')
    setTokenUrl('')
    setClientId('')
    setClientSecret('')
    setExpiresAt('')
    setAdvancedOpen(false)
  }

  const upsertMutation = useMutation({
    mutationFn: async (serverId: string) => {
      const res = await upsertProfileMcpConnection(serverId, {
        access_token: accessToken.trim(),
        external_account_label: externalLabel.trim() || null,
        refresh_token: refreshToken.trim() || null,
        token_url: tokenUrl.trim() || null,
        client_id: clientId.trim() || null,
        client_secret: clientSecret.trim() || null,
        expires_at: expiresAt.trim() || null,
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (updated) => {
      setConnectTarget(null)
      setDialogError(null)
      setPageError(null)
      toast.success(t('profile.mcp.connectedToast', { name: updated.name }))
      void queryClient.invalidateQueries({ queryKey: PROFILE_MCP_QUERY_KEY })
    },
    onError: (err) => setDialogError(normalizeApiError(err)),
  })

  const disconnectMutation = useMutation({
    mutationFn: async (serverId: string) => {
      const res = await deleteProfileMcpConnection(serverId)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      setDisconnectTarget(null)
      setPageError(null)
      toast.success(t('profile.mcp.disconnectedToast'))
      void queryClient.invalidateQueries({ queryKey: PROFILE_MCP_QUERY_KEY })
    },
    onError: (err) => {
      setDisconnectTarget(null)
      setPageError(normalizeApiError(err))
    },
  })

  const handleConnectSubmit = (event: FormEvent) => {
    event.preventDefault()
    if (!connectTarget || !accessToken.trim()) return
    upsertMutation.mutate(connectTarget.server_id)
  }

  const items = connectionsQuery.data ?? []

  return (
    <div className="flex flex-col gap-6 min-w-0">
      {pageError ? <ProblemAlert error={pageError} /> : null}

      {isImpersonated ? (
        <Alert>
          <AlertDescription className="text-xs">
            {t('profile.mcp.impersonationNotice')}
          </AlertDescription>
        </Alert>
      ) : null}

      {/* Unified Endpoint & Quick Client Snippets */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex items-center gap-1.5">
            <CardTitle className="text-base">{t('profile.mcp.endpointCardTitle')}</CardTitle>
            <FieldHelp
              label={t('profile.mcp.help.gatewayLabel')}
              content={t('profile.mcp.help.gateway')}
            />
          </div>
          <CardDescription className="text-xs">
            {t('profile.mcp.endpointCardDesc')}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <div className="flex flex-wrap items-center gap-2">
            <code
              dir="ltr"
              className="rounded-lg border bg-muted/40 px-3 py-1.5 font-mono text-xs text-foreground break-all"
              translate="no"
            >
              {endpointUrl}
            </code>
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-8 gap-1.5 text-xs"
              onClick={() => void clipboard.copy('profile-mcp-url', endpointUrl, t('common.copied'))}
            >
              {clipboard.isCopied('profile-mcp-url') ? (
                <Check className="size-3.5 text-emerald-600" aria-hidden="true" />
              ) : (
                <Copy className="size-3.5" aria-hidden="true" />
              )}
              <span>{t('common.copy')}</span>
            </Button>
          </div>

          <Tabs defaultValue="claudeDesktop" className="min-w-0 gap-3">
            <TabsList>
              <TabsTrigger value="claudeDesktop">
                {t('admin.mcp.snippets.clients.claudeDesktop.title')}
              </TabsTrigger>
              <TabsTrigger value="cursor">
                {t('admin.mcp.snippets.clients.cursor.title')}
              </TabsTrigger>
            </TabsList>

            {(['claudeDesktop', 'cursor'] as const).map((clientIdKey) => {
              const snippet = snippets[clientIdKey]
              const copyKey = `profile-snippet-${clientIdKey}`
              return (
                <TabsContent key={clientIdKey} value={clientIdKey} className="flex flex-col gap-2">
                  <div className="flex items-center justify-between gap-2">
                    <Badge variant="outline" className="font-mono text-[10px]" translate="no">
                      {snippet.filePathHint}
                    </Badge>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      className="h-7 gap-1.5 text-xs"
                      onClick={() =>
                        void clipboard.copy(copyKey, snippet.code, t('common.copied'))
                      }
                    >
                      {clipboard.isCopied(copyKey) ? (
                        <Check className="size-3.5 text-emerald-600" aria-hidden="true" />
                      ) : (
                        <Copy className="size-3.5" aria-hidden="true" />
                      )}
                      <span>{t('common.copy')}</span>
                    </Button>
                  </div>
                  <pre
                    dir="ltr"
                    className="overflow-x-auto rounded-lg border bg-muted/40 p-3 font-mono text-xs leading-relaxed text-foreground"
                    translate="no"
                  >
                    <code>{snippet.code}</code>
                  </pre>
                </TabsContent>
              )
            })}
          </Tabs>
        </CardContent>
      </Card>

      {/* Available MCP Servers */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex items-center gap-1.5">
            <CardTitle className="text-base">{t('profile.mcp.serversCardTitle')}</CardTitle>
            <FieldHelp
              label={t('profile.mcp.help.delegatedLabel')}
              content={t('profile.mcp.help.delegated')}
            />
          </div>
          <CardDescription className="text-xs">
            {t('profile.mcp.serversCardDesc')}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {connectionsQuery.isLoading ? (
            <PageSkeleton />
          ) : connectionsQuery.error ? (
            <ProblemAlert error={normalizeApiError(connectionsQuery.error)} />
          ) : items.length === 0 ? (
            <EmptyState
              icon={<Blocks className="size-5" aria-hidden="true" />}
              title={t('profile.mcp.emptyTitle')}
              description={t('profile.mcp.emptyDescription')}
            />
          ) : (
            <div className="flex flex-col gap-3">
              {items.map((item) => {
                const statusBadge = item.supports_user_connection
                  ? item.connected
                    ? {
                        label: t('profile.mcp.status.connected'),
                        className:
                          'border-emerald-500/30 bg-emerald-500/12 text-emerald-700 dark:text-emerald-400',
                      }
                    : {
                        label: t('profile.mcp.status.notConnected'),
                        className:
                          'border-amber-500/30 bg-amber-500/12 text-amber-700 dark:text-amber-400',
                      }
                  : {
                      label: t('profile.mcp.status.ready'),
                      className:
                        'border-emerald-500/30 bg-emerald-500/12 text-emerald-700 dark:text-emerald-400',
                    }

                return (
                  <div
                    key={item.server_id}
                    className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border bg-card p-3.5"
                  >
                    <div className="flex flex-col gap-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-medium text-foreground truncate">
                          {item.name}
                        </span>
                        <Badge variant="outline" className="font-mono text-[11px]" translate="no">
                          {item.slug}
                        </Badge>
                        <Badge variant="outline" className={cn('text-[11px]', statusBadge.className)}>
                          {statusBadge.label}
                        </Badge>
                      </div>

                      <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                        <span>
                          {t(`admin.mcp.authTypes.${item.auth_type}`, {
                            defaultValue: item.auth_type,
                          })}
                        </span>
                        {item.external_account_label ? (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono text-[11px]" translate="no">
                              {item.external_account_label}
                            </span>
                          </>
                        ) : null}
                        {item.connected && item.connected_at ? (
                          <>
                            <span aria-hidden="true">·</span>
                            <span>
                              {t('profile.mcp.connectedAt', {
                                date: formatDateTime(item.connected_at),
                              })}
                            </span>
                          </>
                        ) : null}
                      </div>
                    </div>

                    {item.supports_user_connection ? (
                      <div className="flex items-center gap-2 shrink-0">
                        <Button
                          type="button"
                          variant={item.connected ? 'outline' : 'default'}
                          size="sm"
                          className="h-8 gap-1.5 text-xs"
                          disabled={isImpersonated}
                          onClick={() => openConnectDialog(item)}
                        >
                          {item.connected ? (
                            <KeyRound className="size-3.5" aria-hidden="true" />
                          ) : (
                            <Link2 className="size-3.5" aria-hidden="true" />
                          )}
                          <span>
                            {item.connected
                              ? t('profile.mcp.updateTokenButton')
                              : t('profile.mcp.connectButton')}
                          </span>
                        </Button>

                        {item.connected ? (
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            className="h-8 gap-1.5 text-xs text-muted-foreground hover:text-destructive"
                            disabled={isImpersonated}
                            onClick={() => setDisconnectTarget(item)}
                          >
                            <Unlink className="size-3.5" aria-hidden="true" />
                            <span>{t('profile.mcp.disconnectButton')}</span>
                          </Button>
                        ) : null}
                      </div>
                    ) : null}
                  </div>
                )
              })}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Connect / Update Personal Token Dialog */}
      <Dialog
        open={Boolean(connectTarget)}
        onOpenChange={(open) => {
          if (!open) {
            setConnectTarget(null)
            setDialogError(null)
          }
        }}
      >
        <DialogContent className="sm:max-w-lg max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>
              {connectTarget?.connected
                ? t('profile.mcp.dialog.updateTitle', { name: connectTarget.name })
                : t('profile.mcp.dialog.connectTitle', { name: connectTarget?.name ?? '' })}
            </DialogTitle>
            <DialogDescription>{t('profile.mcp.dialog.description')}</DialogDescription>
          </DialogHeader>

          <form onSubmit={handleConnectSubmit} className="flex flex-col gap-4">
            {dialogError ? <ProblemAlert error={dialogError} /> : null}

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="profile-mcp-access-token">
                {t('profile.mcp.dialog.accessToken')}
              </Label>
              <Input
                id="profile-mcp-access-token"
                type="password"
                autoComplete="new-password"
                value={accessToken}
                onChange={(event) => setAccessToken(event.target.value)}
                placeholder={t('profile.mcp.dialog.accessTokenPlaceholder')}
                dir="ltr"
                className="font-mono text-xs"
                required
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="profile-mcp-account-label">
                {t('profile.mcp.dialog.externalLabel')}
              </Label>
              <Input
                id="profile-mcp-account-label"
                value={externalLabel}
                onChange={(event) => setExternalLabel(event.target.value)}
                placeholder={t('profile.mcp.dialog.externalLabelPlaceholder')}
                className="text-xs"
              />
            </div>

            {/* Collapsible Advanced Refresh Settings */}
            <div className="rounded-xl border bg-muted/15 overflow-hidden">
              <button
                type="button"
                onClick={() => setAdvancedOpen((prev) => !prev)}
                aria-expanded={advancedOpen}
                className="flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-start hover:bg-muted/40 transition-colors cursor-pointer"
              >
                <span className="text-xs font-semibold text-foreground">
                  {t('profile.mcp.dialog.advancedTitle')}
                </span>
                <ChevronDown
                  className={cn(
                    'size-4 shrink-0 text-muted-foreground transition-transform duration-150',
                    advancedOpen && 'rotate-180',
                  )}
                  aria-hidden="true"
                />
              </button>

              {advancedOpen ? (
                <div className="flex flex-col gap-3 border-t px-3.5 py-3.5">
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="profile-mcp-refresh-token">
                      {t('profile.mcp.dialog.refreshToken')}
                    </Label>
                    <Input
                      id="profile-mcp-refresh-token"
                      type="password"
                      autoComplete="new-password"
                      value={refreshToken}
                      onChange={(event) => setRefreshToken(event.target.value)}
                      dir="ltr"
                      className="font-mono text-xs"
                    />
                  </div>

                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="profile-mcp-token-url">
                      {t('profile.mcp.dialog.tokenUrl')}
                    </Label>
                    <Input
                      id="profile-mcp-token-url"
                      type="url"
                      value={tokenUrl}
                      onChange={(event) => setTokenUrl(event.target.value)}
                      placeholder="https://provider.example.com/oauth/token"
                      dir="ltr"
                      className="font-mono text-xs"
                    />
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="flex flex-col gap-1.5">
                      <Label htmlFor="profile-mcp-client-id">
                        {t('profile.mcp.dialog.clientId')}
                      </Label>
                      <Input
                        id="profile-mcp-client-id"
                        value={clientId}
                        onChange={(event) => setClientId(event.target.value)}
                        dir="ltr"
                        className="font-mono text-xs"
                      />
                    </div>
                    <div className="flex flex-col gap-1.5">
                      <Label htmlFor="profile-mcp-client-secret">
                        {t('profile.mcp.dialog.clientSecret')}
                      </Label>
                      <Input
                        id="profile-mcp-client-secret"
                        type="password"
                        autoComplete="new-password"
                        value={clientSecret}
                        onChange={(event) => setClientSecret(event.target.value)}
                        dir="ltr"
                        className="font-mono text-xs"
                      />
                    </div>
                  </div>

                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="profile-mcp-expires-at">
                      {t('profile.mcp.dialog.expiresAt')}
                    </Label>
                    <Input
                      id="profile-mcp-expires-at"
                      value={expiresAt}
                      onChange={(event) => setExpiresAt(event.target.value)}
                      placeholder="2027-01-01T00:00:00Z"
                      dir="ltr"
                      className="font-mono text-xs"
                    />
                  </div>
                </div>
              ) : null}
            </div>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setConnectTarget(null)}
                disabled={upsertMutation.isPending}
              >
                {t('common.cancel')}
              </Button>
              <Button type="submit" disabled={upsertMutation.isPending || !accessToken.trim()}>
                {upsertMutation.isPending ? (
                  <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                ) : null}
                <span>{t('common.save')}</span>
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={Boolean(disconnectTarget)}
        onOpenChange={(open) => {
          if (!open) setDisconnectTarget(null)
        }}
        title={t('profile.mcp.disconnectTitle')}
        description={t('profile.mcp.disconnectDescription', {
          name: disconnectTarget?.name ?? '',
        })}
        confirmLabel={t('profile.mcp.disconnectButton')}
        cancelLabel={t('common.cancel')}
        variant="destructive"
        isPending={disconnectMutation.isPending}
        onConfirm={() => {
          if (disconnectTarget) {
            disconnectMutation.mutate(disconnectTarget.server_id)
          }
        }}
      />
    </div>
  )
}
