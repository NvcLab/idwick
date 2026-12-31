import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  Blocks,
  CheckCircle2,
  Code2,
  KeyRound,
  Layers,
  Loader2,
  Pencil,
  PlugZap,
  Plus,
  RefreshCw,
  Server,
  ShieldAlert,
  Trash2,
  XCircle,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { normalizeApiError, type NormalizedApiError } from '@/api/client'
import {
  createMcpBundle,
  createMcpServer,
  deleteMcpBundle,
  deleteMcpServer,
  getCapabilities,
  listMcpBundles,
  listMcpServers,
  testMcpServer,
  updateMcpBundle,
  updateMcpServer,
  type AdminMcpBundleDto,
  type AdminMcpServerDto,
  type TestAdminMcpServerResponse,
} from '@/api/generated'
import { ConfirmDialog } from '@/components/feedback/ConfirmDialog'
import { EmptyState } from '@/components/feedback/EmptyState'
import { PageSkeleton } from '@/components/feedback/PageSkeleton'
import { PageHeader } from '@/components/layout/PagePrimitives'
import { FadeIn } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { FieldHelp } from '@/components/ui/field-help'
import { Switch } from '@/components/ui/switch'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { toast } from '@/components/ui/toast'
import {
  McpBundleFormDialog,
  type McpBundleFormValues,
} from '@/features/admin/mcp/McpBundleFormDialog'
import { McpClientSnippetsTab } from '@/features/admin/mcp/McpClientSnippetsTab'
import {
  McpServerFormDialog,
  type McpServerFormValues,
} from '@/features/admin/mcp/McpServerFormDialog'
import { useBranding } from '@/lib/branding-context'

const MCP_SERVERS_QUERY_KEY = ['admin-mcp-servers'] as const
const MCP_BUNDLES_QUERY_KEY = ['admin-mcp-bundles'] as const
const CAPABILITIES_QUERY_KEY = ['meta-capabilities'] as const

export function McpGatewayPage() {
  const { t } = useTranslation()
  const { config } = useBranding()
  const queryClient = useQueryClient()

  const [activeTab, setActiveTab] = useState<'servers' | 'bundles' | 'snippets'>('servers')
  const [pageError, setPageError] = useState<NormalizedApiError | null>(null)

  // Server dialog state
  const [serverDialogOpen, setServerDialogOpen] = useState(false)
  const [editingServer, setEditingServer] = useState<AdminMcpServerDto | null>(null)
  const [serverFormError, setServerFormError] = useState<NormalizedApiError | null>(null)
  const [deleteServerTarget, setDeleteServerTarget] = useState<AdminMcpServerDto | null>(null)
  const [testingServerId, setTestingServerId] = useState<string | null>(null)
  const [testResults, setTestResults] = useState<Record<string, TestAdminMcpServerResponse>>({})
  const [togglingServerId, setTogglingServerId] = useState<string | null>(null)

  // Bundle dialog state
  const [bundleDialogOpen, setBundleDialogOpen] = useState(false)
  const [editingBundle, setEditingBundle] = useState<AdminMcpBundleDto | null>(null)
  const [bundleFormError, setBundleFormError] = useState<NormalizedApiError | null>(null)
  const [deleteBundleTarget, setDeleteBundleTarget] = useState<AdminMcpBundleDto | null>(null)
  const [togglingBundleId, setTogglingBundleId] = useState<string | null>(null)

  const capabilitiesQuery = useQuery({
    queryKey: CAPABILITIES_QUERY_KEY,
    queryFn: async ({ signal }) => {
      const res = await getCapabilities({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  const serversQuery = useQuery({
    queryKey: MCP_SERVERS_QUERY_KEY,
    queryFn: async ({ signal }) => {
      const res = await listMcpServers({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data.items
    },
  })

  const bundlesQuery = useQuery({
    queryKey: MCP_BUNDLES_QUERY_KEY,
    queryFn: async ({ signal }) => {
      const res = await listMcpBundles({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data.items
    },
  })

  const serverById = useMemo(() => {
    const map = new Map<string, AdminMcpServerDto>()
    for (const srv of serversQuery.data ?? []) {
      map.set(srv.id, srv)
    }
    return map
  }, [serversQuery.data])

  const createServerMutation = useMutation({
    mutationFn: async (values: McpServerFormValues) => {
      const res = await createMcpServer({
        name: values.name,
        slug: values.slug,
        upstream_url: values.upstream_url,
        auth_type: values.auth_type,
        bearer_token: values.auth_type === 'bearer_static' ? values.bearer_token : null,
        header_name: values.auth_type === 'header_static' ? values.header_name : null,
        header_value: values.auth_type === 'header_static' ? values.header_value : null,
        enabled: values.enabled,
        timeout_secs: values.timeout_secs,
        allowed_roles: values.allowed_roles,
        allowed_tools: values.allowed_tools,
        denied_tools: values.denied_tools,
      })
      if (res.status !== 201) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      setServerDialogOpen(false)
      setServerFormError(null)
      toast.success(t('admin.mcp.servers.createdToast'))
      void queryClient.invalidateQueries({ queryKey: MCP_SERVERS_QUERY_KEY })
    },
    onError: (err) => setServerFormError(normalizeApiError(err)),
  })

  const updateServerMutation = useMutation({
    mutationFn: async ({ id, values }: { id: string; values: McpServerFormValues }) => {
      const res = await updateMcpServer(id, {
        name: values.name,
        slug: values.slug,
        upstream_url: values.upstream_url,
        auth_type: values.auth_type,
        bearer_token:
          values.auth_type === 'bearer_static' && values.bearer_token
            ? values.bearer_token
            : undefined,
        header_name:
          values.auth_type === 'header_static' && values.header_name
            ? values.header_name
            : undefined,
        header_value:
          values.auth_type === 'header_static' && values.header_value
            ? values.header_value
            : undefined,
        clear_credentials: values.clear_credentials || undefined,
        enabled: values.enabled,
        timeout_secs: values.timeout_secs,
        allowed_roles: values.allowed_roles,
        allowed_tools: values.allowed_tools,
        denied_tools: values.denied_tools,
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      setServerDialogOpen(false)
      setEditingServer(null)
      setServerFormError(null)
      toast.success(t('admin.mcp.servers.updatedToast'))
      void queryClient.invalidateQueries({ queryKey: MCP_SERVERS_QUERY_KEY })
    },
    onError: (err) => setServerFormError(normalizeApiError(err)),
  })

  const toggleServerMutation = useMutation({
    mutationFn: async ({ id, enabled }: { id: string; enabled: boolean }) => {
      setTogglingServerId(id)
      const res = await updateMcpServer(id, { enabled })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (updated) => {
      setPageError(null)
      toast.success(
        updated.enabled
          ? t('admin.mcp.servers.enabledToast', { name: updated.name })
          : t('admin.mcp.servers.disabledToast', { name: updated.name }),
      )
      void queryClient.invalidateQueries({ queryKey: MCP_SERVERS_QUERY_KEY })
    },
    onError: (err) => setPageError(normalizeApiError(err)),
    onSettled: () => setTogglingServerId(null),
  })

  const deleteServerMutation = useMutation({
    mutationFn: async (id: string) => {
      const res = await deleteMcpServer(id)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
    },
    onSuccess: () => {
      setDeleteServerTarget(null)
      setPageError(null)
      toast.success(t('admin.mcp.servers.deletedToast'))
      void queryClient.invalidateQueries({ queryKey: MCP_SERVERS_QUERY_KEY })
      void queryClient.invalidateQueries({ queryKey: MCP_BUNDLES_QUERY_KEY })
    },
    onError: (err) => {
      setDeleteServerTarget(null)
      setPageError(normalizeApiError(err))
    },
  })

  const testServerMutation = useMutation({
    mutationFn: async (id: string) => {
      setTestingServerId(id)
      const res = await testMcpServer(id)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return { id, result: res.data }
    },
    onSuccess: ({ id, result }) => {
      setTestResults((prev) => ({ ...prev, [id]: result }))
      if (result.ok) {
        toast.success(
          t('admin.mcp.servers.testSuccessToast', {
            count: result.tool_count,
            ms: result.latency_ms,
          }),
        )
      } else {
        toast.error(result.error || t('admin.mcp.servers.testFailedToast'))
      }
    },
    onError: (err) => setPageError(normalizeApiError(err)),
    onSettled: () => setTestingServerId(null),
  })

  const createBundleMutation = useMutation({
    mutationFn: async (values: McpBundleFormValues) => {
      const res = await createMcpBundle({
        name: values.name,
        slug: values.slug,
        description: values.description || null,
        enabled: values.enabled,
        server_ids: values.server_ids,
        allowed_roles: values.allowed_roles,
        allow_tools: values.allow_tools,
        deny_tools: values.deny_tools,
        step_up_tools: values.step_up_tools,
      })
      if (res.status !== 201) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      setBundleDialogOpen(false)
      setBundleFormError(null)
      toast.success(t('admin.mcp.bundles.createdToast'))
      void queryClient.invalidateQueries({ queryKey: MCP_BUNDLES_QUERY_KEY })
    },
    onError: (err) => setBundleFormError(normalizeApiError(err)),
  })

  const updateBundleMutation = useMutation({
    mutationFn: async ({ id, values }: { id: string; values: McpBundleFormValues }) => {
      const res = await updateMcpBundle(id, {
        name: values.name,
        slug: values.slug,
        description: values.description || null,
        clear_description: !values.description,
        enabled: values.enabled,
        server_ids: values.server_ids,
        allowed_roles: values.allowed_roles,
        allow_tools: values.allow_tools,
        deny_tools: values.deny_tools,
        step_up_tools: values.step_up_tools,
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      setBundleDialogOpen(false)
      setEditingBundle(null)
      setBundleFormError(null)
      toast.success(t('admin.mcp.bundles.updatedToast'))
      void queryClient.invalidateQueries({ queryKey: MCP_BUNDLES_QUERY_KEY })
    },
    onError: (err) => setBundleFormError(normalizeApiError(err)),
  })

  const toggleBundleMutation = useMutation({
    mutationFn: async ({ id, enabled }: { id: string; enabled: boolean }) => {
      setTogglingBundleId(id)
      const res = await updateMcpBundle(id, { enabled })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (updated) => {
      setPageError(null)
      toast.success(
        updated.enabled
          ? t('admin.mcp.bundles.enabledToast', { name: updated.name })
          : t('admin.mcp.bundles.disabledToast', { name: updated.name }),
      )
      void queryClient.invalidateQueries({ queryKey: MCP_BUNDLES_QUERY_KEY })
    },
    onError: (err) => setPageError(normalizeApiError(err)),
    onSettled: () => setTogglingBundleId(null),
  })

  const deleteBundleMutation = useMutation({
    mutationFn: async (id: string) => {
      const res = await deleteMcpBundle(id)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
    },
    onSuccess: () => {
      setDeleteBundleTarget(null)
      setPageError(null)
      toast.success(t('admin.mcp.bundles.deletedToast'))
      void queryClient.invalidateQueries({ queryKey: MCP_BUNDLES_QUERY_KEY })
    },
    onError: (err) => {
      setDeleteBundleTarget(null)
      setPageError(normalizeApiError(err))
    },
  })

  const gatewayEnabled = capabilitiesQuery.data?.mcp_gateway_enabled
  const servers = serversQuery.data ?? []
  const bundles = bundlesQuery.data ?? []

  return (
    <FadeIn className="flex flex-col gap-6 min-w-0">
      <PageHeader
        title={t('admin.mcp.title')}
        subtitle={t('admin.mcp.subtitle')}
        actions={
          <div className="flex items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="gap-1.5"
              onClick={() => {
                void serversQuery.refetch()
                void bundlesQuery.refetch()
                void capabilitiesQuery.refetch()
              }}
              disabled={serversQuery.isFetching || bundlesQuery.isFetching}
            >
              <RefreshCw
                className={
                  serversQuery.isFetching || bundlesQuery.isFetching
                    ? 'size-3.5 animate-spin'
                    : 'size-3.5'
                }
                aria-hidden="true"
              />
              <span className="hidden sm:inline">{t('common.refresh')}</span>
            </Button>

            {activeTab === 'bundles' ? (
              <Button
                type="button"
                size="sm"
                className="gap-1.5"
                onClick={() => {
                  setEditingBundle(null)
                  setBundleFormError(null)
                  setBundleDialogOpen(true)
                }}
              >
                <Plus className="size-4" aria-hidden="true" />
                <span>{t('admin.mcp.bundles.addButton')}</span>
              </Button>
            ) : (
              <Button
                type="button"
                size="sm"
                className="gap-1.5"
                onClick={() => {
                  setEditingServer(null)
                  setServerFormError(null)
                  setServerDialogOpen(true)
                }}
              >
                <Plus className="size-4" aria-hidden="true" />
                <span>{t('admin.mcp.servers.addButton')}</span>
              </Button>
            )}
          </div>
        }
      />

      {pageError ? <ProblemAlert error={pageError} /> : null}

      {gatewayEnabled === false && activeTab !== 'snippets' ? (
        <Alert className="border-amber-500/40 bg-amber-500/10">
          <AlertTriangle className="size-4 text-amber-600 dark:text-amber-400" aria-hidden="true" />
          <AlertTitle>{t('admin.mcp.snippets.disabledBannerTitle')}</AlertTitle>
          <AlertDescription className="text-xs text-muted-foreground">
            {t('admin.mcp.snippets.disabledBannerShort')}
          </AlertDescription>
        </Alert>
      ) : null}

      <Tabs
        value={activeTab}
        onValueChange={(next) => {
          if (next === 'servers' || next === 'bundles' || next === 'snippets') {
            setActiveTab(next)
          }
        }}
        className="min-w-0 gap-5"
      >
        <TabsList variant="line" className="w-full justify-start">
          <TabsTrigger value="servers" className="flex-none px-3 py-2">
            <Server aria-hidden="true" />
            <span>{t('admin.mcp.tabs.servers')}</span>
            {servers.length > 0 ? (
              <Badge variant="secondary" className="ms-1 h-4 px-1.5 font-mono text-[10px]">
                {servers.length}
              </Badge>
            ) : null}
          </TabsTrigger>
          <TabsTrigger value="bundles" className="flex-none px-3 py-2">
            <Layers aria-hidden="true" />
            <span>{t('admin.mcp.tabs.bundles')}</span>
            {bundles.length > 0 ? (
              <Badge variant="secondary" className="ms-1 h-4 px-1.5 font-mono text-[10px]">
                {bundles.length}
              </Badge>
            ) : null}
          </TabsTrigger>
          <TabsTrigger value="snippets" className="flex-none px-3 py-2">
            <Code2 aria-hidden="true" />
            <span>{t('admin.mcp.tabs.snippets')}</span>
          </TabsTrigger>
        </TabsList>

        {/* Tab 1: Upstream MCP Servers */}
        <TabsContent value="servers" className="flex flex-col gap-4 min-w-0">
          {serversQuery.isLoading ? (
            <PageSkeleton />
          ) : serversQuery.error ? (
            <ProblemAlert error={normalizeApiError(serversQuery.error)} />
          ) : servers.length === 0 ? (
            <EmptyState
              icon={<Blocks className="size-5" aria-hidden="true" />}
              title={t('admin.mcp.servers.emptyTitle')}
              description={t('admin.mcp.servers.emptyDescription')}
              action={
                <Button
                  type="button"
                  size="sm"
                  className="gap-1.5"
                  onClick={() => {
                    setEditingServer(null)
                    setServerFormError(null)
                    setServerDialogOpen(true)
                  }}
                >
                  <Plus className="size-4" aria-hidden="true" />
                  <span>{t('admin.mcp.servers.addButton')}</span>
                </Button>
              }
            />
          ) : (
            <div className="flex flex-col gap-3">
              {servers.map((server) => {
                const testResult = testResults[server.id]
                const isTesting = testingServerId === server.id
                const isToggling = togglingServerId === server.id
                return (
                  <Card key={server.id} className="min-w-0">
                    <CardHeader className="pb-3">
                      <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                        <div className="flex flex-col gap-1 min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <CardTitle className="text-base truncate">{server.name}</CardTitle>
                            <Badge variant="outline" className="font-mono text-[11px]" translate="no">
                              {server.slug}
                            </Badge>
                            <Badge variant="secondary" className="text-[11px] gap-1">
                              {server.has_credentials ? (
                                <KeyRound className="size-3 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                              ) : null}
                              <span>{t(`admin.mcp.authTypes.${server.auth_type}`, { defaultValue: server.auth_type })}</span>
                            </Badge>
                          </div>
                          <CardDescription className="truncate font-mono text-xs" dir="ltr" translate="no">
                            {server.upstream_url}
                          </CardDescription>
                        </div>

                        <div className="flex flex-wrap items-center gap-2 shrink-0">
                          <div className="flex items-center gap-2 rounded-lg border bg-muted/25 px-2.5 py-1">
                            <span className="text-[11px] text-muted-foreground">
                              {server.enabled
                                ? t('admin.mcp.status.enabled')
                                : t('admin.mcp.status.disabled')}
                            </span>
                            <Switch
                              size="sm"
                              checked={server.enabled}
                              disabled={isToggling}
                              aria-label={t('admin.mcp.servers.toggleAria', { name: server.name })}
                              onCheckedChange={(checked) =>
                                toggleServerMutation.mutate({ id: server.id, enabled: checked })
                              }
                            />
                          </div>

                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            className="h-8 gap-1.5 text-xs"
                            disabled={isTesting}
                            onClick={() => testServerMutation.mutate(server.id)}
                          >
                            {isTesting ? (
                              <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
                            ) : (
                              <PlugZap className="size-3.5" aria-hidden="true" />
                            )}
                            <span>{t('admin.mcp.servers.testButton')}</span>
                          </Button>

                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-sm"
                            aria-label={t('common.edit')}
                            onClick={() => {
                              setEditingServer(server)
                              setServerFormError(null)
                              setServerDialogOpen(true)
                            }}
                          >
                            <Pencil className="size-3.5" aria-hidden="true" />
                          </Button>

                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-sm"
                            className="text-muted-foreground hover:text-destructive"
                            aria-label={t('common.delete')}
                            onClick={() => setDeleteServerTarget(server)}
                          >
                            <Trash2 className="size-3.5" aria-hidden="true" />
                          </Button>
                        </div>
                      </div>
                    </CardHeader>

                    <CardContent className="pt-0 flex flex-col gap-2.5">
                      <div className="flex flex-wrap items-center gap-1.5 text-xs">
                        <Badge variant="outline" className="font-mono text-[11px] tabular-nums">
                          {t('admin.mcp.servers.timeoutBadge', { secs: server.timeout_secs })}
                        </Badge>
                        {server.allowed_roles.length > 0 ? (
                          <Badge variant="outline" className="text-[11px]">
                            {t('admin.mcp.servers.rolesBadge', {
                              roles: server.allowed_roles.join(', '),
                            })}
                          </Badge>
                        ) : (
                          <Badge variant="outline" className="text-[11px] text-muted-foreground">
                            {t('admin.mcp.servers.allRolesBadge')}
                          </Badge>
                        )}
                        {server.allowed_tools.length > 0 ? (
                          <Badge variant="outline" className="font-mono text-[11px]">
                            {t('admin.mcp.servers.allowToolsBadge', {
                              count: server.allowed_tools.length,
                            })}
                          </Badge>
                        ) : null}
                        {server.denied_tools.length > 0 ? (
                          <Badge
                            variant="outline"
                            className="font-mono text-[11px] border-destructive/30 text-destructive"
                          >
                            {t('admin.mcp.servers.denyToolsBadge', {
                              count: server.denied_tools.length,
                            })}
                          </Badge>
                        ) : null}
                      </div>

                      {testResult ? (
                        <div
                          className={
                            testResult.ok
                              ? 'flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs text-emerald-700 dark:text-emerald-400'
                              : 'flex items-center gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-1.5 text-xs text-destructive'
                          }
                        >
                          {testResult.ok ? (
                            <>
                              <CheckCircle2 className="size-3.5 shrink-0" aria-hidden="true" />
                              <span>
                                {t('admin.mcp.servers.testResultOk', {
                                  count: testResult.tool_count,
                                  ms: testResult.latency_ms,
                                })}
                              </span>
                            </>
                          ) : (
                            <>
                              <XCircle className="size-3.5 shrink-0" aria-hidden="true" />
                              <span className="truncate">
                                {t('admin.mcp.servers.testResultError', {
                                  error: testResult.error || t('errors.unknown_error'),
                                  ms: testResult.latency_ms,
                                })}
                              </span>
                            </>
                          )}
                        </div>
                      ) : null}
                    </CardContent>
                  </Card>
                )
              })}
            </div>
          )}
        </TabsContent>

        {/* Tab 2: Access Bundles */}
        <TabsContent value="bundles" className="flex flex-col gap-4 min-w-0">
          <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <span>{t('admin.mcp.bundles.intro')}</span>
            <FieldHelp
              label={t('admin.mcp.help.accessBundlesLabel')}
              content={t('admin.mcp.help.accessBundles')}
            />
          </div>

          {bundlesQuery.isLoading ? (
            <PageSkeleton />
          ) : bundlesQuery.error ? (
            <ProblemAlert error={normalizeApiError(bundlesQuery.error)} />
          ) : bundles.length === 0 ? (
            <EmptyState
              icon={<Layers className="size-5" aria-hidden="true" />}
              title={t('admin.mcp.bundles.emptyTitle')}
              description={t('admin.mcp.bundles.emptyDescription')}
              action={
                <Button
                  type="button"
                  size="sm"
                  className="gap-1.5"
                  onClick={() => {
                    setEditingBundle(null)
                    setBundleFormError(null)
                    setBundleDialogOpen(true)
                  }}
                >
                  <Plus className="size-4" aria-hidden="true" />
                  <span>{t('admin.mcp.bundles.addButton')}</span>
                </Button>
              }
            />
          ) : (
            <div className="flex flex-col gap-3">
              {bundles.map((bundle) => {
                const isToggling = togglingBundleId === bundle.id
                return (
                  <Card key={bundle.id} className="min-w-0">
                    <CardHeader className="pb-3">
                      <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                        <div className="flex flex-col gap-1 min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <CardTitle className="text-base truncate">{bundle.name}</CardTitle>
                            <Badge variant="outline" className="font-mono text-[11px]" translate="no">
                              {bundle.slug}
                            </Badge>
                          </div>
                          {bundle.description ? (
                            <CardDescription className="text-xs">
                              {bundle.description}
                            </CardDescription>
                          ) : null}
                        </div>

                        <div className="flex items-center gap-2 shrink-0">
                          <div className="flex items-center gap-2 rounded-lg border bg-muted/25 px-2.5 py-1">
                            <span className="text-[11px] text-muted-foreground">
                              {bundle.enabled
                                ? t('admin.mcp.status.enabled')
                                : t('admin.mcp.status.disabled')}
                            </span>
                            <Switch
                              size="sm"
                              checked={bundle.enabled}
                              disabled={isToggling}
                              aria-label={t('admin.mcp.bundles.toggleAria', { name: bundle.name })}
                              onCheckedChange={(checked) =>
                                toggleBundleMutation.mutate({ id: bundle.id, enabled: checked })
                              }
                            />
                          </div>

                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-sm"
                            aria-label={t('common.edit')}
                            onClick={() => {
                              setEditingBundle(bundle)
                              setBundleFormError(null)
                              setBundleDialogOpen(true)
                            }}
                          >
                            <Pencil className="size-3.5" aria-hidden="true" />
                          </Button>

                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-sm"
                            className="text-muted-foreground hover:text-destructive"
                            aria-label={t('common.delete')}
                            onClick={() => setDeleteBundleTarget(bundle)}
                          >
                            <Trash2 className="size-3.5" aria-hidden="true" />
                          </Button>
                        </div>
                      </div>
                    </CardHeader>

                    <CardContent className="pt-0 flex flex-wrap items-center gap-1.5 text-xs">
                      {bundle.server_ids.length > 0 ? (
                        bundle.server_ids.map((srvId) => {
                          const srv = serverById.get(srvId)
                          return (
                            <Badge
                              key={srvId}
                              variant="secondary"
                              className="font-mono text-[11px]"
                              translate="no"
                            >
                              {srv ? srv.slug : srvId.slice(0, 8)}
                            </Badge>
                          )
                        })
                      ) : (
                        <Badge variant="outline" className="text-[11px] text-muted-foreground">
                          {t('admin.mcp.bundles.noServersBadge')}
                        </Badge>
                      )}

                      {bundle.allowed_roles.length > 0 ? (
                        <Badge variant="outline" className="text-[11px]">
                          {t('admin.mcp.servers.rolesBadge', {
                            roles: bundle.allowed_roles.join(', '),
                          })}
                        </Badge>
                      ) : null}

                      {bundle.allow_tools.length > 0 ? (
                        <Badge variant="outline" className="font-mono text-[11px]">
                          {t('admin.mcp.servers.allowToolsBadge', {
                            count: bundle.allow_tools.length,
                          })}
                        </Badge>
                      ) : null}

                      {bundle.deny_tools.length > 0 ? (
                        <Badge
                          variant="outline"
                          className="font-mono text-[11px] border-destructive/30 text-destructive"
                        >
                          {t('admin.mcp.servers.denyToolsBadge', {
                            count: bundle.deny_tools.length,
                          })}
                        </Badge>
                      ) : null}

                      {bundle.step_up_tools.length > 0 ? (
                        <Badge
                          variant="outline"
                          className="font-mono text-[11px] gap-1 border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-400"
                        >
                          <ShieldAlert className="size-3" aria-hidden="true" />
                          <span>
                            {t('admin.mcp.bundles.stepUpBadge', {
                              count: bundle.step_up_tools.length,
                            })}
                          </span>
                        </Badge>
                      ) : null}
                    </CardContent>
                  </Card>
                )
              })}
            </div>
          )}
        </TabsContent>

        {/* Tab 3: Client Setup Snippets */}
        <TabsContent value="snippets" className="min-w-0">
          <McpClientSnippetsTab issuer={config.issuer} gatewayEnabled={gatewayEnabled} />
        </TabsContent>
      </Tabs>

      {/* Dialogs */}
      <McpServerFormDialog
        open={serverDialogOpen}
        onOpenChange={(open) => {
          setServerDialogOpen(open)
          if (!open) {
            setEditingServer(null)
            setServerFormError(null)
          }
        }}
        server={editingServer}
        isPending={createServerMutation.isPending || updateServerMutation.isPending}
        error={serverFormError}
        onSubmit={(values) => {
          if (editingServer) {
            updateServerMutation.mutate({ id: editingServer.id, values })
          } else {
            createServerMutation.mutate(values)
          }
        }}
      />

      <McpBundleFormDialog
        open={bundleDialogOpen}
        onOpenChange={(open) => {
          setBundleDialogOpen(open)
          if (!open) {
            setEditingBundle(null)
            setBundleFormError(null)
          }
        }}
        bundle={editingBundle}
        servers={servers}
        isPending={createBundleMutation.isPending || updateBundleMutation.isPending}
        error={bundleFormError}
        onSubmit={(values) => {
          if (editingBundle) {
            updateBundleMutation.mutate({ id: editingBundle.id, values })
          } else {
            createBundleMutation.mutate(values)
          }
        }}
      />

      <ConfirmDialog
        open={Boolean(deleteServerTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteServerTarget(null)
        }}
        title={t('admin.mcp.servers.deleteTitle')}
        description={t('admin.mcp.servers.deleteDescription', {
          name: deleteServerTarget?.name ?? '',
        })}
        confirmLabel={t('common.delete')}
        cancelLabel={t('common.cancel')}
        variant="destructive"
        isPending={deleteServerMutation.isPending}
        onConfirm={() => {
          if (deleteServerTarget) {
            deleteServerMutation.mutate(deleteServerTarget.id)
          }
        }}
      />

      <ConfirmDialog
        open={Boolean(deleteBundleTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteBundleTarget(null)
        }}
        title={t('admin.mcp.bundles.deleteTitle')}
        description={t('admin.mcp.bundles.deleteDescription', {
          name: deleteBundleTarget?.name ?? '',
        })}
        confirmLabel={t('common.delete')}
        cancelLabel={t('common.cancel')}
        variant="destructive"
        isPending={deleteBundleMutation.isPending}
        onConfirm={() => {
          if (deleteBundleTarget) {
            deleteBundleMutation.mutate(deleteBundleTarget.id)
          }
        }}
      />
    </FadeIn>
  )
}
