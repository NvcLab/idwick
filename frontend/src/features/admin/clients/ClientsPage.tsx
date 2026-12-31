import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AppWindow,
  ChevronDown,
  Code2,
  Globe,
  KeyRound,
  MoreHorizontal,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Server,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router'
import { toast } from '@/components/ui/toast'
import {
  normalizeApiError,
  type AdminClientDto,
  type AdminClientPresetDto,
  type NormalizedApiError,
} from '@/api/client'
import {
  createClient,
  deleteClient,
  listClients,
  renderClientPreset,
  rotateClientSecret,
  updateClient,
} from '@/api/generated'
import { DataTable, type DataTableColumnDef } from '@/components/data-table/DataTable'
import { ConfirmDialog } from '@/components/feedback/ConfirmDialog'
import { EmptyState } from '@/components/feedback/EmptyState'
import { FadeIn } from '@/components/motion/MotionPrimitives'
import { PageHeader } from '@/components/layout/PagePrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { FieldHelp } from '@/components/ui/field-help'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import {
  formatGrantBadgeLabel,
  parseLines,
} from '@/features/admin/clients/client-utils'
import {
  ClientFormDialog,
  type ClientFormValues,
} from '@/features/admin/clients/ClientFormDialog'
import { ClientPresetDialog } from '@/features/admin/clients/ClientPresetDialog'
import { ClientQuickstartSheet } from '@/features/admin/clients/ClientQuickstartSheet'
import { ClientSecretDialog } from '@/features/admin/clients/ClientSecretDialog'
import { buildClientFormValuesFromRenderedPreset } from '@/features/admin/clients/preset-utils'
import {
  PresetGuideDialog,
  type PresetGuideState,
} from '@/features/admin/clients/PresetGuideDialog'
import { cn } from '@/lib/utils'

type ClientTypeFilter = 'all' | 'public' | 'confidential' | 'dcr'

export function ClientsPage() {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()

  const [search, setSearch] = useState('')
  const [typeFilter, setTypeFilter] = useState<ClientTypeFilter>('all')
  const [formOpen, setFormOpen] = useState(() => searchParams.get('new') === '1')
  const [editingClient, setEditingClient] = useState<AdminClientDto | null>(null)
  const [presetPickerOpen, setPresetPickerOpen] = useState(false)
  const [presetInitialValues, setPresetInitialValues] =
    useState<Partial<ClientFormValues> | null>(null)
  const [pendingPresetContext, setPendingPresetContext] = useState<{
    preset: AdminClientPresetDto
    appUrl: string
    enabledOptionalRedirects: string[]
  } | null>(null)
  const [presetGuide, setPresetGuide] = useState<PresetGuideState | null>(null)
  const [formError, setFormError] = useState<NormalizedApiError | null>(null)
  const [pageError, setPageError] = useState<NormalizedApiError | null>(null)
  const [revealedSecret, setRevealedSecret] = useState<{ clientId: string; value: string } | null>(
    null,
  )
  const [inspectClientId, setInspectClientId] = useState<string | null>(
    () => searchParams.get('inspect'),
  )
  const [rotateTarget, setRotateTarget] = useState<AdminClientDto | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<AdminClientDto | null>(null)

  useEffect(() => {
    const nextInspect = searchParams.get('inspect')
    const wantsNew = searchParams.get('new') === '1'
    if (nextInspect || wantsNew) {
      if (nextInspect) {
        setInspectClientId(nextInspect)
      }
      if (wantsNew) {
        setFormOpen(true)
      }
      const next = new URLSearchParams(searchParams)
      next.delete('new')
      next.delete('inspect')
      setSearchParams(next, { replace: true })
    }
  }, [searchParams, setSearchParams])

  const clientsQuery = useQuery({
    queryKey: ['admin-clients'],
    queryFn: async ({ signal }) => {
      const res = await listClients({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data.clients
    },
  })

  const createMutation = useMutation({
    mutationFn: async (values: ClientFormValues) => {
      const res = await createClient({
        client_id: values.client_id.trim(),
        name: values.name.trim(),
        is_public: values.is_public,
        allowed_grants: values.allowed_grants,
        signing_algorithm: values.signing_algorithm,
        redirect_uris: parseLines(values.redirect_uris),
        post_logout_redirect_uris: parseLines(values.post_logout_redirect_uris),
        allowed_scopes: values.allowed_scopes,
        backchannel_logout_uri: values.backchannel_logout_uri?.trim() || null,
        backchannel_logout_session_required: values.backchannel_logout_session_required,
        require_pushed_authorization_requests: values.require_pushed_authorization_requests,
        allow_pat_introspection: values.is_public ? false : values.allow_pat_introspection,
        allowed_resources: parseLines(values.allowed_resources),
        default_max_age_secs: values.default_max_age_secs?.trim()
          ? Number(values.default_max_age_secs.trim())
          : null,
        default_acr_values:
          values.default_acr_value === 'none' ? [] : [values.default_acr_value],
      })
      if (res.status !== 201) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: async (data) => {
      setFormOpen(false)
      setFormError(null)
      setPresetInitialValues(null)
      toast.success(t('admin.clients.createdToast'))
      void queryClient.invalidateQueries({ queryKey: ['admin-clients'] })

      const presetCtx = pendingPresetContext
      setPendingPresetContext(null)
      if (presetCtx) {
        try {
          const renderedRes = await renderClientPreset(presetCtx.preset.id, {
            app_url: presetCtx.appUrl,
            client_id: data.client.client_id,
            client_secret: data.client_secret ?? undefined,
            enabled_optional_redirects: presetCtx.enabledOptionalRedirects,
          })
          if (renderedRes.status === 200) {
            setPresetGuide({
              preset: presetCtx.preset,
              rendered: renderedRes.data,
              clientSecret: data.client_secret ?? null,
            })
            return
          }
        } catch {
          // Fall back to showing the one-time secret dialog so the secret is never lost.
        }
      }

      if (data.client_secret) {
        setRevealedSecret({ clientId: data.client.client_id, value: data.client_secret })
      }
    },
    onError: (err) => setFormError(normalizeApiError(err)),
  })

  const updateMutation = useMutation({
    mutationFn: async ({ clientId, values }: { clientId: string; values: ClientFormValues }) => {
      const res = await updateClient(clientId, {
        name: values.name.trim(),
        allowed_grants: values.allowed_grants,
        signing_algorithm: values.signing_algorithm,
        redirect_uris: parseLines(values.redirect_uris),
        post_logout_redirect_uris: parseLines(values.post_logout_redirect_uris),
        allowed_scopes: values.allowed_scopes,
        backchannel_logout_uri: values.backchannel_logout_uri?.trim() || null,
        backchannel_logout_session_required: values.backchannel_logout_session_required,
        require_pushed_authorization_requests: values.require_pushed_authorization_requests,
        allow_pat_introspection: values.is_public ? false : values.allow_pat_introspection,
        allowed_resources: parseLines(values.allowed_resources),
        default_max_age_secs: values.default_max_age_secs?.trim()
          ? Number(values.default_max_age_secs.trim())
          : null,
        default_acr_values:
          values.default_acr_value === 'none' ? [] : [values.default_acr_value],
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      setFormOpen(false)
      setEditingClient(null)
      setFormError(null)
      toast.success(t('admin.clients.updatedToast'))
      void queryClient.invalidateQueries({ queryKey: ['admin-clients'] })
    },
    onError: (err) => setFormError(normalizeApiError(err)),
  })

  const rotateMutation = useMutation({
    mutationFn: async (clientId: string) => {
      const res = await rotateClientSecret(clientId)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setRotateTarget(null)
      setPageError(null)
      toast.success(t('admin.clients.rotatedToast'))
      setRevealedSecret({ clientId: data.client_id, value: data.client_secret })
    },
    onError: (err) => {
      setRotateTarget(null)
      setPageError(normalizeApiError(err))
    },
  })

  const deleteMutation = useMutation({
    mutationFn: async (clientId: string) => {
      const res = await deleteClient(clientId)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
    },
    onSuccess: () => {
      setDeleteTarget(null)
      setPageError(null)
      toast.success(t('admin.clients.deletedToast'))
      void queryClient.invalidateQueries({ queryKey: ['admin-clients'] })
    },
    onError: (err) => {
      setDeleteTarget(null)
      setPageError(normalizeApiError(err))
    },
  })

  const filteredClients = useMemo(() => {
    const items = clientsQuery.data ?? []
    const needle = search.trim().toLowerCase()
    return items.filter((c) => {
      if (typeFilter === 'public' && !c.is_public) return false
      if (typeFilter === 'confidential' && c.is_public) return false
      if (typeFilter === 'dcr' && !c.dynamically_registered) return false
      if (!needle) return true
      return (
        c.client_id.toLowerCase().includes(needle) ||
        c.name.toLowerCase().includes(needle) ||
        c.signing_algorithm.toLowerCase().includes(needle) ||
        c.allowed_grants.some((g) => g.toLowerCase().includes(needle)) ||
        c.allowed_scopes.some((s) => s.toLowerCase().includes(needle))
      )
    })
  }, [clientsQuery.data, search, typeFilter])

  const inspectedClient = useMemo(
    () => (clientsQuery.data ?? []).find((c) => c.client_id === inspectClientId) ?? null,
    [clientsQuery.data, inspectClientId],
  )

  const columns = useMemo<DataTableColumnDef<AdminClientDto>[]>(
    () => [
      {
        accessorKey: 'name',
        header: () => t('admin.clients.name'),
        cell: ({ row }) => {
          const client = row.original
          return (
            <div className="flex items-center gap-3 min-w-0">
              <div className="flex size-8 shrink-0 items-center justify-center rounded-lg border bg-muted/35 text-muted-foreground">
                {client.is_public ? (
                  <Globe className="size-4 text-primary" aria-hidden="true" />
                ) : (
                  <Server className="size-4" aria-hidden="true" />
                )}
              </div>
              <div className="min-w-0">
                <p className="font-medium text-foreground truncate">{client.name}</p>
                <code
                  className="block font-mono text-[11px] text-muted-foreground truncate"
                  translate="no"
                >
                  {client.client_id}
                </code>
              </div>
            </div>
          )
        },
      },
      {
        id: 'type',
        header: () => t('admin.clients.type'),
        cell: ({ row }) => (
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge
              variant={row.original.is_public ? 'default' : 'outline'}
              className={
                row.original.is_public
                  ? 'bg-primary/14 text-primary border border-primary/25 hover:bg-primary/14 text-[11px]'
                  : 'text-[11px]'
              }
            >
              {row.original.is_public ? t('admin.clients.public') : t('admin.clients.confidential')}
            </Badge>
            <Badge
              variant="secondary"
              className="font-mono text-[10px] px-1.5 py-0"
              translate="no"
            >
              {row.original.signing_algorithm}
            </Badge>
            {row.original.dynamically_registered ? (
              <Badge
                variant="outline"
                className="font-mono text-[10px] px-1.5 py-0 border-amber-500/40 text-amber-600 dark:text-amber-400"
                title={
                  row.original.dcr_expires_at
                    ? `${t('admin.clients.dcrExpiresAt')}: ${new Date(row.original.dcr_expires_at).toLocaleString()}`
                    : undefined
                }
              >
                {t('admin.clients.dcrBadge')}
              </Badge>
            ) : null}
          </div>
        ),
      },
      {
        id: 'grants',
        header: () => t('admin.clients.grantsColumn'),
        cell: ({ row }) => (
          <div className="flex flex-wrap gap-1 max-w-[220px]">
            {row.original.allowed_grants.map((grant) => (
              <Badge
                key={grant}
                variant="secondary"
                className="font-mono text-[10px] px-1.5 py-0"
                translate="no"
              >
                {formatGrantBadgeLabel(grant)}
              </Badge>
            ))}
          </div>
        ),
      },
      {
        id: 'scopes',
        header: () => t('admin.clients.scopesColumn'),
        cell: ({ row }) => (
          <div className="flex flex-wrap gap-1 max-w-[260px]">
            {row.original.allowed_scopes.map((scope) => (
              <Badge
                key={scope}
                variant="outline"
                className="font-mono text-[10px] px-1.5 py-0"
                translate="no"
              >
                {scope}
              </Badge>
            ))}
          </div>
        ),
      },
      {
        id: 'actions',
        header: () => <span className="sr-only">{t('common.actions')}</span>,
        cell: ({ row }) => {
          const client = row.original
          return (
            <div className="flex items-center justify-end">
              <DropdownMenu>
                <DropdownMenuTrigger
                  render={
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-sm"
                      aria-label={t('common.actions')}
                      onClick={(event) => event.stopPropagation()}
                    />
                  }
                >
                  <MoreHorizontal className="size-4" aria-hidden="true" />
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" onClick={(event) => event.stopPropagation()}>
                  <DropdownMenuItem onClick={() => setInspectClientId(client.client_id)}>
                    <Code2 className="size-4 text-primary" aria-hidden="true" />
                    {t('admin.clients.quickstartTitle')}
                  </DropdownMenuItem>
                  <DropdownMenuItem
                    onClick={() => {
                      setEditingClient(client)
                      setFormError(null)
                      setFormOpen(true)
                    }}
                  >
                    <Pencil className="size-4" aria-hidden="true" />
                    {t('common.edit')}
                  </DropdownMenuItem>
                  {!client.is_public ? (
                    <DropdownMenuItem onClick={() => setRotateTarget(client)}>
                      <KeyRound className="size-4" aria-hidden="true" />
                      {t('admin.clients.rotateSecret')}
                    </DropdownMenuItem>
                  ) : null}
                  <DropdownMenuSeparator />
                  <DropdownMenuItem
                    variant="destructive"
                    onClick={() => setDeleteTarget(client)}
                  >
                    <Trash2 className="size-4" aria-hidden="true" />
                    {t('common.delete')}
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </div>
          )
        },
      },
    ],
    [t],
  )

  const openCreate = () => {
    setEditingClient(null)
    setPresetInitialValues(null)
    setPendingPresetContext(null)
    setFormError(null)
    setFormOpen(true)
  }

  const totalClients = clientsQuery.data?.length

  return (
    <FadeIn className="flex flex-col gap-5 min-w-0">
      <PageHeader
        title={t('admin.clients.title')}
        subtitle={t('admin.clients.subtitle')}
        badge={
          typeof totalClients === 'number' ? (
            <span className="rounded-full border bg-muted/40 px-2.5 py-0.5 font-mono text-xs tabular-nums text-muted-foreground">
              {totalClients}
            </span>
          ) : null
        }
        actions={
          <>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void clientsQuery.refetch()}
              disabled={clientsQuery.isFetching}
            >
              <RefreshCw
                className={`size-3.5 ${clientsQuery.isFetching ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              {t('common.refresh')}
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger
                render={
                  <Button
                    type="button"
                    size="sm"
                    className="active:scale-[0.98] transition-[transform,background-color] duration-150"
                  />
                }
              >
                <Plus className="size-4" aria-hidden="true" />
                {t('admin.clients.create')}
                <ChevronDown className="size-3.5 opacity-80" aria-hidden="true" />
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="min-w-48">
                <DropdownMenuItem onClick={openCreate}>
                  <Plus className="size-4" aria-hidden="true" />
                  {t('admin.clients.create')}
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => setPresetPickerOpen(true)}>
                  <Sparkles className="size-4 text-primary" aria-hidden="true" />
                  {t('admin.clients.presets.addFromPreset')}
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </>
        }
      />

      <ProblemAlert
        error={pageError ?? (clientsQuery.error ? normalizeApiError(clientsQuery.error) : null)}
      />

      <div className="grid grid-cols-1 sm:flex sm:flex-wrap items-stretch sm:items-center justify-between gap-2">
        <div className="relative w-full sm:flex-1 sm:min-w-[220px] sm:max-w-sm">
          <Search
            className="pointer-events-none absolute start-3 top-1/2 -translate-y-1/2 size-4 text-muted-foreground"
            aria-hidden="true"
          />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t('admin.clients.searchPlaceholder')}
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

        <div className="flex items-center gap-1.5">
          <Select
            value={typeFilter}
            onValueChange={(value) => {
              if (
                value === 'all' ||
                value === 'public' ||
                value === 'confidential' ||
                value === 'dcr'
              ) {
                setTypeFilter(value)
              }
            }}
          >
            <SelectTrigger className="w-full sm:w-44" aria-label={t('admin.clients.type')}>
              <SelectValue>
                {typeFilter === 'all'
                  ? t('admin.clients.filterAll', { defaultValue: 'All' })
                  : typeFilter === 'public'
                    ? t('admin.clients.public')
                    : typeFilter === 'dcr'
                      ? t('admin.clients.dcrFilter')
                      : t('admin.clients.confidential')}
              </SelectValue>
            </SelectTrigger>
            <SelectContent align="end" alignItemWithTrigger={false}>
              <SelectItem value="all">
                {t('admin.clients.filterAll', { defaultValue: 'All' })}
              </SelectItem>
              <SelectItem value="public">{t('admin.clients.public')}</SelectItem>
              <SelectItem value="confidential">{t('admin.clients.confidential')}</SelectItem>
              <SelectItem value="dcr">{t('admin.clients.dcrFilter')}</SelectItem>
            </SelectContent>
          </Select>
          <FieldHelp
            label={t('admin.clients.help.dcrLabel')}
            content={t('admin.clients.help.dcr')}
            side="bottom"
          />
        </div>
      </div>

      <DataTable
        columns={columns}
        data={filteredClients}
        isLoading={clientsQuery.isLoading}
        getRowId={(row) => row.client_id}
        selectedRowId={inspectClientId}
        onRowClick={(row) => setInspectClientId(row.client_id)}
        renderMobileCard={(client) => (
          <div className="flex flex-col gap-3 min-w-0">
            <div className="flex items-start justify-between gap-2 min-w-0">
              <div className="flex items-center gap-2.5 min-w-0 flex-1">
                <div className="flex size-8 shrink-0 items-center justify-center rounded-lg border bg-muted/35 text-muted-foreground">
                  {client.is_public ? (
                    <Globe className="size-4 text-primary" aria-hidden="true" />
                  ) : (
                    <Server className="size-4" aria-hidden="true" />
                  )}
                </div>
                <div className="min-w-0 flex-1">
                  <p className="font-medium text-sm text-foreground truncate">{client.name}</p>
                  <code
                    className="block font-mono text-[11px] text-muted-foreground truncate"
                    translate="no"
                  >
                    {client.client_id}
                  </code>
                </div>
              </div>
              <DropdownMenu>
                <DropdownMenuTrigger
                  render={
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-sm"
                      aria-label={t('common.actions')}
                      className="shrink-0"
                      onClick={(event) => event.stopPropagation()}
                    />
                  }
                >
                  <MoreHorizontal className="size-4" aria-hidden="true" />
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" onClick={(event) => event.stopPropagation()}>
                  <DropdownMenuItem onClick={() => setInspectClientId(client.client_id)}>
                    <Code2 className="size-4 text-primary" aria-hidden="true" />
                    {t('admin.clients.quickstartTitle')}
                  </DropdownMenuItem>
                  <DropdownMenuItem
                    onClick={() => {
                      setEditingClient(client)
                      setFormError(null)
                      setFormOpen(true)
                    }}
                  >
                    <Pencil className="size-4" aria-hidden="true" />
                    {t('common.edit')}
                  </DropdownMenuItem>
                  {!client.is_public ? (
                    <DropdownMenuItem onClick={() => setRotateTarget(client)}>
                      <KeyRound className="size-4" aria-hidden="true" />
                      {t('admin.clients.rotateSecret')}
                    </DropdownMenuItem>
                  ) : null}
                  <DropdownMenuSeparator />
                  <DropdownMenuItem
                    variant="destructive"
                    onClick={() => setDeleteTarget(client)}
                  >
                    <Trash2 className="size-4" aria-hidden="true" />
                    {t('common.delete')}
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </div>

            <div className="flex flex-wrap items-center gap-1">
              <Badge
                variant={client.is_public ? 'default' : 'outline'}
                className={cn(
                  'text-[10px] shrink-0',
                  client.is_public &&
                    'bg-primary/14 text-primary border border-primary/25 hover:bg-primary/14',
                )}
              >
                {client.is_public ? t('admin.clients.public') : t('admin.clients.confidential')}
              </Badge>
              <Badge
                variant="secondary"
                className="font-mono text-[10px] px-1.5 py-0 shrink-0"
                translate="no"
              >
                {client.signing_algorithm}
              </Badge>
              {client.allowed_grants.map((grant) => (
                <Badge
                  key={grant}
                  variant="secondary"
                  className="font-mono text-[10px] px-1.5 py-0"
                  translate="no"
                >
                  {formatGrantBadgeLabel(grant)}
                </Badge>
              ))}
            </div>

            {client.allowed_scopes.length > 0 ? (
              <div className="flex flex-wrap gap-1">
                {client.allowed_scopes.map((scope) => (
                  <Badge
                    key={scope}
                    variant="outline"
                    className="font-mono text-[10px] px-1.5 py-0"
                    translate="no"
                  >
                    {scope}
                  </Badge>
                ))}
              </div>
            ) : null}
          </div>
        )}
        emptyState={
          <EmptyState
            icon={<AppWindow className="size-5" aria-hidden="true" />}
            title={t('admin.clients.empty')}
            description={t('admin.clients.subtitle')}
            action={
              <Button type="button" size="sm" onClick={openCreate}>
                <Plus className="size-4" aria-hidden="true" />
                {t('admin.clients.create')}
              </Button>
            }
          />
        }
      />

      <ClientFormDialog
        open={formOpen}
        editingClient={editingClient}
        initialValues={presetInitialValues}
        error={formError}
        isPending={createMutation.isPending || updateMutation.isPending}
        onOpenChange={(open) => {
          setFormOpen(open)
          if (!open) {
            setEditingClient(null)
            setPresetInitialValues(null)
            setPendingPresetContext(null)
            setFormError(null)
          }
        }}
        onSubmit={(values) => {
          if (editingClient) {
            updateMutation.mutate({ clientId: editingClient.client_id, values })
          } else {
            createMutation.mutate(values)
          }
        }}
      />

      <ClientPresetDialog
        open={presetPickerOpen}
        onOpenChange={setPresetPickerOpen}
        onApplyOidcPreset={({ preset, rendered, appUrl, enabledOptionalRedirects }) => {
          setEditingClient(null)
          setFormError(null)
          setPresetInitialValues(buildClientFormValuesFromRenderedPreset(preset, rendered))
          setPendingPresetContext({ preset, appUrl, enabledOptionalRedirects })
          setFormOpen(true)
        }}
        onShowForwardAuthGuide={({ preset, rendered }) => {
          setPresetGuide({ preset, rendered, clientSecret: null })
        }}
      />

      <PresetGuideDialog guide={presetGuide} onClose={() => setPresetGuide(null)} />

      <ClientSecretDialog secret={revealedSecret} onClose={() => setRevealedSecret(null)} />

      <ClientQuickstartSheet
        client={inspectedClient}
        onClose={() => setInspectClientId(null)}
        onEdit={(client) => {
          setEditingClient(client)
          setFormError(null)
          setFormOpen(true)
        }}
        onRotateSecret={(client) => setRotateTarget(client)}
      />

      <ConfirmDialog
        open={Boolean(rotateTarget)}
        onOpenChange={(open) => !open && setRotateTarget(null)}
        title={t('admin.clients.rotateSecret')}
        description={t('admin.clients.rotateConfirm', {
          name: rotateTarget?.name ?? '',
        })}
        confirmLabel={t('admin.clients.rotateSecret')}
        cancelLabel={t('common.cancel')}
        isPending={rotateMutation.isPending}
        onConfirm={() => {
          if (rotateTarget) rotateMutation.mutate(rotateTarget.client_id)
        }}
      />

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => !open && setDeleteTarget(null)}
        title={t('common.delete')}
        description={t('admin.clients.deleteConfirm', {
          name: deleteTarget?.name ?? '',
        })}
        confirmLabel={t('common.delete')}
        cancelLabel={t('common.cancel')}
        isPending={deleteMutation.isPending}
        onConfirm={() => {
          if (deleteTarget) deleteMutation.mutate(deleteTarget.client_id)
        }}
      />
    </FadeIn>
  )
}
