import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { ColumnDef } from '@tanstack/react-table'
import {
  AppWindow,
  Code2,
  KeyRound,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Trash2,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router'
import { toast } from 'sonner'
import { api, normalizeApiError, type AdminClientDto, type NormalizedApiError } from '@/api/client'
import { DataTable } from '@/components/data-table/DataTable'
import { ConfirmDialog } from '@/components/feedback/ConfirmDialog'
import { EmptyState } from '@/components/feedback/EmptyState'
import { FadeIn } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { parseLines, parseScopes } from '@/features/admin/clients/client-utils'
import {
  ClientFormDialog,
  type ClientFormValues,
} from '@/features/admin/clients/ClientFormDialog'
import { ClientQuickstartSheet } from '@/features/admin/clients/ClientQuickstartSheet'
import { ClientSecretDialog } from '@/features/admin/clients/ClientSecretDialog'

export function ClientsPage() {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()

  const [search, setSearch] = useState('')
  const [formOpen, setFormOpen] = useState(() => searchParams.get('new') === '1')
  const [editingClient, setEditingClient] = useState<AdminClientDto | null>(null)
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
    if (searchParams.has('new') || searchParams.has('inspect')) {
      const next = new URLSearchParams(searchParams)
      next.delete('new')
      next.delete('inspect')
      setSearchParams(next, { replace: true })
    }
  }, [searchParams, setSearchParams])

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

  const createMutation = useMutation({
    mutationFn: async (values: ClientFormValues) => {
      const res = await api.POST('/api/v1/admin/clients', {
        body: {
          client_id: values.client_id.trim(),
          name: values.name.trim(),
          is_public: values.is_public,
          redirect_uris: parseLines(values.redirect_uris),
          post_logout_redirect_uris: parseLines(values.post_logout_redirect_uris),
          allowed_scopes: parseScopes(values.allowed_scopes),
          backchannel_logout_uri: values.backchannel_logout_uri?.trim() || null,
        },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setFormOpen(false)
      setFormError(null)
      toast.success(t('admin.clients.createdToast'))
      void queryClient.invalidateQueries({ queryKey: ['admin-clients'] })
      if (data.client_secret) {
        setRevealedSecret({ clientId: data.client.client_id, value: data.client_secret })
      }
    },
    onError: (err) => setFormError(normalizeApiError(err)),
  })

  const updateMutation = useMutation({
    mutationFn: async ({ clientId, values }: { clientId: string; values: ClientFormValues }) => {
      const res = await api.PATCH('/api/v1/admin/clients/{client_id}', {
        params: { path: { client_id: clientId } },
        body: {
          name: values.name.trim(),
          redirect_uris: parseLines(values.redirect_uris),
          post_logout_redirect_uris: parseLines(values.post_logout_redirect_uris),
          allowed_scopes: parseScopes(values.allowed_scopes),
          backchannel_logout_uri: values.backchannel_logout_uri?.trim() || null,
        },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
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
      const res = await api.POST('/api/v1/admin/clients/{client_id}/rotate-secret', {
        params: { path: { client_id: clientId } },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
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
      const res = await api.DELETE('/api/v1/admin/clients/{client_id}', {
        params: { path: { client_id: clientId } },
      })
      if (res.error) {
        throw normalizeApiError(res.error, res.response.status)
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
    if (!needle) return items
    return items.filter(
      (c) => c.client_id.toLowerCase().includes(needle) || c.name.toLowerCase().includes(needle),
    )
  }, [clientsQuery.data, search])

  const inspectedClient = useMemo(
    () => (clientsQuery.data ?? []).find((c) => c.client_id === inspectClientId) ?? null,
    [clientsQuery.data, inspectClientId],
  )

  const columns = useMemo<ColumnDef<AdminClientDto>[]>(
    () => [
      {
        accessorKey: 'client_id',
        header: () => t('admin.clients.clientId'),
        cell: ({ row }) => (
          <code className="font-mono text-xs font-medium text-foreground" translate="no">
            {row.original.client_id}
          </code>
        ),
      },
      {
        accessorKey: 'name',
        header: () => t('admin.clients.name'),
        cell: ({ row }) => <span className="font-medium">{row.original.name}</span>,
      },
      {
        id: 'type',
        header: () => t('admin.clients.type'),
        cell: ({ row }) => (
          <Badge variant={row.original.is_public ? 'secondary' : 'outline'} className="text-[11px]">
            {row.original.is_public ? t('admin.clients.public') : t('admin.clients.confidential')}
          </Badge>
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
            <div className="flex items-center justify-end gap-1">
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                title={t('admin.clients.quickstartTitle')}
                aria-label={t('admin.clients.quickstartTitle')}
                onClick={(event) => {
                  event.stopPropagation()
                  setInspectClientId(client.client_id)
                }}
              >
                <Code2 className="size-4" aria-hidden="true" />
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                title={t('common.edit')}
                aria-label={t('common.edit')}
                onClick={(event) => {
                  event.stopPropagation()
                  setEditingClient(client)
                  setFormError(null)
                  setFormOpen(true)
                }}
              >
                <Pencil className="size-4" aria-hidden="true" />
              </Button>
              {!client.is_public ? (
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  title={t('admin.clients.rotateSecret')}
                  aria-label={t('admin.clients.rotateSecret')}
                  onClick={(event) => {
                    event.stopPropagation()
                    setRotateTarget(client)
                  }}
                >
                  <KeyRound className="size-4" aria-hidden="true" />
                </Button>
              ) : null}
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                title={t('common.delete')}
                aria-label={t('common.delete')}
                className="text-muted-foreground hover:text-destructive"
                onClick={(event) => {
                  event.stopPropagation()
                  setDeleteTarget(client)
                }}
              >
                <Trash2 className="size-4" aria-hidden="true" />
              </Button>
            </div>
          )
        },
      },
    ],
    [t],
  )

  const openCreate = () => {
    setEditingClient(null)
    setFormError(null)
    setFormOpen(true)
  }

  return (
    <FadeIn className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-balance">
            {t('admin.clients.title')}
          </h1>
          <p className="mt-1 text-sm text-muted-foreground text-pretty">
            {t('admin.clients.subtitle')}
          </p>
        </div>
        <div className="flex items-center gap-2">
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
          <Button
            type="button"
            size="sm"
            onClick={openCreate}
            className="active:scale-[0.98] transition-[transform,background-color] duration-150"
          >
            <Plus className="size-4" aria-hidden="true" />
            {t('admin.clients.create')}
          </Button>
        </div>
      </div>

      <ProblemAlert
        error={pageError ?? (clientsQuery.error ? normalizeApiError(clientsQuery.error) : null)}
      />

      <div className="relative max-w-sm">
        <Search
          className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 size-4 text-muted-foreground"
          aria-hidden="true"
        />
        <Input
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder={t('admin.clients.searchPlaceholder')}
          className="pl-9"
        />
      </div>

      <DataTable
        columns={columns}
        data={filteredClients}
        isLoading={clientsQuery.isLoading}
        getRowId={(row) => row.client_id}
        onRowClick={(row) => setInspectClientId(row.client_id)}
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
        error={formError}
        isPending={createMutation.isPending || updateMutation.isPending}
        onOpenChange={(open) => {
          setFormOpen(open)
          if (!open) {
            setEditingClient(null)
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
