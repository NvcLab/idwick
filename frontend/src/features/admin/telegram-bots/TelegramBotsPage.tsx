import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { ColumnDef } from '@tanstack/react-table'
import { Bot, Pencil, Plus, RefreshCw, Trash2 } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import {
  api,
  normalizeApiError,
  type AdminTelegramBotDto,
  type NormalizedApiError,
} from '@/api/client'
import { DataTable } from '@/components/data-table/DataTable'
import { ConfirmDialog } from '@/components/feedback/ConfirmDialog'
import { EmptyState } from '@/components/feedback/EmptyState'
import { FadeIn } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  TelegramBotFormDialog,
  type TelegramBotFormValues,
} from '@/features/admin/telegram-bots/TelegramBotFormDialog'
import { formatDateTime } from '@/lib/format'

export function TelegramBotsPage() {
  const { t } = useTranslation()
  const queryClient = useQueryClient()

  const [formOpen, setFormOpen] = useState(false)
  const [editingBot, setEditingBot] = useState<AdminTelegramBotDto | null>(null)
  const [formError, setFormError] = useState<NormalizedApiError | null>(null)
  const [pageError, setPageError] = useState<NormalizedApiError | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<AdminTelegramBotDto | null>(null)

  const botsQuery = useQuery({
    queryKey: ['admin-telegram-bots'],
    queryFn: async () => {
      const res = await api.GET('/api/v1/admin/telegram-bots')
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data.bots
    },
  })

  const createMutation = useMutation({
    mutationFn: async (values: TelegramBotFormValues) => {
      const res = await api.POST('/api/v1/admin/telegram-bots', {
        body: {
          bot_id: values.bot_id.trim(),
          bot_username: values.bot_username.trim().replace(/^@/, ''),
          bot_token: values.bot_token?.trim() ?? '',
          enabled: values.enabled,
        },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: () => {
      setFormOpen(false)
      setFormError(null)
      toast.success(t('admin.telegramBots.createdToast'))
      void queryClient.invalidateQueries({ queryKey: ['admin-telegram-bots'] })
    },
    onError: (err) => setFormError(normalizeApiError(err)),
  })

  const updateMutation = useMutation({
    mutationFn: async ({ botId, values }: { botId: string; values: TelegramBotFormValues }) => {
      const res = await api.PATCH('/api/v1/admin/telegram-bots/{bot_id}', {
        params: { path: { bot_id: botId } },
        body: {
          bot_username: values.bot_username.trim().replace(/^@/, ''),
          bot_token: values.bot_token?.trim() ? values.bot_token.trim() : undefined,
          enabled: values.enabled,
        },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: () => {
      setFormOpen(false)
      setEditingBot(null)
      setFormError(null)
      toast.success(t('admin.telegramBots.updatedToast'))
      void queryClient.invalidateQueries({ queryKey: ['admin-telegram-bots'] })
    },
    onError: (err) => setFormError(normalizeApiError(err)),
  })

  const deleteMutation = useMutation({
    mutationFn: async (botId: string) => {
      const res = await api.DELETE('/api/v1/admin/telegram-bots/{bot_id}', {
        params: { path: { bot_id: botId } },
      })
      if (res.error) {
        throw normalizeApiError(res.error, res.response.status)
      }
    },
    onSuccess: () => {
      setDeleteTarget(null)
      setPageError(null)
      toast.success(t('admin.telegramBots.deletedToast'))
      void queryClient.invalidateQueries({ queryKey: ['admin-telegram-bots'] })
    },
    onError: (err) => {
      setDeleteTarget(null)
      setPageError(normalizeApiError(err))
    },
  })

  const columns = useMemo<ColumnDef<AdminTelegramBotDto>[]>(
    () => [
      {
        accessorKey: 'bot_id',
        header: () => t('admin.telegramBots.botId'),
        cell: ({ row }) => (
          <code className="font-mono text-xs font-medium" translate="no">
            {row.original.bot_id}
          </code>
        ),
      },
      {
        accessorKey: 'bot_username',
        header: () => t('admin.telegramBots.username'),
        cell: ({ row }) => (
          <code className="font-mono text-xs text-muted-foreground" translate="no">
            @{row.original.bot_username}
          </code>
        ),
      },
      {
        accessorKey: 'enabled',
        header: () => t('admin.telegramBots.statusColumn'),
        cell: ({ row }) => (
          <Badge
            variant={row.original.enabled ? 'secondary' : 'outline'}
            className={
              row.original.enabled
                ? 'bg-success/15 text-success border-success/25 text-[11px]'
                : 'text-muted-foreground text-[11px]'
            }
          >
            {row.original.enabled
              ? t('admin.telegramBots.enabled')
              : t('admin.telegramBots.disabled')}
          </Badge>
        ),
      },
      {
        accessorKey: 'kek_version',
        header: () => t('admin.telegramBots.kekColumn'),
        cell: ({ row }) => (
          <Badge variant="outline" className="font-mono text-[11px] tabular-nums" translate="no">
            v{row.original.kek_version}
          </Badge>
        ),
      },
      {
        accessorKey: 'updated_at',
        header: () => t('admin.telegramBots.updatedColumn'),
        cell: ({ row }) => (
          <span className="font-mono text-xs text-muted-foreground tabular-nums">
            {formatDateTime(row.original.updated_at)}
          </span>
        ),
      },
      {
        id: 'actions',
        header: () => <span className="sr-only">{t('common.actions')}</span>,
        cell: ({ row }) => (
          <div className="flex items-center justify-end gap-1">
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              title={t('common.edit')}
              aria-label={t('common.edit')}
              onClick={() => {
                setEditingBot(row.original)
                setFormError(null)
                setFormOpen(true)
              }}
            >
              <Pencil className="size-4" aria-hidden="true" />
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              title={t('common.delete')}
              aria-label={t('common.delete')}
              className="text-muted-foreground hover:text-destructive"
              onClick={() => setDeleteTarget(row.original)}
            >
              <Trash2 className="size-4" aria-hidden="true" />
            </Button>
          </div>
        ),
      },
    ],
    [t],
  )

  const openCreate = () => {
    setEditingBot(null)
    setFormError(null)
    setFormOpen(true)
  }

  return (
    <FadeIn className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="min-w-0">
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl font-semibold tracking-tight text-balance">
              {t('admin.telegramBots.title')}
            </h1>
            {botsQuery.data ? (
              <Badge variant="secondary" className="font-mono text-xs tabular-nums">
                {botsQuery.data.length}
              </Badge>
            ) : null}
          </div>
          <p className="mt-1 text-sm text-muted-foreground text-pretty">
            {t('admin.telegramBots.subtitle')}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => void botsQuery.refetch()}
            disabled={botsQuery.isFetching}
          >
            <RefreshCw
              className={`size-3.5 ${botsQuery.isFetching ? 'animate-spin' : ''}`}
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
            {t('admin.telegramBots.create')}
          </Button>
        </div>
      </div>

      <ProblemAlert
        error={pageError ?? (botsQuery.error ? normalizeApiError(botsQuery.error) : null)}
      />

      <DataTable
        columns={columns}
        data={botsQuery.data ?? []}
        isLoading={botsQuery.isLoading}
        getRowId={(row) => row.bot_id}
        renderMobileCard={(bot) => (
          <div className="flex flex-col gap-3 min-w-0">
            <div className="flex items-start justify-between gap-2 min-w-0">
              <div className="min-w-0 flex-1">
                <code className="block font-mono text-sm font-medium truncate" translate="no">
                  {bot.bot_id}
                </code>
                <code
                  className="block font-mono text-xs text-muted-foreground truncate mt-0.5"
                  translate="no"
                >
                  @{bot.bot_username}
                </code>
              </div>
              <Badge
                variant={bot.enabled ? 'secondary' : 'outline'}
                className={
                  bot.enabled
                    ? 'bg-success/15 text-success border-success/25 text-[11px] shrink-0'
                    : 'text-muted-foreground text-[11px] shrink-0'
                }
              >
                {bot.enabled ? t('admin.telegramBots.enabled') : t('admin.telegramBots.disabled')}
              </Badge>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-border/60">
              <div className="flex items-center gap-2 text-xs text-muted-foreground min-w-0">
                <Badge
                  variant="outline"
                  className="font-mono text-[10px] tabular-nums shrink-0"
                  translate="no"
                >
                  KEK v{bot.kek_version}
                </Badge>
                <span className="font-mono text-[11px] tabular-nums truncate">
                  {formatDateTime(bot.updated_at)}
                </span>
              </div>
              <div className="flex items-center gap-1 shrink-0">
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  title={t('common.edit')}
                  aria-label={t('common.edit')}
                  onClick={() => {
                    setEditingBot(bot)
                    setFormError(null)
                    setFormOpen(true)
                  }}
                >
                  <Pencil className="size-4" aria-hidden="true" />
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  title={t('common.delete')}
                  aria-label={t('common.delete')}
                  className="text-muted-foreground hover:text-destructive"
                  onClick={() => setDeleteTarget(bot)}
                >
                  <Trash2 className="size-4" aria-hidden="true" />
                </Button>
              </div>
            </div>
          </div>
        )}
        emptyState={
          <EmptyState
            icon={<Bot className="size-5" aria-hidden="true" />}
            title={t('admin.telegramBots.empty')}
            description={t('admin.telegramBots.subtitle')}
            action={
              <Button type="button" size="sm" onClick={openCreate}>
                <Plus className="size-4" aria-hidden="true" />
                {t('admin.telegramBots.create')}
              </Button>
            }
          />
        }
      />

      <TelegramBotFormDialog
        open={formOpen}
        editingBot={editingBot}
        error={formError}
        isPending={createMutation.isPending || updateMutation.isPending}
        onOpenChange={(open) => {
          setFormOpen(open)
          if (!open) {
            setEditingBot(null)
            setFormError(null)
          }
        }}
        onSubmit={(values) => {
          if (editingBot) {
            updateMutation.mutate({ botId: editingBot.bot_id, values })
          } else {
            createMutation.mutate(values)
          }
        }}
      />

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => !open && setDeleteTarget(null)}
        title={t('common.delete')}
        description={t('admin.telegramBots.deleteConfirm', {
          botId: deleteTarget?.bot_id ?? '',
        })}
        confirmLabel={t('common.delete')}
        cancelLabel={t('common.cancel')}
        isPending={deleteMutation.isPending}
        onConfirm={() => {
          if (deleteTarget) deleteMutation.mutate(deleteTarget.bot_id)
        }}
      />
    </FadeIn>
  )
}
