import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Bot, MoreHorizontal, Pencil, Plus, RefreshCw, Trash2 } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from '@/components/ui/toast'
import {
  normalizeApiError,
  type AdminTelegramBotDto,
  type NormalizedApiError,
} from '@/api/client'
import {
  createTelegramBot,
  deleteTelegramBot,
  listTelegramBots,
  updateTelegramBot,
} from '@/api/generated'
import { DataTable, type DataTableColumnDef } from '@/components/data-table/DataTable'
import { ConfirmDialog } from '@/components/feedback/ConfirmDialog'
import { EmptyState } from '@/components/feedback/EmptyState'
import { PageHeader } from '@/components/layout/PagePrimitives'
import { FadeIn } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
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
    queryFn: async ({ signal }) => {
      const res = await listTelegramBots({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data.bots
    },
  })

  const createMutation = useMutation({
    mutationFn: async (values: TelegramBotFormValues) => {
      const res = await createTelegramBot({
        bot_id: values.bot_id.trim(),
        bot_username: values.bot_username.trim().replace(/^@/, ''),
        bot_token: values.bot_token?.trim() ?? '',
        enabled: values.enabled,
      })
      if (res.status !== 201) {
        throw normalizeApiError(res.data, res.status)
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
      const res = await updateTelegramBot(botId, {
        bot_username: values.bot_username.trim().replace(/^@/, ''),
        bot_token: values.bot_token?.trim() ? values.bot_token.trim() : undefined,
        enabled: values.enabled,
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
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
      const res = await deleteTelegramBot(botId)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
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

  const columns = useMemo<DataTableColumnDef<AdminTelegramBotDto>[]>(
    () => [
      {
        accessorKey: 'bot_id',
        header: () => t('admin.telegramBots.botId'),
        cell: ({ row }) => (
          <code dir="ltr" className="font-mono text-xs font-medium" translate="no">
            {row.original.bot_id}
          </code>
        ),
      },
      {
        accessorKey: 'bot_username',
        header: () => t('admin.telegramBots.username'),
        cell: ({ row }) => (
          <code dir="ltr" className="font-mono text-xs text-muted-foreground" translate="no">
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
          <div className="flex items-center justify-end">
            <DropdownMenu>
              <DropdownMenuTrigger
                render={
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    aria-label={t('common.actions')}
                  />
                }
              >
                <MoreHorizontal className="size-4" aria-hidden="true" />
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuItem
                  onClick={() => {
                    setEditingBot(row.original)
                    setFormError(null)
                    setFormOpen(true)
                  }}
                >
                  <Pencil className="size-4" aria-hidden="true" />
                  {t('common.edit')}
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem
                  variant="destructive"
                  onClick={() => setDeleteTarget(row.original)}
                >
                  <Trash2 className="size-4" aria-hidden="true" />
                  {t('common.delete')}
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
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
    <FadeIn className="flex flex-col gap-5 min-w-0">
      <PageHeader
        title={t('admin.telegramBots.title')}
        subtitle={t('admin.telegramBots.subtitle')}
        badge={
          botsQuery.data ? (
            <Badge variant="secondary" className="font-mono text-xs tabular-nums">
              {botsQuery.data.length}
            </Badge>
          ) : null
        }
        actions={
          <>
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
          </>
        }
      />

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
              <DropdownMenu>
                <DropdownMenuTrigger
                  render={
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-sm"
                      aria-label={t('common.actions')}
                      className="shrink-0"
                    />
                  }
                >
                  <MoreHorizontal className="size-4" aria-hidden="true" />
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  <DropdownMenuItem
                    onClick={() => {
                      setEditingBot(bot)
                      setFormError(null)
                      setFormOpen(true)
                    }}
                  >
                    <Pencil className="size-4" aria-hidden="true" />
                    {t('common.edit')}
                  </DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem
                    variant="destructive"
                    onClick={() => setDeleteTarget(bot)}
                  >
                    <Trash2 className="size-4" aria-hidden="true" />
                    {t('common.delete')}
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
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
