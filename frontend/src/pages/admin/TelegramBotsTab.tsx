import { useState } from 'react'
import { zodResolver } from '@hookform/resolvers/zod'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Bot, Pencil, Plus, RefreshCw, Trash2 } from 'lucide-react'
import { useForm, useWatch } from 'react-hook-form'
import { useTranslation } from 'react-i18next'
import { z } from 'zod'
import {
  api,
  normalizeApiError,
  type AdminTelegramBotDto,
  type NormalizedApiError,
} from '@/api/client'
import { ProblemAlert } from '@/components/ProblemAlert'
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
import { formatDateTime } from '@/lib/format'

const botFormSchema = z.object({
  bot_id: z.string().min(1).max(64),
  bot_username: z.string().min(5).max(33),
  bot_token: z.string().optional(),
  enabled: z.boolean(),
})

type BotFormValues = z.infer<typeof botFormSchema>

export function TelegramBotsTab() {
  const { t, i18n } = useTranslation()
  const queryClient = useQueryClient()

  const [error, setError] = useState<NormalizedApiError | null>(null)
  const [editing, setEditing] = useState<AdminTelegramBotDto | null>(null)
  const [formOpen, setFormOpen] = useState(false)
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null)

  const form = useForm<BotFormValues>({
    resolver: zodResolver(botFormSchema),
    defaultValues: {
      bot_id: '',
      bot_username: '',
      bot_token: '',
      enabled: true,
    },
  })
  const enabledValue = useWatch({ control: form.control, name: 'enabled' })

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

  const saveMutation = useMutation({
    mutationFn: async (values: BotFormValues) => {
      if (editing) {
        const res = await api.PATCH('/api/v1/admin/telegram-bots/{bot_id}', {
          params: { path: { bot_id: editing.bot_id } },
          body: {
            bot_username: values.bot_username.trim(),
            bot_token: values.bot_token?.trim() ? values.bot_token.trim() : undefined,
            enabled: values.enabled,
          },
        })
        if (res.error || !res.data) {
          throw normalizeApiError(res.error, res.response.status)
        }
        return res.data
      }

      const token = values.bot_token?.trim() ?? ''
      if (!token) {
        throw {
          status: 400,
          code: 'invalid_bot_token',
          title: t('errors.validation_error'),
          detail: t('admin.telegramBots.tokenRequired'),
        } satisfies NormalizedApiError
      }

      const res = await api.POST('/api/v1/admin/telegram-bots', {
        body: {
          bot_id: values.bot_id.trim(),
          bot_username: values.bot_username.trim(),
          bot_token: token,
          enabled: values.enabled,
        },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: async () => {
      setError(null)
      setFormOpen(false)
      setEditing(null)
      await queryClient.invalidateQueries({ queryKey: ['admin-telegram-bots'] })
      await queryClient.invalidateQueries({ queryKey: ['ui-config'] })
    },
    onError: (err) => setError(normalizeApiError(err)),
  })

  const deleteMutation = useMutation({
    mutationFn: async (botId: string) => {
      const res = await api.DELETE('/api/v1/admin/telegram-bots/{bot_id}', {
        params: { path: { bot_id: botId } },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: async () => {
      setError(null)
      setConfirmDeleteId(null)
      await queryClient.invalidateQueries({ queryKey: ['admin-telegram-bots'] })
      await queryClient.invalidateQueries({ queryKey: ['ui-config'] })
    },
    onError: (err) => {
      setConfirmDeleteId(null)
      setError(normalizeApiError(err))
    },
  })

  const openCreate = () => {
    setError(null)
    setEditing(null)
    form.reset({
      bot_id: '',
      bot_username: '',
      bot_token: '',
      enabled: true,
    })
    setFormOpen(true)
  }

  const openEdit = (bot: AdminTelegramBotDto) => {
    setError(null)
    setEditing(bot)
    form.reset({
      bot_id: bot.bot_id,
      bot_username: bot.bot_username,
      bot_token: '',
      enabled: bot.enabled,
    })
    setFormOpen(true)
  }

  const bots = botsQuery.data ?? []
  const loadError = botsQuery.error ? normalizeApiError(botsQuery.error) : null

  return (
    <div className="flex flex-col gap-4">
      <ProblemAlert error={error ?? loadError} />

      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-4">
          <CardTitle className="flex items-center gap-2 text-lg">
            <Bot className="size-5" aria-hidden="true" />
            {t('admin.telegramBots.title')}
          </CardTitle>
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => void botsQuery.refetch()}
              disabled={botsQuery.isFetching}
            >
              <RefreshCw className="size-4" aria-hidden="true" />
              {t('common.refresh')}
            </Button>
            <Button size="sm" onClick={openCreate}>
              <Plus className="size-4" aria-hidden="true" />
              {t('admin.telegramBots.newBot')}
            </Button>
          </div>
        </CardHeader>

        <CardContent>
          {botsQuery.isLoading ? (
            <p className="text-sm text-muted-foreground py-6 text-center">{t('common.loading')}</p>
          ) : bots.length === 0 ? (
            <p className="text-sm text-muted-foreground py-6 text-center">
              {t('admin.telegramBots.empty')}
            </p>
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('admin.telegramBots.botId')}</TableHead>
                    <TableHead>{t('admin.telegramBots.botUsername')}</TableHead>
                    <TableHead>{t('admin.telegramBots.status')}</TableHead>
                    <TableHead>{t('admin.telegramBots.kekVersion')}</TableHead>
                    <TableHead>{t('admin.telegramBots.updatedAt')}</TableHead>
                    <TableHead className="text-right">{t('admin.telegramBots.actions')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {bots.map((bot) => (
                    <TableRow key={bot.bot_id}>
                      <TableCell className="font-mono text-xs">{bot.bot_id}</TableCell>
                      <TableCell className="font-mono text-xs">@{bot.bot_username}</TableCell>
                      <TableCell>
                        <Badge variant={bot.enabled ? 'default' : 'secondary'}>
                          {bot.enabled
                            ? t('admin.telegramBots.enabled')
                            : t('admin.telegramBots.disabled')}
                        </Badge>
                      </TableCell>
                      <TableCell className="font-mono text-xs">v{bot.kek_version}</TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {formatDateTime(bot.updated_at, i18n.resolvedLanguage)}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="inline-flex items-center gap-1">
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            aria-label={t('admin.telegramBots.editBot')}
                            onClick={() => openEdit(bot)}
                          >
                            <Pencil className="size-4" aria-hidden="true" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            aria-label={t('common.delete')}
                            onClick={() => setConfirmDeleteId(bot.bot_id)}
                          >
                            <Trash2 className="size-4 text-destructive" aria-hidden="true" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      <Dialog open={formOpen} onOpenChange={setFormOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {editing ? t('admin.telegramBots.editBot') : t('admin.telegramBots.newBot')}
            </DialogTitle>
            <DialogDescription>{t('admin.telegramBots.dialogDesc')}</DialogDescription>
          </DialogHeader>

          <form
            className="flex flex-col gap-4"
            onSubmit={form.handleSubmit((values) => saveMutation.mutate(values))}
          >
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="tg-bot-id">{t('admin.telegramBots.botId')}</Label>
              <Input
                id="tg-bot-id"
                placeholder="123456789"
                disabled={Boolean(editing)}
                {...form.register('bot_id')}
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="tg-bot-username">{t('admin.telegramBots.botUsername')}</Label>
              <Input
                id="tg-bot-username"
                placeholder="my_app_bot"
                {...form.register('bot_username')}
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="tg-bot-token">
                {editing
                  ? t('admin.telegramBots.botTokenOptional')
                  : t('admin.telegramBots.botToken')}
              </Label>
              <Input
                id="tg-bot-token"
                type="password"
                autoComplete="off"
                placeholder="123456789:AA..."
                {...form.register('bot_token')}
              />
            </div>

            <div className="flex items-center justify-between gap-3 rounded-lg border p-3">
              <Label htmlFor="tg-bot-enabled" className="cursor-pointer">
                {t('admin.telegramBots.enabled')}
              </Label>
              <Switch
                id="tg-bot-enabled"
                checked={enabledValue}
                onCheckedChange={(checked) => form.setValue('enabled', checked)}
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

      <Dialog
        open={confirmDeleteId !== null}
        onOpenChange={(open) => {
          if (!open) setConfirmDeleteId(null)
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('common.delete')}</DialogTitle>
            <DialogDescription>
              {t('admin.telegramBots.confirmDelete', { bot: confirmDeleteId ?? '' })}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setConfirmDeleteId(null)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="destructive"
              disabled={deleteMutation.isPending}
              onClick={() => {
                if (confirmDeleteId) deleteMutation.mutate(confirmDeleteId)
              }}
            >
              {t('common.delete')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
