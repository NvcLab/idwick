import '@/lib/zod-config'
import { useEffect } from 'react'
import { zodResolver } from '@hookform/resolvers/zod'
import { Controller, useForm } from 'react-hook-form'
import { useTranslation } from 'react-i18next'
import { z } from 'zod'
import type { AdminTelegramBotDto, NormalizedApiError } from '@/api/client'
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
import { Switch } from '@/components/ui/switch'

const botSchema = z.object({
  bot_id: z.string().trim().min(1, 'botIdRequired').max(64),
  bot_username: z.string().trim().min(1, 'usernameRequired').max(64),
  bot_token: z.string().trim().max(256).optional(),
  enabled: z.boolean(),
})

export type TelegramBotFormValues = z.infer<typeof botSchema>

interface TelegramBotFormDialogProps {
  open: boolean
  editingBot: AdminTelegramBotDto | null
  error: NormalizedApiError | null
  isPending: boolean
  onOpenChange: (open: boolean) => void
  onSubmit: (values: TelegramBotFormValues) => void
}

export function TelegramBotFormDialog({
  open,
  editingBot,
  error,
  isPending,
  onOpenChange,
  onSubmit,
}: TelegramBotFormDialogProps) {
  const { t } = useTranslation()

  const form = useForm<TelegramBotFormValues>({
    resolver: zodResolver(botSchema),
    defaultValues: {
      bot_id: '',
      bot_username: '',
      bot_token: '',
      enabled: true,
    },
  })

  useEffect(() => {
    if (!open) return
    if (editingBot) {
      form.reset({
        bot_id: editingBot.bot_id,
        bot_username: editingBot.bot_username,
        bot_token: '',
        enabled: editingBot.enabled,
      })
    } else {
      form.reset({
        bot_id: '',
        bot_username: '',
        bot_token: '',
        enabled: true,
      })
    }
  }, [open, editingBot, form])

  const handleSubmit = form.handleSubmit((values) => {
    if (!editingBot && !values.bot_token?.trim()) {
      form.setError('bot_token', { message: 'tokenRequired' })
      return
    }
    onSubmit(values)
  })

  const fieldError = (key: keyof TelegramBotFormValues) => {
    const err = form.formState.errors[key]
    if (!err?.message) return null
    return (
      <p className="text-xs text-destructive">
        {t(`admin.telegramBots.validation.${err.message}`, {
          defaultValue: t('errors.validation_error'),
        })}
      </p>
    )
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md max-h-[90dvh] overflow-y-auto overscroll-contain">
        <DialogHeader>
          <DialogTitle>
            {editingBot ? t('admin.telegramBots.editTitle') : t('admin.telegramBots.createTitle')}
          </DialogTitle>
          <DialogDescription className="break-all">
            {editingBot ? `@${editingBot.bot_username}` : t('admin.telegramBots.subtitle')}
          </DialogDescription>
        </DialogHeader>

        <ProblemAlert error={error} />

        <form className="flex flex-col gap-4 min-w-0" onSubmit={handleSubmit}>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 min-w-0">
            <div className="flex flex-col gap-1.5 min-w-0">
              <Label htmlFor="tg_bot_id">{t('admin.telegramBots.botId')}</Label>
              <Input
                id="tg_bot_id"
                disabled={Boolean(editingBot)}
                placeholder="main-bot"
                className="font-mono h-10 sm:h-9"
                aria-invalid={Boolean(form.formState.errors.bot_id)}
                {...form.register('bot_id')}
              />
              {fieldError('bot_id')}
            </div>

            <div className="flex flex-col gap-1.5 min-w-0">
              <Label htmlFor="tg_bot_username">{t('admin.telegramBots.username')}</Label>
              <Input
                id="tg_bot_username"
                placeholder="my_idwick_bot"
                className="font-mono h-10 sm:h-9"
                aria-invalid={Boolean(form.formState.errors.bot_username)}
                {...form.register('bot_username')}
              />
              {fieldError('bot_username')}
            </div>
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="tg_bot_token">{t('admin.telegramBots.botToken')}</Label>
            <Input
              id="tg_bot_token"
              type="password"
              autoComplete="new-password"
              placeholder={
                editingBot
                  ? t('admin.telegramBots.tokenKeepPlaceholder')
                  : '123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11'
              }
              className="font-mono text-xs h-10 sm:h-9"
              aria-invalid={Boolean(form.formState.errors.bot_token)}
              {...form.register('bot_token')}
            />
            {fieldError('bot_token')}
          </div>

          <div className="flex items-center justify-between gap-4 rounded-xl border bg-muted/30 p-3.5">
            <Label htmlFor="tg_bot_enabled">{t('admin.telegramBots.enabled')}</Label>
            <Controller
              control={form.control}
              name="enabled"
              render={({ field }) => (
                <Switch
                  id="tg_bot_enabled"
                  checked={field.value}
                  onCheckedChange={field.onChange}
                />
              )}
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
