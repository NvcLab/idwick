import { useEffect, useMemo } from 'react'
import { zodResolver } from '@hookform/resolvers/zod'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Check, ShieldCheck } from 'lucide-react'
import { Controller, useForm } from 'react-hook-form'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { z } from 'zod'
import { api, normalizeApiError, type ProfileResponse } from '@/api/client'
import { CopyButton } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { TimezoneSelect } from '@/components/TimezoneSelect'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useClipboard } from '@/hooks/useClipboard'
import { PROFILE_QUERY_KEY } from '@/hooks/useProfile'
import { DEFAULT_UI_CONFIG, useBranding } from '@/lib/branding-context'
import { safeHttpsUrl } from '@/lib/security'

const UNSET_SELECT_VALUE = '__none__'

const profileSchema = z.object({
  display_name: z.string().max(128).optional(),
  username: z.string().max(64).optional(),
  avatar_url: z
    .string()
    .max(2048)
    .optional()
    .refine(
      (val) => !val || val.trim() === '' || safeHttpsUrl(val) !== null,
      { message: 'avatarHttpsError' },
    ),
  locale: z.string().max(32).optional(),
  zoneinfo: z.string().max(64).optional(),
})

type ProfileFormValues = z.infer<typeof profileSchema>

export function ProfileDetailsSection({ profile }: { profile: ProfileResponse }) {
  const { t, i18n } = useTranslation()
  const { config } = useBranding()
  const queryClient = useQueryClient()
  const clipboard = useClipboard()

  const serverLanguages = useMemo(
    () =>
      config.languages && config.languages.length > 0
        ? config.languages
        : DEFAULT_UI_CONFIG.languages,
    [config.languages],
  )

  const form = useForm<ProfileFormValues>({
    resolver: zodResolver(profileSchema),
    defaultValues: {
      display_name: profile.display_name ?? '',
      username: profile.username ?? '',
      avatar_url: profile.avatar_url ?? '',
      locale: profile.locale ?? '',
      zoneinfo: profile.zoneinfo ?? '',
    },
  })

  useEffect(() => {
    form.reset({
      display_name: profile.display_name ?? '',
      username: profile.username ?? '',
      avatar_url: profile.avatar_url ?? '',
      locale: profile.locale ?? '',
      zoneinfo: profile.zoneinfo ?? '',
    })
  }, [profile, form])

  const updateMutation = useMutation({
    mutationFn: async (values: ProfileFormValues) => {
      const normalizeField = (val: string | undefined) => {
        const trimmed = val?.trim() ?? ''
        return trimmed === '' ? null : trimmed
      }
      const res = await api.PATCH('/api/v1/profile', {
        body: {
          display_name: normalizeField(values.display_name),
          username: normalizeField(values.username),
          avatar_url: normalizeField(values.avatar_url),
          locale: normalizeField(values.locale),
          zoneinfo: normalizeField(values.zoneinfo),
        },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: (updated) => {
      queryClient.setQueryData(PROFILE_QUERY_KEY, updated)
      if (updated.locale) {
        void i18n.changeLanguage(updated.locale)
      }
      toast.success(t('profile.saved'))
    },
  })

  const watchedAvatar = form.watch('avatar_url')
  const previewAvatar = safeHttpsUrl(watchedAvatar) ?? safeHttpsUrl(profile.avatar_url)
  const displayName = profile.display_name || profile.username || profile.email || t('common.user')
  const initials = displayName.slice(0, 2).toUpperCase()

  const activeError = updateMutation.error ? normalizeApiError(updateMutation.error) : null

  return (
    <div className="flex flex-col gap-5">
      {/* Identity Banner Card */}
      <Card className="rounded-xl">
        <CardContent className="p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-center gap-4 min-w-0">
            <Avatar className="size-14 shrink-0 ring-1 ring-border">
              {previewAvatar ? <AvatarImage src={previewAvatar} alt={displayName} /> : null}
              <AvatarFallback className="text-base font-medium">{initials}</AvatarFallback>
            </Avatar>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-lg font-semibold tracking-tight truncate">{displayName}</h2>
                <Badge
                  variant={profile.role === 'admin' ? 'default' : 'secondary'}
                  className="capitalize text-[11px]"
                >
                  {profile.role === 'admin' ? (
                    <ShieldCheck className="size-3" aria-hidden="true" />
                  ) : null}
                  {t(`admin.users.role.${profile.role}`, { defaultValue: profile.role })}
                </Badge>
              </div>
              {profile.email ? (
                <p className="text-sm text-muted-foreground truncate mt-0.5">{profile.email}</p>
              ) : null}
            </div>
          </div>

          <div className="flex items-center gap-2 self-start sm:self-center rounded-lg border bg-muted/40 px-2.5 py-1.5">
            <span className="text-[11px] text-muted-foreground">ID</span>
            <code className="font-mono text-xs text-foreground truncate max-w-[160px]" translate="no">
              {profile.id}
            </code>
            <CopyButton
              copied={clipboard.isCopied('user-id')}
              onCopy={() => void clipboard.copy('user-id', profile.id, t('common.copied'))}
              variant="ghost"
              size="icon-xs"
              ariaLabel={t('common.copy')}
            />
          </div>
        </CardContent>
      </Card>

      {/* Profile Details Form */}
      <Card className="rounded-xl">
        <CardHeader>
          <CardTitle className="text-base">{t('profile.detailsTitle')}</CardTitle>
          <CardDescription>{t('profile.detailsDesc')}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <ProblemAlert error={activeError} />

          <form
            className="grid gap-4 sm:grid-cols-2"
            onSubmit={form.handleSubmit((values) => updateMutation.mutate(values))}
          >
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="display_name">{t('profile.displayName')}</Label>
              <Input
                id="display_name"
                autoComplete="name"
                {...form.register('display_name')}
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="username">{t('profile.username')}</Label>
              <Input
                id="username"
                autoComplete="username"
                className="font-mono"
                {...form.register('username')}
              />
            </div>

            <div className="flex flex-col gap-1.5 sm:col-span-2">
              <Label htmlFor="avatar_url">{t('profile.avatarUrl')}</Label>
              <Input
                id="avatar_url"
                type="url"
                placeholder="https://example.com/avatar.png"
                aria-invalid={Boolean(form.formState.errors.avatar_url)}
                {...form.register('avatar_url')}
              />
              {form.formState.errors.avatar_url ? (
                <p className="text-xs text-destructive">{t('profile.avatarHttpsError')}</p>
              ) : null}
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="locale">{t('profile.locale')}</Label>
              <Controller
                control={form.control}
                name="locale"
                render={({ field }) => {
                  const selected = serverLanguages.find((l) => l.code === field.value)
                  return (
                    <Select
                      value={field.value ? field.value : UNSET_SELECT_VALUE}
                      onValueChange={(val) =>
                        field.onChange(!val || val === UNSET_SELECT_VALUE ? '' : val)
                      }
                    >
                      <SelectTrigger id="locale" className="w-full">
                        <SelectValue>
                          {selected
                            ? selected.label
                            : field.value
                              ? field.value
                              : t('profile.localeUnset')}
                        </SelectValue>
                      </SelectTrigger>
                      <SelectContent align="start" alignItemWithTrigger={false}>
                        <SelectGroup>
                          <SelectItem value={UNSET_SELECT_VALUE}>
                            {t('profile.localeUnset')}
                          </SelectItem>
                          {serverLanguages.map((lang) => (
                            <SelectItem key={lang.code} value={lang.code}>
                              {lang.label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  )
                }}
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="zoneinfo">{t('profile.zoneinfo')}</Label>
              <Controller
                control={form.control}
                name="zoneinfo"
                render={({ field }) => (
                  <TimezoneSelect
                    id="zoneinfo"
                    value={field.value ?? ''}
                    onChange={field.onChange}
                    placeholder={t('profile.zoneinfoPlaceholder')}
                    emptyText={t('profile.zoneinfoEmpty')}
                  />
                )}
              />
            </div>

            <div className="sm:col-span-2 flex items-center justify-end pt-2 border-t">
              <Button
                type="submit"
                disabled={updateMutation.isPending || !form.formState.isDirty}
                className="active:scale-[0.98] transition-[transform,background-color] duration-150"
              >
                <Check className="size-4" aria-hidden="true" />
                {updateMutation.isPending ? t('common.loading') : t('profile.save')}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>
    </div>
  )
}
