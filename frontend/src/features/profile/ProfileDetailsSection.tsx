import { useEffect, useMemo } from 'react'
import { zodResolver } from '@hookform/resolvers/zod'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { AnimatePresence } from 'motion/react'
import * as m from 'motion/react-m'
import {
  Check,
  CheckCircle2,
  Clock,
  Link2,
  RotateCcw,
  Shield,
  ShieldCheck,
} from 'lucide-react'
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
import { Separator } from '@/components/ui/separator'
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

interface ProfileDetailsSectionProps {
  profile: ProfileResponse
  sessionsCount?: number
  onNavigateSection?: (section: 'accounts' | 'security') => void
}

export function ProfileDetailsSection({
  profile,
  sessionsCount,
  onNavigateSection,
}: ProfileDetailsSectionProps) {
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
  const isDirty = form.formState.isDirty

  const activeError = updateMutation.error ? normalizeApiError(updateMutation.error) : null

  return (
    <div className="rounded-xl border bg-card">
      {/* Clean Clerk / Google Account Identity Header (zero decorative cover banner) */}
      <div className="p-6 flex flex-col gap-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-center gap-4 min-w-0">
            <Avatar className="size-14 shrink-0 border border-border bg-secondary">
              {previewAvatar ? <AvatarImage src={previewAvatar} alt={displayName} /> : null}
              <AvatarFallback className="text-base font-semibold bg-secondary text-foreground">
                {initials}
              </AvatarFallback>
            </Avatar>

            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-base font-semibold tracking-tight truncate">{displayName}</h2>
                <Badge
                  variant={profile.role === 'admin' ? 'default' : 'secondary'}
                  className={
                    profile.role === 'admin'
                      ? 'bg-primary/14 text-primary border border-primary/25 hover:bg-primary/14 text-[11px]'
                      : 'text-[11px]'
                  }
                >
                  {profile.role === 'admin' ? (
                    <ShieldCheck className="size-3" aria-hidden="true" />
                  ) : null}
                  {t(`admin.users.role.${profile.role}`, { defaultValue: profile.role })}
                </Badge>
              </div>

              {profile.email ? (
                <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                  <span className="truncate">{profile.email}</span>
                  {profile.email_verified ? (
                    <span className="inline-flex items-center gap-1 text-[11px] font-medium text-success">
                      <CheckCircle2 className="size-3" aria-hidden="true" />
                      {t('profile.verifiedBadge')}
                    </span>
                  ) : null}
                </div>
              ) : null}
            </div>
          </div>

          <div className="flex items-center gap-1.5 self-start sm:self-center rounded-lg border bg-muted/35 px-2.5 py-1">
            <span className="text-[11px] text-muted-foreground">ID</span>
            <code
              className="font-mono text-xs text-foreground truncate max-w-[148px]"
              translate="no"
            >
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
        </div>

        {/* Quiet Inline Posture Summary (real data only) */}
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 pt-3 border-t border-border/60 text-xs text-muted-foreground">
          <button
            type="button"
            onClick={() => onNavigateSection?.('accounts')}
            className="inline-flex items-center gap-1.5 hover:text-foreground transition-colors cursor-pointer"
          >
            <Link2 className="size-3.5 text-muted-foreground" aria-hidden="true" />
            <span className="tabular-nums font-medium text-foreground">
              {profile.identities.length}
            </span>
            <span>{t('profile.quickSummaryAccounts')}</span>
          </button>

          <span aria-hidden="true" className="text-border">
            /
          </span>

          <button
            type="button"
            onClick={() => onNavigateSection?.('security')}
            className="inline-flex items-center gap-1.5 hover:text-foreground transition-colors cursor-pointer"
          >
            <Shield className="size-3.5 text-muted-foreground" aria-hidden="true" />
            <span className="tabular-nums font-medium text-foreground">
              {sessionsCount ?? '—'}
            </span>
            <span>{t('profile.quickSummarySessions')}</span>
          </button>

          {profile.zoneinfo ? (
            <>
              <span aria-hidden="true" className="text-border">
                /
              </span>
              <span className="inline-flex items-center gap-1.5">
                <Clock className="size-3.5 text-muted-foreground" aria-hidden="true" />
                <span className="font-mono text-[11px]" translate="no">
                  {profile.zoneinfo}
                </span>
              </span>
            </>
          ) : null}
        </div>
      </div>

      <Separator />

      {/* Hairline-Divided Two-Column Settings Form (Clerk / Linear style) */}
      <form onSubmit={form.handleSubmit((values) => updateMutation.mutate(values))}>
        {activeError ? (
          <div className="px-6 pt-5">
            <ProblemAlert error={activeError} />
          </div>
        ) : null}

        {/* Row Group 1: Personal Information */}
        <div className="grid gap-6 p-6 md:grid-cols-12">
          <div className="md:col-span-4">
            <h3 className="text-sm font-medium text-foreground">{t('profile.detailsTitle')}</h3>
            <p className="mt-1 text-xs text-muted-foreground text-pretty leading-relaxed">
              {t('profile.detailsDesc')}
            </p>
          </div>
          <div className="md:col-span-8 grid gap-4 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="display_name">{t('profile.displayName')}</Label>
              <Input id="display_name" autoComplete="name" {...form.register('display_name')} />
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
          </div>
        </div>

        <Separator />

        {/* Row Group 2: Regional Preferences */}
        <div className="grid gap-6 p-6 md:grid-cols-12">
          <div className="md:col-span-4">
            <h3 className="text-sm font-medium text-foreground">{t('profile.regionalTitle')}</h3>
            <p className="mt-1 text-xs text-muted-foreground text-pretty leading-relaxed">
              {t('profile.regionalDesc')}
            </p>
          </div>
          <div className="md:col-span-8 grid gap-4 sm:grid-cols-2">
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
          </div>
        </div>

        {/* Footer Action Bar */}
        <div className="border-t bg-muted/20 px-6 py-3.5 rounded-b-xl">
          <AnimatePresence mode="wait" initial={false}>
            {isDirty ? (
              <m.div
                key="dirty"
                initial={{ opacity: 0, y: 4 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -4 }}
                transition={{ duration: 0.16 }}
                className="flex flex-wrap items-center justify-between gap-3"
              >
                <span className="inline-flex items-center gap-2 text-xs font-medium text-foreground">
                  <span className="size-2 rounded-full bg-primary" aria-hidden="true" />
                  {t('profile.unsavedChanges')}
                </span>
                <div className="flex items-center gap-2">
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    disabled={updateMutation.isPending}
                    onClick={() => form.reset()}
                  >
                    <RotateCcw className="size-3.5" aria-hidden="true" />
                    {t('common.reset')}
                  </Button>
                  <Button
                    type="submit"
                    size="sm"
                    disabled={updateMutation.isPending}
                    className="active:scale-[0.98] transition-[transform,background-color] duration-150"
                  >
                    <Check className="size-4" aria-hidden="true" />
                    {updateMutation.isPending ? t('common.loading') : t('profile.save')}
                  </Button>
                </div>
              </m.div>
            ) : (
              <m.div
                key="clean"
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0 }}
                transition={{ duration: 0.12 }}
                className="flex items-center justify-between gap-3"
              >
                <span className="text-xs text-muted-foreground">{t('profile.allSavedHint')}</span>
                <Button type="submit" size="sm" variant="secondary" disabled>
                  <Check className="size-4" aria-hidden="true" />
                  {t('profile.save')}
                </Button>
              </m.div>
            )}
          </AnimatePresence>
        </div>
      </form>
    </div>
  )
}
