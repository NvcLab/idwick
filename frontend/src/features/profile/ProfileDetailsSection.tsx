import '@/lib/zod-config'
import { useEffect, useMemo, useState } from 'react'
import { zodResolver } from '@hookform/resolvers/zod'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { AnimatePresence } from 'motion/react'
import * as m from 'motion/react-m'
import {
  Check,
  CheckCircle2,
  Clock,
  Link2,
  Loader2,
  Mail,
  RotateCcw,
  Shield,
  ShieldCheck,
} from 'lucide-react'
import { Controller, useForm } from 'react-hook-form'
import { useTranslation } from 'react-i18next'
import { toast } from '@/components/ui/toast'
import { z } from 'zod'
import { normalizeApiError, type ProfileResponse } from '@/api/client'
import { patchProfile, profileEmailVerifyStart } from '@/api/generated'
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
import {
  MAX_DISPLAY_NAME_LEN,
  MAX_USERNAME_LEN,
  validateDisplayNameInput,
  validateUsernameInput,
} from '@/lib/profile-validation'
import { safeHttpsUrl } from '@/lib/security'

const UNSET_SELECT_VALUE = '__none__'

const profileSchema = z.object({
  display_name: z
    .string()
    .optional()
    .superRefine((val, ctx) => {
      const errKey = validateDisplayNameInput(val)
      if (errKey) {
        ctx.addIssue({ code: 'custom', message: errKey })
      }
    }),
  username: z
    .string()
    .optional()
    .superRefine((val, ctx) => {
      const errKey = validateUsernameInput(val)
      if (errKey) {
        ctx.addIssue({ code: 'custom', message: errKey })
      }
    }),
  avatar_url: z
    .string()
    .max(2048)
    .optional()
    .refine(
      (val) => !val || val.trim() === '' || safeHttpsUrl(val) !== null,
      { message: 'profile.avatarHttpsError' },
    ),
  locale: z.string().max(32).optional(),
  zoneinfo: z.string().max(64).optional(),
})

type ProfileFormValues = z.infer<typeof profileSchema>

interface ProfileDetailsSectionProps {
  profile: ProfileResponse
  sessionsCount?: number
  onNavigateSection?: (section: 'accounts' | 'security' | 'sessions') => void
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
  const [verifyEmailInput, setVerifyEmailInput] = useState(profile.email ?? '')
  const [verifySent, setVerifySent] = useState(false)

  const verifyEmailMutation = useMutation({
    mutationFn: async (targetEmail?: string) => {
      const trimmed = targetEmail?.trim()
      const res = await profileEmailVerifyStart(trimmed ? { email: trimmed } : {})
      if (res.status !== 202) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      setVerifySent(true)
      toast.success(t('profile.verifyEmailSent'))
    },
    onError: (err) => {
      const normalized = normalizeApiError(err)
      toast.error(normalized.detail)
    },
  })

  const serverLanguages = useMemo(
    () =>
      config.languages && config.languages.length > 0
        ? config.languages
        : DEFAULT_UI_CONFIG.languages,
    [config.languages],
  )

  const form = useForm<ProfileFormValues>({
    resolver: zodResolver(profileSchema),
    mode: 'onChange',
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
      const res = await patchProfile({
        display_name: normalizeField(values.display_name),
        username: normalizeField(values.username),
        avatar_url: normalizeField(values.avatar_url),
        locale: normalizeField(values.locale),
        zoneinfo: normalizeField(values.zoneinfo),
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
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
    onError: (err) => {
      const normalized = normalizeApiError(err)
      if (normalized.code === 'username_taken') {
        form.setError('username', {
          type: 'server',
          message: t('errors.username_taken', { defaultValue: normalized.detail }),
        })
        return
      }
      if (normalized.code === 'validation_error' || normalized.code === 'invalid_input') {
        const lowerDetail = normalized.detail.toLowerCase()
        if (lowerDetail.includes('username')) {
          form.setError('username', { type: 'server', message: normalized.detail })
        } else if (lowerDetail.includes('display_name')) {
          form.setError('display_name', { type: 'server', message: normalized.detail })
        } else if (lowerDetail.includes('avatar_url')) {
          form.setError('avatar_url', { type: 'server', message: normalized.detail })
        }
      }
    },
  })

  const watchedAvatar = form.watch('avatar_url')
  const watchedDisplayName = form.watch('display_name') ?? ''
  const watchedUsername = form.watch('username') ?? ''
  const displayNameLen = Array.from(watchedDisplayName.trim()).length
  const usernameLen = watchedUsername.trim().length
  const previewAvatar = safeHttpsUrl(watchedAvatar) ?? safeHttpsUrl(profile.avatar_url)
  const displayName = profile.display_name || profile.username || profile.email || t('common.user')
  const initials = displayName.slice(0, 2).toUpperCase()
  const isDirty = form.formState.isDirty

  const formatFieldError = (msg: string | undefined) => {
    if (!msg) return null
    if (msg.startsWith('profile.') || msg.startsWith('errors.')) {
      return t(msg, { defaultValue: msg })
    }
    return msg
  }

  const activeError = updateMutation.error ? normalizeApiError(updateMutation.error) : null

  return (
    <div className="rounded-xl border bg-card">
      {/* Clean Clerk / Google Account Identity Header (zero decorative cover banner) */}
      <div className="p-4 sm:p-6 flex flex-col gap-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3.5 sm:gap-4">
          <div className="flex items-center gap-3.5 sm:gap-4 min-w-0">
            <Avatar className="size-13 sm:size-14 shrink-0 border border-border bg-secondary">
              {previewAvatar ? <AvatarImage src={previewAvatar} alt={displayName} /> : null}
              <AvatarFallback className="text-base font-semibold bg-secondary text-foreground">
                {initials}
              </AvatarFallback>
            </Avatar>

            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <h2 className="text-base font-semibold tracking-tight truncate max-w-full">
                  {displayName}
                </h2>
                <Badge
                  variant={profile.role === 'admin' ? 'default' : 'secondary'}
                  className={
                    profile.role === 'admin'
                      ? 'bg-primary/14 text-primary border border-primary/25 hover:bg-primary/14 text-[11px] shrink-0'
                      : 'text-[11px] shrink-0'
                  }
                >
                  {profile.role === 'admin' ? (
                    <ShieldCheck className="size-3" aria-hidden="true" />
                  ) : null}
                  {t(`admin.users.role.${profile.role}`, { defaultValue: profile.role })}
                </Badge>
              </div>

              {profile.email ? (
                <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted-foreground min-w-0">
                  <span className="truncate max-w-full">{profile.email}</span>
                  {profile.email_verified ? (
                    <span className="inline-flex items-center gap-1 text-[11px] font-medium text-success shrink-0">
                      <CheckCircle2 className="size-3" aria-hidden="true" />
                      {t('profile.verifiedBadge')}
                    </span>
                  ) : null}
                </div>
              ) : null}
            </div>
          </div>

          <div className="flex items-center justify-between sm:justify-start gap-2 w-full sm:w-auto max-w-full min-w-0 rounded-lg border bg-muted/35 px-3 py-1.5 sm:px-2.5 sm:py-1">
            <div className="flex items-center gap-1.5 min-w-0">
              <span className="font-mono text-[11px] text-muted-foreground shrink-0">ID</span>
              <code
                dir="ltr"
                className="font-mono text-xs text-foreground truncate sm:max-w-[148px]"
                translate="no"
              >
                {profile.id}
              </code>
            </div>
            <CopyButton
              copied={clipboard.isCopied('user-id')}
              onCopy={() => void clipboard.copy('user-id', profile.id, t('common.copied'))}
              variant="ghost"
              size="icon-xs"
              ariaLabel={t('common.copy')}
              className="shrink-0"
            />
          </div>
        </div>

        {config.email_verification_enabled && !profile.email_verified ? (
          <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-start gap-2.5 min-w-0">
              <Mail className="size-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
              <div className="text-xs min-w-0">
                <p className="font-medium text-foreground">{t('profile.verifyEmailTitle')}</p>
                <p className="text-muted-foreground">
                  {verifySent ? t('profile.verifyEmailSent') : t('profile.verifyEmailDesc')}
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              {!profile.email ? (
                <Input
                  type="email"
                  placeholder="you@example.com"
                  value={verifyEmailInput}
                  onChange={(e) => setVerifyEmailInput(e.target.value)}
                  className="h-8 w-44 text-xs bg-background"
                />
              ) : null}
              <Button
                type="button"
                size="sm"
                variant="secondary"
                disabled={verifyEmailMutation.isPending || (!profile.email && !verifyEmailInput.trim())}
                onClick={() =>
                  verifyEmailMutation.mutate(profile.email ? undefined : verifyEmailInput)
                }
              >
                {verifyEmailMutation.isPending ? (
                  <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
                ) : null}
                {t('profile.verifyEmailAction')}
              </Button>
            </div>
          </div>
        ) : null}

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
            onClick={() => onNavigateSection?.('sessions')}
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
          <div className="px-4 sm:px-6 pt-4 sm:pt-5">
            <ProblemAlert error={activeError} />
          </div>
        ) : null}

        {/* Row Group 1: Personal Information */}
        <div className="grid grid-cols-1 gap-5 sm:gap-6 p-4 sm:p-6 md:grid-cols-12">
          <div className="md:col-span-4 min-w-0">
            <h3 className="text-sm font-medium text-foreground">{t('profile.detailsTitle')}</h3>
            <p className="mt-1 text-xs text-muted-foreground text-pretty leading-relaxed">
              {t('profile.detailsDesc')}
            </p>
          </div>
          <div className="md:col-span-8 min-w-0 grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5 min-w-0">
              <div className="flex items-center justify-between gap-2">
                <Label htmlFor="display_name">{t('profile.displayName')}</Label>
                <span
                  className={
                    displayNameLen > MAX_DISPLAY_NAME_LEN
                      ? 'font-mono text-[11px] tabular-nums text-destructive'
                      : 'font-mono text-[11px] tabular-nums text-muted-foreground'
                  }
                >
                  {displayNameLen}/{MAX_DISPLAY_NAME_LEN}
                </span>
              </div>
              <Input
                id="display_name"
                autoComplete="name"
                maxLength={MAX_DISPLAY_NAME_LEN + 20}
                aria-invalid={Boolean(form.formState.errors.display_name)}
                aria-describedby="display_name_hint"
                className="h-10 sm:h-9"
                {...form.register('display_name')}
              />
              {form.formState.errors.display_name ? (
                <p id="display_name_hint" className="text-xs text-destructive">
                  {formatFieldError(form.formState.errors.display_name.message)}
                </p>
              ) : (
                <p id="display_name_hint" className="text-[11px] text-muted-foreground">
                  {t('profile.validation.displayNameHint')}
                </p>
              )}
            </div>

            <div className="flex flex-col gap-1.5 min-w-0">
              <div className="flex items-center justify-between gap-2">
                <Label htmlFor="username">{t('profile.username')}</Label>
                <span
                  className={
                    usernameLen > MAX_USERNAME_LEN
                      ? 'font-mono text-[11px] tabular-nums text-destructive'
                      : 'font-mono text-[11px] tabular-nums text-muted-foreground'
                  }
                >
                  {usernameLen}/{MAX_USERNAME_LEN}
                </span>
              </div>
              <Input
                id="username"
                autoComplete="username"
                maxLength={MAX_USERNAME_LEN + 10}
                aria-invalid={Boolean(form.formState.errors.username)}
                aria-describedby="username_hint"
                dir="ltr"
                translate="no"
                className="h-10 sm:h-9 font-mono"
                {...form.register('username')}
              />
              {form.formState.errors.username ? (
                <p id="username_hint" className="text-xs text-destructive">
                  {formatFieldError(form.formState.errors.username.message)}
                </p>
              ) : (
                <p id="username_hint" className="text-[11px] text-muted-foreground">
                  {t('profile.validation.usernameHint')}
                </p>
              )}
            </div>

            <div className="flex flex-col gap-1.5 sm:col-span-2 min-w-0">
              <Label htmlFor="avatar_url">{t('profile.avatarUrl')}</Label>
              <Input
                id="avatar_url"
                type="url"
                placeholder="https://example.com/avatar.png"
                aria-invalid={Boolean(form.formState.errors.avatar_url)}
                className="h-10 sm:h-9"
                {...form.register('avatar_url')}
              />
              {form.formState.errors.avatar_url ? (
                <p className="text-xs text-destructive">
                  {formatFieldError(form.formState.errors.avatar_url.message)}
                </p>
              ) : null}
            </div>
          </div>
        </div>

        <Separator />

        {/* Row Group 2: Regional Preferences */}
        <div className="grid grid-cols-1 gap-5 sm:gap-6 p-4 sm:p-6 md:grid-cols-12">
          <div className="md:col-span-4 min-w-0">
            <h3 className="text-sm font-medium text-foreground">{t('profile.regionalTitle')}</h3>
            <p className="mt-1 text-xs text-muted-foreground text-pretty leading-relaxed">
              {t('profile.regionalDesc')}
            </p>
          </div>
          <div className="md:col-span-8 min-w-0 grid grid-cols-1 gap-4 sm:grid-cols-2">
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
        <div className="border-t bg-muted/20 px-4 sm:px-6 py-3.5 rounded-b-xl">
          <AnimatePresence mode="wait" initial={false}>
            {isDirty ? (
              <m.div
                key="dirty"
                initial={{ opacity: 0, y: 4 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -4 }}
                transition={{ duration: 0.16 }}
                className="flex flex-col sm:flex-row sm:flex-wrap sm:items-center justify-between gap-3"
              >
                <span className="inline-flex items-center gap-2 text-xs font-medium text-foreground">
                  <span className="size-2 rounded-full bg-primary shrink-0" aria-hidden="true" />
                  {t('profile.unsavedChanges')}
                </span>
                <div className="flex flex-col-reverse sm:flex-row items-stretch sm:items-center gap-2 w-full sm:w-auto">
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="h-10 sm:h-8 w-full sm:w-auto"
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
                    className="h-10 sm:h-8 w-full sm:w-auto active:scale-[0.98] transition-[transform,background-color] duration-150"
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
                className="flex flex-wrap items-center justify-between gap-2.5"
              >
                <span className="text-xs text-muted-foreground">{t('profile.allSavedHint')}</span>
                <Button
                  type="submit"
                  size="sm"
                  variant="secondary"
                  disabled
                  className="h-9 sm:h-8 w-full sm:w-auto"
                >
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
