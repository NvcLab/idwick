import { useEffect, useMemo, useState } from 'react'
import { zodResolver } from '@hookform/resolvers/zod'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Laptop, Link2, Plus, ShieldCheck, Trash2, Unlink } from 'lucide-react'
import { Controller, useForm } from 'react-hook-form'
import { useTranslation } from 'react-i18next'
import { Navigate, useSearchParams } from 'react-router'
import { z } from 'zod'
import { api, normalizeApiError, type NormalizedApiError } from '@/api/client'
import { AppHeader } from '@/components/AppHeader'
import { ProblemAlert } from '@/components/ProblemAlert'
import { TimezoneSelect } from '@/components/TimezoneSelect'
import { Alert, AlertDescription } from '@/components/ui/alert'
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
import { Separator } from '@/components/ui/separator'
import { DEFAULT_UI_CONFIG, useBranding } from '@/lib/branding-context'
import { formatDateTime } from '@/lib/format'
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

export function ProfilePage() {
  const { t, i18n } = useTranslation()
  const { config } = useBranding()
  const queryClient = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()
  const [statusMessage, setStatusMessage] = useState<string | null>(() => {
    const linked = searchParams.get('linked')
    return linked ? t('profile.identityLinked', { provider: linked }) : null
  })
  const [actionError, setActionError] = useState<NormalizedApiError | null>(() => {
    const linkError = searchParams.get('link_error')
    if (!linkError) return null
    return {
      status:
        linkError === 'identity_already_linked' || linkError === 'identity_already_linked_to_self'
          ? 409
          : 400,
      code: linkError,
      title: t('profile.identitiesTitle'),
      detail: t(`errors.${linkError}`, { defaultValue: t('errors.unknown_error') }),
    }
  })

  const serverLanguages = useMemo(
    () =>
      config.languages && config.languages.length > 0
        ? config.languages
        : DEFAULT_UI_CONFIG.languages,
    [config.languages],
  )

  const profileQuery = useQuery({
    queryKey: ['profile'],
    retry: false,
    queryFn: async () => {
      const res = await api.GET('/api/v1/profile')
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
  })

  const providersQuery = useQuery({
    queryKey: ['auth-providers'],
    enabled: Boolean(profileQuery.data),
    queryFn: async () => {
      const res = await api.GET('/api/v1/auth/providers')
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data.providers
    },
  })

  const sessionsQuery = useQuery({
    queryKey: ['sessions'],
    enabled: Boolean(profileQuery.data),
    queryFn: async () => {
      const res = await api.GET('/api/v1/sessions')
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data.sessions
    },
  })

  useEffect(() => {
    const linked = searchParams.get('linked')
    const linkError = searchParams.get('link_error')
    if (!linked && !linkError) return

    if (linked) {
      void queryClient.invalidateQueries({ queryKey: ['profile'] })
    }

    const next = new URLSearchParams(searchParams)
    next.delete('linked')
    next.delete('link_error')
    setSearchParams(next, { replace: true })
  }, [searchParams, setSearchParams, queryClient])

  const form = useForm<ProfileFormValues>({
    resolver: zodResolver(profileSchema),
    defaultValues: {
      display_name: '',
      username: '',
      avatar_url: '',
      locale: '',
      zoneinfo: '',
    },
  })

  useEffect(() => {
    if (!profileQuery.data) return
    form.reset({
      display_name: profileQuery.data.display_name ?? '',
      username: profileQuery.data.username ?? '',
      avatar_url: profileQuery.data.avatar_url ?? '',
      locale: profileQuery.data.locale ?? '',
      zoneinfo: profileQuery.data.zoneinfo ?? '',
    })
  }, [profileQuery.data, form])

  const updateProfileMutation = useMutation({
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
      setActionError(null)
      setStatusMessage(t('profile.saved'))
      queryClient.setQueryData(['profile'], updated)
    },
    onError: (err) => {
      setStatusMessage(null)
      setActionError(normalizeApiError(err))
    },
  })

  const linkIdentityMutation = useMutation({
    mutationFn: async (provider: string) => {
      const res = await api.POST('/api/v1/profile/identities/{provider}/link', {
        params: { path: { provider } },
        body: { return_to: '/profile' },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setActionError(null)
      window.location.assign(data.authorization_url)
    },
    onError: (err) => {
      setStatusMessage(null)
      setActionError(normalizeApiError(err))
    },
  })

  const unlinkIdentityMutation = useMutation({
    mutationFn: async (identityId: string) => {
      const res = await api.DELETE('/api/v1/profile/identities/{identity_id}', {
        params: { path: { identity_id: identityId } },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: () => {
      setActionError(null)
      setStatusMessage(t('profile.identityUnlinked'))
      void queryClient.invalidateQueries({ queryKey: ['profile'] })
    },
    onError: (err) => {
      setStatusMessage(null)
      setActionError(normalizeApiError(err))
    },
  })

  const revokeSessionMutation = useMutation({
    mutationFn: async (id: string) => {
      const res = await api.DELETE('/api/v1/sessions/{id}', {
        params: { path: { id } },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: () => {
      setActionError(null)
      setStatusMessage(t('profile.sessionsRevoked'))
      void queryClient.invalidateQueries({ queryKey: ['sessions'] })
    },
    onError: (err) => setActionError(normalizeApiError(err)),
  })

  const revokeOthersMutation = useMutation({
    mutationFn: async () => {
      const res = await api.DELETE('/api/v1/sessions')
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setActionError(null)
      setStatusMessage(t('profile.otherSessionsRevoked', { count: data.revoked_count }))
      void queryClient.invalidateQueries({ queryKey: ['sessions'] })
    },
    onError: (err) => setActionError(normalizeApiError(err)),
  })

  if (profileQuery.isLoading) {
    return (
      <div className="min-h-screen flex items-center justify-center text-muted-foreground">
        {t('common.loading')}
      </div>
    )
  }

  const profileErr = profileQuery.error ? normalizeApiError(profileQuery.error) : null
  if (profileErr?.status === 401) {
    return <Navigate to="/login?return_to=%2Fprofile" replace />
  }
  if (profileErr || !profileQuery.data) {
    return (
      <div className="min-h-screen flex flex-col items-center justify-center gap-4 px-4">
        <div className="w-full max-w-md">
          <ProblemAlert error={profileErr} />
        </div>
        <Button type="button" variant="outline" onClick={() => void profileQuery.refetch()}>
          {t('common.retry', { defaultValue: 'Retry' })}
        </Button>
      </div>
    )
  }

  const profile = profileQuery.data
  const safeAvatar = safeHttpsUrl(profile.avatar_url)
  const initials = (profile.display_name ?? profile.email ?? profile.username ?? 'U')
    .slice(0, 2)
    .toUpperCase()

  return (
    <div className="min-h-screen bg-muted/20">
      <AppHeader profile={profile} />
      <main
        id="main-content"
        className="mx-auto max-w-4xl px-4 py-8 sm:px-6 flex flex-col gap-6"
      >
        <div className="flex items-center gap-4">
          <Avatar className="size-14">
            {safeAvatar ? (
              <AvatarImage src={safeAvatar} alt={profile.display_name ?? 'Avatar'} />
            ) : null}
            <AvatarFallback>{initials}</AvatarFallback>
          </Avatar>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h1 className="text-2xl font-semibold tracking-tight text-balance">
                {t('profile.title')}
              </h1>
              <Badge variant={profile.role === 'admin' ? 'default' : 'secondary'}>
                {profile.role}
              </Badge>
            </div>
            <p className="text-sm text-muted-foreground">{t('profile.subtitle')}</p>
          </div>
        </div>

        <ProblemAlert error={actionError} />
        {statusMessage ? (
          <Alert aria-live="polite">
            <Check aria-hidden="true" />
            <AlertDescription>{statusMessage}</AlertDescription>
          </Alert>
        ) : null}

        <Card>
          <CardHeader>
            <CardTitle>{t('profile.detailsTitle')}</CardTitle>
            {profile.email ? (
              <CardDescription className="flex items-center gap-2">
                <span>{profile.email}</span>
                <Badge variant={profile.email_verified ? 'secondary' : 'outline'}>
                  {profile.email_verified ? t('profile.verified') : t('profile.unverified')}
                </Badge>
              </CardDescription>
            ) : null}
          </CardHeader>
          <CardContent>
            <form
              onSubmit={form.handleSubmit((vals) => updateProfileMutation.mutate(vals))}
              className="grid gap-4 sm:grid-cols-2"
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
                  spellCheck={false}
                  {...form.register('username')}
                />
              </div>
              <div className="flex flex-col gap-1.5 sm:col-span-2">
                <Label htmlFor="avatar_url">{t('profile.avatarUrl')}</Label>
                <Input
                  id="avatar_url"
                  type="url"
                  autoComplete="photo"
                  spellCheck={false}
                  aria-invalid={Boolean(form.formState.errors.avatar_url)}
                  placeholder="https://example.com/avatar.png"
                  {...form.register('avatar_url')}
                />
                {form.formState.errors.avatar_url ? (
                  <p className="text-xs text-destructive" role="alert">
                    {t('profile.avatarHttpsError')}
                  </p>
                ) : null}
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="locale">{t('profile.locale')}</Label>
                <Controller
                  control={form.control}
                  name="locale"
                  render={({ field }) => {
                    const currentValue = field.value?.trim() ?? ''
                    const hasCustomLocale =
                      currentValue !== '' &&
                      !serverLanguages.some((lang) => lang.code === currentValue)
                    const selectedLabel =
                      currentValue === ''
                        ? t('profile.notSelected')
                        : (serverLanguages.find((lang) => lang.code === currentValue)?.label ??
                          currentValue)
                    return (
                      <Select
                        value={currentValue === '' ? UNSET_SELECT_VALUE : currentValue}
                        onValueChange={(next) => {
                          field.onChange(next === UNSET_SELECT_VALUE || !next ? '' : next)
                        }}
                      >
                        <SelectTrigger
                          id="locale"
                          className="w-full"
                          aria-label={t('profile.locale')}
                        >
                          <SelectValue placeholder={t('profile.localePlaceholder')}>
                            {selectedLabel}
                          </SelectValue>
                        </SelectTrigger>
                        <SelectContent align="start" alignItemWithTrigger={false}>
                          <SelectGroup>
                            <SelectItem value={UNSET_SELECT_VALUE}>
                              {t('profile.notSelected')}
                            </SelectItem>
                            {hasCustomLocale ? (
                              <SelectItem value={currentValue}>{currentValue}</SelectItem>
                            ) : null}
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
                      emptyText={t('profile.timezoneEmpty')}
                    />
                  )}
                />
              </div>
              <div className="sm:col-span-2 flex justify-end pt-2">
                <Button type="submit" disabled={updateProfileMutation.isPending}>
                  {updateProfileMutation.isPending ? t('common.saving') : t('common.save')}
                </Button>
              </div>
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Link2 className="size-4" aria-hidden="true" />
              {t('profile.identitiesTitle')}
            </CardTitle>
            <CardDescription>{t('profile.identitiesSubtitle')}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            {profile.identities.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t('profile.identitiesEmpty')}</p>
            ) : (
              <div className="flex flex-col gap-2">
                {profile.identities.map((ident) => {
                  const providerInfo = providersQuery.data?.find((p) => p.id === ident.provider)
                  const isLastIdentity = profile.identities.length <= 1
                  return (
                    <div
                      key={ident.id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-md border p-3 text-sm"
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        <Badge variant="outline" translate="no">
                          {providerInfo?.display_name ?? ident.provider}
                        </Badge>
                        <span
                          className="font-mono text-xs text-muted-foreground truncate"
                          translate="no"
                        >
                          {ident.provider_user_id}
                        </span>
                      </div>
                      <div className="flex items-center gap-3">
                        <span className="text-xs text-muted-foreground tabular-nums">
                          {t('profile.linkedAt', {
                            date: formatDateTime(ident.linked_at, i18n.resolvedLanguage),
                          })}
                        </span>
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          className="text-destructive hover:text-destructive"
                          disabled={isLastIdentity || unlinkIdentityMutation.isPending}
                          title={isLastIdentity ? t('profile.lastMethodHint') : undefined}
                          onClick={() => unlinkIdentityMutation.mutate(ident.id)}
                        >
                          <Unlink data-icon="inline-start" aria-hidden="true" />
                          {t('profile.disconnect')}
                        </Button>
                      </div>
                    </div>
                  )
                })}
              </div>
            )}

            {providersQuery.data && providersQuery.data.length > 0 ? (
              <>
                <Separator />
                <div className="flex flex-col gap-2">
                  <p className="text-xs font-medium text-muted-foreground">
                    {t('profile.availableProviders')}
                  </p>
                  <div className="flex flex-wrap gap-2">
                    {providersQuery.data.map((provider) => (
                      <Button
                        key={provider.id}
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={linkIdentityMutation.isPending}
                        onClick={() => linkIdentityMutation.mutate(provider.id)}
                      >
                        <Plus data-icon="inline-start" aria-hidden="true" />
                        {t('profile.connectProvider', { provider: provider.display_name })}
                      </Button>
                    ))}
                  </div>
                </div>
              </>
            ) : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between gap-4">
            <div>
              <CardTitle className="flex items-center gap-2">
                <ShieldCheck className="size-4" aria-hidden="true" />
                {t('profile.sessionsTitle')}
              </CardTitle>
              <CardDescription>{t('profile.sessionsSubtitle')}</CardDescription>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={revokeOthersMutation.isPending}
              onClick={() => revokeOthersMutation.mutate()}
            >
              {t('profile.revokeOthers')}
            </Button>
          </CardHeader>
          <Separator />
          <CardContent className="pt-4">
            {sessionsQuery.isLoading ? (
              <p className="text-sm text-muted-foreground">{t('common.loading')}</p>
            ) : (
              <div className="flex flex-col gap-2.5">
                {(sessionsQuery.data ?? []).map((sess) => (
                  <div
                    key={sess.id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-md border p-3 text-sm"
                  >
                    <div className="flex items-start gap-2.5 min-w-0">
                      <Laptop
                        className="size-4 mt-0.5 text-muted-foreground shrink-0"
                        aria-hidden="true"
                      />
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="font-medium truncate max-w-md">
                            {sess.user_agent ?? 'Unknown browser'}
                          </span>
                          {sess.is_current ? (
                            <Badge variant="secondary">{t('profile.currentSession')}</Badge>
                          ) : null}
                        </div>
                        <p className="text-xs text-muted-foreground tabular-nums">
                          {sess.ip_address ?? '—'} · {t('profile.expiresAt')}:{' '}
                          {formatDateTime(sess.expires_at, i18n.resolvedLanguage)}
                        </p>
                      </div>
                    </div>
                    {!sess.is_current ? (
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        className="text-destructive hover:text-destructive"
                        disabled={revokeSessionMutation.isPending}
                        onClick={() => revokeSessionMutation.mutate(sess.id)}
                      >
                        <Trash2 data-icon="inline-start" aria-hidden="true" />
                        {t('profile.revoke')}
                      </Button>
                    ) : null}
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </main>
    </div>
  )
}
