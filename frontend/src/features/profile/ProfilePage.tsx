import { useEffect, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { AnimatePresence } from 'motion/react'
import * as m from 'motion/react-m'
import { Fingerprint, Link2, Shield, User as UserIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router'
import { toast } from 'sonner'
import { api, normalizeApiError, type NormalizedApiError, type ProfileResponse } from '@/api/client'
import { isPasskeysEnabled, listPasskeys, PASSKEYS_QUERY_KEY } from '@/api/passkeys'
import { AppShell } from '@/components/layout/AppShell'
import { ProtectedRoute } from '@/components/layout/ProtectedRoute'
import { FadeIn } from '@/components/motion/MotionPrimitives'
import { ConnectedAccountsSection } from '@/features/profile/ConnectedAccountsSection'
import { MfaSection } from '@/features/profile/MfaSection'
import { PasskeysSection } from '@/features/profile/PasskeysSection'
import { PasswordSection } from '@/features/profile/PasswordSection'
import { ProfileDetailsSection } from '@/features/profile/ProfileDetailsSection'
import { SecuritySessionsSection } from '@/features/profile/SecuritySessionsSection'
import { PROFILE_QUERY_KEY } from '@/hooks/useProfile'
import { useBranding } from '@/lib/branding-context'
import { cn } from '@/lib/utils'

type ProfileSection = 'general' | 'accounts' | 'passkeys' | 'security'

const ALL_SECTIONS: readonly {
  id: ProfileSection
  labelKey: string
  icon: typeof UserIcon
}[] = [
  { id: 'general', labelKey: 'profile.sections.general', icon: UserIcon },
  { id: 'accounts', labelKey: 'profile.sections.accounts', icon: Link2 },
  { id: 'passkeys', labelKey: 'profile.sections.passkeys', icon: Fingerprint },
  { id: 'security', labelKey: 'profile.sections.security', icon: Shield },
]

function ProfileContent({ profile }: { profile: ProfileResponse }) {
  const { t } = useTranslation()
  const { config } = useBranding()
  const queryClient = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()
  const passkeysEnabled = isPasskeysEnabled(config)

  const sections = passkeysEnabled
    ? ALL_SECTIONS
    : ALL_SECTIONS.filter((section) => section.id !== 'passkeys')

  const initialLinked = searchParams.get('linked')
  const initialLinkError = searchParams.get('link_error')

  const [activeSection, setActiveSection] = useState<ProfileSection>(
    initialLinked || initialLinkError ? 'accounts' : 'general',
  )
  const [linkError] = useState<NormalizedApiError | null>(() => {
    if (!initialLinkError) return null
    return {
      status:
        initialLinkError === 'identity_already_linked' ||
        initialLinkError === 'identity_already_linked_to_self'
          ? 409
          : 400,
      code: initialLinkError,
      title: t('profile.identitiesTitle'),
      detail: t(`errors.${initialLinkError}`, { defaultValue: t('errors.unknown_error') }),
    }
  })

  const sessionsQuery = useQuery({
    queryKey: ['sessions'],
    queryFn: async () => {
      const res = await api.GET('/api/v1/sessions')
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data.sessions
    },
  })

  const passkeysQuery = useQuery({
    queryKey: PASSKEYS_QUERY_KEY,
    enabled: passkeysEnabled,
    queryFn: listPasskeys,
  })

  useEffect(() => {
    const linked = searchParams.get('linked')
    const err = searchParams.get('link_error')
    if (!linked && !err) return

    if (linked) {
      toast.success(t('profile.identityLinked', { provider: linked }))
      void queryClient.invalidateQueries({ queryKey: PROFILE_QUERY_KEY })
    }

    const next = new URLSearchParams(searchParams)
    next.delete('linked')
    next.delete('link_error')
    setSearchParams(next, { replace: true })
  }, [searchParams, setSearchParams, queryClient, t])

  const sectionCounts: Partial<Record<ProfileSection, number>> = {
    accounts: profile.identities.length,
    passkeys: passkeysQuery.data?.length,
    security: sessionsQuery.data?.length,
  }

  return (
    <AppShell profile={profile}>
      <FadeIn className="flex flex-col gap-6">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-balance">
            {t('profile.title')}
          </h1>
          <p className="mt-1 text-sm text-muted-foreground text-pretty">{t('profile.subtitle')}</p>
        </div>

        <div className="grid grid-cols-1 gap-5 sm:gap-6 lg:grid-cols-[260px_1fr] items-start">
          {/* Section Rail (Desktop vertical / Mobile horizontal pills) */}
          <nav
            aria-label={t('profile.title')}
            className="flex lg:flex-col gap-1.5 lg:gap-1 min-w-0 w-full max-w-full overflow-x-auto no-scrollbar lg:overflow-visible pb-0.5 lg:pb-0 lg:sticky lg:top-20"
          >
            {sections.map(({ id, labelKey, icon: Icon }) => {
              const isActive = activeSection === id
              const count = sectionCounts[id]
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => setActiveSection(id)}
                  aria-current={isActive ? 'page' : undefined}
                  className={cn(
                    'relative flex shrink-0 lg:w-full items-center justify-between gap-2 rounded-xl lg:rounded-lg px-3.5 lg:px-3 min-h-[42px] lg:min-h-0 py-2 text-sm font-medium whitespace-nowrap transition-colors duration-150',
                    isActive
                      ? 'text-foreground'
                      : 'text-muted-foreground border border-border/70 lg:border-transparent bg-card/50 lg:bg-transparent hover:bg-muted/60 hover:text-foreground',
                  )}
                >
                  {isActive ? (
                    <m.span
                      layoutId="profile-section-pill"
                      transition={{ type: 'spring', stiffness: 420, damping: 34 }}
                      className="absolute inset-0 rounded-xl lg:rounded-lg bg-secondary border border-border/80"
                    />
                  ) : null}
                  <span className="relative z-10 flex items-center gap-2.5 min-w-0">
                    {isActive ? (
                      <span
                        aria-hidden="true"
                        className="hidden lg:block -ml-1 h-4 w-0.5 shrink-0 rounded-full bg-primary"
                      />
                    ) : null}
                    <Icon
                      className={cn(
                        'size-4 shrink-0',
                        isActive ? 'text-primary' : 'text-muted-foreground',
                      )}
                      aria-hidden="true"
                    />
                    <span className="truncate">{t(labelKey)}</span>
                  </span>
                  {typeof count === 'number' ? (
                    <span
                      className={cn(
                        'relative z-10 shrink-0 rounded-md px-1.5 py-0.5 font-mono text-[10px] tabular-nums',
                        isActive
                          ? 'bg-primary/15 text-primary'
                          : 'bg-muted text-muted-foreground',
                      )}
                    >
                      {count}
                    </span>
                  ) : null}
                </button>
              )
            })}
          </nav>

          {/* Active Section Content */}
          <div className="min-w-0">
            <AnimatePresence mode="wait" initial={false}>
              <m.div
                key={activeSection}
                initial={{ opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -4 }}
                transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
              >
                {activeSection === 'general' ? (
                  <ProfileDetailsSection
                    profile={profile}
                    sessionsCount={sessionsQuery.data?.length}
                    onNavigateSection={setActiveSection}
                  />
                ) : activeSection === 'accounts' ? (
                  <ConnectedAccountsSection
                    profile={profile}
                    initialError={linkError}
                    passkeysCount={passkeysQuery.data?.length ?? 0}
                  />
                ) : activeSection === 'passkeys' && passkeysEnabled ? (
                  <PasskeysSection
                    passkeys={passkeysQuery.data}
                    isLoading={passkeysQuery.isLoading}
                    error={passkeysQuery.error ? normalizeApiError(passkeysQuery.error) : null}
                    linkedIdentitiesCount={profile.identities.length}
                  />
                ) : (
                  <div className="flex flex-col gap-6">
                    <MfaSection />
                    {config.password_enabled ? <PasswordSection profile={profile} /> : null}
                    <SecuritySessionsSection />
                  </div>
                )}
              </m.div>
            </AnimatePresence>
          </div>
        </div>
      </FadeIn>
    </AppShell>
  )
}

export function ProfilePage() {
  return <ProtectedRoute>{(profile) => <ProfileContent profile={profile} />}</ProtectedRoute>
}
