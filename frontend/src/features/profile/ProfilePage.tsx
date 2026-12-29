import { lazy, Suspense, useEffect, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { useLocation, useNavigate, useSearchParams } from 'react-router'
import { toast } from '@/components/ui/toast'
import { normalizeApiError, type NormalizedApiError, type ProfileResponse } from '@/api/client'
import { listSessions } from '@/api/generated'
import { isPasskeysEnabled, listPasskeys, PASSKEYS_QUERY_KEY } from '@/api/passkeys'
import { PageSkeleton } from '@/components/feedback/PageSkeleton'
import {
  getActiveProfileSection,
  ProfileShell,
  type ProfileSectionId,
} from '@/components/layout/ProfileShell'
import { ProtectedRoute } from '@/components/layout/ProtectedRoute'
import { FadeIn } from '@/components/motion/MotionPrimitives'
import { AccountOverviewSection } from '@/features/profile/AccountOverviewSection'
import { ConnectedAccountsSection } from '@/features/profile/ConnectedAccountsSection'
import { PasswordSection } from '@/features/profile/PasswordSection'
import { PendingDeletionScreen } from '@/features/profile/PrivacyDataSection'
import { ProfileDetailsSection } from '@/features/profile/ProfileDetailsSection'
import { PROFILE_QUERY_KEY } from '@/hooks/useProfile'
import { useBranding } from '@/lib/branding-context'

const MfaSection = lazy(() =>
  import('@/features/profile/MfaSection').then((m) => ({ default: m.MfaSection })),
)
const PasskeysSection = lazy(() =>
  import('@/features/profile/PasskeysSection').then((m) => ({ default: m.PasskeysSection })),
)
const SecuritySessionsSection = lazy(() =>
  import('@/features/profile/SecuritySessionsSection').then((m) => ({
    default: m.SecuritySessionsSection,
  })),
)
const SecurityActivitySection = lazy(() =>
  import('@/features/profile/SecurityActivitySection').then((m) => ({
    default: m.SecurityActivitySection,
  })),
)
const AlertPreferencesSection = lazy(() =>
  import('@/features/profile/AlertPreferencesSection').then((m) => ({
    default: m.AlertPreferencesSection,
  })),
)
const SupportAccessSection = lazy(() =>
  import('@/features/profile/SupportAccessSection').then((m) => ({
    default: m.SupportAccessSection,
  })),
)
const PrivacyDataSection = lazy(() =>
  import('@/features/profile/PrivacyDataSection').then((m) => ({
    default: m.PrivacyDataSection,
  })),
)

const SECTION_PATH: Record<ProfileSectionId, string> = {
  overview: '/profile',
  details: '/profile/details',
  connections: '/profile/connections',
  security: '/profile/security',
  sessions: '/profile/sessions',
  activity: '/profile/activity',
  privacy: '/profile/privacy',
}

function ProfileContent({ profile }: { profile: ProfileResponse }) {
  const { t } = useTranslation()
  const { config } = useBranding()
  const queryClient = useQueryClient()
  const location = useLocation()
  const navigate = useNavigate()
  const [searchParams, setSearchParams] = useSearchParams()
  const passkeysEnabled = isPasskeysEnabled(config)

  const activeSection = getActiveProfileSection(location.pathname)

  const initialLinkError = searchParams.get('link_error')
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

  const isPendingDeletion = profile.status === 'pending_deletion'

  const sessionsQuery = useQuery({
    queryKey: ['sessions'],
    enabled:
      !isPendingDeletion &&
      (activeSection === 'overview' || activeSection === 'details' || activeSection === 'sessions'),
    queryFn: async ({ signal }) => {
      const res = await listSessions({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data.sessions
    },
  })

  const passkeysQuery = useQuery({
    queryKey: PASSKEYS_QUERY_KEY,
    enabled:
      !isPendingDeletion &&
      passkeysEnabled &&
      (activeSection === 'security' || activeSection === 'connections'),
    queryFn: ({ signal }) => listPasskeys(signal),
  })

  // Handle legacy `?tab=...` query links and OAuth `?linked=...` / `?link_error=...` redirects.
  useEffect(() => {
    const tab = searchParams.get('tab')
    const linked = searchParams.get('linked')
    const err = searchParams.get('link_error')
    if (!tab && !linked && !err) return

    if (linked) {
      toast.success(t('profile.identityLinked', { provider: linked }))
      void queryClient.invalidateQueries({ queryKey: PROFILE_QUERY_KEY })
    }

    const next = new URLSearchParams(searchParams)
    next.delete('tab')
    next.delete('linked')
    next.delete('link_error')

    let targetPath: string | null = null
    if (linked || err) {
      targetPath = SECTION_PATH.connections
    } else if (tab === 'accounts' || tab === 'connections') {
      targetPath = SECTION_PATH.connections
    } else if (tab === 'security' || tab === 'passkeys') {
      targetPath = SECTION_PATH.security
    } else if (tab === 'sessions') {
      targetPath = SECTION_PATH.sessions
    } else if (tab === 'activity') {
      targetPath = SECTION_PATH.activity
    } else if (tab === 'privacy') {
      targetPath = SECTION_PATH.privacy
    }

    if (targetPath && location.pathname !== targetPath) {
      const qs = next.toString()
      void navigate(qs ? `${targetPath}?${qs}` : targetPath, { replace: true })
    } else {
      setSearchParams(next, { replace: true })
    }
  }, [searchParams, setSearchParams, queryClient, t, navigate, location.pathname])

  const sectionCounts: Partial<Record<ProfileSectionId, number>> = {
    connections: profile.identities.length,
    sessions: sessionsQuery.data?.length,
  }

  const handleNavigateSection = (section: 'accounts' | 'security' | 'sessions') => {
    const mapped: ProfileSectionId = section === 'accounts' ? 'connections' : section
    void navigate(SECTION_PATH[mapped])
  }

  const headerMeta: Record<ProfileSectionId, { title: string; subtitle: string }> = {
    overview: {
      title: t('workspace.overview.greeting', {
        name: profile.display_name || profile.username || profile.email || t('common.user'),
      }),
      subtitle: t('workspace.overview.subtitleUser'),
    },
    details: {
      title: t('profile.sections.general'),
      subtitle: t('profile.subtitle'),
    },
    connections: {
      title: t('profile.sections.accounts'),
      subtitle: t('profile.sections.accountsDesc'),
    },
    security: {
      title: t('profile.sections.security'),
      subtitle: t('profile.sections.securityDesc'),
    },
    sessions: {
      title: t('profile.sections.sessions'),
      subtitle: t('profile.sessionsDesc'),
    },
    activity: {
      title: t('profile.sections.activity'),
      subtitle: t('profile.sections.activityDesc'),
    },
    privacy: {
      title: t('profile.sections.privacy'),
      subtitle: t('profile.sections.privacyDesc'),
    },
  }

  if (isPendingDeletion) {
    return <PendingDeletionScreen profile={profile} />
  }

  const currentHeader = headerMeta[activeSection]

  return (
    <ProfileShell profile={profile} sectionCounts={sectionCounts}>
      <FadeIn key={activeSection} className="flex flex-col gap-6 min-w-0">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-balance">
            {currentHeader.title}
          </h1>
          <p className="mt-1 text-sm text-muted-foreground text-pretty">{currentHeader.subtitle}</p>
        </div>

        {activeSection !== 'security' &&
        config.impersonation_mode &&
        config.impersonation_mode !== 'disabled' &&
        !profile.impersonation ? (
          <Suspense fallback={null}>
            <SupportAccessSection alertsOnly isImpersonated={false} />
          </Suspense>
        ) : null}

        <Suspense fallback={<PageSkeleton />}>
          {activeSection === 'overview' ? (
            <AccountOverviewSection profile={profile} />
          ) : activeSection === 'details' ? (
            <ProfileDetailsSection
              profile={profile}
              sessionsCount={sessionsQuery.data?.length}
              onNavigateSection={handleNavigateSection}
            />
          ) : activeSection === 'connections' ? (
            <ConnectedAccountsSection
              profile={profile}
              initialError={linkError}
              passkeysCount={passkeysQuery.data?.length ?? 0}
            />
          ) : activeSection === 'security' ? (
            <div className="flex flex-col gap-6">
              {passkeysEnabled ? (
                <PasskeysSection
                  passkeys={passkeysQuery.data}
                  isLoading={passkeysQuery.isLoading}
                  error={passkeysQuery.error ? normalizeApiError(passkeysQuery.error) : null}
                  linkedIdentitiesCount={profile.identities.length}
                />
              ) : null}
              <MfaSection />
              {config.password_enabled ? <PasswordSection profile={profile} /> : null}
              <AlertPreferencesSection isImpersonated={Boolean(profile.impersonation)} />
              <SupportAccessSection isImpersonated={Boolean(profile.impersonation)} />
            </div>
          ) : activeSection === 'activity' ? (
            <SecurityActivitySection />
          ) : activeSection === 'privacy' ? (
            <PrivacyDataSection profile={profile} />
          ) : (
            <SecuritySessionsSection />
          )}
        </Suspense>
      </FadeIn>
    </ProfileShell>
  )
}

export function ProfilePage() {
  return (
    <ProtectedRoute>{(profile) => <ProfileContent profile={profile} />}</ProtectedRoute>
  )
}
