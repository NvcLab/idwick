import { useMemo, type ReactNode } from 'react'
import {
  Activity,
  Database,
  Link2,
  MonitorSmartphone,
  Shield,
  User as UserIcon,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useLocation } from 'react-router'
import type { ProfileResponse } from '@/api/client'
import {
  WorkspaceShell,
  type WorkspaceNavGroup,
} from '@/components/layout/WorkspaceShell'
import { useSessionGuard } from '@/hooks/useSessionGuard'

export type ProfileSectionId =
  | 'general'
  | 'security'
  | 'connections'
  | 'sessions'
  | 'activity'
  | 'privacy'

interface ProfileNavItemConfig {
  id: ProfileSectionId
  to: string
  labelKey: string
  icon: typeof UserIcon
  group: 'account' | 'security'
}

const PROFILE_NAV_ITEMS: readonly ProfileNavItemConfig[] = [
  {
    id: 'general',
    to: '/profile',
    labelKey: 'profile.sections.general',
    icon: UserIcon,
    group: 'account',
  },
  {
    id: 'connections',
    to: '/profile/connections',
    labelKey: 'profile.sections.accounts',
    icon: Link2,
    group: 'account',
  },
  {
    id: 'security',
    to: '/profile/security',
    labelKey: 'profile.sections.security',
    icon: Shield,
    group: 'security',
  },
  {
    id: 'sessions',
    to: '/profile/sessions',
    labelKey: 'profile.sections.sessions',
    icon: MonitorSmartphone,
    group: 'security',
  },
  {
    id: 'activity',
    to: '/profile/activity',
    labelKey: 'profile.sections.activity',
    icon: Activity,
    group: 'security',
  },
  {
    id: 'privacy',
    to: '/profile/privacy',
    labelKey: 'profile.sections.privacy',
    icon: Database,
    group: 'security',
  },
]

const NAV_GROUPS: readonly { id: ProfileNavItemConfig['group']; labelKey: string }[] = [
  { id: 'account', labelKey: 'profile.nav.groupAccount' },
  { id: 'security', labelKey: 'profile.nav.groupSecurity' },
]

export function getActiveProfileSection(pathname: string): ProfileSectionId {
  if (pathname.startsWith('/profile/security')) return 'security'
  if (pathname.startsWith('/profile/connections')) return 'connections'
  if (pathname.startsWith('/profile/sessions')) return 'sessions'
  if (pathname.startsWith('/profile/activity')) return 'activity'
  if (pathname.startsWith('/profile/privacy')) return 'privacy'
  return 'general'
}

interface ProfileShellProps {
  profile: ProfileResponse
  sectionCounts?: Partial<Record<ProfileSectionId, number>>
  children: ReactNode
}

export function ProfileShell({ profile, sectionCounts, children }: ProfileShellProps) {
  const { t } = useTranslation()
  const location = useLocation()
  useSessionGuard(true)

  const activeId = getActiveProfileSection(location.pathname)
  const activeItem =
    PROFILE_NAV_ITEMS.find((item) => item.id === activeId) ?? PROFILE_NAV_ITEMS[0]

  const navGroups = useMemo<WorkspaceNavGroup[]>(
    () =>
      NAV_GROUPS.map((group) => ({
        id: group.id,
        label: t(group.labelKey),
        items: PROFILE_NAV_ITEMS.filter((item) => item.group === group.id).map((item) => ({
          id: item.id,
          to: item.to,
          label: t(item.labelKey),
          icon: item.icon,
          count: sectionCounts?.[item.id],
        })),
      })),
    [t, sectionCounts],
  )

  return (
    <WorkspaceShell
      mode="account"
      profile={profile}
      navGroups={navGroups}
      activeNavId={activeId}
      activeSectionLabel={activeItem ? t(activeItem.labelKey) : t('profile.sections.general')}
      workspaceLabel={t('nav.workspaceAccount')}
      homeHref="/profile"
      navAriaLabel={t('profile.title')}
      mobileMenuAriaLabel={t('profile.nav.openMenu')}
      mobileSheetTitle={t('profile.title')}
      mobileSheetDescription={t('profile.subtitle')}
      contentMaxWidthClass="max-w-6xl"
    >
      {children}
    </WorkspaceShell>
  )
}
