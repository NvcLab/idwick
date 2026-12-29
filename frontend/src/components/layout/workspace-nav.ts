import {
  Activity,
  AppWindow,
  Bot,
  Database,
  FlaskConical,
  LayoutDashboard,
  Link2,
  Mail,
  MonitorSmartphone,
  Settings,
  Shield,
  Ticket,
  User as UserIcon,
  Users,
  Webhook,
  type LucideIcon,
} from 'lucide-react'
import type { TFunction } from 'i18next'
import type { ProfileResponse } from '@/api/client'
import type { WorkspaceNavGroup } from '@/components/layout/WorkspaceShell'

export interface UnifiedNavItem {
  id: string
  to: string
  labelKey: string
  icon: LucideIcon
  adminOnly?: boolean
  group:
    | 'home'
    | 'account'
    | 'accountSecurity'
    | 'directory'
    | 'applications'
    | 'integrations'
    | 'platformSecurity'
}

export const UNIFIED_NAV_ITEMS: readonly UnifiedNavItem[] = [
  {
    id: 'overview',
    to: '/overview',
    labelKey: 'workspace.nav.overview',
    icon: LayoutDashboard,
    group: 'home',
  },
  // Platform (Admin) groups
  {
    id: 'users',
    to: '/admin/users',
    labelKey: 'admin.tabs.users',
    icon: Users,
    adminOnly: true,
    group: 'directory',
  },
  {
    id: 'invites',
    to: '/admin/invites',
    labelKey: 'admin.tabs.invites',
    icon: Ticket,
    adminOnly: true,
    group: 'directory',
  },
  {
    id: 'clients',
    to: '/admin/clients',
    labelKey: 'admin.tabs.clients',
    icon: AppWindow,
    adminOnly: true,
    group: 'applications',
  },
  {
    id: 'telegram-bots',
    to: '/admin/telegram-bots',
    labelKey: 'admin.tabs.telegramBots',
    icon: Bot,
    adminOnly: true,
    group: 'integrations',
  },
  {
    id: 'email',
    to: '/admin/email',
    labelKey: 'admin.tabs.emailSmtp',
    icon: Mail,
    adminOnly: true,
    group: 'integrations',
  },
  {
    id: 'webhooks',
    to: '/admin/webhooks',
    labelKey: 'admin.tabs.webhooks',
    icon: Webhook,
    adminOnly: true,
    group: 'integrations',
  },
  {
    id: 'settings',
    to: '/admin/settings',
    labelKey: 'admin.tabs.settings',
    icon: Settings,
    adminOnly: true,
    group: 'platformSecurity',
  },
  {
    id: 'audit',
    to: '/admin/audit',
    labelKey: 'admin.tabs.audit',
    icon: Activity,
    adminOnly: true,
    group: 'platformSecurity',
  },
  {
    id: 'tester',
    to: '/admin/tester',
    labelKey: 'admin.tabs.tester',
    icon: FlaskConical,
    adminOnly: true,
    group: 'platformSecurity',
  },
  // Personal Account groups (available to both regular users & admins)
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
    group: 'accountSecurity',
  },
  {
    id: 'sessions',
    to: '/profile/sessions',
    labelKey: 'profile.sections.sessions',
    icon: MonitorSmartphone,
    group: 'accountSecurity',
  },
  {
    id: 'activity',
    to: '/profile/activity',
    labelKey: 'profile.sections.activity',
    icon: Activity,
    group: 'accountSecurity',
  },
  {
    id: 'privacy',
    to: '/profile/privacy',
    labelKey: 'profile.sections.privacy',
    icon: Database,
    group: 'accountSecurity',
  },
]

export function getActiveWorkspaceNavId(pathname: string): string {
  if (pathname === '/' || pathname === '/overview' || pathname === '/admin' || pathname === '/admin/') {
    return 'overview'
  }
  if (pathname.startsWith('/admin/clients')) return 'clients'
  if (pathname.startsWith('/admin/users')) return 'users'
  if (pathname.startsWith('/admin/invites')) return 'invites'
  if (pathname.startsWith('/admin/settings')) return 'settings'
  if (pathname.startsWith('/admin/audit')) return 'audit'
  if (pathname.startsWith('/admin/telegram-bots')) return 'telegram-bots'
  if (pathname.startsWith('/admin/email')) return 'email'
  if (pathname.startsWith('/admin/webhooks')) return 'webhooks'
  if (pathname.startsWith('/admin/tester')) return 'tester'
  if (pathname.startsWith('/profile/connections')) return 'connections'
  if (pathname.startsWith('/profile/security')) return 'security'
  if (pathname.startsWith('/profile/sessions')) return 'sessions'
  if (pathname.startsWith('/profile/activity')) return 'activity'
  if (pathname.startsWith('/profile/privacy')) return 'privacy'
  if (pathname.startsWith('/profile')) return 'general'
  return 'overview'
}

export function buildUnifiedNavGroups(
  profile: ProfileResponse,
  t: TFunction,
  counts?: Partial<Record<string, number>>,
): WorkspaceNavGroup[] {
  const isAdmin = profile.role === 'admin' && !profile.impersonation

  const groupDefs: { id: UnifiedNavItem['group']; labelKey: string | null; adminOnly?: boolean }[] = isAdmin
    ? [
        { id: 'home', labelKey: null },
        { id: 'directory', labelKey: 'admin.nav.groupDirectory', adminOnly: true },
        { id: 'applications', labelKey: 'admin.nav.groupApplications', adminOnly: true },
        { id: 'integrations', labelKey: 'admin.nav.groupIntegrations', adminOnly: true },
        { id: 'platformSecurity', labelKey: 'admin.nav.groupSecurity', adminOnly: true },
        { id: 'account', labelKey: 'profile.nav.groupAccount' },
        { id: 'accountSecurity', labelKey: 'profile.nav.groupSecurity' },
      ]
    : [
        { id: 'home', labelKey: null },
        { id: 'account', labelKey: 'profile.nav.groupAccount' },
        { id: 'accountSecurity', labelKey: 'profile.nav.groupSecurity' },
      ]

  return groupDefs
    .filter((group) => !group.adminOnly || isAdmin)
    .map((group) => ({
      id: group.id,
      label: group.labelKey ? t(group.labelKey) : null,
      items: UNIFIED_NAV_ITEMS.filter(
        (item) => item.group === group.id && (!item.adminOnly || isAdmin),
      ).map((item) => ({
        id: item.id,
        to: item.to,
        label: t(item.labelKey),
        icon: item.icon,
        count: counts?.[item.id],
      })),
    }))
    .filter((group) => group.items.length > 0)
}
