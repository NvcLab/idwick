import {
  Activity,
  AppWindow,
  Blocks,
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
import type { WorkspaceNavGroup } from '@/components/layout/WorkspaceShell'

export type AccountSectionId =
  | 'overview'
  | 'details'
  | 'connections'
  | 'mcp'
  | 'security'
  | 'sessions'
  | 'activity'
  | 'privacy'

export type AdminSectionId =
  | 'overview'
  | 'users'
  | 'invites'
  | 'clients'
  | 'tester'
  | 'mcp'
  | 'webhooks'
  | 'email'
  | 'telegram-bots'
  | 'audit'
  | 'settings'

export interface PortalNavItem<TId extends string = string> {
  id: TId
  to: string
  labelKey: string
  icon: LucideIcon
  group: string
  devOnly?: boolean
}

export const ACCOUNT_NAV_ITEMS: readonly PortalNavItem<AccountSectionId>[] = [
  {
    id: 'overview',
    to: '/profile',
    labelKey: 'workspace.nav.overview',
    icon: LayoutDashboard,
    group: 'account',
  },
  {
    id: 'details',
    to: '/profile/details',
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
    id: 'mcp',
    to: '/profile/mcp',
    labelKey: 'profile.sections.mcp',
    icon: Blocks,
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

export const ADMIN_CONSOLE_NAV_ITEMS: readonly PortalNavItem<AdminSectionId>[] = [
  {
    id: 'overview',
    to: '/admin',
    labelKey: 'admin.nav.overview',
    icon: LayoutDashboard,
    group: 'overview',
  },
  {
    id: 'users',
    to: '/admin/users',
    labelKey: 'admin.tabs.users',
    icon: Users,
    group: 'directory',
  },
  {
    id: 'invites',
    to: '/admin/invites',
    labelKey: 'admin.tabs.invites',
    icon: Ticket,
    group: 'directory',
  },
  {
    id: 'clients',
    to: '/admin/clients',
    labelKey: 'admin.tabs.clients',
    icon: AppWindow,
    group: 'applications',
  },
  {
    id: 'tester',
    to: '/admin/tester',
    labelKey: 'admin.tabs.tester',
    icon: FlaskConical,
    group: 'applications',
    devOnly: true,
  },
  {
    id: 'mcp',
    to: '/admin/mcp',
    labelKey: 'admin.tabs.mcpGateway',
    icon: Blocks,
    group: 'integrations',
  },
  {
    id: 'webhooks',
    to: '/admin/webhooks',
    labelKey: 'admin.tabs.webhooks',
    icon: Webhook,
    group: 'integrations',
  },
  {
    id: 'email',
    to: '/admin/email',
    labelKey: 'admin.tabs.emailSmtp',
    icon: Mail,
    group: 'integrations',
  },
  {
    id: 'telegram-bots',
    to: '/admin/telegram-bots',
    labelKey: 'admin.tabs.telegramBots',
    icon: Bot,
    group: 'integrations',
  },
  {
    id: 'audit',
    to: '/admin/audit',
    labelKey: 'admin.tabs.audit',
    icon: Activity,
    group: 'security',
  },
  {
    id: 'settings',
    to: '/admin/settings',
    labelKey: 'admin.tabs.settings',
    icon: Settings,
    group: 'security',
  },
]

export function getActiveAccountSection(pathname: string): AccountSectionId {
  if (pathname.startsWith('/profile/details')) return 'details'
  if (pathname.startsWith('/profile/connections')) return 'connections'
  if (pathname.startsWith('/profile/mcp')) return 'mcp'
  if (pathname.startsWith('/profile/security')) return 'security'
  if (pathname.startsWith('/profile/sessions')) return 'sessions'
  if (pathname.startsWith('/profile/activity')) return 'activity'
  if (pathname.startsWith('/profile/privacy')) return 'privacy'
  return 'overview'
}

export function getActiveAdminSection(pathname: string): AdminSectionId {
  if (pathname.startsWith('/admin/users')) return 'users'
  if (pathname.startsWith('/admin/invites')) return 'invites'
  if (pathname.startsWith('/admin/clients')) return 'clients'
  if (pathname.startsWith('/admin/tester')) return 'tester'
  if (pathname.startsWith('/admin/mcp')) return 'mcp'
  if (pathname.startsWith('/admin/webhooks')) return 'webhooks'
  if (pathname.startsWith('/admin/email')) return 'email'
  if (pathname.startsWith('/admin/telegram-bots')) return 'telegram-bots'
  if (pathname.startsWith('/admin/audit')) return 'audit'
  if (pathname.startsWith('/admin/settings')) return 'settings'
  return 'overview'
}

export function buildAccountNavGroups(
  t: TFunction,
  counts?: Partial<Record<AccountSectionId, number>>,
): WorkspaceNavGroup[] {
  const groups: readonly { id: 'account' | 'security'; labelKey: string }[] = [
    { id: 'account', labelKey: 'profile.nav.groupAccount' },
    { id: 'security', labelKey: 'profile.nav.groupSecurity' },
  ]
  return groups.map((group) => ({
    id: group.id,
    label: t(group.labelKey),
    items: ACCOUNT_NAV_ITEMS.filter((item) => item.group === group.id).map((item) => ({
      id: item.id,
      to: item.to,
      label: t(item.labelKey),
      icon: item.icon,
      count: counts?.[item.id],
    })),
  }))
}

export function buildAdminNavGroups(t: TFunction, isDev = false): WorkspaceNavGroup[] {
  const groups: readonly { id: string; labelKey: string | null }[] = [
    { id: 'overview', labelKey: null },
    { id: 'directory', labelKey: 'admin.nav.groupDirectory' },
    { id: 'applications', labelKey: 'admin.nav.groupApplications' },
    { id: 'integrations', labelKey: 'admin.nav.groupIntegrations' },
    { id: 'security', labelKey: 'admin.nav.groupSecurity' },
  ]
  return groups
    .map((group) => ({
      id: group.id,
      label: group.labelKey ? t(group.labelKey) : null,
      items: ADMIN_CONSOLE_NAV_ITEMS.filter(
        (item) => item.group === group.id && (!item.devOnly || isDev),
      ).map((item) => ({
        id: item.id,
        to: item.to,
        label: t(item.labelKey),
        icon: item.icon,
      })),
    }))
    .filter((group) => group.items.length > 0)
}
