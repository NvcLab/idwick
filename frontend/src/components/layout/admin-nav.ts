import {
  Activity,
  AppWindow,
  Bot,
  FlaskConical,
  LayoutDashboard,
  Mail,
  Settings,
  Ticket,
  Users,
  Webhook,
  type LucideIcon,
} from 'lucide-react'

export type AdminNavGroupId =
  | 'overview'
  | 'directory'
  | 'applications'
  | 'integrations'
  | 'security'

export interface AdminNavItemConfig {
  id: string
  to: string
  labelKey: string
  icon: LucideIcon
  group: AdminNavGroupId
}

export const ADMIN_NAV_ITEMS: readonly AdminNavItemConfig[] = [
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
    id: 'telegram-bots',
    to: '/admin/telegram-bots',
    labelKey: 'admin.tabs.telegramBots',
    icon: Bot,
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
    id: 'webhooks',
    to: '/admin/webhooks',
    labelKey: 'admin.tabs.webhooks',
    icon: Webhook,
    group: 'integrations',
  },
  {
    id: 'settings',
    to: '/admin/settings',
    labelKey: 'admin.tabs.settings',
    icon: Settings,
    group: 'security',
  },
  {
    id: 'audit',
    to: '/admin/audit',
    labelKey: 'admin.tabs.audit',
    icon: Activity,
    group: 'security',
  },
  {
    id: 'tester',
    to: '/admin/tester',
    labelKey: 'admin.tabs.tester',
    icon: FlaskConical,
    group: 'security',
  },
]

export const ADMIN_NAV_GROUPS: readonly { id: AdminNavGroupId; labelKey: string | null }[] = [
  { id: 'overview', labelKey: null },
  { id: 'directory', labelKey: 'admin.nav.groupDirectory' },
  { id: 'applications', labelKey: 'admin.nav.groupApplications' },
  { id: 'integrations', labelKey: 'admin.nav.groupIntegrations' },
  { id: 'security', labelKey: 'admin.nav.groupSecurity' },
]
