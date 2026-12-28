import { lazy, Suspense, useEffect, useMemo, useState, type ReactNode } from 'react'
import {
  Activity,
  AppWindow,
  Bot,
  FlaskConical,
  LayoutDashboard,
  Mail,
  Search,
  Users,
  Webhook,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useLocation } from 'react-router'
import type { ProfileResponse } from '@/api/client'
import {
  WorkspaceShell,
  type WorkspaceNavGroup,
} from '@/components/layout/WorkspaceShell'
import { Button } from '@/components/ui/button'

const AdminCommandPalette = lazy(() =>
  import('@/components/command/AdminCommandPalette').then((m) => ({
    default: m.AdminCommandPalette,
  })),
)

interface AdminNavItemConfig {
  id: string
  to: string
  labelKey: string
  icon: typeof LayoutDashboard
  group: 'overview' | 'directory' | 'applications' | 'integrations' | 'security'
}

const ADMIN_NAV_ITEMS: readonly AdminNavItemConfig[] = [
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

const NAV_GROUPS: readonly { id: AdminNavItemConfig['group']; labelKey: string | null }[] = [
  { id: 'overview', labelKey: null },
  { id: 'directory', labelKey: 'admin.nav.groupDirectory' },
  { id: 'applications', labelKey: 'admin.nav.groupApplications' },
  { id: 'integrations', labelKey: 'admin.nav.groupIntegrations' },
  { id: 'security', labelKey: 'admin.nav.groupSecurity' },
]

function getActiveNavId(pathname: string): string {
  if (pathname.startsWith('/admin/clients')) return 'clients'
  if (pathname.startsWith('/admin/users')) return 'users'
  if (pathname.startsWith('/admin/audit')) return 'audit'
  if (pathname.startsWith('/admin/telegram-bots')) return 'telegram-bots'
  if (pathname.startsWith('/admin/email')) return 'email'
  if (pathname.startsWith('/admin/webhooks')) return 'webhooks'
  if (pathname.startsWith('/admin/tester')) return 'tester'
  return 'overview'
}

interface AdminShellProps {
  profile: ProfileResponse
  children: ReactNode
}

export function AdminShell({ profile, children }: AdminShellProps) {
  const { t } = useTranslation()
  const location = useLocation()
  const [commandOpen, setCommandOpen] = useState(false)

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        setCommandOpen((prev) => !prev)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])

  const activeId = getActiveNavId(location.pathname)
  const activeItem = ADMIN_NAV_ITEMS.find((item) => item.id === activeId) ?? ADMIN_NAV_ITEMS[0]

  const navGroups = useMemo<WorkspaceNavGroup[]>(
    () =>
      NAV_GROUPS.map((group) => ({
        id: group.id,
        label: group.labelKey ? t(group.labelKey) : null,
        items: ADMIN_NAV_ITEMS.filter((item) => item.group === group.id).map((item) => ({
          id: item.id,
          to: item.to,
          label: t(item.labelKey),
          icon: item.icon,
        })),
      })),
    [t],
  )

  const headerActions = (
    <>
      <Button
        type="button"
        variant="outline"
        size="sm"
        onClick={() => setCommandOpen(true)}
        className="size-9 sm:h-8 sm:w-auto gap-2 px-0 sm:px-2.5 text-xs text-muted-foreground bg-muted/35 hover:bg-muted/70 hover:text-foreground border-border/80"
        aria-label={t('admin.command.trigger')}
      >
        <Search className="size-3.5 shrink-0" aria-hidden="true" />
        <span className="hidden sm:inline">{t('admin.command.trigger')}</span>
        <kbd className="hidden sm:inline-flex items-center rounded border bg-background px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
          ⌘K
        </kbd>
      </Button>
      <span className="hidden sm:block h-4 w-px bg-border" aria-hidden="true" />
    </>
  )

  return (
    <>
      <WorkspaceShell
        mode="admin"
        profile={profile}
        navGroups={navGroups}
        activeNavId={activeId}
        activeSectionLabel={activeItem ? t(activeItem.labelKey) : t('admin.nav.overview')}
        workspaceLabel={t('nav.workspaceAdmin')}
        homeHref="/admin"
        navAriaLabel="Admin navigation"
        mobileMenuAriaLabel={t('admin.nav.openMenu')}
        mobileSheetTitle={t('admin.title')}
        mobileSheetDescription={t('admin.subtitle')}
        headerActions={headerActions}
        contentMaxWidthClass="max-w-7xl"
      >
        {children}
      </WorkspaceShell>
      {commandOpen ? (
        <Suspense fallback={null}>
          <AdminCommandPalette open={commandOpen} onOpenChange={setCommandOpen} />
        </Suspense>
      ) : null}
    </>
  )
}
