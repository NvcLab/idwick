import { useState, type ReactNode } from 'react'
import * as m from 'motion/react-m'
import {
  Activity,
  AppWindow,
  Bot,
  ChevronRight,
  FlaskConical,
  LayoutDashboard,
  LogOut,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  User as UserIcon,
  Users,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link, useLocation } from 'react-router'
import type { ProfileResponse } from '@/api/client'
import { BrandMark } from '@/components/branding/BrandMark'
import { AdminCommandPalette } from '@/components/command/AdminCommandPalette'
import { ThemeLangMenu } from '@/components/layout/ThemeLangMenu'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Button } from '@/components/ui/button'
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
  SheetTrigger,
} from '@/components/ui/sheet'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { useLogout } from '@/hooks/useProfile'
import { safeHttpsUrl } from '@/lib/security'
import { cn } from '@/lib/utils'

interface AdminNavItem {
  id: string
  to: string
  labelKey: string
  icon: typeof LayoutDashboard
  group: 'overview' | 'directory' | 'applications' | 'integrations' | 'security'
}

const ADMIN_NAV_ITEMS: readonly AdminNavItem[] = [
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

const NAV_GROUPS: readonly { id: AdminNavItem['group']; labelKey: string | null }[] = [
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
  const logoutMutation = useLogout()
  const [collapsed, setCollapsed] = useState(false)
  const [mobileOpen, setMobileOpen] = useState(false)
  const [commandOpen, setCommandOpen] = useState(false)

  const activeId = getActiveNavId(location.pathname)
  const activeItem = ADMIN_NAV_ITEMS.find((item) => item.id === activeId) ?? ADMIN_NAV_ITEMS[0]

  const displayName = profile.display_name || profile.username || profile.email || t('common.user')
  const initials = displayName.slice(0, 2).toUpperCase()
  const avatarSrc = safeHttpsUrl(profile.avatar_url)

  const renderNavContent = (isCompact: boolean, onItemClick?: () => void) => (
    <div className="flex h-full flex-col">
      <div
        className={cn(
          'flex h-14 items-center border-b border-sidebar-border px-3',
          onItemClick && 'pr-11',
          isCompact ? 'justify-center' : 'justify-between',
        )}
      >
        <Link to="/admin" onClick={onItemClick} className="min-w-0">
          <BrandMark size="sm" showName={!isCompact} badge={isCompact ? undefined : 'Admin'} />
        </Link>
        {!isCompact && !onItemClick ? (
          <Button
            type="button"
            variant="ghost"
            size="icon-xs"
            onClick={() => setCollapsed(true)}
            aria-label={t('admin.nav.collapseSidebar')}
            title={t('admin.nav.collapseSidebar')}
            className="text-muted-foreground hover:text-foreground"
          >
            <PanelLeftClose className="size-4" aria-hidden="true" />
          </Button>
        ) : null}
      </div>

      <nav aria-label="Admin navigation" className="flex-1 overflow-y-auto px-2.5 py-4 space-y-5">
        {NAV_GROUPS.map((group) => {
          const items = ADMIN_NAV_ITEMS.filter((item) => item.group === group.id)
          return (
            <div key={group.id} className="space-y-1">
              {group.labelKey && !isCompact ? (
                <p className="px-2.5 pb-1 font-mono text-[10px] font-medium uppercase tracking-wider text-muted-foreground/75">
                  {t(group.labelKey)}
                </p>
              ) : null}
              {items.map((item) => {
                const Icon = item.icon
                const isActive = item.id === activeId
                const linkNode = (
                  <Link
                    key={item.id}
                    to={item.to}
                    onClick={onItemClick}
                    aria-current={isActive ? 'page' : undefined}
                    className={cn(
                      'group relative flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm font-medium transition-[color,background-color] duration-150',
                      isCompact && 'justify-center px-0',
                      isActive
                        ? 'text-foreground'
                        : 'text-muted-foreground hover:bg-sidebar-accent/70 hover:text-foreground',
                    )}
                  >
                    {isActive ? (
                      <m.span
                        layoutId={onItemClick ? 'admin-nav-mobile' : 'admin-nav-desktop'}
                        transition={{ type: 'spring', stiffness: 420, damping: 34 }}
                        className="absolute inset-0 rounded-lg bg-sidebar-accent border border-border/70"
                      />
                    ) : null}
                    {isActive ? (
                      <span
                        aria-hidden="true"
                        className="relative z-10 -ml-1 h-4 w-0.5 rounded-full bg-primary"
                      />
                    ) : null}
                    <Icon
                      className={cn(
                        'relative z-10 size-4 shrink-0',
                        isActive ? 'text-primary' : 'text-muted-foreground group-hover:text-foreground',
                      )}
                      aria-hidden="true"
                    />
                    {!isCompact ? (
                      <span className="relative z-10 truncate">{t(item.labelKey)}</span>
                    ) : null}
                  </Link>
                )

                if (isCompact) {
                  return (
                    <Tooltip key={item.id}>
                      <TooltipTrigger render={linkNode} />
                      <TooltipContent side="right">{t(item.labelKey)}</TooltipContent>
                    </Tooltip>
                  )
                }

                return linkNode
              })}
            </div>
          )
        })}
      </nav>

      <div className="border-t border-sidebar-border p-2.5 space-y-1.5">
        {isCompact && !onItemClick ? (
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            onClick={() => setCollapsed(false)}
            aria-label={t('admin.nav.expandSidebar')}
            title={t('admin.nav.expandSidebar')}
            className="w-full text-muted-foreground hover:text-foreground"
          >
            <PanelLeftOpen className="size-4" aria-hidden="true" />
          </Button>
        ) : null}

        <Link
          to="/profile"
          onClick={onItemClick}
          className={cn(
            'flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-xs font-medium text-muted-foreground hover:bg-sidebar-accent hover:text-foreground transition-colors',
            isCompact && 'justify-center px-0',
          )}
          title={t('admin.backToProfile')}
        >
          <UserIcon className="size-4 shrink-0" aria-hidden="true" />
          {!isCompact ? <span className="truncate">{t('admin.backToProfile')}</span> : null}
        </Link>

        <div
          className={cn(
            'flex items-center gap-2.5 rounded-lg bg-muted/45 p-2',
            isCompact && 'justify-center p-1.5',
          )}
        >
          <Avatar className="size-7 shrink-0 ring-1 ring-border">
            {avatarSrc ? <AvatarImage src={avatarSrc} alt={displayName} /> : null}
            <AvatarFallback className="text-[11px] font-medium">{initials}</AvatarFallback>
          </Avatar>
          {!isCompact ? (
            <div className="min-w-0 flex-1">
              <p className="truncate text-xs font-medium text-foreground">{displayName}</p>
              {profile.email ? (
                <p className="truncate text-[11px] text-muted-foreground">{profile.email}</p>
              ) : null}
            </div>
          ) : null}
          {!isCompact ? (
            <Button
              type="button"
              variant="ghost"
              size="icon-xs"
              disabled={logoutMutation.isPending}
              onClick={() => logoutMutation.mutate()}
              aria-label={t('common.signOut')}
              title={t('common.signOut')}
              className="shrink-0 text-muted-foreground hover:text-destructive"
            >
              <LogOut className="size-3.5" aria-hidden="true" />
            </Button>
          ) : null}
        </div>
      </div>
    </div>
  )

  return (
    <div className="min-h-[100dvh] flex bg-background">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded-md focus:bg-background focus:px-3 focus:py-2 focus:text-sm focus:ring-2 focus:ring-ring"
      >
        {t('common.skipToContent')}
      </a>

      {/* Desktop Collapsible Sidebar */}
      <aside
        className={cn(
          'hidden lg:flex shrink-0 flex-col border-r border-sidebar-border bg-sidebar transition-[width] duration-200 ease-out sticky top-0 h-[100dvh]',
          collapsed ? 'w-[68px]' : 'w-[248px]',
        )}
      >
        {renderNavContent(collapsed)}
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-2 sm:gap-3 border-b bg-background/85 px-3 backdrop-blur-md sm:px-6">
          <div className="flex items-center gap-2 sm:gap-2.5 min-w-0 flex-1">
            {/* Mobile Drawer Trigger */}
            <Sheet open={mobileOpen} onOpenChange={setMobileOpen}>
              <SheetTrigger
                render={
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    className="lg:hidden size-9 shrink-0"
                    aria-label={t('admin.nav.openMenu')}
                  />
                }
              >
                <Menu className="size-4" aria-hidden="true" />
              </SheetTrigger>
              <SheetContent side="left" className="w-[264px] max-w-[85vw] p-0 bg-sidebar">
                <SheetHeader className="sr-only">
                  <SheetTitle>{t('admin.title')}</SheetTitle>
                  <SheetDescription>{t('admin.subtitle')}</SheetDescription>
                </SheetHeader>
                {renderNavContent(false, () => setMobileOpen(false))}
              </SheetContent>
            </Sheet>

            {/* Breadcrumbs */}
            <nav aria-label="Breadcrumb" className="flex items-center gap-1.5 text-sm min-w-0">
              <Link
                to="/admin"
                className="hidden sm:inline text-muted-foreground hover:text-foreground transition-colors shrink-0"
              >
                {t('common.admin')}
              </Link>
              <ChevronRight
                className="hidden sm:block size-3.5 text-muted-foreground/60 shrink-0"
                aria-hidden="true"
              />
              <span className="font-medium text-foreground truncate">
                {activeItem ? t(activeItem.labelKey) : t('admin.nav.overview')}
              </span>
            </nav>
          </div>

          <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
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
            <ThemeLangMenu />
          </div>
        </header>

        <main
          id="main-content"
          className="flex-1 mx-auto w-full max-w-7xl min-w-0 px-3 py-5 sm:px-6 sm:py-8"
        >
          {children}
        </main>
      </div>

      <AdminCommandPalette open={commandOpen} onOpenChange={setCommandOpen} />
    </div>
  )
}
