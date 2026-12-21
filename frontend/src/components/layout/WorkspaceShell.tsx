import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { AnimatePresence } from 'motion/react'
import * as m from 'motion/react-m'
import {
  ChevronRight,
  LogOut,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  ShieldCheck,
  User as UserIcon,
  type LucideIcon,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'
import type { ProfileResponse } from '@/api/client'
import { BrandMark } from '@/components/branding/BrandMark'
import { ImpersonationBanner } from '@/components/layout/ImpersonationBanner'
import { ThemeLangMenu } from '@/components/layout/ThemeLangMenu'
import { SPRING_SNAPPY } from '@/components/motion/motion-tokens'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Badge } from '@/components/ui/badge'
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

const SIDEBAR_STORAGE_KEY = 'idwick_sidebar_collapsed'

function readStoredSidebarCollapsed(): boolean {
  try {
    return window.localStorage.getItem(SIDEBAR_STORAGE_KEY) === '1'
  } catch {
    return false
  }
}

export type WorkspaceMode = 'account' | 'admin'

export interface WorkspaceNavItem {
  id: string
  to: string
  label: string
  icon: LucideIcon
  count?: number
}

export interface WorkspaceNavGroup {
  id: string
  label?: string | null
  items: readonly WorkspaceNavItem[]
}

export interface WorkspaceShellProps {
  mode: WorkspaceMode
  profile: ProfileResponse
  navGroups: readonly WorkspaceNavGroup[]
  activeNavId: string
  activeSectionLabel: string
  workspaceLabel: string
  homeHref: string
  navAriaLabel: string
  mobileMenuAriaLabel: string
  mobileSheetTitle: string
  mobileSheetDescription: string
  headerActions?: ReactNode
  contentMaxWidthClass?: string
  children: ReactNode
}

export function WorkspaceShell({
  mode,
  profile,
  navGroups,
  activeNavId,
  activeSectionLabel,
  workspaceLabel,
  homeHref,
  navAriaLabel,
  mobileMenuAriaLabel,
  mobileSheetTitle,
  mobileSheetDescription,
  headerActions,
  contentMaxWidthClass = 'max-w-6xl',
  children,
}: WorkspaceShellProps) {
  const { t } = useTranslation()
  const logoutMutation = useLogout()
  const [collapsed, setCollapsed] = useState<boolean>(readStoredSidebarCollapsed)
  const [mobileOpen, setMobileOpen] = useState(false)

  const toggleSidebar = useCallback(() => {
    setCollapsed((prev) => {
      const next = !prev
      try {
        window.localStorage.setItem(SIDEBAR_STORAGE_KEY, next ? '1' : '0')
      } catch {
        // Ignore storage errors in restricted browsing modes.
      }
      return next
    })
  }, [])

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'b') {
        const target = event.target as HTMLElement | null
        if (
          target &&
          (target.tagName === 'INPUT' ||
            target.tagName === 'TEXTAREA' ||
            target.isContentEditable)
        ) {
          return
        }
        event.preventDefault()
        toggleSidebar()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [toggleSidebar])

  const isAdmin = profile.role === 'admin'
  const displayName = profile.display_name || profile.username || profile.email || t('common.user')
  const secondaryIdentity = profile.email ?? (profile.username ? `@${profile.username}` : null)
  const initials = displayName.slice(0, 2).toUpperCase()
  const avatarSrc = safeHttpsUrl(profile.avatar_url)
  const sidebarToggleLabel = collapsed
    ? t('admin.nav.expandSidebar')
    : t('admin.nav.collapseSidebar')

  const renderModeSwitcher = (isCompact: boolean, onItemClick?: () => void) => {
    if (!isAdmin) return null

    if (isCompact) {
      const targetMode: WorkspaceMode = mode === 'admin' ? 'account' : 'admin'
      const targetHref = targetMode === 'admin' ? '/admin' : '/profile'
      const targetLabel =
        targetMode === 'admin' ? t('nav.workspaceAdmin') : t('nav.workspaceAccount')
      const TargetIcon = targetMode === 'admin' ? ShieldCheck : UserIcon

      return (
        <div className="border-b border-sidebar-border px-2.5 py-2.5 flex justify-center shrink-0">
          <Tooltip>
            <TooltipTrigger
              render={
                <Link
                  to={targetHref}
                  onClick={onItemClick}
                  aria-label={`${t('nav.switchWorkspace')}: ${targetLabel}`}
                  className="flex size-9 items-center justify-center rounded-lg border border-border/70 bg-muted/45 text-muted-foreground hover:bg-sidebar-accent hover:text-primary transition-colors"
                >
                  <TargetIcon className="size-4 shrink-0" aria-hidden="true" />
                </Link>
              }
            />
            <TooltipContent side="right">
              {t('nav.switchWorkspace')}: {targetLabel}
            </TooltipContent>
          </Tooltip>
        </div>
      )
    }

    return (
      <div className="border-b border-sidebar-border px-2.5 py-2.5 shrink-0">
        <nav
          aria-label={t('nav.switchWorkspace')}
          className="grid grid-cols-2 gap-1 rounded-lg border border-border/60 bg-muted/45 p-1"
        >
          <Link
            to="/profile"
            onClick={onItemClick}
            aria-current={mode === 'account' ? 'true' : undefined}
            className={cn(
              'flex items-center justify-center gap-1.5 rounded-md px-2 py-1.5 text-xs font-medium transition-[color,background-color,box-shadow] duration-150',
              mode === 'account'
                ? 'bg-card text-foreground shadow-2xs ring-1 ring-border/70'
                : 'text-muted-foreground hover:text-foreground',
            )}
          >
            <UserIcon
              className={cn('size-3.5 shrink-0', mode === 'account' && 'text-primary')}
              aria-hidden="true"
            />
            <span className="truncate">{t('nav.workspaceAccount')}</span>
          </Link>
          <Link
            to="/admin"
            onClick={onItemClick}
            aria-current={mode === 'admin' ? 'true' : undefined}
            className={cn(
              'flex items-center justify-center gap-1.5 rounded-md px-2 py-1.5 text-xs font-medium transition-[color,background-color,box-shadow] duration-150',
              mode === 'admin'
                ? 'bg-card text-foreground shadow-2xs ring-1 ring-border/70'
                : 'text-muted-foreground hover:text-foreground',
            )}
          >
            <ShieldCheck
              className={cn('size-3.5 shrink-0', mode === 'admin' && 'text-primary')}
              aria-hidden="true"
            />
            <span className="truncate">{t('nav.workspaceAdmin')}</span>
          </Link>
        </nav>
      </div>
    )
  }

  const renderNavContent = (isCompact: boolean, onItemClick?: () => void) => (
    <div className="flex h-full flex-col overflow-hidden">
      {/* Unified h-14 Brand Bar */}
      <div
        className={cn(
          'flex h-14 items-center border-b border-sidebar-border px-3 shrink-0',
          onItemClick && 'pr-11',
          isCompact ? 'justify-center' : 'justify-between',
        )}
      >
        <Link to={homeHref} onClick={onItemClick} className="min-w-0">
          <BrandMark size="sm" showName={!isCompact} />
        </Link>
      </div>

      {/* Unified Mode Switcher (Admin users only) */}
      {renderModeSwitcher(isCompact, onItemClick)}

      {/* Unified Grouped Navigation */}
      <nav
        aria-label={navAriaLabel}
        className="flex-1 overflow-y-auto overflow-x-hidden px-2.5 py-4 space-y-5"
      >
        {navGroups.map((group) => (
          <div key={group.id} className="space-y-1">
            {group.label && !isCompact ? (
              <p className="px-2.5 pb-1 font-mono text-[10px] font-medium uppercase tracking-wider text-muted-foreground/75 truncate">
                {group.label}
              </p>
            ) : null}
            {group.items.map((item) => {
              const Icon = item.icon
              const isActive = item.id === activeNavId
              const linkNode = (
                <Link
                  key={item.id}
                  to={item.to}
                  onClick={onItemClick}
                  aria-current={isActive ? 'page' : undefined}
                  className={cn(
                    'group relative flex items-center justify-between gap-2.5 rounded-lg px-2.5 min-h-[44px] lg:min-h-0 py-2 text-sm font-medium transition-[color,background-color] duration-150',
                    isCompact && 'justify-center px-0',
                    isActive
                      ? 'text-foreground'
                      : 'text-muted-foreground hover:bg-sidebar-accent/70 hover:text-foreground',
                  )}
                >
                  {isActive ? (
                    <m.span
                      layoutId={
                        onItemClick
                          ? `workspace-nav-mobile-${mode}`
                          : `workspace-nav-desktop-${mode}`
                      }
                      transition={SPRING_SNAPPY}
                      className="absolute inset-0 rounded-lg bg-sidebar-accent border border-border/70"
                    />
                  ) : null}
                  <span className="relative z-10 flex items-center gap-2.5 min-w-0">
                    {isActive ? (
                      <span
                        aria-hidden="true"
                        className={cn(
                          'h-4 w-0.5 rounded-full bg-primary shrink-0',
                          !isCompact && '-ml-1',
                        )}
                      />
                    ) : null}
                    <Icon
                      className={cn(
                        'size-4 shrink-0',
                        isActive
                          ? 'text-primary'
                          : 'text-muted-foreground group-hover:text-foreground',
                      )}
                      aria-hidden="true"
                    />
                    {!isCompact ? <span className="truncate">{item.label}</span> : null}
                  </span>
                  {!isCompact && typeof item.count === 'number' ? (
                    <span
                      className={cn(
                        'relative z-10 shrink-0 rounded-md px-1.5 py-0.5 font-mono text-[10px] tabular-nums',
                        isActive
                          ? 'bg-primary/15 text-primary'
                          : 'bg-muted text-muted-foreground',
                      )}
                    >
                      {item.count}
                    </span>
                  ) : null}
                </Link>
              )

              if (isCompact) {
                return (
                  <Tooltip key={item.id}>
                    <TooltipTrigger render={linkNode} />
                    <TooltipContent side="right">{item.label}</TooltipContent>
                  </Tooltip>
                )
              }

              return linkNode
            })}
          </div>
        ))}
      </nav>

      {/* Unified Bottom Pinned User Identity Card */}
      <div className="border-t border-sidebar-border p-2.5 shrink-0">
        <div
          className={cn(
            'flex items-center gap-2.5 rounded-lg border border-border/50 bg-muted/45 p-2 min-w-0',
            isCompact && 'flex-col justify-center gap-1.5 p-1.5',
          )}
        >
          <Avatar className="size-7 shrink-0 ring-1 ring-border">
            {avatarSrc ? <AvatarImage src={avatarSrc} alt={displayName} /> : null}
            <AvatarFallback className="text-[11px] font-medium">{initials}</AvatarFallback>
          </Avatar>
          {!isCompact ? (
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-1.5 min-w-0">
                <p className="truncate text-xs font-semibold text-foreground">{displayName}</p>
                <Badge
                  variant={isAdmin ? 'default' : 'secondary'}
                  className={cn(
                    'px-1.5 py-0 text-[10px] leading-4 shrink-0',
                    isAdmin &&
                      'bg-primary/14 text-primary border border-primary/25 hover:bg-primary/14',
                  )}
                >
                  {t(`admin.users.role.${profile.role}`, { defaultValue: profile.role })}
                </Badge>
              </div>
              {secondaryIdentity ? (
                <p
                  className="truncate text-[11px] text-muted-foreground font-mono"
                  translate="no"
                >
                  {secondaryIdentity}
                </p>
              ) : null}
            </div>
          ) : null}
          {isCompact ? (
            <Tooltip>
              <TooltipTrigger
                render={
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-xs"
                    disabled={logoutMutation.isPending}
                    onClick={() => logoutMutation.mutate()}
                    aria-label={t('common.signOut')}
                    className="shrink-0 text-muted-foreground hover:text-destructive"
                  >
                    <LogOut className="size-3.5" aria-hidden="true" />
                  </Button>
                }
              />
              <TooltipContent side="right">{t('common.signOut')}</TooltipContent>
            </Tooltip>
          ) : (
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
          )}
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

      {/* Desktop Collapsible Sidebar (shared width & persistence across Account and Admin) */}
      <m.aside
        initial={false}
        animate={{ width: collapsed ? 68 : 248 }}
        transition={SPRING_SNAPPY}
        className="hidden lg:flex shrink-0 flex-col border-r border-sidebar-border bg-sidebar sticky top-0 h-[100dvh] overflow-hidden"
      >
        {renderNavContent(collapsed)}
      </m.aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-2 sm:gap-3 border-b border-border/80 bg-background/85 backdrop-blur-md px-3 isolate [transform:translateZ(0)] [backface-visibility:hidden] sm:px-6">
          <div className="flex items-center gap-2 sm:gap-2.5 min-w-0 flex-1">
            {/* Mobile Drawer Trigger */}
            <Sheet open={mobileOpen} onOpenChange={setMobileOpen}>
              <SheetTrigger
                render={
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    className="lg:hidden size-11 sm:size-9 -ml-1.5 sm:ml-0 shrink-0"
                    aria-label={mobileMenuAriaLabel}
                  />
                }
              >
                <Menu className="size-5 sm:size-4" aria-hidden="true" />
              </SheetTrigger>
              <SheetContent side="left" className="w-[272px] max-w-[85vw] p-0 bg-sidebar">
                <SheetHeader className="sr-only">
                  <SheetTitle>{mobileSheetTitle}</SheetTitle>
                  <SheetDescription>{mobileSheetDescription}</SheetDescription>
                </SheetHeader>
                {renderNavContent(false, () => setMobileOpen(false))}
              </SheetContent>
            </Sheet>

            {/* Desktop Persistent Sidebar Toggle (⌘B) */}
            <Tooltip>
              <TooltipTrigger
                render={
                  <Button
                    type="button"
                    variant="outline"
                    size="icon-sm"
                    onClick={toggleSidebar}
                    aria-label={sidebarToggleLabel}
                    aria-expanded={!collapsed}
                    className="hidden lg:inline-flex size-8 shrink-0 border-border/80 bg-muted/30 text-muted-foreground hover:bg-muted/70 hover:text-foreground active:scale-[0.96] transition-[transform,background-color,color] duration-150"
                  />
                }
              >
                <AnimatePresence mode="wait" initial={false}>
                  {collapsed ? (
                    <m.span
                      key="expand"
                      initial={{ opacity: 0, scale: 0.8 }}
                      animate={{ opacity: 1, scale: 1 }}
                      exit={{ opacity: 0, scale: 0.8 }}
                      transition={{ duration: 0.14 }}
                      className="inline-flex"
                    >
                      <PanelLeftOpen className="size-4" aria-hidden="true" />
                    </m.span>
                  ) : (
                    <m.span
                      key="collapse"
                      initial={{ opacity: 0, scale: 0.8 }}
                      animate={{ opacity: 1, scale: 1 }}
                      exit={{ opacity: 0, scale: 0.8 }}
                      transition={{ duration: 0.14 }}
                      className="inline-flex"
                    >
                      <PanelLeftClose className="size-4" aria-hidden="true" />
                    </m.span>
                  )}
                </AnimatePresence>
              </TooltipTrigger>
              <TooltipContent side="bottom" align="start" className="flex items-center gap-2">
                <span>{sidebarToggleLabel}</span>
                <kbd className="rounded border border-border/70 bg-background/60 px-1 py-0.5 font-mono text-[10px] text-muted-foreground">
                  ⌘B
                </kbd>
              </TooltipContent>
            </Tooltip>

            <span className="hidden lg:block h-4 w-px bg-border shrink-0" aria-hidden="true" />

            {/* Clean Breadcrumb */}
            <nav aria-label="Breadcrumb" className="flex items-center gap-1.5 text-sm min-w-0">
              <Link
                to={homeHref}
                className="hidden sm:inline text-muted-foreground hover:text-foreground transition-colors shrink-0"
              >
                {workspaceLabel}
              </Link>
              <ChevronRight
                className="hidden sm:block size-3.5 text-muted-foreground/60 shrink-0"
                aria-hidden="true"
              />
              <span className="font-medium text-foreground truncate">{activeSectionLabel}</span>
            </nav>
          </div>

          <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
            {headerActions}
            <ThemeLangMenu />
          </div>
        </header>

        <ImpersonationBanner profile={profile} />

        <main
          id="main-content"
          className={cn(
            'flex-1 mx-auto w-full min-w-0 px-4 py-6 sm:px-6 sm:py-8',
            contentMaxWidthClass,
          )}
        >
          {children}
        </main>
      </div>
    </div>
  )
}
