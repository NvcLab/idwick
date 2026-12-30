import { lazy, Suspense, useEffect, useMemo, useState, type ReactNode } from 'react'
import { LogOut, Search, Shield, User as UserIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link, useLocation } from 'react-router'
import type { ProfileResponse } from '@/api/client'
import {
  ADMIN_CONSOLE_NAV_ITEMS,
  buildAdminNavGroups,
  getActiveAdminSection,
} from '@/components/layout/workspace-nav'
import { WorkspaceShell } from '@/components/layout/WorkspaceShell'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { useLogout } from '@/hooks/useProfile'
import { useSessionGuard } from '@/hooks/useSessionGuard'
import { useBranding } from '@/lib/branding-context'
import { resolveRuntimeEnvironment } from '@/lib/environment'
import { safeHttpsUrl } from '@/lib/security'

const GlobalCommandPalette = lazy(() =>
  import('@/components/command/GlobalCommandPalette').then((m) => ({
    default: m.GlobalCommandPalette,
  })),
)

interface AdminShellProps {
  profile: ProfileResponse
  children: ReactNode
}

export function AdminShell({ profile, children }: AdminShellProps) {
  const { t } = useTranslation()
  const { config } = useBranding()
  const location = useLocation()
  const logoutMutation = useLogout()
  const [commandOpen, setCommandOpen] = useState(false)
  useSessionGuard(true)
  const isDev = resolveRuntimeEnvironment(config.environment, config.issuer) === 'development'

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

  const activeId = getActiveAdminSection(location.pathname)
  const activeItem =
    ADMIN_CONSOLE_NAV_ITEMS.find((item) => item.id === activeId) ?? ADMIN_CONSOLE_NAV_ITEMS[0]

  const navGroups = useMemo(() => buildAdminNavGroups(t, isDev), [t, isDev])

  const displayName = profile.display_name || profile.username || profile.email || t('common.user')
  const initials = displayName.slice(0, 2).toUpperCase()
  const avatarSrc = safeHttpsUrl(profile.avatar_url)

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

      <DropdownMenu>
        <DropdownMenuTrigger
          render={
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-8 gap-2 rounded-full ps-1 pe-1.5 sm:pe-2.5"
              aria-label={t('nav.accountMenu')}
            />
          }
        >
          <Avatar className="size-6 ring-1 ring-border">
            {avatarSrc ? <AvatarImage src={avatarSrc} alt={displayName} /> : null}
            <AvatarFallback className="text-[10px] font-medium">{initials}</AvatarFallback>
          </Avatar>
          <span className="hidden md:inline max-w-[120px] truncate text-xs font-medium">
            {displayName}
          </span>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-56">
          <DropdownMenuGroup>
            <DropdownMenuLabel className="font-normal">
              <div className="flex flex-col gap-0.5">
                <span className="text-xs font-semibold truncate text-foreground">
                  {displayName}
                </span>
                {profile.email ? (
                  <span dir="ltr" translate="no" className="text-[11px] font-mono text-muted-foreground truncate">
                    {profile.email}
                  </span>
                ) : null}
              </div>
            </DropdownMenuLabel>
          </DropdownMenuGroup>
          <DropdownMenuSeparator />
          <DropdownMenuItem render={<Link to="/profile" />} className="flex items-center gap-2">
            <UserIcon className="size-3.5 text-muted-foreground" aria-hidden="true" />
            {t('admin.backToProfile')}
          </DropdownMenuItem>
          <DropdownMenuItem
            render={<Link to="/profile/security" />}
            className="flex items-center gap-2"
          >
            <Shield className="size-3.5 text-muted-foreground" aria-hidden="true" />
            {t('profile.sections.security')}
          </DropdownMenuItem>
          <DropdownMenuSeparator />
          <DropdownMenuItem
            disabled={logoutMutation.isPending}
            onClick={() => logoutMutation.mutate()}
            className="flex items-center gap-2 text-destructive focus:text-destructive"
          >
            <LogOut className="size-3.5 rtl:rotate-180" aria-hidden="true" />
            {t('common.signOut')}
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>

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
        navAriaLabel={t('nav.workspaceAdmin')}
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
          <GlobalCommandPalette
            profile={profile}
            scope="admin"
            open={commandOpen}
            onOpenChange={setCommandOpen}
          />
        </Suspense>
      ) : null}
    </>
  )
}
