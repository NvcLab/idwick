import { lazy, Suspense, useEffect, useMemo, useState, type ReactNode } from 'react'
import { ArrowUpRight, Search, ShieldCheck } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link, useLocation } from 'react-router'
import type { ProfileResponse } from '@/api/client'
import {
  ACCOUNT_NAV_ITEMS,
  buildAccountNavGroups,
  getActiveAccountSection,
  type AccountSectionId,
} from '@/components/layout/workspace-nav'
import { WorkspaceShell } from '@/components/layout/WorkspaceShell'
import { Button, buttonVariants } from '@/components/ui/button'
import { useSessionGuard } from '@/hooks/useSessionGuard'
import { cn } from '@/lib/utils'

const GlobalCommandPalette = lazy(() =>
  import('@/components/command/GlobalCommandPalette').then((m) => ({
    default: m.GlobalCommandPalette,
  })),
)

export type ProfileSectionId = AccountSectionId

export function getActiveProfileSection(pathname: string): ProfileSectionId {
  return getActiveAccountSection(pathname)
}

interface ProfileShellProps {
  profile: ProfileResponse
  sectionCounts?: Partial<Record<ProfileSectionId, number>>
  children: ReactNode
}

export function ProfileShell({ profile, sectionCounts, children }: ProfileShellProps) {
  const { t } = useTranslation()
  const location = useLocation()
  const [commandOpen, setCommandOpen] = useState(false)
  useSessionGuard(true)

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

  const isAdmin = profile.role === 'admin' && !profile.impersonation
  const activeId = getActiveAccountSection(location.pathname)
  const activeItem =
    ACCOUNT_NAV_ITEMS.find((item) => item.id === activeId) ?? ACCOUNT_NAV_ITEMS[0]

  const navGroups = useMemo(
    () => buildAccountNavGroups(t, sectionCounts),
    [t, sectionCounts],
  )

  const headerActions = (
    <>
      {isAdmin ? (
        <Link
          to="/admin"
          className={cn(
            buttonVariants({ variant: 'outline', size: 'sm' }),
            'h-8 gap-1.5 text-xs border-primary/30 bg-primary/8 text-primary hover:bg-primary/15 hover:text-primary',
          )}
        >
          <ShieldCheck className="size-3.5 shrink-0" aria-hidden="true" />
          <span className="hidden sm:inline">{t('nav.openAdminConsole')}</span>
          <ArrowUpRight className="size-3 shrink-0 rtl:-scale-x-100" aria-hidden="true" />
        </Link>
      ) : null}
      <Button
        type="button"
        variant="outline"
        size="sm"
        onClick={() => setCommandOpen(true)}
        className="size-9 sm:h-8 sm:w-auto gap-2 px-0 sm:px-2.5 text-xs text-muted-foreground bg-muted/35 hover:bg-muted/70 hover:text-foreground border-border/80"
        aria-label={t('admin.command.trigger')}
      >
        <Search className="size-3.5 shrink-0" aria-hidden="true" />
        <span className="hidden md:inline">{t('admin.command.trigger')}</span>
        <kbd className="hidden md:inline-flex items-center rounded border bg-background px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
          ⌘K
        </kbd>
      </Button>
      <span className="hidden sm:block h-4 w-px bg-border" aria-hidden="true" />
    </>
  )

  return (
    <>
      <WorkspaceShell
        mode="account"
        profile={profile}
        navGroups={navGroups}
        activeNavId={activeId}
        activeSectionLabel={activeItem ? t(activeItem.labelKey) : t('workspace.nav.overview')}
        workspaceLabel={t('nav.workspaceAccount')}
        homeHref="/profile"
        navAriaLabel={t('profile.title')}
        mobileMenuAriaLabel={t('profile.nav.openMenu')}
        mobileSheetTitle={t('profile.title')}
        mobileSheetDescription={t('profile.subtitle')}
        headerActions={headerActions}
        contentMaxWidthClass="max-w-5xl"
      >
        {children}
      </WorkspaceShell>
      {commandOpen ? (
        <Suspense fallback={null}>
          <GlobalCommandPalette
            profile={profile}
            scope="account"
            open={commandOpen}
            onOpenChange={setCommandOpen}
          />
        </Suspense>
      ) : null}
    </>
  )
}
