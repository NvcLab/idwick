import { lazy, Suspense, useEffect, useMemo, useState, type ReactNode } from 'react'
import { Search } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useLocation } from 'react-router'
import type { ProfileResponse } from '@/api/client'
import {
  buildUnifiedNavGroups,
  getActiveWorkspaceNavId,
  UNIFIED_NAV_ITEMS,
} from '@/components/layout/workspace-nav'
import { WorkspaceShell } from '@/components/layout/WorkspaceShell'
import { Button } from '@/components/ui/button'
import { useSessionGuard } from '@/hooks/useSessionGuard'

const GlobalCommandPalette = lazy(() =>
  import('@/components/command/GlobalCommandPalette').then((m) => ({
    default: m.GlobalCommandPalette,
  })),
)

interface UnifiedWorkspaceShellProps {
  profile: ProfileResponse
  sectionCounts?: Partial<Record<string, number>>
  children: ReactNode
}

export function UnifiedWorkspaceShell({
  profile,
  sectionCounts,
  children,
}: UnifiedWorkspaceShellProps) {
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
  const activeId = getActiveWorkspaceNavId(location.pathname)
  const activeItem =
    UNIFIED_NAV_ITEMS.find((item) => item.id === activeId) ?? UNIFIED_NAV_ITEMS[0]

  const navGroups = useMemo(
    () => buildUnifiedNavGroups(profile, t, sectionCounts),
    [profile, t, sectionCounts],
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
        mode={isAdmin ? 'admin' : 'account'}
        profile={profile}
        navGroups={navGroups}
        activeNavId={activeId}
        activeSectionLabel={activeItem ? t(activeItem.labelKey) : t('workspace.nav.overview')}
        workspaceLabel={t('nav.workspaceConsole')}
        homeHref="/overview"
        navAriaLabel={t('nav.workspaceConsole')}
        mobileMenuAriaLabel={t('admin.nav.openMenu')}
        mobileSheetTitle={t('nav.workspaceConsole')}
        mobileSheetDescription={isAdmin ? t('admin.subtitle') : t('profile.subtitle')}
        headerActions={headerActions}
        contentMaxWidthClass="max-w-7xl"
      >
        {children}
      </WorkspaceShell>
      {commandOpen ? (
        <Suspense fallback={null}>
          <GlobalCommandPalette
            profile={profile}
            open={commandOpen}
            onOpenChange={setCommandOpen}
          />
        </Suspense>
      ) : null}
    </>
  )
}
