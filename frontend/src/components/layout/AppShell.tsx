import type { ReactNode } from 'react'
import { LogOut, Shield, User as UserIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link, useLocation } from 'react-router'
import type { ProfileResponse } from '@/api/client'
import { BrandMark } from '@/components/branding/BrandMark'
import { ThemeLangMenu } from '@/components/layout/ThemeLangMenu'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Button, buttonVariants } from '@/components/ui/button'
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
import { safeHttpsUrl } from '@/lib/security'
import { cn } from '@/lib/utils'

interface AppShellProps {
  profile: ProfileResponse
  children: ReactNode
}

export function AppShell({ profile, children }: AppShellProps) {
  const { t } = useTranslation()
  const location = useLocation()
  const logoutMutation = useLogout()

  const isAdmin = profile.role === 'admin'
  const onProfile = location.pathname.startsWith('/profile')
  const onAdmin = location.pathname.startsWith('/admin')

  const displayName = profile.display_name || profile.username || profile.email || t('common.user')
  const initials = displayName.slice(0, 2).toUpperCase()
  const avatarSrc = safeHttpsUrl(profile.avatar_url)

  return (
    <div className="min-h-[100dvh] flex flex-col bg-background">
      <header className="sticky top-0 z-30 border-b bg-background/85 backdrop-blur-md">
        <a
          href="#main-content"
          className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded-md focus:bg-background focus:px-3 focus:py-2 focus:text-sm focus:ring-2 focus:ring-ring"
        >
          {t('common.skipToContent')}
        </a>
        <div className="mx-auto flex h-14 max-w-6xl items-center justify-between gap-3 px-4 sm:px-6">
          <div className="flex items-center gap-4 sm:gap-6 min-w-0">
            <Link to="/profile" className="shrink-0">
              <BrandMark size="sm" />
            </Link>
            <nav aria-label="Main navigation" className="flex items-center gap-1">
              <Link
                to="/profile"
                aria-current={onProfile ? 'page' : undefined}
                className={cn(
                  buttonVariants({ variant: onProfile ? 'secondary' : 'ghost', size: 'sm' }),
                  'h-8 px-2.5 sm:px-3',
                )}
              >
                <UserIcon className="size-3.5" aria-hidden="true" />
                <span className="hidden xs:inline sm:inline">{t('common.profile')}</span>
              </Link>
              {isAdmin ? (
                <Link
                  to="/admin"
                  aria-current={onAdmin ? 'page' : undefined}
                  className={cn(
                    buttonVariants({ variant: onAdmin ? 'secondary' : 'ghost', size: 'sm' }),
                    'h-8 px-2.5 sm:px-3',
                  )}
                >
                  <Shield className="size-3.5" aria-hidden="true" />
                  <span className="hidden xs:inline sm:inline">{t('common.admin')}</span>
                </Link>
              ) : null}
            </nav>
          </div>

          <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
            <ThemeLangMenu />

            <DropdownMenu>
              <DropdownMenuTrigger
                render={
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="h-8 gap-2 rounded-full pl-1 pr-2 sm:pr-2.5"
                    aria-label={displayName}
                  />
                }
              >
                <Avatar className="size-6 ring-1 ring-border">
                  {avatarSrc ? <AvatarImage src={avatarSrc} alt={displayName} /> : null}
                  <AvatarFallback className="text-[11px] font-medium">{initials}</AvatarFallback>
                </Avatar>
                <span className="hidden md:inline max-w-[140px] truncate text-xs font-medium">
                  {displayName}
                </span>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-56">
                <DropdownMenuGroup>
                  <DropdownMenuLabel className="font-normal">
                    <div className="flex flex-col gap-0.5">
                      <span className="text-sm font-medium truncate">{displayName}</span>
                      {profile.email ? (
                        <span className="text-xs text-muted-foreground truncate">
                          {profile.email}
                        </span>
                      ) : null}
                    </div>
                  </DropdownMenuLabel>
                </DropdownMenuGroup>
                <DropdownMenuSeparator />
                {isAdmin ? (
                  <DropdownMenuItem
                    render={<Link to="/admin" />}
                    className="flex items-center gap-2"
                  >
                    <Shield className="size-3.5 text-muted-foreground" aria-hidden="true" />
                    {t('common.admin')}
                  </DropdownMenuItem>
                ) : null}
                <DropdownMenuItem
                  disabled={logoutMutation.isPending}
                  onClick={() => logoutMutation.mutate()}
                  className="flex items-center gap-2 text-destructive focus:text-destructive"
                >
                  <LogOut className="size-3.5" aria-hidden="true" />
                  {t('common.signOut')}
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </div>
      </header>

      <main id="main-content" className="flex-1 mx-auto w-full max-w-6xl px-4 py-6 sm:px-6 sm:py-8">
        {children}
      </main>
    </div>
  )
}
