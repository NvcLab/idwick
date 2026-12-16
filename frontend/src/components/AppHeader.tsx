import { LogOut, Shield, User as UserIcon } from 'lucide-react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Link, useLocation, useNavigate } from 'react-router'
import { api, type ProfileResponse } from '@/api/client'
import { ThemeAndLangControls } from '@/components/AuthCardShell'
import { Button, buttonVariants } from '@/components/ui/button'
import { useBranding } from '@/lib/branding-context'
import { cn } from '@/lib/utils'

interface AppHeaderProps {
  profile: ProfileResponse
}

export function AppHeader({ profile }: AppHeaderProps) {
  const { t } = useTranslation()
  const { config, logoSrc } = useBranding()
  const location = useLocation()
  const navigate = useNavigate()
  const queryClient = useQueryClient()

  const logoutMutation = useMutation({
    mutationFn: async () => {
      await api.POST('/api/v1/auth/logout')
    },
    onSettled: () => {
      queryClient.clear()
      void navigate('/login', { replace: true })
    },
  })

  const isAdmin = profile.role === 'admin'
  const onProfile = location.pathname.startsWith('/profile')
  const onAdmin = location.pathname.startsWith('/admin')

  return (
    <header className="sticky top-0 z-20 border-b bg-background/95 backdrop-blur">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded-md focus:bg-background focus:px-3 focus:py-2 focus:text-sm focus:ring-2 focus:ring-ring"
      >
        {t('common.skipToContent')}
      </a>
      <div className="mx-auto flex h-14 max-w-6xl items-center justify-between px-4 sm:px-6">
        <div className="flex items-center gap-6">
          <Link to="/profile" className="flex items-center gap-2.5">
            <img
              src={logoSrc}
              alt={config.brand_name}
              width={28}
              height={28}
              className="size-7 rounded-md object-contain"
            />
            <span className="font-semibold tracking-tight" translate="no">
              {config.brand_name}
            </span>
          </Link>
          <nav aria-label="Main navigation" className="flex items-center gap-1">
            <Link
              to="/profile"
              aria-current={onProfile ? 'page' : undefined}
              className={cn(
                buttonVariants({ variant: onProfile ? 'secondary' : 'ghost', size: 'sm' }),
                'h-8',
              )}
            >
              <UserIcon data-icon="inline-start" aria-hidden="true" />
              {t('common.profile')}
            </Link>
            {isAdmin ? (
              <Link
                to="/admin"
                aria-current={onAdmin ? 'page' : undefined}
                className={cn(
                  buttonVariants({ variant: onAdmin ? 'secondary' : 'ghost', size: 'sm' }),
                  'h-8',
                )}
              >
                <Shield data-icon="inline-start" aria-hidden="true" />
                {t('common.admin')}
              </Link>
            ) : null}
          </nav>
        </div>

        <div className="flex items-center gap-2">
          <ThemeAndLangControls />
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-8"
            disabled={logoutMutation.isPending}
            onClick={() => logoutMutation.mutate()}
          >
            <LogOut data-icon="inline-start" aria-hidden="true" />
            {t('common.signOut')}
          </Button>
        </div>
      </div>
    </header>
  )
}
