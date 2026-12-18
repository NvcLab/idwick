import { ArrowUpRight } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type { ProviderInfoDto } from '@/api/client'
import { ProviderIcon } from '@/components/branding/ProviderIcon'
import { StaggerGroup, StaggerItem } from '@/components/motion/MotionPrimitives'
import { buttonVariants } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { cn } from '@/lib/utils'

interface OAuthProviderListProps {
  providers: ProviderInfoDto[] | undefined
  isLoading: boolean
  returnTo: string | null
  hasFallbackAuth: boolean
}

export function OAuthProviderList({
  providers,
  isLoading,
  returnTo,
  hasFallbackAuth,
}: OAuthProviderListProps) {
  const { t } = useTranslation()

  if (isLoading) {
    return (
      <div className="flex flex-col gap-2.5">
        <Skeleton className="h-11 w-full rounded-lg" />
        <Skeleton className="h-11 w-full rounded-lg" />
      </div>
    )
  }

  if (!providers || providers.length === 0) {
    if (hasFallbackAuth) return null
    return (
      <p className="rounded-lg border border-dashed bg-muted/20 px-4 py-6 text-center text-sm text-muted-foreground">
        {t('login.noProviders')}
      </p>
    )
  }

  return (
    <StaggerGroup stagger={0.04} className="flex flex-col gap-2.5">
      {providers.map((provider) => {
        const href = returnTo
          ? `${provider.login_url}?return_to=${encodeURIComponent(returnTo)}`
          : provider.login_url
        return (
          <StaggerItem key={provider.id}>
            <a
              href={href}
              className={cn(
                buttonVariants({ variant: 'outline', size: 'lg' }),
                'group h-12 sm:h-11 w-full justify-between px-4 bg-card hover:bg-accent/70 hover:border-foreground/20 active:scale-[0.985] transition-[transform,background-color,border-color] duration-150',
              )}
            >
              <span className="flex items-center gap-3 min-w-0">
                <ProviderIcon provider={provider.id} className="size-4" />
                <span className="truncate font-medium">
                  {t('login.continueWith', { provider: provider.display_name })}
                </span>
              </span>
              <ArrowUpRight
                className="size-4 shrink-0 text-muted-foreground/60 transition-transform duration-150 group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-foreground"
                aria-hidden="true"
              />
            </a>
          </StaggerItem>
        )
      })}
    </StaggerGroup>
  )
}
