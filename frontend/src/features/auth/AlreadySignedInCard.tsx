import { ArrowRight, ShieldCheck } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'
import type { ProfileResponse } from '@/api/client'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { buttonVariants } from '@/components/ui/button'
import { safeHttpsUrl } from '@/lib/security'
import { cn } from '@/lib/utils'

interface AlreadySignedInCardProps {
  profile: ProfileResponse
  returnTo: string | null
}

export function AlreadySignedInCard({ profile, returnTo }: AlreadySignedInCardProps) {
  const { t } = useTranslation()
  const displayName = profile.display_name || profile.username || profile.email || t('common.user')
  const initials = displayName.slice(0, 2).toUpperCase()
  const avatarSrc = safeHttpsUrl(profile.avatar_url)

  return (
    <div className="rounded-xl border border-primary/25 bg-primary/[0.06] p-3.5 flex flex-col gap-3">
      <div className="flex items-center gap-3 min-w-0">
        <Avatar className="size-9 shrink-0 ring-1 ring-border">
          {avatarSrc ? <AvatarImage src={avatarSrc} alt={displayName} /> : null}
          <AvatarFallback className="text-xs font-medium">{initials}</AvatarFallback>
        </Avatar>
        <div className="min-w-0 flex-1">
          <p className="text-xs text-muted-foreground flex items-center gap-1.5">
            <ShieldCheck className="size-3.5 text-primary shrink-0" aria-hidden="true" />
            <span>{t('login.alreadySignedInLabel')}</span>
          </p>
          <p className="text-sm font-medium text-foreground truncate">{displayName}</p>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {returnTo ? (
          <a
            href={returnTo}
            className={cn(
              buttonVariants({ size: 'sm' }),
              'flex-1 active:scale-[0.98] transition-[transform,background-color] duration-150',
            )}
          >
            {t('login.continue')}
            <ArrowRight className="size-3.5 rtl:rotate-180" aria-hidden="true" />
          </a>
        ) : (
          <Link
            to="/profile"
            className={cn(
              buttonVariants({ size: 'sm' }),
              'flex-1 active:scale-[0.98] transition-[transform,background-color] duration-150',
            )}
          >
            {t('login.goToProfile')}
            <ArrowRight className="size-3.5 rtl:rotate-180" aria-hidden="true" />
          </Link>
        )}
      </div>
    </div>
  )
}
