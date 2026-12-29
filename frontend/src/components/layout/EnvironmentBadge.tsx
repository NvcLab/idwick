import { useTranslation } from 'react-i18next'
import { useBranding } from '@/lib/branding-context'
import { detectEnvironment, type DeploymentEnvironment } from '@/lib/environment'
import { cn } from '@/lib/utils'

interface EnvironmentBadgeProps {
  environment?: DeploymentEnvironment
  compact?: boolean
  className?: string
}

const ENV_STYLES: Record<
  DeploymentEnvironment,
  { container: string; dot: string; labelKey: string }
> = {
  production: {
    container:
      'border-[color:var(--env-prod-border)] bg-[color:var(--env-prod-bg)] text-[color:var(--env-prod-fg)]',
    dot: 'bg-[color:var(--env-prod-dot)]',
    labelKey: 'common.env.production',
  },
  staging: {
    container:
      'border-[color:var(--env-staging-border)] bg-[color:var(--env-staging-bg)] text-[color:var(--env-staging-fg)]',
    dot: 'bg-[color:var(--env-staging-dot)]',
    labelKey: 'common.env.staging',
  },
  development: {
    container:
      'border-[color:var(--env-dev-border)] bg-[color:var(--env-dev-bg)] text-[color:var(--env-dev-fg)]',
    dot: 'bg-[color:var(--env-dev-dot)]',
    labelKey: 'common.env.development',
  },
}

function normalizeServerEnvironment(
  raw: string | null | undefined,
): DeploymentEnvironment | null {
  if (raw === 'production' || raw === 'staging' || raw === 'development') {
    return raw
  }
  return null
}

export function EnvironmentBadge({
  environment,
  compact = false,
  className,
}: EnvironmentBadgeProps) {
  const { t } = useTranslation()
  const { config } = useBranding()
  const env =
    environment ??
    normalizeServerEnvironment(config.environment) ??
    detectEnvironment(config.issuer)
  const style = ENV_STYLES[env]
  const label = t(style.labelKey)

  return (
    <span
      title={`${label} — ${config.issuer}`}
      aria-label={t('common.env.ariaLabel', { env: label })}
      className={cn(
        'inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium leading-4 shrink-0 select-none',
        style.container,
        className,
      )}
    >
      <span className={cn('size-1.5 rounded-full shrink-0', style.dot)} aria-hidden="true" />
      {!compact ? <span className="truncate max-w-[120px]">{label}</span> : null}
    </span>
  )
}
