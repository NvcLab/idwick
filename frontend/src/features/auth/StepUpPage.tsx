import { ShieldAlert } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useNavigate, useSearchParams } from 'react-router'
import { AuthSplitShell } from '@/components/layout/AuthSplitShell'
import { MotionProvider } from '@/components/motion/MotionProvider'
import { ACR_AAL2, StepUpFlow } from '@/components/security/StepUpFlow'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import { useSessionGuard } from '@/hooks/useSessionGuard'
import { useBranding } from '@/lib/branding-context'
import { safeReturnTo } from '@/lib/security'

function buildOidcCancelRedirect(returnTo: string | null, requiresAal2: boolean): string | null {
  if (!returnTo || !returnTo.startsWith('/oauth/authorize')) return null
  try {
    const parsed = new URL(returnTo, window.location.origin)
    const redirectUri = parsed.searchParams.get('redirect_uri')
    if (!redirectUri) return null
    const target = new URL(redirectUri)
    if (target.protocol !== 'https:' && target.protocol !== 'http:') return null
    target.searchParams.set(
      'error',
      requiresAal2 ? 'unmet_authentication_requirements' : 'access_denied',
    )
    const state = parsed.searchParams.get('state')
    if (state) {
      target.searchParams.set('state', state)
    }
    return target.toString()
  } catch {
    return null
  }
}

function StepUpContent() {
  const { t } = useTranslation()
  const { config } = useBranding()
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  useSessionGuard(true)

  const returnTo = safeReturnTo(searchParams.get('return_to'))
  const requiredAcr = searchParams.get('required_acr')?.trim() || null
  const rawMaxAge = searchParams.get('max_age')
  const parsedMaxAge =
    rawMaxAge !== null && /^\d+$/.test(rawMaxAge.trim()) ? Number(rawMaxAge.trim()) : null
  const errorCode = searchParams.get('error')?.trim() || null

  const initialError = errorCode
    ? {
        status: 403,
        code: errorCode,
        title: t('stepUp.title'),
        detail: t(`errors.${errorCode}`, { defaultValue: t('errors.unknown_error') }),
      }
    : null

  const handleSuccess = () => {
    if (returnTo) {
      if (returnTo.startsWith('/oauth/')) {
        window.location.assign(returnTo)
      } else {
        void navigate(returnTo, { replace: true })
      }
      return
    }
    void navigate('/profile', { replace: true })
  }

  const handleCancel = () => {
    const oidcCancelUrl = buildOidcCancelRedirect(returnTo, requiredAcr === ACR_AAL2)
    if (oidcCancelUrl) {
      window.location.assign(oidcCancelUrl)
      return
    }
    void navigate('/profile', { replace: true })
  }

  return (
    <AuthSplitShell
      showcaseTitle={t('stepUp.showcaseTitle')}
      showcaseSubtitle={t('stepUp.showcaseSubtitle', { brand: config.brand_name })}
      framed={false}
    >
      <Card className="rounded-xl border border-border/90 bg-card/95 backdrop-blur-sm shadow-sm dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.05),0_24px_60px_-24px_rgba(0,0,0,0.85)]">
        <CardHeader className="flex flex-col gap-1.5">
          <div className="flex items-center gap-2.5">
            <div className="flex size-8 items-center justify-center rounded-lg bg-primary/12 text-primary ring-1 ring-primary/20">
              <ShieldAlert className="size-4" aria-hidden="true" />
            </div>
            <CardTitle className="text-xl tracking-tight text-balance">
              {t('stepUp.title')}
            </CardTitle>
          </div>
          <CardDescription className="text-pretty">{t('stepUp.subtitle')}</CardDescription>
        </CardHeader>

        <CardContent>
          <StepUpFlow
            requiredAcr={requiredAcr}
            maxAgeSecs={parsedMaxAge}
            returnTo={returnTo}
            initialError={initialError}
            onSuccess={handleSuccess}
            onCancel={handleCancel}
          />
        </CardContent>
      </Card>
    </AuthSplitShell>
  )
}

export function StepUpPage() {
  return (
    <MotionProvider>
      <StepUpContent />
    </MotionProvider>
  )
}
