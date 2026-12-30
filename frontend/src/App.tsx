import { lazy, Suspense, useEffect } from 'react'
import { MutationCache, QueryCache, QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { BrowserRouter, Navigate, Route, Routes, useLocation, useNavigate } from 'react-router'
import { ProtectedRoute } from '@/components/layout/ProtectedRoute'
import { ErrorBoundary } from '@/components/feedback/ErrorBoundary'
import { PageSkeleton } from '@/components/feedback/PageSkeleton'
import { Toaster } from '@/components/ui/toast'
import { LoginPage } from '@/features/auth/LoginPage'
import { clearSessionQueries } from '@/hooks/useProfile'
import { BrandingProvider } from '@/lib/branding'
import { prefetchPublicBootstrap } from '@/lib/bootstrap-queries'
import {
  configureSessionGuard,
  shouldTriggerKickoutForResponse,
  subscribeCrossTabSessionSync,
  triggerInstantKickout,
} from '@/lib/session-guard'

const EmailVerifyPage = lazy(() =>
  import('@/features/auth/EmailVerifyPage').then((m) => ({ default: m.EmailVerifyPage })),
)
const ResetPasswordPage = lazy(() =>
  import('@/features/auth/ResetPasswordPage').then((m) => ({ default: m.ResetPasswordPage })),
)
const ConsentPage = lazy(() =>
  import('@/features/consent/ConsentPage').then((m) => ({ default: m.ConsentPage })),
)
const DeviceVerifyPage = lazy(() =>
  import('@/features/device/DeviceVerifyPage').then((m) => ({ default: m.DeviceVerifyPage })),
)
const StepUpPage = lazy(() =>
  import('@/features/auth/StepUpPage').then((m) => ({ default: m.StepUpPage })),
)
const RevokeSessionPage = lazy(() =>
  import('@/features/security/RevokeSessionPage').then((m) => ({
    default: m.RevokeSessionPage,
  })),
)
const ProfilePage = lazy(() =>
  import('@/features/profile/ProfilePage').then((m) => ({ default: m.ProfilePage })),
)
const AdminRoutes = lazy(() =>
  import('@/features/admin/AdminRoutes').then((m) => ({ default: m.AdminRoutes })),
)

function handleGlobalQueryError(error: unknown): void {
  if (typeof window === 'undefined' || !window.location) return
  if (!error || typeof error !== 'object') return
  const status =
    'status' in error ? Number((error as { status?: unknown }).status) : 0
  if (status !== 401 && status !== 403) return
  const kickout = shouldTriggerKickoutForResponse(
    '/api/v1/protected',
    status,
    error,
    window.location.pathname,
  )
  if (kickout) {
    triggerInstantKickout(kickout)
  }
}

const queryClient = new QueryClient({
  queryCache: new QueryCache({
    onError: handleGlobalQueryError,
  }),
  mutationCache: new MutationCache({
    onError: handleGlobalQueryError,
  }),
  defaultOptions: {
    queries: {
      staleTime: 30_000,
      refetchOnWindowFocus: false,
      retry: (failureCount, error) => {
        const status =
          typeof error === 'object' && error !== null && 'status' in error
            ? Number((error as { status?: unknown }).status)
            : 0
        if (status >= 400 && status < 500) {
          return false
        }
        return failureCount < 1
      },
    },
  },
})

if (typeof window !== 'undefined') {
  prefetchPublicBootstrap(queryClient, window.location.pathname)
}

function ScrollToTopOnRouteChange() {
  const { pathname } = useLocation()
  useEffect(() => {
    window.scrollTo({ top: 0, left: 0, behavior: 'instant' })
  }, [pathname])
  return null
}

function SessionGuardBridge() {
  const navigate = useNavigate()

  useEffect(() => {
    configureSessionGuard({
      cancelQueries: () => {
        void queryClient.cancelQueries()
      },
      clearSessionQueries: () => {
        clearSessionQueries(queryClient)
      },
      navigateToLogin: (targetUrl) => {
        void navigate(targetUrl, { replace: true })
      },
    })

    const unsubscribe = subscribeCrossTabSessionSync((msg) => {
      if (msg.type === 'logout') {
        triggerInstantKickout({ broadcast: false })
        return
      }
      triggerInstantKickout({
        reason: msg.reason,
        code: msg.code,
        suspendedUntil: msg.suspendedUntil,
        suspendedReason: msg.suspendedReason,
        broadcast: false,
      })
    })

    return () => {
      unsubscribe()
      configureSessionGuard(null)
    }
  }, [navigate])

  return null
}

function RoleHomeRedirect() {
  return (
    <ProtectedRoute>
      {(profile) => {
        if (profile.status === 'pending_deletion') {
          return <Navigate to="/profile" replace />
        }
        return (
          <Navigate
            to={profile.role === 'admin' && !profile.impersonation ? '/admin' : '/profile'}
            replace
          />
        )
      }}
    </ProtectedRoute>
  )
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrandingProvider>
        <BrowserRouter>
          <SessionGuardBridge />
          <ScrollToTopOnRouteChange />
          <ErrorBoundary>
            <Suspense fallback={<PageSkeleton />}>
              <Routes>
                <Route path="/" element={<RoleHomeRedirect />} />
                <Route path="/overview" element={<RoleHomeRedirect />} />
                <Route path="/login" element={<LoginPage />} />
                <Route
                  path="/login/magic-link"
                  element={<EmailVerifyPage mode="magic-link" />}
                />
                <Route
                  path="/verify-email"
                  element={<EmailVerifyPage mode="verify-email" />}
                />
                <Route path="/reset-password" element={<ResetPasswordPage />} />
                <Route path="/consent" element={<ConsentPage />} />
                <Route path="/device" element={<DeviceVerifyPage />} />
                <Route path="/step-up" element={<StepUpPage />} />
                <Route path="/security/revoke-session" element={<RevokeSessionPage />} />
                <Route path="/profile/*" element={<ProfilePage />} />
                <Route path="/admin/*" element={<AdminRoutes />} />
                <Route path="*" element={<Navigate to="/login" replace />} />
              </Routes>
            </Suspense>
          </ErrorBoundary>
        </BrowserRouter>
        <Toaster />
      </BrandingProvider>
    </QueryClientProvider>
  )
}

export default App
