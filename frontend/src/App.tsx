import { lazy, Suspense, useEffect } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router'
import { ErrorBoundary } from '@/components/feedback/ErrorBoundary'
import { PageSkeleton } from '@/components/feedback/PageSkeleton'
import { MotionProvider } from '@/components/motion/MotionProvider'
import { Toaster } from '@/components/ui/sonner'
import { TooltipProvider } from '@/components/ui/tooltip'
import { LoginPage } from '@/features/auth/LoginPage'
import { BrandingProvider } from '@/lib/branding'
import { prefetchPublicBootstrap } from '@/lib/bootstrap-queries'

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
const ProfilePage = lazy(() =>
  import('@/features/profile/ProfilePage').then((m) => ({ default: m.ProfilePage })),
)
const AdminRoutes = lazy(() =>
  import('@/features/admin/AdminRoutes').then((m) => ({ default: m.AdminRoutes })),
)

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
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

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrandingProvider>
        <MotionProvider>
          <TooltipProvider>
            <BrowserRouter>
              <ScrollToTopOnRouteChange />
              <ErrorBoundary>
                <Suspense fallback={<PageSkeleton />}>
                  <Routes>
                    <Route path="/" element={<Navigate to="/profile" replace />} />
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
                    <Route path="/profile/*" element={<ProfilePage />} />
                    <Route path="/admin/*" element={<AdminRoutes />} />
                    <Route path="*" element={<Navigate to="/login" replace />} />
                  </Routes>
                </Suspense>
              </ErrorBoundary>
            </BrowserRouter>
            <Toaster />
          </TooltipProvider>
        </MotionProvider>
      </BrandingProvider>
    </QueryClientProvider>
  )
}

export default App
