import { lazy, Suspense } from 'react'
import { Navigate, Route, Routes } from 'react-router'
import { PageSkeleton } from '@/components/feedback/PageSkeleton'
import { AdminShell } from '@/components/layout/AdminShell'
import { ProtectedRoute } from '@/components/layout/ProtectedRoute'
import { useBranding } from '@/lib/branding-context'
import { resolveRuntimeEnvironment } from '@/lib/environment'

const AdminOverviewPage = lazy(() =>
  import('@/features/admin/overview/AdminOverviewPage').then((m) => ({
    default: m.AdminOverviewPage,
  })),
)
const ClientsPage = lazy(() =>
  import('@/features/admin/clients/ClientsPage').then((m) => ({ default: m.ClientsPage })),
)
const UsersPage = lazy(() =>
  import('@/features/admin/users/UsersPage').then((m) => ({ default: m.UsersPage })),
)
const InvitesPage = lazy(() =>
  import('@/features/admin/invites/InvitesPage').then((m) => ({ default: m.InvitesPage })),
)
const AdminSettingsPage = lazy(() =>
  import('@/features/admin/settings/AdminSettingsPage').then((m) => ({
    default: m.AdminSettingsPage,
  })),
)
const AuditLogsPage = lazy(() =>
  import('@/features/admin/audit/AuditLogsPage').then((m) => ({ default: m.AuditLogsPage })),
)
const TelegramBotsPage = lazy(() =>
  import('@/features/admin/telegram-bots/TelegramBotsPage').then((m) => ({
    default: m.TelegramBotsPage,
  })),
)
const EmailSmtpPage = lazy(() =>
  import('@/features/admin/email/EmailSmtpPage').then((m) => ({ default: m.EmailSmtpPage })),
)
const WebhooksPage = lazy(() =>
  import('@/features/admin/webhooks/WebhooksPage').then((m) => ({ default: m.WebhooksPage })),
)
const McpGatewayPage = lazy(() =>
  import('@/features/admin/mcp/McpGatewayPage').then((m) => ({ default: m.McpGatewayPage })),
)
const OidcTesterPage = lazy(() =>
  import('@/features/admin/tester/OidcTesterPage').then((m) => ({ default: m.OidcTesterPage })),
)

export function AdminRoutes() {
  const { config } = useBranding()
  const isDev = resolveRuntimeEnvironment(config.environment, config.issuer) === 'development'

  return (
    <ProtectedRoute requireAdmin>
      {(profile) => (
        <AdminShell profile={profile}>
          <Suspense fallback={<PageSkeleton />}>
            <Routes>
              <Route index element={<AdminOverviewPage />} />
              <Route path="clients" element={<ClientsPage />} />
              <Route path="users" element={<UsersPage />} />
              <Route path="invites" element={<InvitesPage />} />
              <Route path="settings" element={<AdminSettingsPage />} />
              <Route path="audit" element={<AuditLogsPage />} />
              <Route path="telegram-bots" element={<TelegramBotsPage />} />
              <Route path="email" element={<EmailSmtpPage />} />
              <Route path="webhooks" element={<WebhooksPage />} />
              <Route path="mcp" element={<McpGatewayPage />} />
              <Route
                path="tester"
                element={isDev ? <OidcTesterPage /> : <Navigate to="/admin" replace />}
              />
              <Route path="*" element={<Navigate to="/admin" replace />} />
            </Routes>
          </Suspense>
        </AdminShell>
      )}
    </ProtectedRoute>
  )
}
