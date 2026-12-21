import { Navigate, Route, Routes } from 'react-router'
import { AdminShell } from '@/components/layout/AdminShell'
import { ProtectedRoute } from '@/components/layout/ProtectedRoute'
import { AuditLogsPage } from '@/features/admin/audit/AuditLogsPage'
import { ClientsPage } from '@/features/admin/clients/ClientsPage'
import { EmailSmtpPage } from '@/features/admin/email/EmailSmtpPage'
import { AdminOverviewPage } from '@/features/admin/overview/AdminOverviewPage'
import { TelegramBotsPage } from '@/features/admin/telegram-bots/TelegramBotsPage'
import { OidcTesterPage } from '@/features/admin/tester/OidcTesterPage'
import { UsersPage } from '@/features/admin/users/UsersPage'
import { WebhooksPage } from '@/features/admin/webhooks/WebhooksPage'

export function AdminRoutes() {
  return (
    <ProtectedRoute requireAdmin>
      {(profile) => (
        <AdminShell profile={profile}>
          <Routes>
            <Route index element={<AdminOverviewPage />} />
            <Route path="clients" element={<ClientsPage />} />
            <Route path="users" element={<UsersPage />} />
            <Route path="audit" element={<AuditLogsPage />} />
            <Route path="telegram-bots" element={<TelegramBotsPage />} />
            <Route path="email" element={<EmailSmtpPage />} />
            <Route path="webhooks" element={<WebhooksPage />} />
            <Route path="tester" element={<OidcTesterPage />} />
            <Route path="*" element={<Navigate to="/admin" replace />} />
          </Routes>
        </AdminShell>
      )}
    </ProtectedRoute>
  )
}
