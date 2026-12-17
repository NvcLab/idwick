import { useQuery } from '@tanstack/react-query'
import { ShieldAlert } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link, Navigate, useLocation, useNavigate } from 'react-router'
import { api, normalizeApiError } from '@/api/client'
import { AppHeader } from '@/components/AppHeader'
import { buttonVariants } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { AuditLogsTab } from '@/pages/admin/AuditLogsTab'
import { ClientsTab } from '@/pages/admin/ClientsTab'
import { OidcTesterTab } from '@/pages/admin/OidcTesterTab'
import { TelegramBotsTab } from '@/pages/admin/TelegramBotsTab'
import { UsersTab } from '@/pages/admin/UsersTab'

function tabFromPath(pathname: string): string {
  if (pathname.startsWith('/admin/tester')) return 'tester'
  if (pathname.startsWith('/admin/users')) return 'users'
  if (pathname.startsWith('/admin/audit')) return 'audit'
  if (pathname.startsWith('/admin/telegram-bots')) return 'telegram-bots'
  return 'clients'
}

export function AdminPage() {
  const { t } = useTranslation()
  const location = useLocation()
  const navigate = useNavigate()

  const profileQuery = useQuery({
    queryKey: ['profile'],
    retry: false,
    queryFn: async () => {
      const res = await api.GET('/api/v1/profile')
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
  })

  if (profileQuery.isLoading) {
    return (
      <div className="min-h-screen flex items-center justify-center text-muted-foreground">
        {t('common.loading')}
      </div>
    )
  }

  const profileErr = profileQuery.error ? normalizeApiError(profileQuery.error) : null
  if (profileErr?.status === 401) {
    return (
      <Navigate
        to={`/login?return_to=${encodeURIComponent(location.pathname + location.search)}`}
        replace
      />
    )
  }
  if (profileErr || !profileQuery.data) {
    return (
      <div className="min-h-screen flex flex-col items-center justify-center gap-4 px-4">
        <div className="w-full max-w-md text-center text-sm text-destructive">
          {profileErr?.detail ?? t('errors.unknown_error')}
        </div>
        <button
          type="button"
          className={buttonVariants({ variant: 'outline' })}
          onClick={() => void profileQuery.refetch()}
        >
          {t('common.retry', { defaultValue: 'Retry' })}
        </button>
      </div>
    )
  }

  const profile = profileQuery.data
  if (profile.role !== 'admin') {
    return (
      <div className="min-h-screen bg-muted/20">
        <AppHeader profile={profile} />
        <main id="main-content" className="mx-auto max-w-lg px-4 py-16">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-destructive">
                <ShieldAlert className="size-5" aria-hidden="true" />
                {t('admin.forbiddenTitle')}
              </CardTitle>
              <CardDescription>{t('admin.forbiddenDesc')}</CardDescription>
            </CardHeader>
            <CardContent>
              <Link to="/profile" className={buttonVariants()}>
                {t('admin.backToProfile')}
              </Link>
            </CardContent>
          </Card>
        </main>
      </div>
    )
  }

  const activeTab = tabFromPath(location.pathname)

  const handleTabChange = (nextTab: string) => {
    const path = nextTab === 'clients' ? '/admin' : `/admin/${nextTab}`
    void navigate(path)
  }

  return (
    <div className="min-h-screen bg-muted/20">
      <AppHeader profile={profile} />
      <main
        id="main-content"
        className="mx-auto max-w-6xl px-4 py-8 sm:px-6 flex flex-col gap-6"
      >
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-balance">
            {t('admin.title')}
          </h1>
          <p className="text-sm text-muted-foreground">{t('admin.subtitle')}</p>
        </div>

        <Tabs value={activeTab} onValueChange={handleTabChange}>
          <TabsList className="flex-wrap">
            <TabsTrigger value="clients">{t('admin.tabs.clients')}</TabsTrigger>
            <TabsTrigger value="tester">{t('admin.tabs.tester')}</TabsTrigger>
            <TabsTrigger value="users">{t('admin.tabs.users')}</TabsTrigger>
            <TabsTrigger value="audit">{t('admin.tabs.audit')}</TabsTrigger>
            <TabsTrigger value="telegram-bots">{t('admin.tabs.telegramBots')}</TabsTrigger>
          </TabsList>

          <TabsContent value="clients" className="mt-4">
            <ClientsTab />
          </TabsContent>
          <TabsContent value="tester" className="mt-4">
            <OidcTesterTab />
          </TabsContent>
          <TabsContent value="users" className="mt-4">
            <UsersTab />
          </TabsContent>
          <TabsContent value="audit" className="mt-4">
            <AuditLogsTab />
          </TabsContent>
          <TabsContent value="telegram-bots" className="mt-4">
            <TelegramBotsTab />
          </TabsContent>
        </Tabs>
      </main>
    </div>
  )
}
