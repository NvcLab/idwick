import { useEffect } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Activity,
  AppWindow,
  Bot,
  Copy,
  FlaskConical,
  LayoutDashboard,
  Monitor,
  Moon,
  Sun,
  User as UserIcon,
  Users,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router'
import { api } from '@/api/client'
import {
  Command,
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from '@/components/ui/command'
import { useClipboard } from '@/hooks/useClipboard'
import { useBranding } from '@/lib/branding-context'

interface AdminCommandPaletteProps {
  open: boolean
  onOpenChange: (open: boolean) => void
}

export function AdminCommandPalette({ open, onOpenChange }: AdminCommandPaletteProps) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const { config, setTheme } = useBranding()
  const clipboard = useClipboard()

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        onOpenChange(!open)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [open, onOpenChange])

  const clientsQuery = useQuery({
    queryKey: ['admin-clients'],
    enabled: open,
    queryFn: async () => {
      const res = await api.GET('/api/v1/admin/clients')
      if (res.error || !res.data) return []
      return res.data.clients
    },
  })

  const runAction = (fn: () => void) => {
    onOpenChange(false)
    fn()
  }

  const issuerBase = config.issuer.replace(/\/$/, '')

  return (
    <CommandDialog
      open={open}
      onOpenChange={onOpenChange}
      title={t('admin.command.title')}
      description={t('admin.command.placeholder')}
    >
      <Command>
        <CommandInput placeholder={t('admin.command.placeholder')} />
        <CommandList className="max-h-[min(360px,55dvh)]">
          <CommandEmpty>{t('admin.command.empty')}</CommandEmpty>

          <CommandGroup heading={t('admin.command.groupNavigate')}>
            <CommandItem onSelect={() => runAction(() => void navigate('/admin'))}>
              <LayoutDashboard className="size-4 text-muted-foreground" aria-hidden="true" />
              <span>{t('admin.nav.overview')}</span>
            </CommandItem>
            <CommandItem onSelect={() => runAction(() => void navigate('/admin/clients'))}>
              <AppWindow className="size-4 text-muted-foreground" aria-hidden="true" />
              <span>{t('admin.tabs.clients')}</span>
            </CommandItem>
            <CommandItem onSelect={() => runAction(() => void navigate('/admin/users'))}>
              <Users className="size-4 text-muted-foreground" aria-hidden="true" />
              <span>{t('admin.tabs.users')}</span>
            </CommandItem>
            <CommandItem onSelect={() => runAction(() => void navigate('/admin/audit'))}>
              <Activity className="size-4 text-muted-foreground" aria-hidden="true" />
              <span>{t('admin.tabs.audit')}</span>
            </CommandItem>
            <CommandItem onSelect={() => runAction(() => void navigate('/admin/telegram-bots'))}>
              <Bot className="size-4 text-muted-foreground" aria-hidden="true" />
              <span>{t('admin.tabs.telegramBots')}</span>
            </CommandItem>
            <CommandItem onSelect={() => runAction(() => void navigate('/admin/tester'))}>
              <FlaskConical className="size-4 text-muted-foreground" aria-hidden="true" />
              <span>{t('admin.tabs.tester')}</span>
            </CommandItem>
            <CommandItem onSelect={() => runAction(() => void navigate('/profile'))}>
              <UserIcon className="size-4 text-muted-foreground" aria-hidden="true" />
              <span>{t('admin.backToProfile')}</span>
            </CommandItem>
          </CommandGroup>

          {clientsQuery.data && clientsQuery.data.length > 0 ? (
            <>
              <CommandSeparator />
              <CommandGroup heading={t('admin.tabs.clients')}>
                {clientsQuery.data.slice(0, 8).map((client) => (
                  <CommandItem
                    key={client.client_id}
                    value={`${client.name} ${client.client_id}`}
                    onSelect={() =>
                      runAction(() =>
                        void navigate(
                          `/admin/clients?inspect=${encodeURIComponent(client.client_id)}`,
                        ),
                      )
                    }
                  >
                    <AppWindow className="size-4 text-primary" aria-hidden="true" />
                    <span className="truncate">{client.name}</span>
                    <code
                      className="ml-auto max-w-[110px] sm:max-w-[180px] truncate font-mono text-[11px] text-muted-foreground"
                      translate="no"
                    >
                      {client.client_id}
                    </code>
                  </CommandItem>
                ))}
              </CommandGroup>
            </>
          ) : null}

          <CommandSeparator />

          <CommandGroup heading={t('admin.command.groupEndpoints')}>
            <CommandItem
              onSelect={() =>
                runAction(() =>
                  void clipboard.copy('cmd-issuer', config.issuer, t('common.copied')),
                )
              }
            >
              <Copy className="size-4 text-muted-foreground" aria-hidden="true" />
              <span>{t('admin.command.copyIssuer')}</span>
            </CommandItem>
            <CommandItem
              onSelect={() =>
                runAction(() =>
                  void clipboard.copy(
                    'cmd-discovery',
                    config.oidc_discovery_url,
                    t('common.copied'),
                  ),
                )
              }
            >
              <Copy className="size-4 text-muted-foreground" aria-hidden="true" />
              <span>{t('admin.command.copyDiscovery')}</span>
            </CommandItem>
            <CommandItem
              onSelect={() =>
                runAction(() =>
                  void clipboard.copy(
                    'cmd-jwks',
                    `${issuerBase}/.well-known/jwks.json`,
                    t('common.copied'),
                  ),
                )
              }
            >
              <Copy className="size-4 text-muted-foreground" aria-hidden="true" />
              <span>{t('admin.command.copyJwks')}</span>
            </CommandItem>
          </CommandGroup>

          <CommandSeparator />

          <CommandGroup heading={t('admin.command.groupAppearance')}>
            <CommandItem onSelect={() => runAction(() => setTheme('light'))}>
              <Sun className="size-4 text-muted-foreground" aria-hidden="true" />
              <span>{t('common.theme.light')}</span>
            </CommandItem>
            <CommandItem onSelect={() => runAction(() => setTheme('dark'))}>
              <Moon className="size-4 text-muted-foreground" aria-hidden="true" />
              <span>{t('common.theme.dark')}</span>
            </CommandItem>
            <CommandItem onSelect={() => runAction(() => setTheme('system'))}>
              <Monitor className="size-4 text-muted-foreground" aria-hidden="true" />
              <span>{t('common.theme.system')}</span>
            </CommandItem>
          </CommandGroup>
        </CommandList>
      </Command>
    </CommandDialog>
  )
}
