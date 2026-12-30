import { Fragment, useCallback, useMemo, useRef, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { AppWindow, Copy, Monitor, Moon, ShieldCheck, Sun, User as UserIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router'
import { normalizeApiError, type ProfileResponse } from '@/api/client'
import { listClients } from '@/api/generated'
import { ACCOUNT_NAV_ITEMS, ADMIN_CONSOLE_NAV_ITEMS } from '@/components/layout/workspace-nav'
import {
  Command,
  CommandCollection,
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandGroupLabel,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from '@/components/ui/command'
import { useClipboard } from '@/hooks/useClipboard'
import { useBranding } from '@/lib/branding-context'
import { resolveRuntimeEnvironment } from '@/lib/environment'

interface GlobalCommandPaletteProps {
  profile: ProfileResponse
  scope: 'account' | 'admin'
  open: boolean
  onOpenChange: (open: boolean) => void
}

interface PaletteItem {
  id: string
  label: string
  searchValue: string
  icon: ReactNode
  meta?: string
  onSelect: () => void
}

type PaletteGroup = {
  id: string
  label: string
  items: PaletteItem[]
}

export function GlobalCommandPalette({
  profile,
  scope,
  open,
  onOpenChange,
}: GlobalCommandPaletteProps) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const { config, setTheme } = useBranding()
  const clipboard = useClipboard()
  const inputRef = useRef<HTMLInputElement>(null)
  const isAdmin = profile.role === 'admin' && !profile.impersonation
  const inAdminScope = scope === 'admin' && isAdmin
  const isDev = resolveRuntimeEnvironment(config.environment, config.issuer) === 'development'

  const clientsQuery = useQuery({
    queryKey: ['admin-clients'],
    enabled: open && inAdminScope,
    queryFn: async ({ signal }) => {
      const res = await listClients({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data.clients
    },
  })

  const runAction = useCallback(
    (fn: () => void) => {
      onOpenChange(false)
      fn()
    },
    [onOpenChange],
  )

  const issuerBase = config.issuer.replace(/\/$/, '')

  const groups = useMemo<PaletteGroup[]>(() => {
    const primaryNav = (inAdminScope ? ADMIN_CONSOLE_NAV_ITEMS : ACCOUNT_NAV_ITEMS).filter(
      (item) => !item.devOnly || isDev,
    )
    const navItems: PaletteItem[] = primaryNav.map((item) => {
      const Icon = item.icon
      const label = t(item.labelKey)
      return {
        id: `nav-${item.id}`,
        label,
        searchValue: `${label} ${item.to}`,
        icon: <Icon className="size-4 text-muted-foreground" aria-hidden="true" />,
        onSelect: () => runAction(() => void navigate(item.to)),
      }
    })

    // Clean portal switch action (strictly separated portals)
    if (inAdminScope) {
      navItems.push({
        id: 'switch-account-portal',
        label: t('admin.backToProfile'),
        searchValue: `${t('admin.backToProfile')} /profile`,
        icon: <UserIcon className="size-4 text-muted-foreground" aria-hidden="true" />,
        onSelect: () => runAction(() => void navigate('/profile')),
      })
    } else if (isAdmin) {
      navItems.push({
        id: 'switch-admin-console',
        label: t('nav.openAdminConsole'),
        searchValue: `${t('nav.openAdminConsole')} /admin`,
        icon: <ShieldCheck className="size-4 text-primary" aria-hidden="true" />,
        onSelect: () => runAction(() => void navigate('/admin')),
      })
    }

    const result: PaletteGroup[] = [
      {
        id: 'navigate',
        label: t('admin.command.groupNavigate'),
        items: navItems,
      },
    ]

    if (inAdminScope && clientsQuery.data && clientsQuery.data.length > 0) {
      result.push({
        id: 'clients',
        label: t('admin.tabs.clients'),
        items: clientsQuery.data.slice(0, 8).map((client) => ({
          id: `client-${client.client_id}`,
          label: client.name,
          searchValue: `${client.name} ${client.client_id}`,
          icon: <AppWindow className="size-4 text-primary" aria-hidden="true" />,
          meta: client.client_id,
          onSelect: () =>
            runAction(() =>
              void navigate(`/admin/clients?inspect=${encodeURIComponent(client.client_id)}`),
            ),
        })),
      })
    }

    if (inAdminScope) {
      result.push({
        id: 'endpoints',
        label: t('admin.command.groupEndpoints'),
        items: [
          {
            id: 'copy-issuer',
            label: t('admin.command.copyIssuer'),
            searchValue: t('admin.command.copyIssuer'),
            icon: <Copy className="size-4 text-muted-foreground" aria-hidden="true" />,
            onSelect: () =>
              runAction(() => void clipboard.copy('cmd-issuer', config.issuer, t('common.copied'))),
          },
          {
            id: 'copy-discovery',
            label: t('admin.command.copyDiscovery'),
            searchValue: t('admin.command.copyDiscovery'),
            icon: <Copy className="size-4 text-muted-foreground" aria-hidden="true" />,
            onSelect: () =>
              runAction(() =>
                void clipboard.copy(
                  'cmd-discovery',
                  config.oidc_discovery_url,
                  t('common.copied'),
                ),
              ),
          },
          {
            id: 'copy-jwks',
            label: t('admin.command.copyJwks'),
            searchValue: t('admin.command.copyJwks'),
            icon: <Copy className="size-4 text-muted-foreground" aria-hidden="true" />,
            onSelect: () =>
              runAction(() =>
                void clipboard.copy(
                  'cmd-jwks',
                  `${issuerBase}/.well-known/jwks.json`,
                  t('common.copied'),
                ),
              ),
          },
        ],
      })
    }

    result.push({
      id: 'appearance',
      label: t('admin.command.groupAppearance'),
      items: [
        {
          id: 'theme-light',
          label: t('common.theme.light'),
          searchValue: t('common.theme.light'),
          icon: <Sun className="size-4 text-muted-foreground" aria-hidden="true" />,
          onSelect: () => runAction(() => setTheme('light')),
        },
        {
          id: 'theme-dark',
          label: t('common.theme.dark'),
          searchValue: t('common.theme.dark'),
          icon: <Moon className="size-4 text-muted-foreground" aria-hidden="true" />,
          onSelect: () => runAction(() => setTheme('dark')),
        },
        {
          id: 'theme-system',
          label: t('common.theme.system'),
          searchValue: t('common.theme.system'),
          icon: <Monitor className="size-4 text-muted-foreground" aria-hidden="true" />,
          onSelect: () => runAction(() => setTheme('system')),
        },
      ],
    })

    return result
  }, [
    inAdminScope,
    isAdmin,
    isDev,
    clientsQuery.data,
    clipboard,
    config,
    issuerBase,
    navigate,
    runAction,
    setTheme,
    t,
  ])

  return (
    <CommandDialog
      open={open}
      onOpenChange={onOpenChange}
      title={t('admin.command.title')}
      description={t('admin.command.placeholder')}
    >
      <Command items={groups}>
        <CommandInput ref={inputRef} placeholder={t('admin.command.placeholder')} />
        <CommandList>
          <CommandEmpty>{t('admin.command.empty')}</CommandEmpty>
          <CommandCollection>
            {(group: PaletteGroup, idx: number) => (
              <Fragment key={group.id}>
                {idx > 0 ? <CommandSeparator /> : null}
                <CommandGroup items={group.items}>
                  <CommandGroupLabel>{group.label}</CommandGroupLabel>
                  <CommandCollection>
                    {(item: PaletteItem) => (
                      <CommandItem
                        key={item.id}
                        value={item.searchValue}
                        onClick={item.onSelect}
                        className="flex items-center justify-between gap-2"
                      >
                        <span className="flex items-center gap-2.5 min-w-0">
                          {item.icon}
                          <span className="truncate">{item.label}</span>
                        </span>
                        {item.meta ? (
                          <code
                            dir="ltr"
                            translate="no"
                            className="font-mono text-[11px] text-muted-foreground truncate max-w-[140px]"
                          >
                            {item.meta}
                          </code>
                        ) : null}
                      </CommandItem>
                    )}
                  </CommandCollection>
                </CommandGroup>
              </Fragment>
            )}
          </CommandCollection>
        </CommandList>
      </Command>
    </CommandDialog>
  )
}
