import { Fragment, useCallback, useMemo, useRef, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { AppWindow, Copy, Monitor, Moon, Sun, User as UserIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router'
import { normalizeApiError } from '@/api/client'
import { listClients } from '@/api/generated'
import { ADMIN_NAV_ITEMS } from '@/components/layout/admin-nav'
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

interface AdminCommandPaletteProps {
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

export function AdminCommandPalette({ open, onOpenChange }: AdminCommandPaletteProps) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const { config, setTheme } = useBranding()
  const clipboard = useClipboard()
  const inputRef = useRef<HTMLInputElement>(null)

  const clientsQuery = useQuery({
    queryKey: ['admin-clients'],
    enabled: open,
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
    const result: PaletteGroup[] = [
      {
        id: 'navigate',
        label: t('admin.command.groupNavigate'),
        items: [
          ...ADMIN_NAV_ITEMS.map((item) => {
            const Icon = item.icon
            const label = t(item.labelKey)
            return {
              id: `nav-${item.id}`,
              label,
              searchValue: label,
              icon: <Icon className="size-4 text-muted-foreground" aria-hidden="true" />,
              onSelect: () => runAction(() => void navigate(item.to)),
            }
          }),
          {
            id: 'nav-profile',
            label: t('admin.backToProfile'),
            searchValue: t('admin.backToProfile'),
            icon: <UserIcon className="size-4 text-muted-foreground" aria-hidden="true" />,
            onSelect: () => runAction(() => void navigate('/profile')),
          },
        ],
      },
    ]

    if (clientsQuery.data && clientsQuery.data.length > 0) {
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

    result.push(
      {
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
      },
      {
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
      },
    )

    return result
  }, [clientsQuery.data, clipboard, config.issuer, config.oidc_discovery_url, issuerBase, navigate, runAction, setTheme, t])

  return (
    <CommandDialog
      open={open}
      onOpenChange={onOpenChange}
      title={t('admin.command.title')}
      description={t('admin.command.placeholder')}
      initialFocus={inputRef}
    >
      <Command
        items={groups}
        itemToStringValue={(item: PaletteItem) => item.searchValue}
      >
        <CommandInput ref={inputRef} placeholder={t('admin.command.placeholder')} />
        <CommandEmpty>{t('admin.command.empty')}</CommandEmpty>
        <CommandList className="max-h-[min(360px,55dvh)]">
          {(group: PaletteGroup, groupIndex: number) => (
            <Fragment key={group.id}>
              {groupIndex > 0 ? <CommandSeparator /> : null}
              <CommandGroup items={group.items}>
                <CommandGroupLabel>{group.label}</CommandGroupLabel>
                <CommandCollection>
                  {(item: PaletteItem) => (
                    <CommandItem key={item.id} value={item} onClick={item.onSelect}>
                      {item.icon}
                      <span className="truncate">{item.label}</span>
                      {item.meta ? (
                        <code
                          dir="ltr"
                          className="ms-auto max-w-[110px] sm:max-w-[180px] truncate font-mono text-[11px] text-muted-foreground"
                          translate="no"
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
        </CommandList>
      </Command>
    </CommandDialog>
  )
}
