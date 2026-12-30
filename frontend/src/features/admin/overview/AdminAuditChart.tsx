import { useMemo } from 'react'
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { useTranslation } from 'react-i18next'
import type { AuditLogEntryDto } from '@/api/client'

interface AdminAuditChartProps {
  entries: readonly AuditLogEntryDto[]
}

interface ChartDatum {
  id: string
  label: string
  count: number
  color: string
}

export function AdminAuditChart({ entries }: AdminAuditChartProps) {
  const { t } = useTranslation()

  const data = useMemo<ChartDatum[]>(() => {
    let auth = 0
    let clients = 0
    let sessions = 0
    let other = 0

    for (const entry of entries) {
      const lower = entry.event_type.toLowerCase()
      if (/(auth|login|logout|consent|token|oauth|telegram|oidc)/.test(lower)) {
        auth += 1
      } else if (/(client|bot)/.test(lower)) {
        clients += 1
      } else if (/(session|user|role|profile|identity)/.test(lower)) {
        sessions += 1
      } else {
        other += 1
      }
    }

    return [
      { id: 'auth', label: t('admin.overview.filterAuth'), count: auth, color: 'var(--chart-1)' },
      {
        id: 'clients',
        label: t('admin.overview.filterClients'),
        count: clients,
        color: 'var(--chart-2)',
      },
      {
        id: 'sessions',
        label: t('admin.overview.filterSessions'),
        count: sessions,
        color: 'var(--chart-3)',
      },
      {
        id: 'other',
        label: t('admin.overview.chartOther'),
        count: other,
        color: 'var(--chart-5)',
      },
    ]
  }, [entries, t])

  return (
    <div className="flex flex-col gap-3 p-4 min-w-0">
      <div className="h-[180px] w-full min-w-0" dir="ltr">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 8, right: 8, left: -24, bottom: 0 }}>
            <XAxis
              dataKey="label"
              tickLine={false}
              axisLine={false}
              tick={{ fontSize: 11, fill: 'var(--muted-foreground)' }}
            />
            <YAxis
              allowDecimals={false}
              tickLine={false}
              axisLine={false}
              tick={{ fontSize: 11, fill: 'var(--muted-foreground)' }}
            />
            <Tooltip
              cursor={{ fill: 'var(--muted)', opacity: 0.45 }}
              contentStyle={{
                backgroundColor: 'var(--popover)',
                borderColor: 'var(--border)',
                borderRadius: '0.5rem',
                fontSize: '12px',
                color: 'var(--popover-foreground)',
              }}
              labelStyle={{
                color: 'var(--muted-foreground)',
                fontWeight: 500,
                marginBottom: '2px',
              }}
              itemStyle={{
                color: 'var(--popover-foreground)',
              }}
            />
            <Bar
              dataKey="count"
              name={t('admin.overview.chartEventsLabel')}
              radius={[5, 5, 0, 0]}
              maxBarSize={36}
            >
              {data.map((datum) => (
                <Cell key={datum.id} fill={datum.color} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>

      <div className="grid grid-cols-2 gap-2 border-t border-border/70 pt-3">
        {data.map((item) => (
          <div
            key={item.id}
            className="flex items-center justify-between gap-2 rounded-md bg-muted/40 px-2.5 py-1.5 text-xs"
          >
            <span className="flex items-center gap-1.5 min-w-0">
              <span
                className="size-2 rounded-full shrink-0"
                style={{ backgroundColor: item.color }}
                aria-hidden="true"
              />
              <span className="truncate text-muted-foreground">{item.label}</span>
            </span>
            <span className="font-mono font-semibold tabular-nums text-foreground shrink-0">
              {item.count}
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}
