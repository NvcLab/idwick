export interface TimezoneOption {
  value: string
  label: string
  offset: string
}

const FALLBACK_TIMEZONES: readonly string[] = [
  'UTC',
  'Pacific/Honolulu',
  'America/Anchorage',
  'America/Los_Angeles',
  'America/Denver',
  'America/Chicago',
  'America/New_York',
  'America/Sao_Paulo',
  'Atlantic/Reykjavik',
  'Europe/London',
  'Europe/Berlin',
  'Europe/Paris',
  'Europe/Warsaw',
  'Europe/Kyiv',
  'Europe/Istanbul',
  'Europe/Moscow',
  'Asia/Dubai',
  'Asia/Yekaterinburg',
  'Asia/Almaty',
  'Asia/Kolkata',
  'Asia/Bangkok',
  'Asia/Singapore',
  'Asia/Shanghai',
  'Asia/Tokyo',
  'Asia/Seoul',
  'Australia/Sydney',
  'Pacific/Auckland',
]

function formatUtcOffset(timeZone: string, referenceDate: Date): string {
  try {
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone,
      timeZoneName: 'shortOffset',
    }).formatToParts(referenceDate)
    const raw = parts.find((part) => part.type === 'timeZoneName')?.value ?? 'GMT'
    if (raw === 'GMT' || raw === 'UTC') {
      return 'UTC+00:00'
    }
    const match = /^GMT([+-])(\d{1,2})(?::(\d{2}))?$/.exec(raw)
    if (!match || !match[1] || !match[2]) {
      return raw.replace(/^GMT/, 'UTC')
    }
    const sign = match[1]
    const hours = match[2].padStart(2, '0')
    const minutes = (match[3] ?? '00').padStart(2, '0')
    return `UTC${sign}${hours}:${minutes}`
  } catch {
    return 'UTC'
  }
}

function getRawTimezoneNames(): string[] {
  const intlWithSupported = Intl as typeof Intl & {
    supportedValuesOf?: (key: string) => string[]
  }
  let zones: string[] = []
  if (typeof intlWithSupported.supportedValuesOf === 'function') {
    try {
      zones = intlWithSupported.supportedValuesOf('timeZone')
    } catch {
      zones = []
    }
  }
  const unique = new Set<string>(zones.length > 0 ? zones : FALLBACK_TIMEZONES)
  unique.add('UTC')
  return Array.from(unique).sort((a, b) => {
    if (a === 'UTC') return -1
    if (b === 'UTC') return 1
    return a.localeCompare(b)
  })
}

let cachedTimezones: readonly TimezoneOption[] | null = null

export function getTimezoneOptions(): readonly TimezoneOption[] {
  if (cachedTimezones) {
    return cachedTimezones
  }
  const now = new Date()
  cachedTimezones = getRawTimezoneNames().map((tz) => {
    const offset = formatUtcOffset(tz, now)
    return {
      value: tz,
      offset,
      label: `${tz} (${offset})`,
    }
  })
  return cachedTimezones
}
