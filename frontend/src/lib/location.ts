/**
 * Returns a trimmed approximate GeoIP location label when present, or `null` when absent/blank
 * so UI rows omit the location badge cleanly instead of showing placeholders like `"Unknown"`.
 */
export function normalizeLocationLabel(location: string | null | undefined): string | null {
  if (typeof location !== 'string') return null
  const trimmed = location.trim()
  return trimmed.length > 0 ? trimmed : null
}
