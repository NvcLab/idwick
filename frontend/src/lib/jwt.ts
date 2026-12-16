export interface DecodedJwt {
  header: Record<string, unknown>
  payload: Record<string, unknown>
  signature: string
  issuedAt: Date | null
  expiresAt: Date | null
  isExpired: boolean | null
}

function base64UrlDecode(segment: string): string {
  const padded = segment.replace(/-/g, '+').replace(/_/g, '/')
  const padLen = (4 - (padded.length % 4)) % 4
  const binary = atob(padded + '='.repeat(padLen))
  const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0))
  return new TextDecoder().decode(bytes)
}

/**
 * Pure client-side JWT header & payload decoder.
 * Never transmits tokens over the network and never persists secrets.
 */
export function decodeJwt(rawToken: string): DecodedJwt | { error: string } {
  const token = rawToken.trim()
  if (!token) {
    return { error: 'empty' }
  }
  const parts = token.split('.')
  if (parts.length !== 3) {
    return { error: 'invalid_format' }
  }

  const [rawHeader, rawPayload, signature] = parts
  if (!rawHeader || !rawPayload || !signature) {
    return { error: 'invalid_format' }
  }

  try {
    const rawParsedHeader: unknown = JSON.parse(base64UrlDecode(rawHeader))
    const rawParsedPayload: unknown = JSON.parse(base64UrlDecode(rawPayload))
    if (
      typeof rawParsedHeader !== 'object' ||
      rawParsedHeader === null ||
      Array.isArray(rawParsedHeader) ||
      typeof rawParsedPayload !== 'object' ||
      rawParsedPayload === null ||
      Array.isArray(rawParsedPayload)
    ) {
      return { error: 'invalid_format' }
    }
    const header = rawParsedHeader as Record<string, unknown>
    const payload = rawParsedPayload as Record<string, unknown>
    const iat = typeof payload.iat === 'number' ? new Date(payload.iat * 1000) : null
    const exp = typeof payload.exp === 'number' ? new Date(payload.exp * 1000) : null
    const isExpired = exp ? exp.getTime() < Date.now() : null

    return {
      header,
      payload,
      signature,
      issuedAt: iat,
      expiresAt: exp,
      isExpired,
    }
  } catch {
    return { error: 'decode_failed' }
  }
}
