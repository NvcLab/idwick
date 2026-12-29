import { IdwickConfigError, IdwickError } from './errors.js'

/** Hard cap (1 MiB) on HTTP response bodies read by the SDK. */
export const MAX_RESPONSE_BYTES = 1024 * 1024

/** Internal error raised when an HTTP response exceeds `MAX_RESPONSE_BYTES`. */
export class ResponseTooLargeError extends IdwickError {
  readonly maxBytes: number

  constructor(maxBytes: number) {
    super(`HTTP response exceeded maximum allowed size of ${maxBytes} bytes`)
    this.name = 'ResponseTooLargeError'
    this.maxBytes = maxBytes
  }
}

const LOOPBACK_IPV4_RE =
  /^127\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)$/

export function stripTrailingSlashes(value: string): string {
  let end = value.length
  while (end > 0 && value.charCodeAt(end - 1) === 47) {
    end -= 1
  }
  return end === value.length ? value : value.slice(0, end)
}

export function isLoopbackHost(hostname: string): boolean {
  const normalized = hostname.toLowerCase()
  return (
    normalized === 'localhost' ||
    normalized === '::1' ||
    normalized === '[::1]' ||
    LOOPBACK_IPV4_RE.test(normalized)
  )
}

export function validateHttpUrl(
  raw: string | undefined,
  label: string,
  allowInsecureHttp = false,
): string {
  const trimmed = raw?.trim() ?? ''
  if (!trimmed) {
    throw new IdwickConfigError(`${label} must be a valid http(s) URL`)
  }
  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    throw new IdwickConfigError(`${label} must be a valid http(s) URL`)
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new IdwickConfigError(`${label} must use http:// or https://`)
  }
  if (!parsed.hostname) {
    throw new IdwickConfigError(`${label} must include a hostname`)
  }
  if (parsed.protocol === 'http:' && !allowInsecureHttp && !isLoopbackHost(parsed.hostname)) {
    throw new IdwickConfigError(
      `${label} must use https:// for non-loopback hosts (set allowInsecureHttp: true to override)`,
    )
  }
  return trimmed
}

export function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

export async function readBoundedText(
  response: Response,
  maxBytes = MAX_RESPONSE_BYTES,
): Promise<string> {
  const contentLengthHeader = response.headers.get('content-length')
  if (contentLengthHeader !== null) {
    const contentLength = Number.parseInt(contentLengthHeader, 10)
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      await response.body?.cancel().catch(() => {})
      throw new ResponseTooLargeError(maxBytes)
    }
  }

  if (response.body && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader()
    const chunks: Uint8Array[] = []
    let totalBytes = 0
    try {
      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        if (value) {
          totalBytes += value.byteLength
          if (totalBytes > maxBytes) {
            await reader.cancel().catch(() => {})
            throw new ResponseTooLargeError(maxBytes)
          }
          chunks.push(value)
        }
      }
    } finally {
      reader.releaseLock()
    }

    const merged = new Uint8Array(totalBytes)
    let offset = 0
    for (const chunk of chunks) {
      merged.set(chunk, offset)
      offset += chunk.byteLength
    }
    return new TextDecoder().decode(merged)
  }

  const buffer = await response.arrayBuffer()
  if (buffer.byteLength > maxBytes) {
    throw new ResponseTooLargeError(maxBytes)
  }
  return new TextDecoder().decode(buffer)
}

export async function readBoundedJson(
  response: Response,
  maxBytes = MAX_RESPONSE_BYTES,
): Promise<unknown> {
  const text = await readBoundedText(response, maxBytes)
  return JSON.parse(text) as unknown
}
