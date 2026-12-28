export interface NormalizedApiError {
  status: number
  code: string
  title: string
  detail: string
  suspendedUntil?: string | null
  suspendedReason?: string | null
}

export function normalizeApiError(error: unknown, fallbackStatus = 500): NormalizedApiError {
  if (error instanceof Error) {
    return {
      status: fallbackStatus,
      code: 'unknown_error',
      title: 'Request failed',
      detail: error.message || 'An unexpected error occurred.',
    }
  }
  if (error && typeof error === 'object') {
    const rec = error as Record<string, unknown>
    return {
      status: typeof rec.status === 'number' ? rec.status : fallbackStatus,
      code: typeof rec.code === 'string' ? rec.code : 'unknown_error',
      title: typeof rec.title === 'string' ? rec.title : 'Request failed',
      detail: typeof rec.detail === 'string' ? rec.detail : 'An unexpected error occurred.',
      ...(typeof rec.suspended_until === 'string' ? { suspendedUntil: rec.suspended_until } : {}),
      ...(typeof rec.suspended_reason === 'string'
        ? { suspendedReason: rec.suspended_reason }
        : {}),
    }
  }
  return {
    status: fallbackStatus,
    code: 'unknown_error',
    title: 'Request failed',
    detail: 'An unexpected error occurred.',
  }
}
