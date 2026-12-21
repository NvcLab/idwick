import { Component, type ErrorInfo, type ReactNode } from 'react'
import { AlertTriangle, RefreshCw } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { PageSkeleton } from '@/components/feedback/PageSkeleton'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'

const CHUNK_RELOAD_STORAGE_KEY = 'idwick_chunk_reload_at'
const CHUNK_RELOAD_WINDOW_MS = 60_000

const CHUNK_ERROR_PATTERNS = [
  'failed to fetch dynamically imported module',
  'importing a module script failed',
  'error loading dynamically imported module',
  'loading chunk',
  'loading css chunk',
  'chunkloaderror',
  'unable to preload css',
]

function isChunkLoadError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false
  const name = 'name' in error && typeof error.name === 'string' ? error.name : ''
  const message = 'message' in error && typeof error.message === 'string' ? error.message : ''
  if (name === 'ChunkLoadError') return true
  const haystack = `${name} ${message}`.toLowerCase()
  return CHUNK_ERROR_PATTERNS.some((pattern) => haystack.includes(pattern))
}

function tryGuardedChunkReload(): boolean {
  if (typeof window === 'undefined') return false
  try {
    const raw = window.sessionStorage.getItem(CHUNK_RELOAD_STORAGE_KEY)
    const lastReloadAt = raw ? Number.parseInt(raw, 10) : 0
    const now = Date.now()
    if (Number.isFinite(lastReloadAt) && now - lastReloadAt < CHUNK_RELOAD_WINDOW_MS) {
      return false
    }
    window.sessionStorage.setItem(CHUNK_RELOAD_STORAGE_KEY, String(now))
    window.location.reload()
    return true
  } catch {
    // If sessionStorage is unavailable, do not auto-reload to avoid infinite loops.
    return false
  }
}

function reloadPage(): void {
  if (typeof window === 'undefined') return
  try {
    window.sessionStorage.removeItem(CHUNK_RELOAD_STORAGE_KEY)
  } catch {
    // Ignore storage access errors in restricted contexts.
  }
  window.location.reload()
}

interface ErrorFallbackProps {
  isChunkError: boolean
  onReset: () => void
}

function ErrorFallback({ isChunkError, onReset }: ErrorFallbackProps) {
  const { t } = useTranslation()

  return (
    <div className="min-h-[100dvh] bg-background flex items-center justify-center p-4">
      <Card className="w-full max-w-md shadow-sm">
        <CardHeader className="gap-3">
          <div className="flex size-10 items-center justify-center rounded-lg border border-destructive/20 bg-destructive/10 text-destructive">
            <AlertTriangle className="size-5" aria-hidden="true" />
          </div>
          <div className="space-y-1">
            <CardTitle>
              {isChunkError
                ? t('errorBoundary.chunkTitle', 'Application updated')
                : t('errorBoundary.title', 'Something went wrong')}
            </CardTitle>
            <CardDescription className="text-pretty">
              {isChunkError
                ? t(
                    'errorBoundary.chunkDescription',
                    'A newer version of this application was deployed. Reload the page to continue.',
                  )
                : t(
                    'errorBoundary.description',
                    'An unexpected error occurred while rendering this page. Reloading usually resolves the issue.',
                  )}
            </CardDescription>
          </div>
        </CardHeader>
        <CardContent className="pt-0" />
        <CardFooter className="gap-2 justify-end">
          {!isChunkError ? (
            <Button type="button" variant="outline" onClick={onReset}>
              {t('common.retry', 'Retry')}
            </Button>
          ) : null}
          <Button type="button" onClick={reloadPage}>
            <RefreshCw className="size-4" aria-hidden="true" />
            {t('errorBoundary.reload', 'Reload page')}
          </Button>
        </CardFooter>
      </Card>
    </div>
  )
}

interface ErrorBoundaryProps {
  children: ReactNode
}

interface ErrorBoundaryState {
  error: Error | null
  isReloading: boolean
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = {
    error: null,
    isReloading: false,
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      error,
      isReloading: false,
    }
  }

  componentDidCatch(error: Error, _errorInfo: ErrorInfo): void {
    if (isChunkLoadError(error) && tryGuardedChunkReload()) {
      this.setState({ isReloading: true })
    }
  }

  private handleReset = (): void => {
    this.setState({ error: null, isReloading: false })
  }

  render(): ReactNode {
    const { error, isReloading } = this.state
    if (isReloading) {
      return <PageSkeleton />
    }
    if (error) {
      return <ErrorFallback isChunkError={isChunkLoadError(error)} onReset={this.handleReset} />
    }
    return this.props.children
  }
}
