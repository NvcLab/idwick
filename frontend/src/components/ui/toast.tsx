import type { ReactNode } from 'react'
import { Toast } from '@base-ui/react/toast'
import { cn } from 'cn'
import { AlertCircle, AlertTriangle, CheckCircle2, Info, Loader2, X } from 'lucide-react'

export type ToastVariant = 'default' | 'success' | 'error' | 'info' | 'warning' | 'loading'

export interface ToastOptions {
  description?: ReactNode
  timeout?: number
  priority?: 'low' | 'high'
}

export interface ToastPromiseOptions<T> {
  loading: ReactNode
  success: ReactNode | ((data: T) => ReactNode)
  error: ReactNode | ((error: unknown) => ReactNode)
}

const toastManager = Toast.createToastManager()

function addToast(type: ToastVariant, title: ReactNode, options?: ToastOptions): string {
  return toastManager.add({
    title,
    description: options?.description,
    type,
    timeout: options?.timeout,
    priority: options?.priority ?? (type === 'error' ? 'high' : 'low'),
  })
}

export const toast = Object.assign(
  (title: ReactNode, options?: ToastOptions) => addToast('default', title, options),
  {
    success: (title: ReactNode, options?: ToastOptions) => addToast('success', title, options),
    error: (title: ReactNode, options?: ToastOptions) =>
      addToast('error', title, { priority: 'high', ...options }),
    info: (title: ReactNode, options?: ToastOptions) => addToast('info', title, options),
    warning: (title: ReactNode, options?: ToastOptions) => addToast('warning', title, options),
    promise: <T,>(promiseValue: Promise<T>, options: ToastPromiseOptions<T>): Promise<T> =>
      toastManager.promise(promiseValue, {
        loading: { title: options.loading, type: 'loading' },
        success: (data) => ({
          title: typeof options.success === 'function' ? options.success(data) : options.success,
          type: 'success',
        }),
        error: (error) => ({
          title: typeof options.error === 'function' ? options.error(error) : options.error,
          type: 'error',
          priority: 'high',
        }),
      }),
    dismiss: (id?: string) => {
      toastManager.close(id)
    },
  },
)

function ToastIcon({ type }: { type?: string }) {
  switch (type) {
    case 'success':
      return (
        <CheckCircle2
          className="mt-0.5 size-4 shrink-0 text-emerald-600 dark:text-emerald-400"
          aria-hidden="true"
        />
      )
    case 'error':
      return <AlertCircle className="mt-0.5 size-4 shrink-0 text-destructive" aria-hidden="true" />
    case 'warning':
      return (
        <AlertTriangle
          className="mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400"
          aria-hidden="true"
        />
      )
    case 'info':
      return <Info className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden="true" />
    case 'loading':
      return (
        <Loader2
          className="mt-0.5 size-4 shrink-0 animate-spin text-muted-foreground"
          aria-hidden="true"
        />
      )
    default:
      return null
  }
}

function ToastList() {
  const { toasts } = Toast.useToastManager()

  return (
    <>
      {toasts.map((item) => (
        <Toast.Root
          key={item.id}
          toast={item}
          swipeDirection={['down', 'right']}
          className={cn(
            'group/toast pointer-events-auto relative flex w-full items-start gap-2.5 rounded-lg border border-border bg-popover px-3.5 py-3 font-sans text-sm text-popover-foreground shadow-lg select-none',
            'transition-[transform,opacity] duration-200 ease-out',
            'data-starting-style:translate-y-2 data-starting-style:opacity-0',
            'data-ending-style:translate-x-4 data-ending-style:opacity-0',
            'data-limited:opacity-0 data-limited:hidden',
            item.type === 'error' && 'border-destructive/40',
          )}
        >
          <ToastIcon type={item.type} />
          <Toast.Content className="min-w-0 flex-1 space-y-0.5">
            {item.title ? (
              <Toast.Title className="font-medium leading-snug text-popover-foreground" />
            ) : null}
            {item.description ? (
              <Toast.Description className="text-xs leading-snug text-muted-foreground" />
            ) : null}
          </Toast.Content>
          <Toast.Close
            aria-label="Close"
            className="inline-flex size-6 shrink-0 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <X className="size-3.5" aria-hidden="true" />
          </Toast.Close>
        </Toast.Root>
      ))}
    </>
  )
}

export function Toaster() {
  return (
    <Toast.Provider toastManager={toastManager} timeout={4000} limit={3}>
      <Toast.Portal>
        <Toast.Viewport
          aria-live="polite"
          className="pointer-events-none fixed end-4 bottom-4 z-100 flex w-[min(360px,calc(100vw-2rem))] flex-col gap-2 outline-none"
        >
          <ToastList />
        </Toast.Viewport>
      </Toast.Portal>
    </Toast.Provider>
  )
}
