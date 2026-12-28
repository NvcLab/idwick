import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { initI18n } from './i18n'
import './index.css'
import App from './App'

const rootEl = document.getElementById('root')
if (rootEl) {
  const root = createRoot(rootEl)
  void initI18n()
    .then(() => {
      root.render(
        <StrictMode>
          <App />
        </StrictMode>,
      )
    })
    .catch(() => {
      root.render(
        <div
          role="alert"
          className="min-h-[100dvh] flex flex-col items-center justify-center gap-4 bg-background px-4 text-center text-foreground"
        >
          <h1 className="text-lg font-semibold">Failed to load application resources</h1>
          <p className="max-w-sm text-sm text-muted-foreground">
            Please check your connection and reload the page.
          </p>
          <button
            type="button"
            onClick={() => window.location.reload()}
            className="inline-flex h-9 items-center justify-center rounded-md bg-primary px-4 text-sm font-medium text-primary-foreground hover:bg-primary/90"
          >
            Reload
          </button>
        </div>,
      )
    })
}
