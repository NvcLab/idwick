import { useState, type KeyboardEvent } from 'react'
import { Plus, X } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import {
  getAdHocCustomScopes,
  getGovernanceCustomScopes,
  isValidCustomScope,
  normalizeScope,
  STANDARD_OIDC_SCOPES,
  toggleScopeSelection,
} from '@/features/admin/clients/client-form-utils'
import { cn } from '@/lib/utils'

interface ScopeSelectorProps {
  value: readonly string[]
  governanceScopes: readonly string[]
  onChange: (next: string[]) => void
  invalid?: boolean
}

export function ScopeSelector({
  value,
  governanceScopes,
  onChange,
  invalid = false,
}: ScopeSelectorProps) {
  const { t } = useTranslation()
  const [customInput, setCustomInput] = useState('')
  const [customError, setCustomError] = useState<string | null>(null)

  const configuredApiScopes = getGovernanceCustomScopes(governanceScopes)
  const adHocScopes = getAdHocCustomScopes(value, configuredApiScopes)

  const handleAddCustomScope = () => {
    const normalized = normalizeScope(customInput)
    if (!normalized) return

    if (!isValidCustomScope(normalized)) {
      setCustomError(t('admin.clients.scopes.invalidFormat'))
      return
    }

    setCustomError(null)
    onChange(toggleScopeSelection(value, normalized, true))
    setCustomInput('')
  }

  const handleCustomKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'Enter') {
      event.preventDefault()
      handleAddCustomScope()
    }
  }

  return (
    <div
      className={cn(
        'flex flex-col gap-3 rounded-xl border bg-muted/20 p-3',
        invalid && 'border-destructive',
      )}
    >
      {/* Standard OIDC / idwick scopes */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
        {STANDARD_OIDC_SCOPES.map((scope) => {
          const checked = value.includes(scope)
          const inputId = `scope-std-${scope}`
          return (
            <label
              key={scope}
              htmlFor={inputId}
              className={cn(
                'flex items-start gap-2.5 rounded-lg border px-2.5 py-2 text-sm transition-colors cursor-pointer',
                checked
                  ? 'border-primary/40 bg-primary/[0.05]'
                  : 'border-transparent bg-background/60 hover:bg-muted/50',
              )}
            >
              <Checkbox
                id={inputId}
                checked={checked}
                className="mt-0.5"
                onCheckedChange={(nextChecked) => {
                  onChange(toggleScopeSelection(value, scope, Boolean(nextChecked)))
                }}
              />
              <div className="flex flex-col gap-0.5 min-w-0">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-xs font-medium leading-tight text-foreground">
                    {t(`admin.clients.scopes.standard.${scope}.title`)}
                  </span>
                  <code
                    className="rounded bg-muted px-1 py-0.5 font-mono text-[10px] text-muted-foreground"
                    translate="no"
                  >
                    {scope}
                  </code>
                </div>
                <span className="text-[11px] text-muted-foreground leading-snug">
                  {t(`admin.clients.scopes.standard.${scope}.desc`)}
                </span>
              </div>
            </label>
          )
        })}
      </div>

      {/* Admin-configured custom API scopes from governance settings */}
      {configuredApiScopes.length > 0 ? (
        <div className="flex flex-col gap-2 border-t pt-2.5">
          <span className="text-[11px] font-medium text-muted-foreground">
            {t('admin.clients.scopes.governanceTitle')}
          </span>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
            {configuredApiScopes.map((scope) => {
              const checked = value.includes(scope)
              const inputId = `scope-gov-${scope}`
              return (
                <label
                  key={scope}
                  htmlFor={inputId}
                  className={cn(
                    'flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs transition-colors cursor-pointer',
                    checked
                      ? 'border-primary/40 bg-primary/[0.05]'
                      : 'border-transparent bg-background/60 hover:bg-muted/50',
                  )}
                >
                  <Checkbox
                    id={inputId}
                    checked={checked}
                    onCheckedChange={(nextChecked) => {
                      onChange(toggleScopeSelection(value, scope, Boolean(nextChecked)))
                    }}
                  />
                  <code className="font-mono text-xs text-foreground truncate" translate="no">
                    {scope}
                  </code>
                </label>
              )
            })}
          </div>
        </div>
      ) : null}

      {/* Ad-hoc / pre-existing custom scopes */}
      <div className="flex flex-col gap-2 border-t pt-2.5">
        <span className="text-[11px] font-medium text-muted-foreground">
          {t('admin.clients.scopes.customTitle')}
        </span>

        {adHocScopes.length > 0 ? (
          <div className="flex flex-wrap gap-1.5">
            {adHocScopes.map((scope) => (
              <Badge
                key={scope}
                variant="secondary"
                className="gap-1 font-mono text-[11px] ps-2 pe-1 py-0.5"
              >
                <span translate="no">{scope}</span>
                <button
                  type="button"
                  onClick={() => onChange(toggleScopeSelection(value, scope, false))}
                  aria-label={t('admin.clients.scopes.removeScope', { scope })}
                  className="rounded-sm p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground cursor-pointer"
                >
                  <X className="size-3" aria-hidden="true" />
                </button>
              </Badge>
            ))}
          </div>
        ) : null}

        <div className="flex items-center gap-2">
          <Input
            value={customInput}
            onChange={(event) => {
              setCustomInput(event.target.value)
              if (customError) setCustomError(null)
            }}
            onKeyDown={handleCustomKeyDown}
            placeholder={t('admin.clients.scopes.customPlaceholder')}
            className="h-8 font-mono text-xs bg-background"
            aria-label={t('admin.clients.scopes.customTitle')}
            aria-invalid={Boolean(customError)}
          />
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-8 shrink-0 gap-1"
            onClick={handleAddCustomScope}
            disabled={!customInput.trim()}
          >
            <Plus className="size-3.5" aria-hidden="true" />
            {t('admin.clients.scopes.addButton')}
          </Button>
        </div>

        {customError ? <p className="text-[11px] text-destructive">{customError}</p> : null}
      </div>
    </div>
  )
}
