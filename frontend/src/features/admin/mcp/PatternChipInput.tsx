import { useState, type KeyboardEvent } from 'react'
import { Plus, X } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { cn } from '@/lib/utils'

interface PatternChipInputProps {
  id: string
  value: string[]
  onChange: (next: string[]) => void
  placeholder?: string
  addLabel: string
  removeLabel: (item: string) => string
  suggestions?: readonly string[]
  suggestionsLabel?: string
  emptyHint?: string
  mono?: boolean
}

export function PatternChipInput({
  id,
  value,
  onChange,
  placeholder,
  addLabel,
  removeLabel,
  suggestions = [],
  suggestionsLabel,
  emptyHint,
  mono = true,
}: PatternChipInputProps) {
  const [draft, setDraft] = useState('')

  const addItem = (raw: string) => {
    const cleaned = raw.trim()
    if (!cleaned) return
    if (value.includes(cleaned)) {
      setDraft('')
      return
    }
    onChange([...value, cleaned])
    setDraft('')
  }

  const removeItem = (item: string) => {
    onChange(value.filter((entry) => entry !== item))
  }

  const toggleSuggestion = (suggestion: string) => {
    if (value.includes(suggestion)) {
      removeItem(suggestion)
    } else {
      onChange([...value, suggestion])
    }
  }

  const handleKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'Enter') {
      event.preventDefault()
      addItem(draft)
    }
  }

  return (
    <div className="flex flex-col gap-2">
      {value.length > 0 ? (
        <div className="flex flex-wrap gap-1.5">
          {value.map((item) => (
            <Badge
              key={item}
              variant="secondary"
              className={cn(
                'gap-1 pe-1 ps-2 py-0.5 text-xs',
                mono && 'font-mono',
              )}
              translate="no"
            >
              <span>{item}</span>
              <button
                type="button"
                onClick={() => removeItem(item)}
                aria-label={removeLabel(item)}
                className="inline-flex size-4 items-center justify-center rounded-full text-muted-foreground hover:bg-muted hover:text-foreground cursor-pointer"
              >
                <X className="size-3" aria-hidden="true" />
              </button>
            </Badge>
          ))}
        </div>
      ) : emptyHint ? (
        <p className="text-xs text-muted-foreground">{emptyHint}</p>
      ) : null}

      <div className="flex items-center gap-1.5">
        <Input
          id={id}
          value={draft}
          onChange={(event) => setDraft(event.target.value)}
          onKeyDown={handleKeyDown}
          placeholder={placeholder}
          dir="ltr"
          className={cn('h-8 text-xs', mono && 'font-mono')}
        />
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="h-8 shrink-0 gap-1 text-xs"
          onClick={() => addItem(draft)}
          disabled={!draft.trim()}
        >
          <Plus className="size-3.5" aria-hidden="true" />
          <span>{addLabel}</span>
        </Button>
      </div>

      {suggestions.length > 0 ? (
        <div className="flex flex-wrap items-center gap-1.5">
          {suggestionsLabel ? (
            <span className="text-[11px] text-muted-foreground">{suggestionsLabel}</span>
          ) : null}
          {suggestions.map((suggestion) => {
            const active = value.includes(suggestion)
            return (
              <button
                key={suggestion}
                type="button"
                onClick={() => toggleSuggestion(suggestion)}
                className={cn(
                  'inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] transition-colors cursor-pointer',
                  mono && 'font-mono',
                  active
                    ? 'border-primary/40 bg-primary/12 text-primary'
                    : 'border-border/70 bg-muted/30 text-muted-foreground hover:bg-muted hover:text-foreground',
                )}
                translate="no"
              >
                {active ? '✓ ' : '+ '}
                {suggestion}
              </button>
            )
          })}
        </div>
      ) : null}
    </div>
  )
}
