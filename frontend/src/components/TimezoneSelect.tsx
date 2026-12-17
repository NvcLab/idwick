import { useMemo } from 'react'
import {
  Combobox,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxInput,
  ComboboxItem,
  ComboboxList,
} from '@/components/ui/combobox'
import { getTimezoneOptions, type TimezoneOption } from '@/lib/timezones'

interface TimezoneSelectProps {
  id?: string
  value: string
  onChange: (value: string) => void
  placeholder: string
  emptyText: string
  disabled?: boolean
}

export function TimezoneSelect({
  id,
  value,
  onChange,
  placeholder,
  emptyText,
  disabled = false,
}: TimezoneSelectProps) {
  const options = useMemo<TimezoneOption[]>(() => {
    const base = getTimezoneOptions()
    const trimmed = value.trim()
    if (!trimmed || base.some((item) => item.value === trimmed)) {
      return [...base]
    }
    return [{ value: trimmed, label: trimmed, offset: '' }, ...base]
  }, [value])

  const selected = useMemo<TimezoneOption | null>(() => {
    const trimmed = value.trim()
    if (!trimmed) return null
    return options.find((item) => item.value === trimmed) ?? null
  }, [options, value])

  return (
    <Combobox<TimezoneOption>
      items={options}
      value={selected}
      onValueChange={(next) => onChange(next?.value ?? '')}
      itemToStringLabel={(item) => item.label}
      itemToStringValue={(item) => item.value}
      isItemEqualToValue={(a, b) => a.value === b.value}
      disabled={disabled}
    >
      <ComboboxInput
        id={id}
        placeholder={placeholder}
        showClear={Boolean(selected)}
        disabled={disabled}
        className="w-full"
      />
      <ComboboxContent>
        <ComboboxEmpty>{emptyText}</ComboboxEmpty>
        <ComboboxList>
          {(item: TimezoneOption) => (
            <ComboboxItem key={item.value} value={item}>
              {item.label}
            </ComboboxItem>
          )}
        </ComboboxList>
      </ComboboxContent>
    </Combobox>
  )
}
