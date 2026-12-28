import { useCallback, useEffect, useRef, useState } from 'react'
import { toast } from '@/components/ui/toast'

export function useClipboard(resetMs = 1800) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const timerRef = useRef<number | null>(null)

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current)
      }
    }
  }, [])

  const copy = useCallback(
    async (key: string, text: string, successToast?: string) => {
      try {
        await navigator.clipboard.writeText(text)
        setCopiedKey(key)
        if (successToast) {
          toast.success(successToast)
        }
        if (timerRef.current !== null) {
          window.clearTimeout(timerRef.current)
        }
        timerRef.current = window.setTimeout(() => {
          setCopiedKey((current) => (current === key ? null : current))
        }, resetMs)
        return true
      } catch {
        return false
      }
    },
    [resetMs],
  )

  return {
    copiedKey,
    isCopied: (key: string) => copiedKey === key,
    copy,
  }
}
