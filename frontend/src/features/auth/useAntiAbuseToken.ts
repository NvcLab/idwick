import { useState } from 'react'
import { normalizeApiError } from '@/api/client'
import { createPowChallenge } from '@/api/generated'
import { useBranding } from '@/lib/branding-context'
import { solvePowChallenge } from '@/lib/pow'

export function useAntiAbuseToken() {
  const { config } = useBranding()
  const [captchaToken, setCaptchaToken] = useState<string | null>(null)

  const provider = config.anti_abuse?.provider ?? 'none'
  const siteKey = config.anti_abuse?.site_key

  const resolvePayload = async () => {
    if (provider === 'none') {
      return undefined
    }
    if (provider === 'pow') {
      const challengeRes = await createPowChallenge()
      if (challengeRes.status !== 200) {
        throw normalizeApiError(challengeRes.data, challengeRes.status)
      }
      const nonce = await solvePowChallenge(
        challengeRes.data.challenge,
        challengeRes.data.difficulty_bits,
      )
      return {
        pow_challenge: challengeRes.data.challenge,
        pow_nonce: nonce,
      }
    }
    return {
      token: captchaToken ?? undefined,
    }
  }

  return {
    provider,
    siteKey,
    setCaptchaToken,
    resolvePayload,
  }
}
