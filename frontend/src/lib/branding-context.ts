import { createContext, use } from 'react'
import type { UiConfigResponse } from '@/api/client'

export type ThemeMode = 'system' | 'light' | 'dark'
export type ResolvedTheme = 'light' | 'dark'

export interface BrandingContextValue {
  config: UiConfigResponse
  logoSrc: string
  theme: ThemeMode
  resolvedTheme: ResolvedTheme
  setTheme: (next: ThemeMode) => void
  isLoading: boolean
}

export const DEFAULT_UI_CONFIG: UiConfigResponse = {
  brand_name: 'idwick',
  logo_url: null,
  primary_color: '#eb550c',
  default_theme: 'system',
  languages: [
    { code: 'en', label: 'English' },
    { code: 'ru', label: 'Русский' },
  ],
  environment: 'development',
  issuer: typeof window !== 'undefined' ? window.location.origin : 'http://localhost:8080',
  oidc_discovery_url:
    typeof window !== 'undefined'
      ? `${window.location.origin}/.well-known/openid-configuration`
      : 'http://localhost:8080/.well-known/openid-configuration',
  csrf_cookie_name: 'idwick_csrf',
  passkeys_enabled: false,
  email_magic_link_enabled: false,
  email_otp_enabled: false,
  email_verification_enabled: false,
  password_enabled: false,
  password_registration_enabled: false,
  registration_mode: 'open',
  invite_required: false,
  impersonation_mode: 'disabled',
  data_export_enabled: true,
  account_deletion_mode: 'disabled',
  deletion_grace_period_days: 14,
  anti_abuse: {
    provider: 'none',
  },
}

export const BrandingContext = createContext<BrandingContextValue>({
  config: DEFAULT_UI_CONFIG,
  logoSrc: '/logo.svg',
  theme: 'system',
  resolvedTheme: 'dark',
  setTheme: () => {},
  isLoading: false,
})

export function useBranding(): BrandingContextValue {
  return use(BrandingContext)
}
