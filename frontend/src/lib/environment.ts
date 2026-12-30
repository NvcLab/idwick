export type DeploymentEnvironment = 'production' | 'staging' | 'development'

const DEV_HOST_PATTERNS = [
  /^localhost$/i,
  /^127(?:\.\d{1,3}){3}$/,
  /^0\.0\.0\.0$/,
  /^\[?::1\]?$/,
  /\.local$/i,
  /\.localhost$/i,
  /\.test$/i,
  /^dev[.-]/i,
  /\.dev\./i,
]

const STAGING_HOST_PATTERNS = [
  /^staging[.-]/i,
  /^stage[.-]/i,
  /^stg[.-]/i,
  /^preprod[.-]/i,
  /^preview[.-]/i,
  /^sandbox[.-]/i,
  /^qa[.-]/i,
  /\.staging\./i,
  /\.stg\./i,
]

function extractHostname(issuerOrUrl: string | null | undefined): string {
  const raw = (issuerOrUrl ?? '').trim()
  if (!raw) return ''
  try {
    const parsed = new URL(raw.includes('://') ? raw : `https://${raw}`)
    return parsed.hostname.toLowerCase()
  } catch {
    return raw.toLowerCase().replace(/^https?:\/\//, '').split(/[/:]/)[0] ?? ''
  }
}

/**
 * Deterministically classifies the runtime deployment environment from the OIDC issuer URL
 * or browser hostname so operators always have a clear visual mental boundary between
 * Production, Staging, and Development instances.
 */
export function detectEnvironment(issuerOrUrl: string | null | undefined): DeploymentEnvironment {
  const host = extractHostname(issuerOrUrl)
  if (!host) return 'development'

  if (DEV_HOST_PATTERNS.some((pattern) => pattern.test(host))) {
    return 'development'
  }
  if (STAGING_HOST_PATTERNS.some((pattern) => pattern.test(host))) {
    return 'staging'
  }
  return 'production'
}

export function resolveRuntimeEnvironment(
  serverEnv: string | null | undefined,
  issuerOrUrl: string | null | undefined,
): DeploymentEnvironment {
  if (serverEnv === 'production' || serverEnv === 'staging' || serverEnv === 'development') {
    return serverEnv
  }
  return detectEnvironment(issuerOrUrl)
}
