export const MIN_USERNAME_LEN = 3
export const MAX_USERNAME_LEN = 64
export const MAX_DISPLAY_NAME_LEN = 100

/**
 * Mirrors backend `idwick_core::domain::RESERVED_USERNAMES` (case-insensitive).
 */
export const RESERVED_USERNAMES = new Set<string>([
  'about',
  'abuse',
  'account',
  'accounts',
  'admin',
  'administrator',
  'all',
  'anonymous',
  'api',
  'assets',
  'auth',
  'callback',
  'consent',
  'console',
  'dashboard',
  'device',
  'everyone',
  'guest',
  'health',
  'healthz',
  'help',
  'hostmaster',
  'idwick',
  'login',
  'logout',
  'mailer-daemon',
  'me',
  'metrics',
  'mod',
  'moderator',
  'no-reply',
  'nobody',
  'noreply',
  'null',
  'oauth',
  'oidc',
  'owner',
  'postmaster',
  'profile',
  'register',
  'reset',
  'root',
  'security',
  'settings',
  'signin',
  'signup',
  'staff',
  'static',
  'status',
  'superuser',
  'support',
  'sysadmin',
  'system',
  'undefined',
  'verify',
  'webmaster',
  'well-known',
])

const USERNAME_ALLOWED_RE = /^[A-Za-z0-9._-]+$/
const USERNAME_EDGE_ALNUM_RE = /^[A-Za-z0-9].*[A-Za-z0-9]$/
const USERNAME_CONSECUTIVE_PUNCT_RE = /[._-]{2}/

// ASCII/C1 control chars + deceptive invisible / BiDi override & isolate code points.
// eslint-disable-next-line no-control-regex
const DISPLAY_NAME_FORBIDDEN_RE = /[\u0000-\u001F\u007F-\u009F\u00AD\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/
const DISPLAY_NAME_NON_ASCII_SPACE_RE = /[^\S ]/
const DISPLAY_NAME_CONSECUTIVE_SPACE_RE = / {2,}/

export type ProfileValidationErrorKey =
  | 'profile.validation.usernameLength'
  | 'profile.validation.usernameChars'
  | 'profile.validation.usernameEdges'
  | 'profile.validation.usernameConsecutivePunct'
  | 'profile.validation.usernameReserved'
  | 'profile.validation.displayNameLength'
  | 'profile.validation.displayNameForbiddenChars'
  | 'profile.validation.displayNameWhitespace'

/**
 * Validates an optional username input (empty/whitespace clears the field on submit).
 * Returns an i18n key when invalid, or `null` when valid.
 */
export function validateUsernameInput(raw: string | undefined): ProfileValidationErrorKey | null {
  const trimmed = (raw ?? '').trim()
  if (trimmed === '') return null

  if (trimmed.length < MIN_USERNAME_LEN || trimmed.length > MAX_USERNAME_LEN) {
    return 'profile.validation.usernameLength'
  }
  if (!USERNAME_ALLOWED_RE.test(trimmed)) {
    return 'profile.validation.usernameChars'
  }
  if (!USERNAME_EDGE_ALNUM_RE.test(trimmed)) {
    return 'profile.validation.usernameEdges'
  }
  if (USERNAME_CONSECUTIVE_PUNCT_RE.test(trimmed)) {
    return 'profile.validation.usernameConsecutivePunct'
  }
  if (RESERVED_USERNAMES.has(trimmed.toLowerCase())) {
    return 'profile.validation.usernameReserved'
  }
  return null
}

/**
 * Validates an optional display name input (empty/whitespace clears the field on submit).
 * Returns an i18n key when invalid, or `null` when valid.
 */
export function validateDisplayNameInput(
  raw: string | undefined,
): ProfileValidationErrorKey | null {
  const trimmed = (raw ?? '').trim()
  if (trimmed === '') return null

  // Count Unicode scalar values (code points) to match Rust `str::chars().count()`.
  const charCount = Array.from(trimmed).length
  if (charCount > MAX_DISPLAY_NAME_LEN) {
    return 'profile.validation.displayNameLength'
  }
  if (DISPLAY_NAME_FORBIDDEN_RE.test(trimmed)) {
    return 'profile.validation.displayNameForbiddenChars'
  }
  if (
    DISPLAY_NAME_NON_ASCII_SPACE_RE.test(trimmed) ||
    DISPLAY_NAME_CONSECUTIVE_SPACE_RE.test(trimmed)
  ) {
    return 'profile.validation.displayNameWhitespace'
  }
  return null
}
