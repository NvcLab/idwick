export const COMMON_CLIENT_ROLES = ['admin', 'editor', 'viewer'] as const

export interface AssignedRoleRef {
  client_id: string
  role: string
}

export interface RoleSuggestion {
  value: string
  source: 'client' | 'common' | 'other_client'
}

/**
 * Builds deduplicated role autocomplete suggestions for the selected client:
 * 1. Roles already present on the selected client
 * 2. Common built-in suggestions (`admin`, `editor`, `viewer`)
 * 3. Roles used on other clients for this user
 * Filtered by the user's typed query (case-insensitive).
 */
export function buildRoleSuggestions(
  assignedRoles: readonly AssignedRoleRef[],
  selectedClientId: string,
  query: string,
): RoleSuggestion[] {
  const seen = new Set<string>()
  const suggestions: RoleSuggestion[] = []

  const add = (role: string, source: RoleSuggestion['source']) => {
    const normalized = role.trim()
    if (!normalized || seen.has(normalized)) return
    seen.add(normalized)
    suggestions.push({ value: normalized, source })
  }

  if (selectedClientId) {
    for (const item of assignedRoles) {
      if (item.client_id === selectedClientId) {
        add(item.role, 'client')
      }
    }
  }

  for (const common of COMMON_CLIENT_ROLES) {
    add(common, 'common')
  }

  for (const item of assignedRoles) {
    if (item.client_id !== selectedClientId) {
      add(item.role, 'other_client')
    }
  }

  const needle = query.trim().toLowerCase()
  if (!needle) return suggestions
  return suggestions.filter((s) => s.value.toLowerCase().includes(needle))
}
