import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { buildRoleSuggestions } from './role-utils.ts'

describe('buildRoleSuggestions', () => {
  it('prioritizes selected client roles, then common roles, then other clients', () => {
    const roles = [
      { client_id: 'app-a', role: 'billing_admin' },
      { client_id: 'app-b', role: 'support' },
      { client_id: 'app-a', role: 'admin' },
    ]
    const suggestions = buildRoleSuggestions(roles, 'app-a', '')
    assert.deepEqual(
      suggestions.map((s) => `${s.value}:${s.source}`),
      [
        'billing_admin:client',
        'admin:client',
        'editor:common',
        'viewer:common',
        'support:other_client',
      ],
    )
  })

  it('filters suggestions case-insensitively', () => {
    const suggestions = buildRoleSuggestions([], 'app-a', 'ED')
    assert.deepEqual(
      suggestions.map((s) => s.value),
      ['editor'],
    )
  })
})
