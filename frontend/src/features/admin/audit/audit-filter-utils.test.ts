import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  AUDIT_EVENT_CATEGORIES,
  filterAuditEventCategories,
  formatUserOptionLabel,
  isKnownAuditEvent,
  isUuidLike,
} from './audit-filter-utils.ts'

const LABELS: Record<string, string> = {
  'admin.audit.categories.authSessions': 'Auth & Sessions',
  'admin.audit.categories.tokensOidc': 'Tokens & OIDC',
  'admin.audit.categories.adminActions': 'Admin Actions',
  'admin.audit.categories.security': 'Security',
  'admin.audit.eventCatalog.oidcTokenIssued': 'OIDC token issued',
  'admin.audit.eventCatalog.authLoginSucceeded': 'Login succeeded',
  'admin.audit.eventCatalog.keysKekRotated': 'KEK rotated',
}

const fakeT = (key: string) => LABELS[key] ?? key

describe('Audit filter combobox utilities', () => {
  it('groups events into four canonical categories', () => {
    assert.deepEqual(
      AUDIT_EVENT_CATEGORIES.map((c) => c.id),
      ['auth_sessions', 'tokens_oidc', 'admin_actions', 'security'],
    )
    assert.equal(isKnownAuditEvent('oidc.token_issued'), true)
    assert.equal(isKnownAuditEvent('custom.synthetic_event'), false)
  })

  it('filters by event code, localized label, or category name', () => {
    const byCode = filterAuditEventCategories('oidc.token_issued', fakeT)
    assert.equal(byCode.length, 1)
    assert.equal(byCode[0]?.id, 'tokens_oidc')
    assert.equal(byCode[0]?.events[0]?.value, 'oidc.token_issued')

    const byLabel = filterAuditEventCategories('kek rotated', fakeT)
    assert.equal(byLabel.length, 1)
    assert.equal(byLabel[0]?.id, 'security')

    const byCategory = filterAuditEventCategories('Tokens & OIDC', fakeT)
    assert.equal(byCategory.length, 1)
    assert.equal(byCategory[0]?.events.length, AUDIT_EVENT_CATEGORIES[1]?.events.length)
  })

  it('validates UUIDs and formats user labels cleanly', () => {
    assert.equal(isUuidLike('0195f1e2-7b6a-7000-8000-123456789abc'), true)
    assert.equal(isUuidLike('alice@example.com'), false)

    assert.deepEqual(
      formatUserOptionLabel({
        id: '0195f1e2-7b6a-7000-8000-123456789abc',
        display_name: 'Alice Admin',
        email: 'alice@example.com',
        username: 'alice',
      }),
      {
        primary: 'Alice Admin',
        secondary: 'alice@example.com · @alice',
      },
    )
  })
})
