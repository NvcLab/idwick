import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { groupWebhookEvents } from './webhook-utils.ts'

describe('groupWebhookEvents', () => {
  it('groups known events and routes unknown backend events to other', () => {
    const groups = groupWebhookEvents([
      'user.created',
      'session.revoked',
      'client.updated',
      'custom.future_event',
    ])
    assert.deepEqual(
      groups.map((g) => ({ id: g.id, events: g.events })),
      [
        { id: 'users', events: ['user.created'] },
        { id: 'sessions_security', events: ['session.revoked'] },
        { id: 'clients_roles', events: ['client.updated'] },
        { id: 'other', events: ['custom.future_event'] },
      ],
    )
  })
})
