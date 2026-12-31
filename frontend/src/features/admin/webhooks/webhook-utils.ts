export type WebhookEventGroupId = 'users' | 'sessions_security' | 'clients_roles' | 'other'

export interface WebhookEventGroup {
  id: WebhookEventGroupId
  labelKey: string
  events: string[]
}

const EVENT_TO_GROUP: Readonly<Record<string, WebhookEventGroupId>> = {
  'user.created': 'users',
  'user.updated': 'users',
  'user.deleted': 'users',
  'login.succeeded': 'sessions_security',
  'session.revoked': 'sessions_security',
  'mfa.changed': 'sessions_security',
  'client.updated': 'clients_roles',
  'role.changed': 'clients_roles',
}

const GROUP_ORDER: readonly { id: WebhookEventGroupId; labelKey: string }[] = [
  { id: 'users', labelKey: 'admin.webhooks.eventGroups.users' },
  { id: 'sessions_security', labelKey: 'admin.webhooks.eventGroups.sessionsSecurity' },
  { id: 'clients_roles', labelKey: 'admin.webhooks.eventGroups.clientsRoles' },
  { id: 'other', labelKey: 'admin.webhooks.eventGroups.other' },
]

export const WEBHOOK_EVENT_DESC_KEYS: Readonly<Record<string, string>> = {
  'user.created': 'admin.webhooks.eventDescriptions.userCreated',
  'user.updated': 'admin.webhooks.eventDescriptions.userUpdated',
  'user.deleted': 'admin.webhooks.eventDescriptions.userDeleted',
  'login.succeeded': 'admin.webhooks.eventDescriptions.loginSucceeded',
  'session.revoked': 'admin.webhooks.eventDescriptions.sessionRevoked',
  'mfa.changed': 'admin.webhooks.eventDescriptions.mfaChanged',
  'client.updated': 'admin.webhooks.eventDescriptions.clientUpdated',
  'role.changed': 'admin.webhooks.eventDescriptions.roleChanged',
}

export function groupWebhookEvents(supportedEvents: readonly string[]): WebhookEventGroup[] {
  const buckets: Record<WebhookEventGroupId, string[]> = {
    users: [],
    sessions_security: [],
    clients_roles: [],
    other: [],
  }

  for (const eventName of supportedEvents) {
    const groupId = EVENT_TO_GROUP[eventName] ?? 'other'
    if (!buckets[groupId].includes(eventName)) {
      buckets[groupId].push(eventName)
    }
  }

  return GROUP_ORDER.filter((group) => buckets[group.id].length > 0).map((group) => ({
    id: group.id,
    labelKey: group.labelKey,
    events: buckets[group.id],
  }))
}
