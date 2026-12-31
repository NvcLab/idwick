import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  classifyRedirectUri,
  countActiveAdvancedSettings,
  deduplicateScopes,
  getAdHocCustomScopes,
  getGovernanceCustomScopes,
  getGuidedClientTemplate,
  GUIDED_CLIENT_TEMPLATES,
  isValidCustomScope,
  normalizeScope,
  resolveMaxAgePreset,
  stringToUriList,
  toggleScopeSelection,
  uriListToString,
} from './client-form-utils.ts'
import {
  GRANT_AUTHORIZATION_CODE,
  GRANT_CLIENT_CREDENTIALS,
  GRANT_DEVICE_CODE,
  GRANT_REFRESH_TOKEN,
} from './client-utils.ts'

describe('OIDC scope selector helpers', () => {
  it('validates custom scopes against ^[a-z0-9:._-]{1,64}$', () => {
    assert.equal(isValidCustomScope('api:read'), true)
    assert.equal(isValidCustomScope('billing.invoices_write-v2'), true)
    assert.equal(isValidCustomScope('  MCP:Tools.Read  '), true)
    assert.equal(normalizeScope('  MCP:Tools.Read  '), 'mcp:tools.read')

    assert.equal(isValidCustomScope(''), false)
    assert.equal(isValidCustomScope('bad scope'), false)
    assert.equal(isValidCustomScope('scope/slash'), false)
    assert.equal(isValidCustomScope('a'.repeat(65)), false)
  })

  it('toggles and deduplicates scope selections cleanly', () => {
    assert.deepEqual(deduplicateScopes(['openid', ' email ', 'openid', '', 'profile']), [
      'openid',
      'email',
      'profile',
    ])
    assert.deepEqual(toggleScopeSelection(['openid', 'profile'], 'email', true), [
      'openid',
      'profile',
      'email',
    ])
    assert.deepEqual(toggleScopeSelection(['openid', 'profile', 'email'], 'profile', false), [
      'openid',
      'email',
    ])
  })

  it('separates governance API scopes and preserves pre-existing ad-hoc custom scopes', () => {
    const governance = ['openid', 'api:read', 'api:write', 'api:read']
    assert.deepEqual(getGovernanceCustomScopes(governance), ['api:read', 'api:write'])

    const selected = ['openid', 'profile', 'api:read', 'legacy:custom', 'billing.admin']
    assert.deepEqual(getAdHocCustomScopes(selected, governance), [
      'legacy:custom',
      'billing.admin',
    ])
  })
})

describe('Dynamic URI list builder helpers', () => {
  it('classifies https, localhost, http, native RFC 8252, empty, and invalid URIs', () => {
    assert.equal(classifyRedirectUri(''), 'empty')
    assert.equal(classifyRedirectUri('   '), 'empty')
    assert.equal(classifyRedirectUri('https://app.example.com/callback'), 'https')
    assert.equal(classifyRedirectUri('http://localhost:5173/callback'), 'localhost')
    assert.equal(classifyRedirectUri('http://127.0.0.1:8080/cb'), 'localhost')
    assert.equal(classifyRedirectUri('http://[::1]:3000/cb'), 'localhost')
    assert.equal(classifyRedirectUri('http://internal.example.test/cb'), 'http')
    assert.equal(classifyRedirectUri('app.immich:///oauth-callback'), 'native')
    assert.equal(classifyRedirectUri('com.example.mobile:/oauth2redirect'), 'native')
    assert.equal(classifyRedirectUri('javascript:alert(1)'), 'invalid')
    assert.equal(classifyRedirectUri('https://app.example.com/*'), 'invalid')
    assert.equal(classifyRedirectUri('not-a-url'), 'invalid')
  })

  it('serializes and parses newline-delimited URI lists cleanly', () => {
    const rows = ['https://a.example.com/cb', '  ', 'http://localhost:3000/cb']
    const serialized = uriListToString(rows)
    assert.equal(serialized, 'https://a.example.com/cb\nhttp://localhost:3000/cb')
    assert.deepEqual(stringToUriList(serialized), [
      'https://a.example.com/cb',
      'http://localhost:3000/cb',
    ])
    assert.deepEqual(stringToUriList(''), [])
  })
})

describe('Default Max Age preset helpers', () => {
  it('maps empty and preset values to named presets and arbitrary numbers to custom', () => {
    assert.equal(resolveMaxAgePreset(''), 'none')
    assert.equal(resolveMaxAgePreset(undefined), 'none')
    assert.equal(resolveMaxAgePreset('300'), '300')
    assert.equal(resolveMaxAgePreset('900'), '900')
    assert.equal(resolveMaxAgePreset('3600'), '3600')
    assert.equal(resolveMaxAgePreset('86400'), '86400')
    assert.equal(resolveMaxAgePreset('1800'), 'custom')
    assert.equal(resolveMaxAgePreset('0'), 'custom')
  })
})

describe('Advanced settings counter & guided creation templates', () => {
  it('counts active non-default advanced settings accurately', () => {
    assert.equal(
      countActiveAdvancedSettings({
        post_logout_redirect_uris: '',
        backchannel_logout_uri: '',
        backchannel_logout_session_required: false,
        require_pushed_authorization_requests: false,
        allow_pat_introspection: false,
        allowed_resources: '',
        default_max_age_secs: '',
        default_acr_value: 'none',
      }),
      0,
    )

    assert.equal(
      countActiveAdvancedSettings({
        post_logout_redirect_uris: 'https://app.example.com',
        backchannel_logout_uri: 'https://app.example.com/logout',
        backchannel_logout_session_required: true,
        require_pushed_authorization_requests: true,
        allow_pat_introspection: false,
        allowed_resources: 'https://mcp.example.com',
        default_max_age_secs: '900',
        default_acr_value: 'urn:idwick:aal:2',
      }),
      7,
    )
  })

  it('provides safe defaults for all 4 guided client creation cards', () => {
    assert.equal(GUIDED_CLIENT_TEMPLATES.length, 4)

    const spa = getGuidedClientTemplate('web-spa')
    assert.equal(spa.is_public, true)
    assert.deepEqual(spa.allowed_grants, [GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN])

    const m2m = getGuidedClientTemplate('backend-m2m')
    assert.equal(m2m.is_public, false)
    assert.deepEqual(m2m.allowed_grants, [GRANT_CLIENT_CREDENTIALS])

    const mobile = getGuidedClientTemplate('mobile-cli')
    assert.equal(mobile.is_public, true)
    assert.deepEqual(mobile.allowed_grants, [
      GRANT_AUTHORIZATION_CODE,
      GRANT_REFRESH_TOKEN,
      GRANT_DEVICE_CODE,
    ])
    assert.equal(mobile.allowed_scopes.includes('offline_access'), true)

    const mcp = getGuidedClientTemplate('mcp-ai')
    assert.equal(mcp.is_public, true)
    assert.equal(mcp.require_pushed_authorization_requests, true)
    assert.equal(mcp.allowed_scopes.includes('offline_access'), true)
  })
})
