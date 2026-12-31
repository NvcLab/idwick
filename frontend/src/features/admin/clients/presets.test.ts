import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  buildClientFormValuesFromRenderedPreset,
  filterPresets,
  isValidOAuthRedirectUri,
  validatePresetAppUrl,
} from './preset-utils.ts'

describe('isValidOAuthRedirectUri', () => {
  it('accepts http(s) and RFC 8252 reverse-DNS native redirect URIs', () => {
    const valid = [
      'https://grafana.example.com/login/generic_oauth',
      'http://localhost:3000/callback',
      'app.immich:///oauth-callback',
      'com.example.app:/oauth2redirect',
      'org.nextcloud.client://callback',
      'com.my-app.v2://auth/done',
    ]
    for (const uri of valid) {
      assert.equal(isValidOAuthRedirectUri(uri), true, `expected valid URI: ${uri}`)
    }
  })

  it('rejects dangerous schemes, single-word schemes, wildcards, fragments, userinfo, and traversal', () => {
    const invalid = [
      '',
      'javascript:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      'file:///etc/passwd',
      'blob:https://example.com/123',
      'about:blank',
      'vbscript:msgbox(1)',
      'mailto:user@example.com',
      'ftp://example.com/file',
      'immich://callback',
      'a..b:///cb',
      'APP.IMMICH:///oauth-callback',
      'app.immich:///cb#frag',
      'app.immich:///../etc',
      'app.immich://user:pass@host/cb',
      'app.immich:///',
      'https://app.example.com/*',
      'https://app.example.com/cb/../evil',
      '//evil.com/cb',
      '/relative/cb',
    ]
    for (const uri of invalid) {
      assert.equal(isValidOAuthRedirectUri(uri), false, `expected rejected URI: ${uri}`)
    }
  })
})

describe('validatePresetAppUrl', () => {
  it('normalizes valid https and loopback http app URLs', () => {
    assert.deepEqual(validatePresetAppUrl('https://grafana.example.com/'), {
      ok: true,
      normalized: 'https://grafana.example.com',
    })
    assert.deepEqual(validatePresetAppUrl('https://apps.example.com/grafana///'), {
      ok: true,
      normalized: 'https://apps.example.com/grafana',
    })
    assert.deepEqual(validatePresetAppUrl('http://localhost:3000/'), {
      ok: true,
      normalized: 'http://localhost:3000',
    })
    assert.deepEqual(validatePresetAppUrl('http://127.0.0.1:8080'), {
      ok: true,
      normalized: 'http://127.0.0.1:8080',
    })
  })

  it('rejects non-loopback http, dangerous schemes, and injection characters', () => {
    assert.deepEqual(validatePresetAppUrl(''), { ok: false, errorKey: 'appUrlRequired' })
    assert.deepEqual(validatePresetAppUrl('http://grafana.example.com'), {
      ok: false,
      errorKey: 'appUrlHttpsRequired',
    })
    for (const bad of [
      'javascript:alert(1)',
      'app.immich:///oauth-callback',
      "https://example.com';rm -rf /",
      'https://example.com\nX=1',
      'https://example.com?foo=bar',
      'https://example.com#frag',
      'https://user:pass@example.com',
    ]) {
      const res = validatePresetAppUrl(bad)
      assert.equal(res.ok, false, `expected rejected app_url: ${bad}`)
    }
  })
})

describe('buildClientFormValuesFromRenderedPreset & filterPresets', () => {
  it('maps rendered Immich preset into editable ClientFormValues', () => {
    const values = buildClientFormValuesFromRenderedPreset(
      { name: 'Immich' },
      {
        client_id: 'immich',
        is_public: false,
        allowed_grants: ['authorization_code', 'refresh_token'],
        signing_algorithm: 'RS256',
        redirect_uris: [
          'https://photos.example.com/auth/login',
          'app.immich:///oauth-callback',
        ],
        post_logout_redirect_uris: ['https://photos.example.com'],
        allowed_scopes: ['openid', 'profile', 'email'],
      },
    )
    assert.equal(values.client_id, 'immich')
    assert.equal(values.name, 'Immich')
    assert.equal(values.is_public, false)
    assert.equal(values.signing_algorithm, 'RS256')
    assert.equal(
      values.redirect_uris,
      'https://photos.example.com/auth/login\napp.immich:///oauth-callback',
    )
    assert.deepEqual(values.allowed_scopes, ['openid', 'profile', 'email'])
  })

  it('filters presets across name, id, category, and description', () => {
    const items = [
      { id: 'grafana', name: 'Grafana', category: 'observability', description: 'Dashboards' },
      { id: 'immich', name: 'Immich', category: 'media', description: 'Photos & mobile OAuth' },
      { id: 'forward-auth', name: 'Caddy / Nginx / Traefik', category: 'proxy', description: 'Reverse proxy' },
    ]
    assert.equal(filterPresets(items, '').length, 3)
    assert.deepEqual(
      filterPresets(items, 'media').map((i) => i.id),
      ['immich'],
    )
    assert.deepEqual(
      filterPresets(items, 'traefik').map((i) => i.id),
      ['forward-auth'],
    )
  })
})
