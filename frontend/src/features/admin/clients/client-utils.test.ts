import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  buildQuickstartSnippet,
  getClientQuickstartHints,
  getDefaultQuickstartFramework,
  GRANT_AUTHORIZATION_CODE,
  GRANT_CLIENT_CREDENTIALS,
  GRANT_DEVICE_CODE,
  GRANT_REFRESH_TOKEN,
  QUICKSTART_FRAMEWORKS,
  type QuickstartClient,
} from './client-utils.ts'

function makeClient(overrides: Partial<QuickstartClient> = {}): QuickstartClient {
  return {
    client_id: 'gamehub-web',
    is_public: true,
    redirect_uris: ['https://gamehub.example.com/callback'],
    post_logout_redirect_uris: ['https://gamehub.example.com/'],
    allowed_scopes: ['openid', 'profile', 'email'],
    allowed_grants: [GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN],
    signing_algorithm: 'EdDSA',
    ...overrides,
  }
}

describe('QUICKSTART_FRAMEWORKS', () => {
  it('exposes official TypeScript, Python, and Rust SDK metadata with HTTPS links', () => {
    const sdkFrameworks = QUICKSTART_FRAMEWORKS.filter((fw) => fw.sdk !== undefined)
    assert.deepEqual(
      sdkFrameworks.map((fw) => fw.id),
      ['ts-spa', 'ts-api', 'python', 'rust'],
    )
    for (const fw of sdkFrameworks) {
      assert.ok(fw.sdk?.installCommand.length)
      assert.ok(fw.sdk?.registryUrl.startsWith('https://'))
      assert.ok(fw.sdk?.docsUrl.startsWith('https://'))
    }
  })
})

describe('getDefaultQuickstartFramework', () => {
  it('defaults to ts-spa for public clients and ts-api for confidential clients', () => {
    assert.equal(getDefaultQuickstartFramework(makeClient({ is_public: true })), 'ts-spa')
    assert.equal(getDefaultQuickstartFramework(makeClient({ is_public: false })), 'ts-api')
  })
})

describe('getClientQuickstartHints', () => {
  it('returns PKCE and signing algorithm hints for public clients', () => {
    const hints = getClientQuickstartHints(makeClient({ is_public: true }))
    assert.deepEqual(hints, ['publicPkce', 'signingAlgorithm'])
  })

  it('includes secret, M2M, and device code hints when configured', () => {
    const hints = getClientQuickstartHints(
      makeClient({
        is_public: false,
        allowed_grants: [GRANT_AUTHORIZATION_CODE, GRANT_CLIENT_CREDENTIALS, GRANT_DEVICE_CODE],
      }),
    )
    assert.deepEqual(hints, [
      'confidentialSecret',
      'signingAlgorithm',
      'clientCredentials',
      'deviceCode',
    ])
  })
})

describe('buildQuickstartSnippet', () => {
  const issuer = 'https://id.example.com/'
  const discoveryUrl = 'https://id.example.com/.well-known/openid-configuration'

  it('generates @idwick/sdk PKCE snippet for public SPA clients without clientSecret', () => {
    const code = buildQuickstartSnippet('ts-spa', makeClient(), issuer, discoveryUrl)
    assert.match(code, /from '@idwick\/sdk'/)
    assert.match(code, /fetchDiscovery\('https:\/\/id\.example\.com'\)/)
    assert.match(code, /clientId: 'gamehub-web'/)
    assert.match(code, /redirectUri: 'https:\/\/gamehub\.example\.com\/callback'/)
    assert.doesNotMatch(code, /clientSecret/)
  })

  it('generates @idwick/sdk API snippet with client_credentials M2M block when enabled', () => {
    const client = makeClient({
      client_id: 'billing-service',
      is_public: false,
      signing_algorithm: 'ES256',
      allowed_grants: [GRANT_CLIENT_CREDENTIALS],
    })
    const code = buildQuickstartSnippet('ts-api', client, issuer, discoveryUrl)
    assert.match(code, /new IdwickClient\(/)
    assert.match(code, /audience: 'billing-service'/)
    assert.match(code, /algorithms: \['ES256'\]/)
    assert.match(code, /requestClientCredentialsToken/)
  })

  it('generates idwick[fastapi] snippet for Python clients', () => {
    const client = makeClient({ client_id: 'py-api', is_public: false, signing_algorithm: 'RS256' })
    const code = buildQuickstartSnippet('python', client, issuer, discoveryUrl)
    assert.match(code, /from idwick\.fastapi import IdwickAuth/)
    assert.match(code, /issuer="https:\/\/id\.example\.com"/)
    assert.match(code, /audience="py-api"/)
    assert.match(code, /algorithms=\("RS256",\)/)
  })

  it('generates idwick-sdk Axum snippet for Rust clients', () => {
    const publicCode = buildQuickstartSnippet(
      'rust',
      makeClient({ client_id: 'rust-public', is_public: true }),
      issuer,
      discoveryUrl,
    )
    assert.match(publicCode, /use idwick_sdk::\{Algorithm, IdwickClaims, IdwickClient, IdwickClientConfig\};/)
    assert.match(publicCode, /IdwickClientConfig::new\("https:\/\/id\.example\.com", "rust-public"\)/)
    assert.match(publicCode, /Algorithm::EdDSA/)
    assert.doesNotMatch(publicCode, /with_client_secret/)

    const confidentialCode = buildQuickstartSnippet(
      'rust',
      makeClient({ client_id: 'rust-api', is_public: false, signing_algorithm: 'ES256' }),
      issuer,
      discoveryUrl,
    )
    assert.match(confidentialCode, /SecretString/)
    assert.match(confidentialCode, /with_client_secret/)
    assert.match(confidentialCode, /Algorithm::ES256/)
  })

  it('escapes quotes safely in generated TypeScript snippets', () => {
    const client = makeClient({ client_id: "odd'client" })
    const code = buildQuickstartSnippet('ts-api', client, issuer, discoveryUrl)
    assert.match(code, /audience: 'odd\\'client'/)
  })
})
