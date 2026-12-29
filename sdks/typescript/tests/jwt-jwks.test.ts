import { exportJWK, generateKeyPair, SignJWT, type JWK } from 'jose'
import { describe, expect, it } from 'vitest'
import {
  IdwickClient,
  IdwickConfigError,
  IdwickTokenError,
  JwksCache,
  MAX_RESPONSE_BYTES,
  verifyAccessToken,
  verifyIdToken,
  type ActorClaim,
} from '../src/index.js'

const ISSUER = 'https://auth.example.com'
const AUDIENCE = 'my-app-client'
const JWKS_URI = `${ISSUER}/.well-known/jwks.json`

async function makeEd25519Key(kid: string) {
  const { publicKey, privateKey } = await generateKeyPair('EdDSA', { crv: 'Ed25519' })
  const publicJwk: JWK = { ...(await exportJWK(publicKey)), kid, use: 'sig', alg: 'EdDSA' }
  return { privateKey, publicJwk }
}

async function signAccessJwt(
  privateKey: CryptoKey,
  kid: string,
  overrides: {
    iss?: string
    aud?: string
    sub?: string
    exp?: number
    iat?: number
    token_use?: string
    scope?: string
    role?: string
  } = {},
) {
  const nowSec = Math.floor(Date.now() / 1000)
  const payload: Record<string, unknown> = {
    jti: '01955555-5555-7555-8555-555555555555',
    scope: overrides.scope ?? 'openid profile email',
  }
  if (overrides.token_use !== undefined) {
    payload.token_use = overrides.token_use
  } else {
    payload.token_use = 'access'
  }
  if (overrides.role !== undefined) {
    payload.role = overrides.role
  }

  return new SignJWT(payload)
    .setProtectedHeader({ alg: 'EdDSA', kid, typ: 'JWT' })
    .setIssuer(overrides.iss ?? ISSUER)
    .setSubject(overrides.sub ?? '01955555-5555-7555-8555-000000000001')
    .setAudience(overrides.aud ?? AUDIENCE)
    .setIssuedAt(overrides.iat ?? nowSec - 10)
    .setExpirationTime(overrides.exp ?? nowSec + 300)
    .sign(privateKey)
}

function makeJwksFetch(keysRef: { keys: JWK[]; etag: string; maxAge?: number }) {
  let callCount = 0
  let lastIfNoneMatch: string | null = null

  const mockFetch: typeof globalThis.fetch = async (_input, init) => {
    callCount += 1
    const headers = new Headers(init?.headers)
    lastIfNoneMatch = headers.get('if-none-match')
    const cacheControl = `public, max-age=${keysRef.maxAge ?? 300}`

    if (lastIfNoneMatch && lastIfNoneMatch === keysRef.etag) {
      return new Response(null, {
        status: 304,
        headers: {
          ETag: keysRef.etag,
          'Cache-Control': cacheControl,
        },
      })
    }

    return new Response(JSON.stringify({ keys: keysRef.keys }), {
      status: 200,
      headers: {
        'Content-Type': 'application/json',
        ETag: keysRef.etag,
        'Cache-Control': cacheControl,
      },
    })
  }

  return {
    mockFetch,
    getCallCount: () => callCount,
    getLastIfNoneMatch: () => lastIfNoneMatch,
  }
}

describe('JWT verification and JWKS caching', () => {
  it('accepts a valid EdDSA access token and returns typed claims', async () => {
    const key1 = await makeEd25519Key('key-1')
    const state = { keys: [key1.publicJwk], etag: '"etag-1"' }
    const { mockFetch, getCallCount } = makeJwksFetch(state)

    const token = await signAccessJwt(key1.privateKey, 'key-1', { role: 'admin' })
    const cache = new JwksCache({ jwksUri: JWKS_URI, fetch: mockFetch })

    const claims = await verifyAccessToken(token, {
      issuer: ISSUER,
      audience: AUDIENCE,
      jwksCache: cache,
    })

    expect(claims.sub).toBe('01955555-5555-7555-8555-000000000001')
    expect(claims.iss).toBe(ISSUER)
    expect(claims.aud).toBe(AUDIENCE)
    expect(claims.token_use).toBe('access')
    expect(claims.role).toBe('admin')
    expect(getCallCount()).toBe(1)

    // Second verification hits in-memory JWKS cache without network call
    await verifyAccessToken(token, { issuer: ISSUER, audience: AUDIENCE, jwksCache: cache })
    expect(getCallCount()).toBe(1)
  })

  it('rejects expired, wrong-iss, wrong-aud, wrong-alg, and ID-token confusion', async () => {
    const key1 = await makeEd25519Key('key-1')
    const state = { keys: [key1.publicJwk], etag: '"etag-1"' }
    const { mockFetch } = makeJwksFetch(state)
    const cache = new JwksCache({ jwksUri: JWKS_URI, fetch: mockFetch })
    const nowSec = Math.floor(Date.now() / 1000)

    // Expired
    const expired = await signAccessJwt(key1.privateKey, 'key-1', {
      iat: nowSec - 600,
      exp: nowSec - 60,
    })
    await expect(
      verifyAccessToken(expired, { issuer: ISSUER, audience: AUDIENCE, jwksCache: cache }),
    ).rejects.toMatchObject({ code: 'token_expired' })

    // Wrong issuer
    const wrongIss = await signAccessJwt(key1.privateKey, 'key-1', {
      iss: 'https://evil.example.com',
    })
    await expect(
      verifyAccessToken(wrongIss, { issuer: ISSUER, audience: AUDIENCE, jwksCache: cache }),
    ).rejects.toMatchObject({ code: 'invalid_issuer' })

    // Wrong audience
    const wrongAud = await signAccessJwt(key1.privateKey, 'key-1', { aud: 'other-client' })
    await expect(
      verifyAccessToken(wrongAud, { issuer: ISSUER, audience: AUDIENCE, jwksCache: cache }),
    ).rejects.toMatchObject({ code: 'invalid_audience' })

    // Wrong algorithm (HS256 symmetric confusion)
    const hsSecret = new TextEncoder().encode('super-secret-hmac-key-not-allowed-12345')
    const hsToken = await new SignJWT({ token_use: 'access', scope: 'openid', jti: '1' })
      .setProtectedHeader({ alg: 'HS256', kid: 'key-1' })
      .setIssuer(ISSUER)
      .setSubject('user-1')
      .setAudience(AUDIENCE)
      .setIssuedAt(nowSec - 10)
      .setExpirationTime(nowSec + 300)
      .sign(hsSecret)
    await expect(
      verifyAccessToken(hsToken, { issuer: ISSUER, audience: AUDIENCE, jwksCache: cache }),
    ).rejects.toMatchObject({ code: 'invalid_algorithm' })

    // alg: none forged token
    const noneHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString(
      'base64url',
    )
    const nonePayload = Buffer.from(
      JSON.stringify({
        iss: ISSUER,
        sub: 'user-1',
        aud: AUDIENCE,
        exp: nowSec + 300,
        iat: nowSec,
        token_use: 'access',
      }),
    ).toString('base64url')
    await expect(
      verifyAccessToken(`${noneHeader}.${nonePayload}.`, {
        issuer: ISSUER,
        audience: AUDIENCE,
        jwksCache: cache,
      }),
    ).rejects.toMatchObject({ code: 'invalid_algorithm' })

    // Forbidden algorithm in allowlist config
    await expect(
      verifyAccessToken(expired, {
        issuer: ISSUER,
        audience: AUDIENCE,
        jwksCache: cache,
        algorithms: ['HS256'],
      }),
    ).rejects.toBeInstanceOf(IdwickConfigError)

    // ID token passed to verifyAccessToken must be rejected (token_use missing)
    const idToken = await new SignJWT({ nonce: 'n-123', email: 'a@example.com' })
      .setProtectedHeader({ alg: 'EdDSA', kid: 'key-1' })
      .setIssuer(ISSUER)
      .setSubject('user-1')
      .setAudience(AUDIENCE)
      .setIssuedAt(nowSec - 10)
      .setExpirationTime(nowSec + 300)
      .sign(key1.privateKey)
    await expect(
      verifyAccessToken(idToken, { issuer: ISSUER, audience: AUDIENCE, jwksCache: cache }),
    ).rejects.toMatchObject({ code: 'invalid_token_use' })

    // Valid ID token accepted by verifyIdToken with matching nonce, rejected on wrong nonce
    const verifiedId = await verifyIdToken(idToken, {
      issuer: ISSUER,
      audience: AUDIENCE,
      nonce: 'n-123',
      jwksCache: cache,
    })
    expect(verifiedId.email).toBe('a@example.com')
    await expect(
      verifyIdToken(idToken, {
        issuer: ISSUER,
        audience: AUDIENCE,
        nonce: 'wrong-nonce',
        jwksCache: cache,
      }),
    ).rejects.toMatchObject({ code: 'invalid_nonce' })
  })

  it('uses ETag / 304 revalidation, reloads on key rotation, and throttles unknown-kid floods', async () => {
    const key1 = await makeEd25519Key('key-1')
    const key2 = await makeEd25519Key('key-2')
    const state = { keys: [key1.publicJwk], etag: '"etag-1"', maxAge: 60 }
    const { mockFetch, getCallCount, getLastIfNoneMatch } = makeJwksFetch(state)

    let nowMs = 1_700_000_000_000
    const clock = () => nowMs
    const cache = new JwksCache({
      jwksUri: JWKS_URI,
      fetch: mockFetch,
      unknownKidCooldownMs: 30_000,
      now: clock,
    })

    // Initial load
    const set1 = await cache.getKeySet()
    expect(set1.keys).toHaveLength(1)
    expect(getCallCount()).toBe(1)

    // Advance past max-age=60s -> revalidates with If-None-Match and receives 304
    nowMs += 61_000
    const set2 = await cache.getKeySet()
    expect(set2.keys).toHaveLength(1)
    expect(getCallCount()).toBe(2)
    expect(getLastIfNoneMatch()).toBe('"etag-1"')

    // Key rotation: server adds key-2 with new ETag
    state.keys = [key1.publicJwk, key2.publicJwk]
    state.etag = '"etag-2"'

    const token2 = await signAccessJwt(key2.privateKey, 'key-2', {
      iat: Math.floor(nowMs / 1000) - 5,
      exp: Math.floor(nowMs / 1000) + 300,
    })
    const client = new IdwickClient({
      baseUrl: ISSUER,
      audience: AUDIENCE,
      jwksCache: cache,
      fetch: mockFetch,
      now: clock,
    })

    const claims2 = await client.verifyAccessToken(token2)
    expect(claims2.sub).toBe('01955555-5555-7555-8555-000000000001')
    expect(getCallCount()).toBe(3)

    // Unknown-kid flood within 30s cooldown must NOT trigger repeated JWKS fetches
    const bogusKey = await makeEd25519Key('unknown-kid-999')
    const bogusToken = await signAccessJwt(bogusKey.privateKey, 'unknown-kid-999', {
      iat: Math.floor(nowMs / 1000) - 5,
      exp: Math.floor(nowMs / 1000) + 300,
    })
    await expect(client.verifyAccessToken(bogusToken)).rejects.toBeInstanceOf(IdwickTokenError)
    await expect(client.verifyAccessToken(bogusToken)).rejects.toBeInstanceOf(IdwickTokenError)
    expect(getCallCount()).toBe(3)
  })

  it('verifies EdDSA, ES256, and RS256 access tokens by default and pins header.alg to JWK alg', async () => {
    const edKey = await makeEd25519Key('ed-key-1')
    const { publicKey: esPub, privateKey: esPriv } = await generateKeyPair('ES256')
    const esJwk: JWK = { ...(await exportJWK(esPub)), kid: 'es-key-1', use: 'sig', alg: 'ES256' }
    const { publicKey: rsPub, privateKey: rsPriv } = await generateKeyPair('RS256')
    const rsJwk: JWK = { ...(await exportJWK(rsPub)), kid: 'rs-key-1', use: 'sig', alg: 'RS256' }

    const state = { keys: [edKey.publicJwk, esJwk, rsJwk], etag: '"etag-multi"' }
    const { mockFetch } = makeJwksFetch(state)
    const cache = new JwksCache({ jwksUri: JWKS_URI, fetch: mockFetch })
    const nowSec = Math.floor(Date.now() / 1000)

    const edToken = await signAccessJwt(edKey.privateKey, 'ed-key-1', { sub: 'sub-ed' })
    const esToken = await new SignJWT({
      jti: 'jti-es',
      scope: 'api:read',
      token_use: 'access',
    })
      .setProtectedHeader({ alg: 'ES256', kid: 'es-key-1', typ: 'JWT' })
      .setIssuer(ISSUER)
      .setSubject('sub-es')
      .setAudience(AUDIENCE)
      .setIssuedAt(nowSec - 10)
      .setExpirationTime(nowSec + 300)
      .sign(esPriv)

    const rsToken = await new SignJWT({
      jti: 'jti-rs',
      scope: 'api:write',
      token_use: 'access',
    })
      .setProtectedHeader({ alg: 'RS256', kid: 'rs-key-1', typ: 'JWT' })
      .setIssuer(ISSUER)
      .setSubject('sub-rs')
      .setAudience(AUDIENCE)
      .setIssuedAt(nowSec - 10)
      .setExpirationTime(nowSec + 300)
      .sign(rsPriv)

    const edClaims = await verifyAccessToken(edToken, {
      issuer: ISSUER,
      audience: AUDIENCE,
      jwksCache: cache,
    })
    expect(edClaims.sub).toBe('sub-ed')

    const esClaims = await verifyAccessToken(esToken, {
      issuer: ISSUER,
      audience: AUDIENCE,
      jwksCache: cache,
    })
    expect(esClaims.sub).toBe('sub-es')

    const rsClaims = await verifyAccessToken(rsToken, {
      issuer: ISSUER,
      audience: AUDIENCE,
      jwksCache: cache,
    })
    expect(rsClaims.sub).toBe('sub-rs')

    // Algorithm confusion: token claims RS256 while referencing ES256 JWK kid -> must fail with invalid_algorithm
    const mismatchedToken = await new SignJWT({
      jti: 'jti-mismatch',
      scope: 'api:read',
      token_use: 'access',
    })
      .setProtectedHeader({ alg: 'RS256', kid: 'es-key-1', typ: 'JWT' })
      .setIssuer(ISSUER)
      .setSubject('sub-mismatch')
      .setAudience(AUDIENCE)
      .setIssuedAt(nowSec - 10)
      .setExpirationTime(nowSec + 300)
      .sign(rsPriv)

    await expect(
      verifyAccessToken(mismatchedToken, {
        issuer: ISSUER,
        audience: AUDIENCE,
        jwksCache: cache,
      }),
    ).rejects.toMatchObject({ code: 'invalid_algorithm' })
  })

  it('reuses cached LocalJWKSet across hits and 304 revalidations and rebuilds on rotation', async () => {
    const key1 = await makeEd25519Key('reuse-1')
    const key2 = await makeEd25519Key('reuse-2')
    const state = { keys: [key1.publicJwk], etag: '"reuse-etag-1"', maxAge: 60 }
    let nowMs = Date.now()
    const { mockFetch, getCallCount } = makeJwksFetch(state)
    const cache = new JwksCache({
      jwksUri: JWKS_URI,
      fetch: mockFetch,
      now: () => nowMs,
    })

    const entry1 = await cache.getCachedKeySet()
    const entry2 = await cache.getCachedKeySet()
    expect(getCallCount()).toBe(1)
    expect(entry2.localJwkSet).toBe(entry1.localJwkSet)
    expect(entry1.sigKeysByKid.get('reuse-1')).toStrictEqual(key1.publicJwk)

    // 304 revalidation preserves the exact same LocalJWKSet instance.
    nowMs += 61_000
    const entry3 = await cache.getCachedKeySet()
    expect(getCallCount()).toBe(2)
    expect(entry3.localJwkSet).toBe(entry1.localJwkSet)

    // Rotation with new ETag rebuilds the cached LocalJWKSet.
    state.keys = [key1.publicJwk, key2.publicJwk]
    state.etag = '"reuse-etag-2"'
    nowMs += 61_000
    const entry4 = await cache.getCachedKeySet()
    expect(getCallCount()).toBe(3)
    expect(entry4.localJwkSet).not.toBe(entry1.localJwkSet)
    expect(entry4.sigKeysByKid.get('reuse-2')).toStrictEqual(key2.publicJwk)
  })

  it('rejects logout_token (typ=logout+jwt, events claim) and unexpected typ as id_token', async () => {
    const key1 = await makeEd25519Key('bcl-1')
    const state = { keys: [key1.publicJwk], etag: '"bcl-etag"' }
    const { mockFetch } = makeJwksFetch(state)
    const cache = new JwksCache({ jwksUri: JWKS_URI, fetch: mockFetch })
    const nowSec = Math.floor(Date.now() / 1000)

    // Back-channel logout token per OIDC BCL 1.0 §2.4
    const logoutToken = await new SignJWT({
      jti: 'logout-jti-1',
      sid: 'sess-1',
      events: { 'http://schemas.openid.net/event/backchannel-logout': {} },
    })
      .setProtectedHeader({ alg: 'EdDSA', kid: 'bcl-1', typ: 'logout+jwt' })
      .setIssuer(ISSUER)
      .setSubject('user-1')
      .setAudience(AUDIENCE)
      .setIssuedAt(nowSec - 5)
      .setExpirationTime(nowSec + 300)
      .sign(key1.privateKey)

    await expect(
      verifyIdToken(logoutToken, { issuer: ISSUER, audience: AUDIENCE, jwksCache: cache }),
    ).rejects.toMatchObject({ code: 'invalid_token_use' })

    // Token with events claim even with typ: "JWT"
    const eventsToken = await new SignJWT({
      events: { 'http://schemas.openid.net/event/backchannel-logout': {} },
    })
      .setProtectedHeader({ alg: 'EdDSA', kid: 'bcl-1', typ: 'JWT' })
      .setIssuer(ISSUER)
      .setSubject('user-1')
      .setAudience(AUDIENCE)
      .setIssuedAt(nowSec - 5)
      .setExpirationTime(nowSec + 300)
      .sign(key1.privateKey)

    await expect(
      verifyIdToken(eventsToken, { issuer: ISSUER, audience: AUDIENCE, jwksCache: cache }),
    ).rejects.toMatchObject({ code: 'invalid_token_use' })

    // Unexpected typ (at+jwt)
    const atTypToken = await new SignJWT({})
      .setProtectedHeader({ alg: 'EdDSA', kid: 'bcl-1', typ: 'at+jwt' })
      .setIssuer(ISSUER)
      .setSubject('user-1')
      .setAudience(AUDIENCE)
      .setIssuedAt(nowSec - 5)
      .setExpirationTime(nowSec + 300)
      .sign(key1.privateKey)

    await expect(
      verifyIdToken(atTypToken, { issuer: ISSUER, audience: AUDIENCE, jwksCache: cache }),
    ).rejects.toMatchObject({ code: 'invalid_token_use' })
  })

  it('enforces OIDC Core §3.1.3.7 azp validation for multi-audience ID tokens', async () => {
    const key1 = await makeEd25519Key('azp-1')
    const state = { keys: [key1.publicJwk], etag: '"azp-etag"' }
    const { mockFetch } = makeJwksFetch(state)
    const cache = new JwksCache({ jwksUri: JWKS_URI, fetch: mockFetch })
    const nowSec = Math.floor(Date.now() / 1000)

    const signId = (payload: Record<string, unknown>, aud: string | string[]) =>
      new SignJWT(payload)
        .setProtectedHeader({ alg: 'EdDSA', kid: 'azp-1', typ: 'JWT' })
        .setIssuer(ISSUER)
        .setSubject('user-1')
        .setAudience(aud)
        .setIssuedAt(nowSec - 5)
        .setExpirationTime(nowSec + 300)
        .sign(key1.privateKey)

    // Multi-aud missing azp -> rejected
    const missingAzp = await signId({}, [AUDIENCE, 'other-api'])
    await expect(
      verifyIdToken(missingAzp, { issuer: ISSUER, audience: AUDIENCE, jwksCache: cache }),
    ).rejects.toMatchObject({ code: 'invalid_audience' })

    // Multi-aud wrong azp -> rejected
    const wrongAzp = await signId({ azp: 'other-api' }, [AUDIENCE, 'other-api'])
    await expect(
      verifyIdToken(wrongAzp, { issuer: ISSUER, audience: AUDIENCE, jwksCache: cache }),
    ).rejects.toMatchObject({ code: 'invalid_audience' })

    // Multi-aud matching azp -> accepted
    const matchingAzp = await signId(
      { azp: AUDIENCE, sid: 's-1', amr: ['pwd'], act: { sub: 'admin-1' } satisfies ActorClaim },
      [AUDIENCE, 'other-api'],
    )
    const claims = await verifyIdToken(matchingAzp, {
      issuer: ISSUER,
      audience: AUDIENCE,
      jwksCache: cache,
    })
    expect(claims.azp).toBe(AUDIENCE)
    expect(claims.sid).toBe('s-1')
    expect(claims.amr).toEqual(['pwd'])
    expect(claims.act?.sub).toBe('admin-1')

    // Explicit authorizedParty override
    const customAzp = await signId({ azp: 'partner-client' }, [AUDIENCE, 'partner-client'])
    const customClaims = await verifyIdToken(customAzp, {
      issuer: ISSUER,
      audience: [AUDIENCE, 'partner-client'],
      authorizedParty: 'partner-client',
      jwksCache: cache,
    })
    expect(customClaims.azp).toBe('partner-client')

    // Single-aud with wrong azp -> rejected
    const singleAudWrongAzp = await signId({ azp: 'evil-client' }, AUDIENCE)
    await expect(
      verifyIdToken(singleAudWrongAzp, { issuer: ISSUER, audience: AUDIENCE, jwksCache: cache }),
    ).rejects.toMatchObject({ code: 'invalid_audience' })
  })

  it('excludes non-signing keys from keyIds, caps JWKS size, and enforces HTTPS policy', async () => {
    const key1 = await makeEd25519Key('sig-key')
    const encKey: JWK = { ...key1.publicJwk, kid: 'enc-key', use: 'enc' }
    let observedRedirect: RequestRedirect | undefined

    const mockFetch: typeof globalThis.fetch = async (_input, init) => {
      observedRedirect = init?.redirect
      return new Response(JSON.stringify({ keys: [encKey, key1.publicJwk] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    }

    const cache = new JwksCache({ jwksUri: JWKS_URI, fetch: mockFetch })
    await cache.getCachedKeySet()
    expect(observedRedirect).toBe('error')
    expect(cache.hasKeyId('sig-key')).toBe(true)
    expect(cache.hasKeyId('enc-key')).toBe(false)

    // Oversized JWKS (> 1 MiB) rejected
    const hugeFetch: typeof globalThis.fetch = async () =>
      new Response('x'.repeat(MAX_RESPONSE_BYTES + 128), { status: 200 })
    const hugeCache = new JwksCache({ jwksUri: JWKS_URI, fetch: hugeFetch })
    await expect(hugeCache.getCachedKeySet()).rejects.toMatchObject({ code: 'jwks_fetch_failed' })

    // Plain http:// non-loopback rejected by default, allowed with opt-in; loopback allowed by default
    expect(() => new JwksCache({ jwksUri: 'http://auth.example.com/.well-known/jwks.json' })).toThrow(
      IdwickConfigError,
    )
    expect(
      () =>
        new JwksCache({
          jwksUri: 'http://auth.example.com/.well-known/jwks.json',
          allowInsecureHttp: true,
        }),
    ).not.toThrow()
    expect(() => new JwksCache({ jwksUri: 'http://127.0.0.1:8080/.well-known/jwks.json' })).not.toThrow()
    expect(() => new JwksCache({ jwksUri: 'http://[::1]:8080/.well-known/jwks.json' })).not.toThrow()
  })

  it('enforces maxAgeSeconds and requiredAcrValues when verifying ID tokens', async () => {
    const key = await makeEd25519Key('step-up-key-1')
    const state = { keys: [key.publicJwk], etag: '"etag-step-up"' }
    const { mockFetch } = makeJwksFetch(state)
    const nowMs = 1_750_000_000_000
    const nowSec = Math.floor(nowMs / 1000)
    const clock = () => nowMs
    const cache = new JwksCache({ jwksUri: JWKS_URI, fetch: mockFetch, now: clock })

    const signId = async (extra: Record<string, unknown>) =>
      new SignJWT({ ...extra })
        .setProtectedHeader({ alg: 'EdDSA', kid: 'step-up-key-1', typ: 'JWT' })
        .setIssuer(ISSUER)
        .setSubject('user-step-up')
        .setAudience(AUDIENCE)
        .setIssuedAt(nowSec - 5)
        .setExpirationTime(nowSec + 600)
        .sign(key.privateKey)

    const strongFresh = await signId({ auth_time: nowSec - 10, acr: 'urn:idwick:aal:2' })
    const claims = await verifyIdToken(strongFresh, {
      issuer: ISSUER,
      audience: AUDIENCE,
      jwksCache: cache,
      now: clock,
      maxAgeSeconds: 60,
      requiredAcrValues: ['urn:idwick:aal:2'],
    })
    expect(claims.acr).toBe('urn:idwick:aal:2')
    expect(claims.auth_time).toBe(nowSec - 10)

    const stale = await signId({ auth_time: nowSec - 400, acr: 'urn:idwick:aal:2' })
    await expect(
      verifyIdToken(stale, {
        issuer: ISSUER,
        audience: AUDIENCE,
        jwksCache: cache,
        now: clock,
        maxAgeSeconds: 300,
      }),
    ).rejects.toMatchObject({ code: 'max_age_exceeded' })

    const missingAuthTime = await signId({ acr: 'urn:idwick:aal:2' })
    await expect(
      verifyIdToken(missingAuthTime, {
        issuer: ISSUER,
        audience: AUDIENCE,
        jwksCache: cache,
        now: clock,
        maxAgeSeconds: 300,
      }),
    ).rejects.toMatchObject({ code: 'max_age_exceeded' })

    const weakAcr = await signId({ auth_time: nowSec - 5, acr: 'urn:idwick:aal:1' })
    await expect(
      verifyIdToken(weakAcr, {
        issuer: ISSUER,
        audience: AUDIENCE,
        jwksCache: cache,
        now: clock,
        requiredAcrValues: ['urn:idwick:aal:2'],
      }),
    ).rejects.toMatchObject({ code: 'invalid_acr' })

    // Regression: IdwickClient.verifyIdToken() MUST forward maxAgeSeconds and requiredAcrValues.
    const client = new IdwickClient({
      baseUrl: ISSUER,
      issuer: ISSUER,
      audience: AUDIENCE,
      fetch: mockFetch,
      now: clock,
    })
    await expect(
      client.verifyIdToken(stale, { maxAgeSeconds: 300 }),
    ).rejects.toMatchObject({ code: 'max_age_exceeded' })
    await expect(
      client.verifyIdToken(weakAcr, { requiredAcrValues: ['urn:idwick:aal:2'] }),
    ).rejects.toMatchObject({ code: 'invalid_acr' })
  })
})
