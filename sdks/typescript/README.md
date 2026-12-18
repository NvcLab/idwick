# `@idwick/sdk`

Thin, OpenAPI 3.1–backed TypeScript SDK for **[idwick](https://github.com/NvcLab/idwick)** — compatible with Node 20+, Bun, Deno, Edge runtimes, and modern browsers.

- **Minimal runtime footprint:** Only one runtime dependency (`jose`); uses standard Web `fetch` and `crypto.subtle`.
- **Strict JWT/JWKS verification:** `EdDSA` allowlist, `iss`/`aud`/`exp`/`token_use` checks, `Cache-Control` + `ETag` (`304`) JWKS caching, and bounded unknown-`kid` refresh throttling.
- **OIDC PKCE `S256` + internal helpers:** PKCE pair generation, `state`/`nonce` helpers, Discovery, code exchange, `POST /internal/users/batch`, and `POST /internal/auth/telegram-miniapp`.

## Installation

```bash
npm install @idwick/sdk
```

## Quick Start

### 1. Verify an Access Token (API / Backend)

```ts
import { IdwickClient } from '@idwick/sdk'

const idwick = new IdwickClient({
  baseUrl: 'https://auth.example.com',
  audience: 'my-app-client',
  internalApiKey: process.env.IDWICK_INTERNAL_API_KEY, // optional, for /internal/*
})

const claims = await idwick.verifyAccessToken(bearerToken)
console.log(claims.sub, claims.scope)
```

You can also call the standalone helper `verifyAccessToken(token, { issuer, audience, jwksCache })`.

### 2. OIDC Authorization Code + PKCE (`S256`)

```ts
import {
  buildAuthorizationUrl,
  exchangeAuthorizationCode,
  fetchDiscovery,
  generatePkcePair,
  generateRandomNonce,
  generateRandomState,
} from '@idwick/sdk'

const discovery = await fetchDiscovery('https://auth.example.com')
const pkce = await generatePkcePair()
const state = generateRandomState()
const nonce = generateRandomNonce()

const loginUrl = buildAuthorizationUrl({
  authorizationEndpoint: discovery.authorization_endpoint,
  clientId: 'my-spa-client',
  redirectUri: 'https://app.example.com/callback',
  state,
  nonce,
  codeChallenge: pkce.codeChallenge,
})

// After callback validates `state`:
const tokens = await exchangeAuthorizationCode({
  tokenEndpoint: discovery.token_endpoint,
  clientId: 'my-spa-client',
  redirectUri: 'https://app.example.com/callback',
  code,
  codeVerifier: pkce.codeVerifier,
})
```

### 3. Discovery, Auth Providers (Passkeys) & Internal Service Helpers

```ts
// Inspect runtime UI config and enabled login methods (including Passkeys)
const uiConfig = await idwick.getUiConfig()
const { providers, passkeys_enabled } = await idwick.getAuthProviders()

// Resolve 1..100 public user profiles by UUID
const { users } = await idwick.getUsersBatch(['01955555-5555-7555-8555-000000000001'])

// Verify Telegram Mini App initData
const result = await idwick.exchangeTelegramMiniApp('main-bot', rawInitData)
console.log(result.user.id, result.created, uiConfig.brand_name, providers.length, passkeys_enabled)
```

## Development

```bash
npm ci
npm run typecheck
npm run build
npm test
```

## License

MPL-2.0
