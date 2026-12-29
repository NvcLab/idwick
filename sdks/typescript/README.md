# `@idwick/sdk`

[![npm](https://img.shields.io/npm/v/%40idwick%2Fsdk.svg)](https://www.npmjs.com/package/@idwick/sdk)
[![Node.js](https://img.shields.io/node/v/%40idwick%2Fsdk.svg)](https://www.npmjs.com/package/@idwick/sdk)
[![Socket Badge](https://socket.dev/api/badge/npm/package/@idwick/sdk)](https://socket.dev/npm/package/@idwick/sdk)
[![License: MPL 2.0](https://img.shields.io/badge/License-MPL_2.0-brightgreen.svg)](https://github.com/NvcLab/idwick/blob/main/LICENSE)
[![Website](https://img.shields.io/badge/website-idwick.nvclab.com-EB550C.svg)](https://idwick.nvclab.com)

OpenAPI 3.1-backed TypeScript SDK for **[idwick](https://idwick.nvclab.com)** targeting Node 20+, Bun, Deno, Edge runtimes, and browsers.

- One runtime dependency (`jose`); uses standard Web `fetch` (with `redirect: 'error'` and 1 MiB response caps) and `crypto.subtle`, with zero install scripts and `sideEffects: false`.
- Verifies JWTs against an explicit `EdDSA`, `ES256`, `RS256` default allowlist with `iss`, `aud`, `azp`, `exp`, `acr`, `max_age`, and `token_use` checks (rejecting `logout+jwt` / `events` as `id_token`), `Cache-Control` + `ETag` (`304`) JWKS caching, and throttled unknown-`kid` refreshes.
- Includes PKCE `S256` generation, `state`/`nonce` helpers, Step-Up Auth (`acrValues`/`maxAge`), Discovery (split-horizon `baseUrl` support), code exchange, `refreshToken`, `revokeToken`, `client_credentials`, Device Flow, `introspectToken`, `POST /internal/users/batch`, and `POST /internal/auth/telegram-miniapp`.
- Published with npm OIDC Trusted Publishing and SLSA v1 provenance attestations.

## Installation

```bash
npm install @idwick/sdk
```

## Quick start

### 1. Verify an access token (API / backend)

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

### 3. Discovery, auth providers (Passkeys), and internal helpers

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

## Security & links

- **Website:** [idwick.nvclab.com](https://idwick.nvclab.com)
- **Repository:** [github.com/NvcLab/idwick](https://github.com/NvcLab/idwick)
- **Releases & Changelog:** [GitHub Releases](https://github.com/NvcLab/idwick/releases)
- **Security Policy:** Report vulnerabilities privately via [GitHub Private Vulnerability Reporting](https://github.com/NvcLab/idwick/blob/main/SECURITY.md) (never open public issues for security bugs).
- **Maintainers:** Maintained by [NvcLab](https://github.com/NvcLab) ([@Nuncvc1v0](https://github.com/Nuncvc1v0)).

## License

Licensed under the **Mozilla Public License 2.0** ([MPL-2.0](https://github.com/NvcLab/idwick/blob/main/LICENSE)).
