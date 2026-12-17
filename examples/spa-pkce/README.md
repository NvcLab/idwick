# Browser SPA PKCE (`S256`) Example

Zero-build vanilla HTML + ES module demonstrating the OAuth2 Authorization Code + PKCE (`S256`) flow against **idwick** using the browser Web Crypto API.

## Prerequisites

1. Register a **public** OAuth2 client (`is_public: true`) in **idwick** with `http://127.0.0.1:5174/` in `redirect_uris`.
2. Ensure your reverse proxy (or dev setup) serves **idwick** and the SPA on a compatible origin / CORS setup.

## Run

```bash
cd examples/spa-pkce
python3 -m http.server 5174 --bind 127.0.0.1
```

Edit `CONFIG` at the top of [`app.js`](./app.js) if your `issuer` or `clientId` differs, then open `http://127.0.0.1:5174/`.

## Thin SDK Alternative (`@idwick/sdk`)

For Vite/TypeScript SPAs and Node/Edge apps, you can replace the manual Web Crypto PKCE boilerplate in `app.js` with [`@idwick/sdk`](../../sdks/typescript/README.md):

```ts
import {
  buildAuthorizationUrl,
  exchangeAuthorizationCode,
  generatePkcePair,
  generateRandomState,
} from '@idwick/sdk'

const pkce = await generatePkcePair()
const state = generateRandomState()
const url = buildAuthorizationUrl({
  authorizationEndpoint: 'http://127.0.0.1:8080/oauth/authorize',
  clientId: 'idwick-dev-client',
  redirectUri: `${window.location.origin}${window.location.pathname}`,
  state,
  codeChallenge: pkce.codeChallenge,
})
```
