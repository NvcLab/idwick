# idwick frontend

Optional React 19 + Vite TypeScript SPA for **idwick**. It is served by `idwick-server` when `SERVE_UI=true`.

## Development

Run from `frontend/`:

```bash
npm ci
npm run dev
```

The dev server listens on `:5173` and proxies `/api`, `/oauth`, `/.well-known`, and `/openapi.json` to `http://127.0.0.1:8080`.

## Checks and build

```bash
npm run typecheck
npm run lint
npm run build
```

## Regenerating OpenAPI types

Do not edit `src/api/generated.ts` by hand. Regenerate it from the backend OpenAPI spec via Orval:

```bash
cargo run --locked --manifest-path ../backend/Cargo.toml --bin idwick -- openapi > /tmp/idwick-openapi.json
npm run api:generate
```
