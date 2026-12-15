# Frontend AGENTS.md

Subsystem-specific instructions for AI coding agents working on `frontend/` (optional React 19 + Vite TypeScript SPA for **idwick**).

## 1. UI Component & Motion Policy

- **Base primitives (`shadcn/ui`):** Always use `shadcn/ui` components (`src/components/ui/*`) for forms, inputs, tables (`@tanstack/react-table`), dialogs, selects, alerts, badges, and core interactive controls. Never hand-roll primitives.
- **Visual accents (Kokonut UI, MIT-only):** For visual accents (tabs, cards, theme/toggle switches, subtle backgrounds), you may use free open-source components from **Kokonut UI** (`kokonut-labs/kokonutui`, strictly **MIT-licensed** components — NEVER Pro/paid components).
- **Motion discipline:** If using `motion` (`motion/react`), load it strictly via `<LazyMotion features={domAnimation}>` (using `m.*` components) and respect `prefers-reduced-motion` (`<MotionConfig reducedMotion="user">`). Keep animations subtle, responsive on mobile viewports, and 100% compatible with the strict CSP (`script-src 'self'`, zero `unsafe-inline` scripts).

## 2. Security & Headless-First Invariants

- **Zero tokens in `localStorage`:** Never store session tokens, access tokens, refresh tokens, or client secrets in `localStorage`. Rely strictly on `HttpOnly; SameSite=Lax` cookies (`credentials: 'same-origin'`) and double-submit `X-CSRF-Token` headers.
- **Strict URL sanitization:** Any user- or config-supplied URL (avatars, custom logos) must pass `safeHttpsUrl()` (`https://` only, no embedded credentials). Any `return_to` redirect must pass `safeReturnTo()` (relative `/` path only).
- **OpenAPI contract sync:** Never edit `src/api/schema.d.ts` manually. Regenerate it from `idwick openapi` via `openapi-typescript`:
  ```bash
  cargo run --locked --manifest-path backend/Cargo.toml --bin idwick -- openapi > /tmp/idwick-openapi.json
  ./frontend/node_modules/.bin/openapi-typescript /tmp/idwick-openapi.json -o frontend/src/api/schema.d.ts
  ```

## 3. Commands & Verification

Run from `frontend/`:
- `npm ci` — clean install using committed `package-lock.json`
- `npm run lint` — `oxlint` static analysis
- `npm run typecheck` — `tsc --noEmit` (strict TypeScript)
- `npm run build` — production Vite build (`dist/`)
- `npm run dev` — local dev server (`:5173`, proxying `/api`, `/oauth`, `/.well-known`, `/openapi.json` to `http://127.0.0.1:8080`)
