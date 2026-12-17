# idwick Frontend UX/UI Redesign & Modular Architecture Specification

**Date:** 2026-12-17
**Scope:** Complete UX audit, User Journey Maps, Visual Redesign ("Precision Infrastructure" + animated Background Dots + `motion/react`), Google Stitch mockups, and modular React 19 + shadcn/ui + Tailwind v4 refactoring.

---

## 1. Goals, Non-Goals & Constraints

### Goals
- Transform idwick's functional MVP UI into a distinctive, cohesive, high-craft **Precision Infrastructure** experience anchored in the idwick Ember Orange (`#EB550C`) identity while respecting self-hoster `config.primary_color` / `brand_name` / `logo_url` overrides.
- Introduce expressive yet disciplined motion (`motion/react` via `<LazyMotion features={domAnimation}>` + `<MotionConfig reducedMotion="user">`) and an interactive/animated **Background Dots** architectural canvas on `/login` and `/consent`.
- Fix all 15+ UX, form-validation, error-visibility, i18n, and mobile responsiveness bugs uncovered in the frontend audit.
- Refactor oversized monolithic pages (400–728 lines) into clean, scalable, domain-isolated modules (`features/auth`, `features/consent`, `features/profile`, `features/admin/*`, `components/layout`, `components/data-table`, `components/motion`, `hooks/`).
- Prepare the navigation and layout architecture for upcoming roadmap milestones (`v0.4` Passkeys, `v0.5` Email/2FA, `v0.6` RBAC/Webhooks) without cluttering `v0.2/v0.3` with fake placeholders.

### Non-Goals
- No backend API contract breaking changes (100% compatible with existing `src/api/schema.d.ts` and `SERVE_UI=false` headless mode).
- No fabricated telemetry or fake dashboard numbers (every Admin Overview metric comes from real API calls: Clients, Users, Audit Logs, Telegram Bots, UI Config).

### Security & Technical Invariants
- Zero tokens/secrets in `localStorage`; strict `HttpOnly` cookies + `X-CSRF-Token`.
- All external URLs sanitized via `safeHttpsUrl()`; all `return_to` paths sanitized via `safeReturnTo()`.
- Strict CSP (`script-src 'self'`, zero `unsafe-inline` scripts).
- Full `en` + `ru` i18n parity with zero hardcoded English UI strings.

---

## 2. User Journey Maps

### Journey 1: End User — Authentication & OIDC Consent (`/login` → `/consent`)

```mermaid
flowchart TD
    A["User lands on /login\n(direct or OIDC redirect with ?return_to)"] --> B{"Active SSO session?\nGET /api/v1/profile"}
    B -- "Yes" --> C["Show 'Signed in as' card\n(Avatar, Name, Email)\n[Continue to App] / [Open Profile] / [Switch Account]"]
    B -- "No" --> D["Split-screen Auth Canvas\nLeft: BackgroundDots + Brand + Context\nRight: Auth Card"]
    D --> E{"Query error present?\n(?error=...)"}
    E -- "Yes" --> F["Inline ProblemAlert\nwith human-readable recovery hint"]
    E -- "No" --> G["Choose Auth Method"]
    G --> H["OAuth / OIDC Providers\n(Google, GitHub, Discord, Custom OIDC)\nwith brand SVG icons"]
    G --> I["Telegram Auth\n(Widget OR 2-step OTP)"]
    I --> I1["Step 1: Enter Telegram User ID\nPOST /telegram/otp/start"]
    I1 --> I2["Step 2: Enter 6-digit OTP\nPOST /telegram/otp/verify"]
    I2 -- "Wrong code" --> I3["Inline error inside Step 2\n(KEEP otpChallengeId + offer 'Resend / Change ID')"]
    H --> J{"OIDC Consent required?"}
    I2 -- "Success" --> J
    J -- "Yes" --> K["/consent?challenge=..."]
    K --> L["Review App Card\n(Client Name, Client ID, Redirect Host, Signed-in Identity)\n+ Scopes Checklist"]
    L --> M{"User Decision"}
    M -- "Approve" --> N["POST consent approve → Redirect to RP"]
    M -- "Deny" --> O["POST consent deny → Redirect with access_denied"]
    J -- "No" --> P["Redirect to safeReturnTo() or /profile"]
```

**Key UX Fixes on Journey 1:**
- Brand-specific crisp SVG icons for Google, GitHub, Discord, Telegram, Apple, and generic OIDC (replacing identical `KeyRound` icons).
- Telegram OTP preserves `otpChallengeId` on invalid code so users can fix a typo without restarting Step 1; explicit "Use another ID / Send new code" button provided.
- Clear visual context pill when `return_to` is present (explaining where the user will return after signing in).
- Animated **Background Dots** canvas on the desktop brand panel (and subtle header mist on mobile) gives unmistakable product identity.

---

### Journey 2: End User — Account Portal (`/profile`)

```mermaid
flowchart TD
    A["Authenticated User opens /profile"] --> B{"Section Navigation\n(Left Rail / Mobile Tabs)"}
    B --> C["1. General Profile"]
    C --> C1["Identity Header Card\n(Live Avatar preview, Name, Email, Role badge, User ID copy)"]
    C1 --> C2["Profile Form (Zod + RHF)\ndisplay_name, username, avatar_url, locale, zoneinfo"]
    C2 -- "Save changes" --> C3["PATCH /api/v1/profile → Sonner Toast 'Profile updated'"]

    B --> D["2. Connected Accounts"]
    D --> D1["Linked Identities List\n(Provider icon, Provider User ID, Linked date)"]
    D1 --> D2["Disconnect Button\n(Disabled if last identity + tooltip explaining why;\nAlertDialog confirmation before DELETE)"]
    D --> D3["Available to Connect\n(Filters out / badges already-linked providers;\nPOST /link → OAuth redirect + return toast)"]

    B --> E["3. Security & Sessions"]
    E --> E1["Current Session highlighted\n(Device/Browser parsed, IP mono, Expiry)"]
    E1 --> E2["Other Active Sessions\n(Per-session Revoke with AlertDialog)"]
    E2 --> E3["Revoke All Other Sessions\n(Disabled when count == 0; AlertDialog confirmation)"]
```

**Key UX Fixes on Journey 2:**
- Replaces 613-line stacked wall of cards with a clean, sectioned portal (with URL hash/query or state tabs and smooth `layoutId` indicator).
- Every destructive action (`Disconnect`, `Revoke session`, `Revoke all other sessions`) requires `AlertDialog` confirmation.
- Toast notifications (`Sonner`) confirm saves, links, unlinks, and revocations regardless of scroll position.
- Explicit error states and empty states for sessions and identities.

---

### Journey 3: Administrator — Control Center (`/admin/*`)

```mermaid
flowchart TD
    A["Admin opens /admin"] --> B["AdminShell\n(Collapsible Sidebar + Mobile Sheet + Topbar Breadcrumbs)"]
    B --> C["/admin — Overview"]
    C --> C1["Live KPI Strip\n(OIDC Clients, Users, Recent Audit Events, Telegram Bots)"]
    C1 --> C2["Quick Actions + OIDC Endpoints Card\n(Copy Issuer, Discovery URL, JWKS URL, OpenAPI Docs)"]
    C2 --> C3["Recent Audit Activity Feed\n(Latest 5 events → click to inspect)"]

    B --> D["/admin/clients — OIDC Clients"]
    D --> D1["Unified DataTable + Search + Refresh + New Client"]
    D1 --> D2["Create / Edit Dialog\n(Inline Zod errors + Inside-dialog ProblemAlert)"]
    D1 --> D3["One-Time Secret Modal\n(Copy + Warning banner on create & rotate)"]
    D1 --> D4["Quick Copy Snippets Dialog\n(Discovery, .env, JSON)"]
    D1 --> D5["Rotate Secret / Delete\n(AlertDialog confirmation + Toast)"]

    B --> E["/admin/users — Users & Sessions"]
    E --> E1["Unified DataTable (Debounced Search + Role Filter + Page X of Y + Empty State)"]
    E1 --> E2["User Inspector Sheet/Dialog\n(Profile summary, Role Promote/Demote, Revoke All Sessions + AlertDialog, Sessions List with Error/Empty States)"]

    B --> F["/admin/audit — Audit Logs"]
    F --> F1["Unified DataTable (Event Type + User ID filter + Clear + Page X of Y)"]
    F1 --> F2["Event Inspector Dialog\n(Timestamp, Actor, IP, UA, Copyable Formatted JSON Metadata)"]

    B --> G["/admin/telegram-bots — Telegram Bots"]
    G --> G1["Unified DataTable + New/Edit Dialog (Inline Zod + Inside-dialog errors) + Delete AlertDialog"]

    B --> H["/admin/tester — OIDC Tester & JWT Decoder"]
    H --> H1["Left: PKCE S256 Interactive Flow\n(Callback URL copy, Client select, Scopes, Launch, Token exchange / curl)"]
    H --> H2["Right: Live JWT Decoder\n(Paste or 1-click Inspect, Valid/Expired badge, Header & Payload JSON)"]
```

**Route Compatibility:**
- `/admin` → Overview Dashboard (new!)
- `/admin/clients` → OIDC Clients
- `/admin/users` → Users & Sessions
- `/admin/audit` → Audit Logs
- `/admin/telegram-bots` → Telegram Bots
- `/admin/tester` → OIDC Tester & JWT Decoder

---

## 3. Modular Frontend Architecture Blueprint

```text
frontend/src/
├── api/
│   ├── client.ts                  # openapi-fetch client + CSRF + RFC 9457 error normalizer
│   └── schema.d.ts                # auto-generated (untouched)
├── components/
│   ├── ui/                        # shadcn/ui primitives (+ skeleton, sheet, dropdown-menu, alert-dialog, tooltip, sonner)
│   ├── branding/
│   │   ├── BackgroundDots.tsx     # MIT Kokonut-inspired animated dot-matrix canvas (CSP-safe, reduced-motion aware)
│   │   ├── BrandMark.tsx          # Logo + brand name lockup
│   │   └── ProviderIcon.tsx       # Crisp SVG icons for Google, GitHub, Discord, Telegram, Apple, OIDC
│   ├── data-table/
│   │   ├── DataTable.tsx          # Unified TanStack Table wrapper (loading skeletons, empty state, horizontal scroll)
│   │   └── DataTablePagination.tsx# "Showing X–Y of Z • Page A of B" + Prev/Next
│   ├── feedback/
│   │   ├── ConfirmDialog.tsx      # Reusable destructive/standard AlertDialog wrapper
│   │   ├── EmptyState.tsx         # Composed empty state with icon, title, description, optional CTA
│   │   ├── PageSkeleton.tsx       # Full-page & section skeleton loaders
│   │   └── ProblemAlert.tsx       # RFC 9457 error banner
│   ├── layout/
│   │   ├── AuthSplitShell.tsx     # Split-screen shell with BackgroundDots for /login & /consent
│   │   ├── AppShell.tsx           # Shared authenticated shell for /profile
│   │   ├── AdminShell.tsx         # Collapsible sidebar + mobile sheet + topbar for /admin/*
│   │   ├── ProtectedRoute.tsx     # Shared auth/role guard (eliminates Profile/Admin duplication)
│   │   └── ThemeLangMenu.tsx      # Proper DropdownMenu for System/Light/Dark + Server-driven Language Select
│   ├── motion/
│   │   ├── MotionProvider.tsx     # LazyMotion (domAnimation) + MotionConfig (reducedMotion="user")
│   │   └── MotionPrimitives.tsx   # FadeIn, StaggerGroup, StaggerItem, CopyButton
│   └── TimezoneSelect.tsx
├── hooks/
│   ├── useClipboard.ts            # Shared clipboard hook with timeout cleanup & toast feedback
│   ├── useDebounce.ts             # 300ms debounce hook for search inputs
│   └── useProfile.ts              # Shared profile & logout hooks
├── features/
│   ├── auth/
│   │   ├── LoginPage.tsx
│   │   ├── OAuthProviderList.tsx
│   │   ├── TelegramAuthSection.tsx
│   │   └── AlreadySignedInCard.tsx
│   ├── consent/
│   │   └── ConsentPage.tsx
│   ├── profile/
│   │   ├── ProfilePage.tsx
│   │   ├── ProfileDetailsSection.tsx
│   │   ├── ConnectedAccountsSection.tsx
│   │   └── SecuritySessionsSection.tsx
│   └── admin/
│       ├── AdminRoutes.tsx
│       ├── overview/AdminOverviewPage.tsx
│       ├── clients/
│       │   ├── ClientsPage.tsx
│       │   ├── ClientFormDialog.tsx
│       │   ├── ClientSecretDialog.tsx
│       │   └── ClientSnippetsDialog.tsx
│       ├── users/
│       │   ├── UsersPage.tsx
│       │   └── UserInspectorDialog.tsx
│       ├── audit/
│       │   ├── AuditLogsPage.tsx
│       │   └── AuditEventDialog.tsx
│       ├── telegram-bots/
│       │   ├── TelegramBotsPage.tsx
│       │   └── TelegramBotFormDialog.tsx
│       └── tester/
│           ├── OidcTesterPage.tsx
│           └── JwtDecoderPanel.tsx
```

---

## 4. Verification Plan
- `npm run lint` (`oxlint`) — 0 errors, 0 warnings.
- `npm run typecheck` (`tsc --noEmit`) — strict TypeScript clean.
- `npm run build` — production Vite bundle builds cleanly, chunk splitting verified.
- Complete `en.json` / `ru.json` key parity verification via script.
