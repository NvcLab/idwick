# Design System: idwick — Precision Identity & Control Center

## 1. Visual Theme & Atmosphere

**idwick** is a self-hosted, Rust-powered OpenID Connect (OIDC) Identity Provider and Account Portal. The interface embodies **Precision Infrastructure**: crisp, architectural, tactile, and immediately trustworthy — never noisy SaaS fluff, yet visibly alive through deliberate kinetic craft.

- **Mood:** Confident, engineering-grade clarity with warm ember energy drawn directly from the idwick keyhole-flame mark.
- **Density:** Daily App Balanced (`5/10`) on Auth & Account Portal screens; Structured Operational (`7/10`) inside the Admin Control Center tables and inspector drawers.
- **Variance:** Asymmetric Split-Screen (`6/10`) on `/login` and `/consent` (ambient dot-matrix architectural canvas on one side, focused action panel on the other); disciplined Sidebar + Workspace on `/admin` and Sectioned Portal on `/profile`.
- **Motion:** Fluid Spring Choreography (`7/10`) — tactile push states, smooth sliding active tab/nav indicators (`layoutId`), subtle staggered list/card reveals, animated radial-masked **Background Dots** matrix on authentication screens, and calm skeletal shimmer loaders. Every animation respects `prefers-reduced-motion` and uses GPU-composited `transform` and `opacity` only.

## 2. Color Palette & Roles

Designed for full Light and Dark mode parity, with zero pure black (`#000000`) and dynamic runtime override support when self-hosters configure a custom `primary_color` via `/api/v1/ui/config`.

### Dark Mode (Primary Infrastructure Showcase)
- **Obsidian Slate** (`#09090B`) — Primary application canvas and deep backdrop (`--background`).
- **Carbon Surface** (`#111114`) — Elevated cards, sidebar shell, modals, and inspector panels (`--card`, `--sidebar`).
- **Graphite Well** (`#18181C`) — Inset code blocks, input wells, secondary pills, and hover fills (`--muted`, `--secondary`).
- **Crisp Alabaster** (`#FAFAFA`) — Primary headings, values, and high-contrast foreground text (`--foreground`).
- **Muted Pewter** (`#A1A1AA`) — Secondary labels, helper descriptions, timestamps, and metadata (`--muted-foreground`).
- **Hairline Zinc** (`rgba(255, 255, 255, 0.09)`) — Crisp 1px structural dividers, card outlines, and table row borders (`--border`).
- **Ember Flame** (`#F9631B` in Dark / `#EB550C` in Light) — Single signature brand accent for primary CTAs, active nav rail markers, focus rings, and subtle radial dot-field glow (`--primary`). Calibrated for AA+ contrast in both modes.
- **Warm Amber** (`#F9B31C`) — Secondary brand highlight reserved strictly for the logo mark and warning badges (`--warning`).
- **Emerald Signal** (`#10B981`) — Active sessions, verified states, healthy OIDC status badges (`--success`).
- **Crimson Alert** (`#EF4444`) — Destructive actions (revoke sessions, delete client/bot, unlink identity) and RFC 9457 error banners (`--destructive`).

### Light Mode (Crisp Architectural Daylight)
- **Studio Alabaster** (`#FAFAFB`) — Primary application canvas (`--background`).
- **Pure Ceramic** (`#FFFFFF`) — Elevated cards, dialogs, and active surfaces (`--card`).
- **Mist Well** (`#F4F4F6`) — Sidebar backdrop, input wells, subtle table headers, and secondary surfaces (`--muted`, `--sidebar`).
- **Charcoal Ink** (`#111114`) — Primary headings and body text (`--foreground`).
- **Slate Ash** (`#63636E`) — Secondary text, captions, and metadata (`--muted-foreground`).
- **Whisper Hairline** (`#E4E4E7`) — 1px structural borders and dividers (`--border`).
- **Ember Orange** (`#EB550C`) — Primary interactive accent (`--primary`).

## 3. Typography Rules

- **Display & UI Sans:** `Geist Variable` — Tight tracking (`-0.025em`) on page titles (`24px–28px`, SemiBold `600`), balanced wrapping (`text-wrap: balance`), crisp hierarchy driven by weight and contrast rather than oversized text.
- **Body & Descriptions:** `Geist Variable` (`14px`, Regular `400`, line-height `1.55`, `text-wrap: pretty`, max line length `65ch`).
- **Technical Monospace:** `Geist Mono Variable` — Mandatory for `client_id`, `user_id`, JWT headers/payloads, OIDC scopes, redirect URIs, IP addresses, KEK versions, timestamps, and all numeric counters/pagination (`font-variant-numeric: tabular-nums`).
- **Banned:** `Inter`, generic system serif fonts, ALL-CAPS tracked eyebrows above every heading, and `LABEL // YEAR` conventions.

## 4. Component Stylings

- **Background Dots Canvas (Auth & Consent):** Inspired by MIT Kokonut UI Background Dots — an architectural dot-matrix grid rendered via pure CSS radial-gradient / lightweight SVG pattern with an elliptical radial fade mask (`mask-image: radial-gradient(...)`), gentle pointer-reactive or slow ambient ember illumination on the brand side, and crisp surface separation so the authentication card remains effortlessly legible.
- **Buttons:** Subtly rounded (`8px` / `rounded-lg`), flat with hairline inner border on secondary/outline variants, zero neon outer glow. Tactile press feedback (`active:scale-[0.98]`), explicit transition properties (`transform, background-color, border-color, color`), minimum `40px–44px` touch targets on mobile.
- **Cards & Surfaces:** Concentric border radii (`14px` outer card / `8px` inner inset controls with `12px–16px` padding). Whisper-subtle borders (`1px solid var(--border)`) plus soft layered shadow only on elevated modals/popovers.
- **Navigation (Admin Sidebar & Profile Rail):** Collapsible left sidebar (`248px` expanded / `68px` icon rail on desktop; slide-over `Sheet` drawer on mobile `< 1024px`) with grouped sections (*Overview*, *Directory*, *Applications*, *Integrations*, *Security & Tools*) and a spring-animated active pill indicator (`layoutId`).
- **Data Tables (`@tanstack/react-table`):** Unified `DataTable` component across Clients, Users, Audit Logs, and Telegram Bots with toolbar search (debounced 300ms), filter chips, sticky subtle headers, tabular numbers, clear empty states with action CTAs, skeletal loading rows, and full pagination footer (`Showing X–Y of Z • Page A of B`).
- **Forms & Dialogs:** Label always above input, inline Zod validation errors rendered immediately beneath invalid fields, API errors (`ProblemAlert`) rendered **inside** open dialogs rather than behind backdrops. Destructive actions always gated by `AlertDialog` confirmation.
- **Feedback:** Non-intrusive `Sonner` toast notifications at bottom-right for mutations (saved profile, copied snippet, rotated secret, revoked session) instead of top-of-page banners that scroll out of view.
- **Loaders:** Dimension-matched skeletal shimmer (`Skeleton`) replacing every raw `"Loading..."` text string.

## 5. Layout Principles

- **Auth & Consent (`/login`, `/consent`):** `min-h-[100dvh]` 2-column asymmetric split on desktop (`lg:grid-cols-[1.1fr_1fr]`): left side features the animated **Background Dots** architectural canvas, idwick brand lockup, concise security posture pill (OIDC / PKCE S256 / Zero Telemetry), and live contextual status; right side houses the clean, high-contrast action panel with top-right theme/language controls. Collapses cleanly to a single column with subtle dot-matrix header backdrop on mobile.
- **Account Portal (`/profile`):** Centered `max-w-5xl` container with a left vertical section rail (*Profile*, *Connected Accounts*, *Security & Sessions*) on desktop and horizontal scrollable pill tabs on mobile.
- **Admin Control Center (`/admin/*`):** Full-viewport `min-h-[100dvh]` workspace with fixed collapsible left sidebar, compact `h-14` top header with breadcrumbs, quick command/navigation hints, user menu, theme dropdown (`System` / `Light` / `Dark`), language selector, and scrollable main canvas (`max-w-7xl`).

## 6. Motion & Interaction

- **Engine:** `motion/react` wrapped in `<LazyMotion features={domAnimation}>` and `<MotionConfig reducedMotion="user">` (strict CSP compatible, minimal bundle size).
- **Primitives:**
  - `PageTransition`: subtle `opacity: 0 → 1`, `y: 8 → 0` (`duration: 0.22`, ease-out).
  - `StaggerList` / `StaggerItem`: crisp `35ms` stagger for provider buttons, overview cards, and session items.
  - `ActiveIndicator`: spring-driven `layoutId` pill (`stiffness: 380, damping: 32`) on sidebar items and profile section tabs.
  - `BackgroundDots`: slow GPU-composited ambient radial pulse + optional subtle pointer spotlight on desktop, frozen cleanly under `prefers-reduced-motion`.
- **Discipline:** Never use `transition: all` or `will-change: all`. Animate only `transform` and `opacity`.

## 7. Anti-Patterns (Banned)

- No emojis anywhere in UI chrome or labels.
- No `Inter` font or generic serif fonts.
- No pure black (`#000000`) backgrounds.
- No AI purple/indigo neon gradients or outer-glow buttons.
- No fabricated metrics, fake uptime percentages (`99.99%`), or invented statistics on Overview cards — display only real live counts/metadata from idwick APIs.
- No unlocalized hardcoded English strings in JSX.
- No `localStorage` storage of tokens or secrets (strict `HttpOnly` cookie + `X-CSRF-Token` invariant).
