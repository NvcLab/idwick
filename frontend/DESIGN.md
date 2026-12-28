# Design system: idwick

## 1. Visual direction

**idwick** is a self-hosted OpenID Connect (OIDC) Identity Provider and account portal written in Rust. The UI favors clear hierarchy, high contrast, and restrained motion.

- **Density:** balanced (`5/10`) on authentication and account screens; denser (`7/10`) in Admin tables and inspector drawers.
- **Layout:** split-screen on `/login` and `/consent` (ambient dot-matrix panel on the left, action form on the right); collapsible sidebar + main workspace on `/admin`; vertical section rail on `/profile`.
- **Motion:** spring-based active nav/tab indicators (`layoutId`), subtle list/card entrance transitions, radial-masked `BackgroundDots` on auth screens, and skeleton loaders. All animations respect `prefers-reduced-motion` and animate only `transform` and `opacity`.

## 2. Color palette and roles

Both light and dark themes avoid pure black (`#000000`) and support runtime `primary_color` overrides from `/api/v1/ui/config`.

### Dark mode
- `#09090B` (`--background`): page background.
- `#111114` (`--card`, `--sidebar`): cards, sidebar, modals, and inspector panels.
- `#18181C` (`--muted`, `--secondary`): code blocks, input wells, secondary pills, hover fills.
- `#FAFAFA` (`--foreground`): primary headings and body text.
- `#A1A1AA` (`--muted-foreground`): secondary labels, helper text, timestamps, metadata.
- `rgba(255, 255, 255, 0.09)` (`--border`): 1px dividers, card outlines, table row borders.
- `#F9631B` (`--primary`): primary buttons, active nav markers, focus rings, dot-field accent (AA+ contrast).
- `#F9B31C` (`--warning`): logo mark highlight and warning badges.
- `#10B981` (`--success`): active sessions, verified states, healthy status badges.
- `#EF4444` (`--destructive`): destructive actions (revoke sessions, delete client/bot, unlink identity) and RFC 9457 error alerts.

### Light mode
- `#FAFAFB` (`--background`): page background.
- `#FFFFFF` (`--card`): cards, dialogs, and active surfaces.
- `#F4F4F6` (`--muted`, `--sidebar`): sidebar background, input wells, table headers, secondary surfaces.
- `#111114` (`--foreground`): primary headings and body text.
- `#63636E` (`--muted-foreground`): secondary text, captions, metadata.
- `#E4E4E7` (`--border`): 1px borders and dividers.
- `#EB550C` (`--primary`): primary accent.

## 3. Typography

- **UI sans:** `Geist Variable`. Tight tracking (`-0.025em`) on page titles (`24px–28px`, `600`), `text-wrap: balance`, hierarchy driven by weight and contrast.
- **Body copy:** `Geist Variable` (`14px`, `400`, line-height `1.55`, `text-wrap: pretty`, max width `65ch`).
- **Monospace:** `Geist Mono Variable` for `client_id`, `user_id`, JWT headers/payloads, OIDC scopes, redirect URIs, IP addresses, KEK versions, timestamps, and numeric counters (`font-variant-numeric: tabular-nums`).
- **Disallowed:** `Inter`, generic serif fonts, all-caps tracked eyebrow labels above every heading, and `LABEL // YEAR` dividers.

## 4. Component conventions

- **Background dots (`/login`, `/consent`):** dot-matrix grid built with CSS radial-gradient or SVG pattern and an elliptical `mask-image: radial-gradient(...)`, with a subtle accent glow on the brand column so the form card stays legible.
- **Buttons:** `8px` (`rounded-lg`) radius, flat fill with 1px inner border on secondary/outline variants, no outer glow. Press feedback (`active:scale-[0.98]`), explicit transition properties (`transform, background-color, border-color, color`), `40px–44px` minimum touch target on mobile.
- **Cards and surfaces:** concentric radii (`14px` outer card, `8px` inner controls, `12px–16px` padding), `1px solid var(--border)` outlines, and soft shadows only on modals and popovers.
- **Navigation:** collapsible left sidebar (`248px` expanded, `68px` icon rail on desktop; slide-over `Sheet` drawer below `1024px`) with grouped sections (*Overview*, *Directory*, *Applications*, *Integrations*, *Security & Tools*) and a `layoutId` active indicator.
- **Data tables (`@tanstack/react-table`):** shared `DataTable` component for Clients, Users, Audit Logs, and Telegram Bots with debounced search (300ms), filter chips, sticky headers, tabular numbers, empty states with actions, skeleton rows, and pagination footer (`Showing X–Y of Z • Page A of B`).
- **Forms and dialogs:** label above input, inline Zod validation errors under invalid fields, API errors (`ProblemAlert`) rendered inside open dialogs. Destructive actions require `AlertDialog` confirmation.
- **Feedback:** `@base-ui/react` toasts at bottom-right for mutations (saved profile, copied snippet, rotated secret, revoked session).
- **Loaders:** dimension-matched `Skeleton` placeholders instead of raw `"Loading..."` strings.

## 5. Layout rules

- **Auth and consent (`/login`, `/consent`):** `min-h-[100dvh]` 2-column split on desktop (`lg:grid-cols-[1.1fr_1fr]`): left column shows `BackgroundDots`, brand lockup, and protocol summary pills; right column holds the form card with top-right theme and language controls. Collapses to one column on mobile.
- **Account portal (`/profile`):** centered `max-w-5xl` container with a left vertical section rail (*Profile*, *Connected Accounts*, *Security & Sessions*) on desktop and horizontal scrollable tabs on mobile.
- **Admin console (`/admin/*`):** `min-h-[100dvh]` layout with fixed collapsible left sidebar, `h-14` top header (breadcrumbs, command palette trigger, user menu, theme/language controls), and scrollable main area (`max-w-7xl`).

## 6. Motion

- **Library:** `motion/react` via `<LazyMotion features={domAnimation}>` and `<MotionConfig reducedMotion="user">` (CSP-compatible).
- **Primitives:**
  - `PageTransition`: `opacity: 0 -> 1`, `y: 8 -> 0` (`duration: 0.22`, ease-out).
  - `StaggerList` / `StaggerItem`: `35ms` stagger for provider buttons, overview cards, and session rows.
  - `ActiveIndicator`: spring `layoutId` pill (`stiffness: 380, damping: 32`) on sidebar items and profile tabs.
  - `BackgroundDots`: slow GPU-composited ambient pulse and optional pointer spotlight on desktop; disabled under `prefers-reduced-motion`.
- **Constraint:** do not use `transition: all` or `will-change: all`; animate only `transform` and `opacity`.

## 7. Disallowed patterns

- No emojis in UI chrome or labels.
- No `Inter` or generic serif fonts.
- No `#000000` backgrounds.
- No purple/indigo gradients or glowing buttons.
- No fake metrics or uptime numbers (`99.99%`) on Overview cards; show only live API data.
- No hardcoded English strings in JSX outside `i18n` locales.
- No tokens or secrets in `localStorage` (use `HttpOnly` cookies and `X-CSRF-Token`).
