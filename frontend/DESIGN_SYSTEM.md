# idwick Design System v2

Utilitarian, high-trust Identity & Access Management design system engineered for **idwick** (`React 19 + Vite + Tailwind CSS v4 + @base-ui/react + shadcn/ui + Recharts`), aligned with **W3C Open UI** component specifications and **Clerk / Auth0 / Better Auth** information architecture.

## 1. Visual Language & Tokens (`src/index.css`)

- **Surface Hierarchy:**
  - Light: Cool architectural slate canvas (`#f6f7f9`), elevated white card (`#ffffff`), crisp hairline borders (`#dfe3eb`), WCAG AA muted ink (`#4f5666`, >6:1 contrast).
  - Dark: Obsidian canvas (`#090a0d`), layered graphite card (`#101217`), hairline borders (`#222631`), readable muted ink (`#9ca3af`).
- **Environment Markers:** Semantic tokens (`--env-prod-*`, `--env-staging-*`, `--env-dev-*`) rendered via `EnvironmentBadge` from server-authoritative `GET /api/v1/ui/config -> environment`.
- **Typography:** `Geist Variable` for UI copy + `Geist Mono Variable` (`dir="ltr" translate="no"`) for IDs, JWTs, OIDC endpoints, IP addresses, and secrets; `tabular-nums` on all counters, timestamps, and metrics.

## 2. Open UI Component Anatomy Alignment (`src/components/ui/*`)

All interactive primitives sit on `@base-ui/react` and adhere to W3C Open UI patterns:
- **Top-Layer Overlays (`Dialog`, `AlertDialog`, `Sheet`, `Popover`, `DropdownMenu`, `Tooltip`):** Portal rendering, `Esc` / outside-click light-dismiss, focus restoration, and zero z-index collisions.
- **Form Controls (`Button`, `Input`, `Textarea`, `Select`, `Switch`, `Checkbox`, `Combobox`):** Consistent `36px` (`h-9`) default density, tactile inner highlights, `aria-invalid` error rings, and RTL-aware thumb/icon transforms.
- **Tabs & Tables (`Tabs`, `Table`, `DataTable`):** Open UI `tablist` / `tab` / `tabpanel` keyboard navigation, dense `36px` table headers, `border-s-2` active row selection, and responsive mobile cards.
- **Security & Live Regions (`SecretRevealField`, `CopyButton`, `ProblemAlert`, `ConfirmDialog`, `DangerZoneCard`):** One-time secrets are masked by default with `aria-pressed` Reveal/Hide toggle and `<output aria-live="polite">` announcements.

## 3. Portal Separation & Information Architecture

- **Admin Console (`/admin/*`):** Dedicated operator & developer sidebar (`Dashboard`, `Directory`, `Applications`, `Integrations`, `Security & Ops`), OIDC Quick-Copy bar, Recharts audit chart, scoped `⌘K` Command Palette, and top-right Account Avatar Menu.
- **User Account Portal (`/profile/*`):** Dedicated self-service hub (`Overview`, `Profile`, `Connected Accounts`, `Security & MFA`, `Sessions`, `Activity`, `Privacy`) with scoped `⌘K` and an explicit header `Admin Console ↗` button for non-impersonated admins.
- **Hosted Auth (`/login`, `/consent`, `/device`, `/step-up`):** Utilitarian 2-column split-screen on desktop (`AuthSplitShell`) with zero decorative blur or ambient noise.

## 4. Extensible i18n & Full RTL Readiness

- Production locales (`en`, `ru`) are declared in `src/i18n/registry.ts`; adding any new locale (including RTL languages like `ar`, `he`, `fa`, `ur`) automatically updates `document.documentElement.dir` and `lang`.
- All directional CSS utilities across `src/` are enforced to be logical (`ms-`, `me-`, `ps-`, `pe-`, `border-s-`, `border-e-`, `text-start`, `text-end`, `rtl:rotate-180`) by automated test in `src/i18n/i18n.test.ts`.
