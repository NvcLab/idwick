# AGENTS.md

Minimal instructions for AI coding agents working on **idwick** (MPL-2.0, `v0.x WIP`).
For detailed architecture, specs, and deployment guides, read the relevant files in `docs/` on demand (do not preload unrelated docs).

## 1. Decision & Communication Rules

- **Clarify ambiguity first:** If requirements are underspecified or have meaningful tradeoffs, stop and ask concise clarifying questions instead of guessing.
- **Compare before committing:** For non-trivial library, schema, or architecture choices, present concrete options (pros, cons, RAM/perf, security risks) with a recommended default before implementing.

## 2. Architecture & Modularity

- **Strictly modular design:** Keep domain boundaries isolated (config, crypto/jwks, oidc, providers, sessions, profile, storage, cache, observability, http, ui). Avoid cross-module internal coupling.
- **Pluggable abstractions:** Identity providers (`IdentityProvider`), credential factors, storage, cache, and email senders must sit behind clean traits and be toggled via config.
- **Headless-first API:** Every user-facing feature must be exposed via documented OpenAPI 3.1 REST/OIDC endpoints (`SERVE_UI=false` must remain fully functional). The React + Vite SPA (`SERVE_UI=true`) is an optional module.
- **Storage compatibility:** Default Docker Compose runs isolated `postgres:18-alpine` + `valkey/valkey:9-alpine`, while code and SQL migrations must stay compatible with PostgreSQL 16+ (generate UUIDv7 in Rust) and any RESP-compatible Valkey/Redis server.

## 3. Non-Negotiable Security Invariants

- **Zero custom cryptography:** Use only vetted libraries for OIDC/PKCE (`S256`), JWT/JWKS (`EdDSA`/`RS256`), AEAD key-at-rest encryption (`aes-gcm`), `Argon2id`, WebAuthn, and constant-time HMAC.
- **No silent account merging:** Match identities strictly by `(provider, provider_user_id)` — never auto-link by email.
- **Strict OIDC hygiene:** Exact `redirect_uri` matching (no wildcards), single-use `auth_code`, rotating `refresh_token` with family-wide reuse detection, KEK-encrypted signing keys, no secrets/PII in logs or metrics labels.
- **Security tests required:** Any change touching auth, OIDC, tokens, sessions, redirects, or rate limiting must include automated security regression tests.
- **Privacy & repo hygiene:** Zero phone-home telemetry. Never commit secrets, keys, or personal server/domain references.

## 4. Code, Git & Release Workflow

- **Rust:** No `.unwrap()` or `.expect()` in production request paths; use `thiserror` / `anyhow`. Pass `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test`.
- **GitHub Flow:** Never push directly to `main`. Create one short-lived branch per issue from `main` named `<type>/<short-kebab-name>` (`feat/`, `fix/`, `security/`, `ci/`, `docs/`, `chore/`).
- **Commits & Lockfiles:** Commit `Cargo.lock` and `package-lock.json` for reproducible builds. Use Conventional Commits (`feat(scope): ...`, `fix:`, `security:`, `test:`, `docs:`, `ci:`, `chore:`); all commits must be cryptographically signed.
- **Pull Requests:** Keep PRs focused (one goal per PR). Use a Conventional Commit PR title, include `Closes #<issue>` in the body, apply appropriate labels (`enhancement`, `bug`, `security`, `oidc`, `ci`, `dependencies`) for `.github/release.yml`, complete the security checklist, wait for green CI, and **Squash and merge**.
- **Releases & Tags:** Follow SemVer (`v0.x.y` pre-releases until `v1.0.0`). Tag releases on `main` with signed annotated tags (`git tag -a v0.x.0 -m "..."`); never overwrite `v*` tags.
- **Progressive disclosure:** As `backend/` and `frontend/` grow, place subsystem-specific commands and rules in `backend/AGENTS.md` and `frontend/AGENTS.md`.
