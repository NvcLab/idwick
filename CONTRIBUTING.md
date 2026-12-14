# Contributing to idwick

Thank you for your interest in contributing to **idwick**!

## Development Philosophy

- **Security first:** never introduce custom cryptography, lax `redirect_uri` matching, or silent email-based account linking.
- **Headless-first API:** any user-facing capability must be exposed cleanly through the documented REST/OIDC API so custom frontends remain first-class citizens.
- **Keep it lean:** avoid unnecessary runtime dependencies and keep the production container minimal.

## Getting Started

1. Fork the repository and create a topic branch from `main` (e.g. `feat/oidc-discovery` or `fix/pkce-validation`).
2. Follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `security:`, `docs:`, `chore:`, `test:`).
3. Ensure all changes include appropriate tests:
   - **Security-sensitive changes** (OAuth2/OIDC flows, JWT/JWKS, sessions, cookies, rate limiting, identity providers) **must** include regression/security tests.
4. Keep PRs focused, small, and well-described using the Pull Request template.

## Code Quality Standards (once code is scaffolded)

- **Rust:** no `.unwrap()` / `.expect()` in production request paths; pass `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test`.
- **Frontend (TypeScript/React):** pass typecheck, lint, and build cleanly.
- **Secrets:** never commit real credentials, keys, or personal server/domain references.

## License

By contributing to **idwick**, you agree that your contributions will be licensed under the [Mozilla Public License 2.0 (MPL-2.0)](LICENSE).
