# Contributing to idwick

## Ground rules

- Never add custom cryptography, wildcard `redirect_uri` matching, or silent email-based account linking.
- Expose every user-facing feature through the documented REST/OIDC API so custom frontends have parity with the bundled UI.
- Avoid unnecessary runtime dependencies and keep the production container small.

## Workflow

1. Fork the repository and create a branch from `main` (e.g. `feat/oidc-discovery` or `fix/pkce-validation`).
2. Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `security:`, `docs:`, `chore:`, `test:`).
3. Include tests with your changes. Anything touching OAuth2/OIDC flows, JWT/JWKS, sessions, cookies, rate limiting, or identity providers must include regression tests.
4. Keep pull requests scoped to a single change and fill out the PR template.

## Code quality checks

- **Rust:** no `.unwrap()` or `.expect()` in production request paths. `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` must pass.
- **Frontend (TypeScript/React):** `npm run typecheck`, `npm run lint`, and `npm run build` must pass.
- **Secrets:** never commit real credentials, keys, or personal server/domain names.

## License

Contributions to idwick are licensed under the [Mozilla Public License 2.0 (MPL-2.0)](LICENSE).
