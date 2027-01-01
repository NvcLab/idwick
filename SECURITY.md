# Security policy

## Supported versions

**idwick** follows [Semantic Versioning 2.0.0](https://semver.org/) (`v1.x`). Security fixes merged into `main` with the `security` label are **automatically backported to the latest 3 supported minor release branches (`release/X.Y`)** via `.github/workflows/security-backport.yml`.

| Release Line | Security Backports | Container Channel Tag |
| :--- | :--- | :--- |
| `main` (development) | Yes | `ghcr.io/nvclab/idwick:main` |
| Latest 3 stable `v1.x` minor lines (currently `release/1.0`) | **Yes (automated)** | `ghcr.io/nvclab/idwick:v1.0` *(security/bugfix patches only)* |
| All stable `v1.x` releases | **Yes** | `ghcr.io/nvclab/idwick:v1` / `:latest` |
| Older `v1.x` (>3 minors behind) & `v0.x` pre-releases | No | — |

> **Security-only channel tip:** Pin `ghcr.io/nvclab/idwick:v1.0` (minor tag) to receive automated `v1.0.x` security and bugfix patches without pulling new providers, modules, or schema migrations from `v1.1.0+`. Backport patch releases never overwrite `:latest` or `:v1`.

## Reporting a vulnerability

Do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.

Use **[GitHub Private Vulnerability Reporting](https://github.com/NvcLab/idwick/security/advisories/new)** instead:

1. Open [Report a vulnerability](https://github.com/NvcLab/idwick/security/advisories/new) (or navigate to **Security -> Advisories -> Report a vulnerability**).
2. Describe the issue, affected endpoints or components, reproduction steps or a proof of concept, and the impact.
3. If you cannot use GitHub Private Vulnerability Reporting, email `nuncvc1v0@nvclab.com` with `[SECURITY] idwick` in the subject line.

Published advisories are listed at https://github.com/NvcLab/idwick/security/advisories.

### Response timeline

- **Acknowledgment:** within 72 hours.
- **Triage and update:** confirmation of severity and an estimated fix timeline.
- **Coordinated disclosure:** we will work with you on a fix and credit you in the advisory if you want.

## Security invariants

1. **No custom cryptography:** OIDC/PKCE, JWT/JWKS, AEAD encryption, password hashing, WebAuthn, and constant-time HMAC use vetted open-source libraries.
2. **Exact redirect and token checks:** exact `redirect_uri` matching (no wildcards), mandatory PKCE `S256`, single-use authorization codes, and refresh-token reuse detection.
3. **No silent account merging:** identities match only by `(provider, provider_user_id)` to prevent account takeover via unverified emails.
4. **Encrypted signing keys at rest:** JWKS private keys are encrypted with an external KEK (`MASTER_ENCRYPTION_KEY`) and are never logged.
