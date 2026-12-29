# Security policy

## Supported versions

**idwick** is in pre-release (`v0.x` WIP). Security fixes apply only to `main` and the latest published `v0.x` release.

| Version | Supported |
| :--- | :--- |
| `main` / latest `v0.x` | Yes |
| Older snapshots | No |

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
