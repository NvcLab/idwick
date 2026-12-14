# Security Policy

## Supported Versions

**idwick** is currently in pre-release (`v0.x WIP`). Security fixes are applied exclusively to the latest `main` branch and the most recent `v0.x` release once published.

| Version | Supported |
| :--- | :--- |
| `main` / latest `v0.x` | :white_check_mark: |
| Older snapshots | :x: |

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Instead, please report them privately using **GitHub Private Vulnerability Reporting**:

1. Go to the **Security** tab of this repository.
2. Click **Advisories** → **Report a vulnerability**.
3. Provide a clear description of the issue, affected endpoints/components, reproduction steps or proof of concept, and potential impact.

### What to Expect

- **Acknowledgment:** within 72 hours.
- **Triage & Update:** we will confirm severity and provide an estimated remediation plan.
- **Coordinated Disclosure:** we will work with you on a fix and credit you in the security advisory if you wish.

## Security Invariants

This project enforces strict security standards from day one:

1. **No custom cryptography:** all OIDC/PKCE, JWT/JWKS, AEAD encryption, password hashing, WebAuthn, and constant-time HMAC operations use vetted open-source libraries.
2. **Strict redirect and token validation:** exact `redirect_uri` matching (no wildcards/open redirects), mandatory PKCE `S256`, single-use authorization codes, and refresh-token reuse detection.
3. **No silent account merging:** identities are matched strictly by `(provider, provider_user_id)` to prevent account takeover via unverified emails.
4. **Encrypted signing keys at rest:** JWKS private keys are encrypted using an external KEK (`MASTER_ENCRYPTION_KEY`) and never logged.
