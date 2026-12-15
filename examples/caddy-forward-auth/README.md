# Caddy `forward_auth` Example

Protect any self-hosted web application behind **Caddy** using **idwick**'s `GET /api/v1/auth/forward` endpoint.

## How It Works

1. Caddy strips any incoming `X-Idwick-*` headers from untrusted clients.
2. Caddy calls `idwick:8080/api/v1/auth/forward?mode=redirect` with `X-Forwarded-Proto`, `X-Forwarded-Host`, and `X-Forwarded-Uri`.
3. If the user has a valid `idwick_session` cookie (shared across subdomains or same origin), **idwick** returns `200 OK` with verified `X-Idwick-User-Id`, `X-Idwick-Username`, `X-Idwick-Email`, and `X-Idwick-Role` headers.
4. If unauthenticated, **idwick** validates the target origin against `FORWARD_AUTH_ALLOWED_ORIGINS` (preventing open redirects) and returns `302 Found` to the login page.

## Required idwick Environment Variables

```env
OIDC_ISSUER=https://auth.example.com
SERVE_UI=true
TRUSTED_PROXIES=127.0.0.1/32,172.16.0.0/12
FORWARD_AUTH_ALLOWED_ORIGINS=https://app.example.com
```

> [!IMPORTANT]
> Only set `TRUSTED_PROXIES` to the actual CIDR of your Caddy reverse proxy. **idwick** refuses to trust `X-Forwarded-*` headers from untrusted peers.
