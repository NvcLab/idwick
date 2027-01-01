# Windows Quickstart & Local Testing Guide

Run **idwick** natively on Windows (`x86_64`) without Docker Desktop, PostgreSQL, or Valkey. In `--dev` mode, `idwick.exe` binds strictly to loopback (`127.0.0.1`), automatically picks a free local port if `8080` is occupied or reserved by Hyper-V/WSL, and seeds a ready-to-use OIDC sandbox client.

---

## 1. Download and verify `idwick.exe`

Download the Windows archive and checksum file from [GitHub Releases](https://github.com/NvcLab/idwick/releases/latest):

```powershell
$tag = "v1.0.0" # or latest release tag
$zip = "idwick-$tag-x86_64-pc-windows-msvc.zip"

Invoke-WebRequest "https://github.com/NvcLab/idwick/releases/download/$tag/$zip" -OutFile $zip
Invoke-WebRequest "https://github.com/NvcLab/idwick/releases/download/$tag/SHA256SUMS.txt" -OutFile SHA256SUMS.txt

# Verify SHA-256 checksum
$expected = (Select-String -Path SHA256SUMS.txt -Pattern $zip).Line.Split()[0].ToLower()
$actual = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected) { throw "Checksum mismatch! Expected $expected, got $actual" }
Write-Host "Checksum OK: $actual"

# Extract binary
Expand-Archive -Path $zip -DestinationPath .\idwick -Force
cd .\idwick\idwick-$tag-x86_64-pc-windows-msvc
.\idwick.exe --version
```

Optional build provenance check (requires [GitHub CLI](https://cli.github.com/)):

```powershell
gh attestation verify $zip --repo NvcLab/idwick
```

---

## 2. Start local loopback sandbox (`--dev`)

Launch a zero-config local OIDC Identity Provider bound strictly to `127.0.0.1`:

```powershell
.\idwick.exe serve --dev
```

What `--dev` does automatically:
- **Loopback-only security:** binds strictly to `127.0.0.1` (unreachable from your LAN or external network; refuses non-loopback hosts or `https://` production issuers).
- **Automatic free port selection:** tries `8080` first; if `8080` is busy or excluded by Windows Hyper-V/WSL, probes `8081`, `8088`, `8480`, `8888`, `9080` and falls back to an OS-assigned free loopback port (`127.0.0.1:0`).
- **Auto-aligned OIDC issuer & client:** automatically sets `oidc.issuer` (`http://127.0.0.1:<port>`), discovery URLs, and pre-seeded public PKCE client (`dev-client`) redirect URIs to match the bound port.
- **Zero external dependencies:** uses in-memory storage, in-memory cache, ephemeral KEK, and a built-in mock login provider at `/api/v1/auth/dev/login`.

Need a specific port or guaranteed ephemeral port?

```powershell
# Force an explicit local port
.\idwick.exe serve --dev --port 8095

# Always pick an available free local port automatically
.\idwick.exe serve --dev --port 0
```

Verify discovery in a second PowerShell window (replace `8080` with the port printed at startup):

```powershell
Invoke-RestMethod http://127.0.0.1:8080/.well-known/openid-configuration | Select-Object issuer, authorization_endpoint, token_endpoint, jwks_uri
```

---

## 3. Connect your local application

Point your app or SDK at the printed loopback issuer URL (`http://127.0.0.1:<port>`) with the pre-seeded public PKCE client:

- **Issuer / Base URL:** `http://127.0.0.1:<port>`
- **Discovery URL:** `http://127.0.0.1:<port>/.well-known/openid-configuration`
- **Client ID:** `dev-client` (public PKCE `S256` client, no client secret)
- **Pre-registered Redirect URIs:**
  - `http://127.0.0.1:3000/callback` / `http://localhost:3000/callback`
  - `http://127.0.0.1:<port>/callback` / `http://localhost:<port>/callback`
- **Mock login endpoint:** `POST /api/v1/auth/dev/login` (creates a local `dev-admin` session without configuring external OAuth or SMTP).

### TypeScript (`@idwick/sdk`)

```ts
import { createIdwickClient } from "@idwick/sdk";

const idwick = createIdwickClient({
  baseUrl: "http://127.0.0.1:8080",
});
const discovery = await idwick.getOpenIdConfiguration();
```

### Python (`idwick[fastapi]`)

```python
from idwick.fastapi import IdwickAuth

auth = IdwickAuth(issuer="http://127.0.0.1:8080", audience="dev-client")
```

### Rust (`idwick-sdk`)

```rust
use idwick_sdk::IdwickClient;

let client = IdwickClient::new("http://127.0.0.1:8080")?;
let discovery = client.openid_configuration().await?;
```

---

## 4. Persistent local SQLite setup (`init` & `doctor`)

When you want persistent users, clients, and signing keys across restarts on Windows:

```powershell
# Generate config.yml and .env backed by local SQLite WAL
.\idwick.exe init --non-interactive --backend sqlite --issuer http://127.0.0.1:8080

# Load .env into current PowerShell session
Get-Content .env | ForEach-Object {
  if ($_ -match '^([^#=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($matches[1], $matches[2], 'Process') }
}

# Run pre-flight diagnostics
.\idwick.exe doctor

# Start persistent server on 127.0.0.1
.\idwick.exe serve --host 127.0.0.1 --port 8080
```

> [!TIP]
> Never use `--dev` in production. For production deployments on Linux servers or Kubernetes, see [`docs/production-hardening.md`](production-hardening.md) and [`docs/operations.md`](operations.md).
