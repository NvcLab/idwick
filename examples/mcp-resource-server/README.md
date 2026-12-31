# MCP Protected Resource Server Example (`idwick[fastapi]`)

Minimal self-contained MCP-compatible OAuth 2.1 Protected Resource Server demonstrating:

- **RFC 9728** `GET /.well-known/oauth-protected-resource` built with `build_protected_resource_metadata(...)`
- **RFC 6750 / RFC 9728** `WWW-Authenticate: Bearer resource_metadata="...", scope="..."` challenges on `401 Unauthorized` and `403 Forbidden`
- **RFC 8707** strict `expected_resource` (`aud`) enforcement rejecting tokens minted for any other resource
- **Scope enforcement** via `auth.require_scopes("mcp:read")` / `auth.require_scopes("mcp:write")`
- **Optional PAT support** (`idw_pat_...`) via `/oauth/introspect` when `IDWICK_INTERNAL_API_KEY` or confidential client credentials are configured

## Quickstart

1. Start a local **idwick** instance (sandbox mode works out of the box):

```bash
cargo run --manifest-path backend/Cargo.toml -- serve --dev
```

2. Install dependencies (using the local SDK from this repo or PyPI):

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e "../../sdks/python[fastapi]" uvicorn
```

3. Run the MCP Resource Server:

```bash
IDWICK_ISSUER=http://127.0.0.1:8080 \
MCP_RESOURCE_URL=http://127.0.0.1:8090 \
uvicorn main:app --host 127.0.0.1 --port 8090
```

4. Verify discovery and `WWW-Authenticate` challenge:

```bash
# RFC 9728 Protected Resource Metadata
curl -s http://127.0.0.1:8090/.well-known/oauth-protected-resource | jq

# Unauthenticated call returns 401 with WWW-Authenticate: Bearer resource_metadata="..."
curl -i http://127.0.0.1:8090/mcp/tools
```

5. Call with an audience-bound JWT (`aud = http://127.0.0.1:8090`, scope `mcp:read`) or an active PAT (`idw_pat_...` when `IDWICK_INTERNAL_API_KEY` or `IDWICK_CLIENT_ID` + `IDWICK_CLIENT_SECRET` is set):

```bash
curl -H "Authorization: Bearer $ACCESS_TOKEN" http://127.0.0.1:8090/mcp/tools
```
