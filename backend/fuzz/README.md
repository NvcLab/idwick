# Fuzzing idwick

Security-critical parsers and cryptographic boundary validators in `idwick` have `cargo-fuzz` (`libfuzzer-sys`) fuzz targets in `fuzz_targets/`:

- `redirect_uri`: OAuth2/OIDC `redirect_uri` syntax and RFC 8252 §7.1 reverse-DNS scheme validation (`idwick-oidc`).
- `pkce_and_secrets`: RFC 7636 PKCE `S256` verifier/challenge validation and constant-time client secret hash verification (`idwick-crypto`).
- `user_agent`: Untrusted `User-Agent` header sanitization and bounded deterministic parsing (`idwick-core`).

## Running locally

Requires the Rust nightly toolchain and `cargo-fuzz`:

```bash
cargo install cargo-fuzz
cd backend
cargo +nightly fuzz run redirect_uri -- -max_total_time=60
cargo +nightly fuzz run pkce_and_secrets -- -max_total_time=60
cargo +nightly fuzz run user_agent -- -max_total_time=60
```
