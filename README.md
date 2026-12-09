# `unbatch-auth`

Compact, modular, zero-copyleft Rust authentication, session management, MFA (TOTP + recovery codes),
SIEM CEF/Syslog audit, OIDC, LDAP/Active Directory, and optional Kazakhstan NCA EDS (`feature = "kz"`) library.

> **Status:** Early pre-`0.1` public open-source development (`Apache-2.0`). APIs may still evolve before the first tagged `v0.1.0` release.

---

## Key Properties

- **100% Safe Rust, `#![forbid(unsafe_code)]`** in `unbatch-auth` — default and global builds require zero system C libraries (no OpenSSL / `libldap` / `libpq`; `rustls` + `ring` throughout).
- **Zero-Copyleft (`Apache-2.0`)** — enforced via `cargo deny check` (MIT / Apache-2.0 / BSD / ISC only; zero GPL/AGPL/SSPL/BSL).
- **Product- and Country-Agnostic Core** — `Principal`, `UserRecord`, `AuditEvent`, and the PostgreSQL schema contain **no** product domain types and **no** hardcoded regional identifiers (like `iin`/`bin`). Products opt in to custom attributes via `Principal::attributes`, `UserStore::find_by_attribute`, `OidcProviderConfig::attribute_claims`, `LdapConfig::attribute_map`, and `CefFormatter::custom_fields`.
- **Modular Cargo Features**:

| Feature | Default | Purpose |
|---|:---:|---|
| `local` | Yes | Argon2id (`m=19456`, `t=2`, `p=1`) in `spawn_blocking`, dummy-hash timing defense, per-IP/per-account lockout, opaque SHA-256 sessions |
| `oidc` | Yes | OIDC Relying Party: Authorization Code + PKCE `S256` + `state`/`nonce`, Discovery + cached JWKS, custom CA, strict asymmetric JWT checks (`RS256`/`ES256`/`EdDSA` only; `none`/`HS*` rejected), RP-Initiated Logout |
| `cef` | Yes | CEF 0 + Syslog RFC 5424 formatter (log-injection escaped, opt-in PII masking) + File (CEF/Syslog/JSONL), UDP, TCP, and TLS (custom CA) sinks |
| `totp` | No | RFC 6238 HMAC-SHA1 TOTP (6 digits, 30s, ±1 window, `totp_last_step` replay defense), XChaCha20-Poly1305 AEAD secret encryption with HKDF + AAD=`user_id`, 8 salted recovery codes (`XXXX-XXXX`), 2-step MFA flow |
| `ldap` | No | Active Directory / FreeIPA / ALD Pro (`ldaps://` or StartTLS + custom CA, plaintext forbidden by default, RFC 4515 filter escaping, AD `userAccountControl` disabled check, AD nested groups via `1.2.840.113556.1.4.1941`) |
| `kz` | No | Kazakhstan NCA EDS: mod-11 IIN/BIN validator + Subject DN parser, NCALayer & eGov Mobile QR flows, plus pluggable `KzEdsVerifier` backends (**OpenNCALayer `oncl-server`**, isolated **KalkanCrypt `unbatch-kalkan-worker`**, **NCANode**, and offline `MockKzVerifier`) |
| `axum` | No | Ready-to-mount Axum 0.8 `/auth/*` router, `AuthPrincipal` / `OptionalAuthPrincipal` extractors, CSRF defense (`Origin`/`Referer` + `X-Requested-With` / double-submit cookie), RFC 7807 `ProblemDetails` (`urn:unbatch:auth:*`) |
| `postgres` | No | `PgAuthStore` (`tokio-postgres` + `deadpool-postgres` + rustls) with `0001_init_auth.sql` migration, atomic `DELETE ... RETURNING` challenge consumption, and append-only `auth_audit_log` |

---

## Workspace Layout

```text
unbatch-auth/
├── Cargo.toml
├── deny.toml
├── crates/
│   ├── unbatch-auth/              # Pure-Rust library crate (#![forbid(unsafe_code)])
│   │   ├── migrations/0001_init_auth.sql
│   │   ├── examples/app_integration.rs
│   │   └── src/
│   └── unbatch-kalkan-worker/     # Isolated Linux x86_64 UDS worker for official libkalkancryptwr-64.so
└── docs/
    ├── integration-guide.md       # Host application integration (optional iin/bin, AccessScope, step-up)
    └── kz-eds-backends.md         # OpenNCALayer vs KalkanCrypt vs NCANode architecture & compliance
```

---

## Quick Verification

All tests run 100% offline (air-gapped) with local in-process mock servers:

```sh
cargo test --workspace --all-features
cargo test -p unbatch-auth --no-default-features --features "local,cef,axum"
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo deny check
cargo run -p unbatch-auth --example app_integration --all-features
```

---

## Documentation

- [Host Application Integration Guide](docs/integration-guide.md)
- [KZ NCA EDS Backends: OpenNCALayer vs KalkanCrypt vs NCANode](docs/kz-eds-backends.md)
- [Security Policy](SECURITY.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
