# `unbatch-auth`

[![CI](https://github.com/unbatch/unbatch-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/unbatch/unbatch-auth/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![MSRV: 1.100](https://img.shields.io/badge/MSRV-1.100-informational.svg)](Cargo.toml)
[![Safety: forbid(unsafe_code)](https://img.shields.io/badge/unsafe-forbid-brightgreen.svg)](crates/unbatch-auth/src/lib.rs)

Compact, modular, zero-copyleft Rust authentication, session management, MFA (TOTP + recovery codes),
WebAuthn / Passkeys, SAML 2.0, SCIM 2.0, SIEM CEF/Syslog audit, OIDC, LDAP/Active Directory,
embedded `redb` & Valkey/Redis backends, and optional Kazakhstan NCA EDS (`feature = "kz"`) library.

> **Status:** Public open-source release (`v0.2.2`, `Apache-2.0`). Zero-copyleft, `#![forbid(unsafe_code)]` in core `unbatch-auth`.

---

## Quickstart

```rust
use std::sync::Arc;
use unbatch_auth::crypto::now_unix_secs;
use unbatch_auth::providers::local::hash_password;
use unbatch_auth::{
    AuthConfig, AuthService, ChallengeStore, MemoryAuditSink, MemoryAuthStore, RequestContext,
    SecretString, SessionStore, UserRecord, UserStore,
};

let store = Arc::new(MemoryAuthStore::new());
let audit = Arc::new(MemoryAuditSink::new());
let svc = AuthService::try_new(
    AuthConfig::default(),
    Arc::clone(&store) as Arc<dyn UserStore>,
    Arc::clone(&store) as Arc<dyn SessionStore>,
    Arc::clone(&store) as Arc<dyn ChallengeStore>,
    audit,
)?;

let mut user = UserRecord::new("u-1", "alice", now_unix_secs());
user.password_hash = Some(hash_password(SecretString::new("CorrectHorse!2026")).await?);
store.create_user(user).await?;

let ctx = RequestContext::new(Some("127.0.0.1".into()), None);
let issued = svc.login_local("alice", SecretString::new("CorrectHorse!2026"), &ctx).await?;
let principal = svc.authenticate_session_token(issued.token.expose()).await?;
assert_eq!(principal.username, "alice");
```

See [`crates/unbatch-auth/examples/axum_server.rs`](crates/unbatch-auth/examples/axum_server.rs) for a complete runnable Axum 0.8 HTTP server with CSRF protection, cookie sessions, and CEF audit logging.

---

## Architecture

```mermaid
flowchart LR
    Client["Browser / API Client / eGov Mobile"]

    subgraph Core["unbatch-auth — 100% Pure Rust (#![forbid(unsafe_code)])"]
        direction TB
        HTTP["http_axum\n/auth/* Router · CSRF · Extractors · RFC 7807"]
        SVC["AuthService\nSessions · Rate Limiter · Step-Up · Lockout"]
        Stores["Stores\nMemoryAuthStore · PgAuthStore (rustls)"]
        Audit["AuditDispatcher\nCEF 0 · Syslog RFC 5424 · File/UDP/TCP/TLS"]
        Providers["Providers\nLocal (Argon2id) · TOTP · OIDC · LDAP · KZ EDS"]
        KzParse["Shared kz_parse\nBER->DER · CMS/X.509 · XMLDSig anti-XSW · IIN/BIN"]

        HTTP --> SVC
        SVC --> Stores
        SVC --> Audit
        SVC --> Providers
        Providers --> KzParse
    end

    subgraph KzBackends["Optional KZ NCA EDS Backends (feature = kz)"]
        direction TB
        ONCL["OpenNcaLayerHttpVerifier\nHTTP/HTTPS -> oncl-server (Pure Rust)"]
        KalkanIPC["KalkanWorkerVerifier\nUDS 0600 · flock · SO_PEERCRED"]
        Worker["unbatch-kalkan-worker\nIsolated OS Process (#![deny(unsafe_code)])\n-> libkalkancryptwr-64.so"]
        NCANode["NcaNodeVerifier\nHTTP/HTTPS -> NCANode v3"]

        KalkanIPC -. "2 MiB framed IPC" .-> Worker
    end

    Client --> HTTP
    Providers -. "KzEdsVerifier" .-> ONCL
    Providers -. "KzEdsVerifier" .-> KalkanIPC
    Providers -. "KzEdsVerifier" .-> NCANode
    Worker -. "reuses kz-parse" .-> KzParse
```

---

## Key Properties

- **100% Safe Rust, `#![forbid(unsafe_code)]`** in `unbatch-auth` — zero system C libraries (no OpenSSL / `libldap` / `libpq`). TLS (`rustls`), `saml`, and `webauthn` default to `ring` (`tls-aws-lc-rs` is opt-in for PQC `X25519MLKEM768`), while `oidc` uses `jsonwebtoken 10.4` (`aws-lc-rs`, compiled from bundled source; requires NASM or `AWS_LC_SYS_PREBUILT_NASM=1` on Windows x86_64 MSVC; disable `oidc` via `--no-default-features` for `aws-lc-sys`-free builds).
- **Zero-Copyleft (`Apache-2.0`)** — enforced via `cargo deny check` (MIT / Apache-2.0 / BSD / ISC only; zero GPL/AGPL/SSPL/BSL).
- **Product- and Country-Agnostic Core** — `Principal`, `UserRecord`, `AuditEvent`, and the PostgreSQL schema contain **no** product domain types and **no** hardcoded regional identifiers (like `iin`/`bin`). Products opt in to custom attributes via `Principal::attributes`, `UserStore::find_by_attribute`, `OidcProviderConfig::attribute_claims`, `LdapConfig::attribute_map`, `KzConfig::with_iin_bin_attributes`, and `CefFormatter::custom_fields`.
- **Modular Cargo Features**:

| Feature | Default | Purpose |
|---|:---:|---|
| `local` | Yes | Argon2id (`m=19456`, `t=2`, `p=1`) in cancel-safe bounded `spawn_blocking`, dummy-hash timing defense, `PasswordPolicy`, `ensure_bootstrap_admin`, `change_password`, per-IP/per-account lockout, opaque SHA-256 sessions + optional bounded `SessionCache` |
| `oidc` | Yes | OIDC Relying Party: Authorization Code + PKCE `S256` + provider-bound Login CSRF cookie + `state`/`nonce`, Discovery + resilient JWKS cache, dynamic `OidcProviderResolver`, live `probe()`, custom CA, strict asymmetric JWT checks (`RS256`/`ES256`/`EdDSA` only; `none`/`HS*` rejected), RP-Initiated Logout (`logout_with_redirect` / `build_oidc_logout_url`) |
| `cef` | Yes | CEF 0 + Syslog RFC 5424 formatter (log-injection escaped, opt-in PII masking) + bounded `AuditDispatcher` + File (CEF/Syslog/JSONL), UDP, TCP, and TLS (custom CA, configurable `SiemFraming`) sinks |
| `totp` | No | RFC 6238 HMAC-SHA1 TOTP (6 digits, 30s, ±1 window, `totp_last_step` replay defense), XChaCha20-Poly1305 AEAD secret encryption with HKDF + AAD=`user_id`, keyed HMAC-SHA256 recovery codes, 2-step MFA flow, self-service enroll/confirm/dual-factor disable, `admin_reset_totp`, `step_up_totp` |
| `ldap` | No | Multi-directory Active Directory / FreeIPA / ALD Pro (`ldaps://` or StartTLS + custom CA, plaintext forbidden by default, dynamic `LdapProviderResolver`, live `probe()`, RFC 4515 filter escaping, immutable `objectGUID`, AD `userAccountControl` disabled check, AD nested groups via `1.2.840.113556.1.4.1941`) |
| `saml` | No | Pure-Rust, air-gap-safe SAML 2.0 Service Provider (`ring 0.17` + `flate2`, Exclusive C14N, anti-XSW defense, pinned IdP certs, offline IdP metadata parser, SP metadata XML, HTTP-Redirect/POST `AuthnRequest`, `SamlProviderResolver`) |
| `scim` | No | RFC 7643/7644 SCIM 2.0 provisioning (`/Users`, `/Groups`, bounded filters, `PatchOp`, RBAC group sync, instant offboarding revoking sessions/cache/API tokens) |
| `webauthn` | No | Pure-Rust WebAuthn / Passkeys Level 2/3 verifier (`ciborium` + `ring 0.17`: `ES256`, `ES384`, `EdDSA`, `RS256`, discoverable passkeys, L3 `backup_eligible` immutability, post-signature `signCount` clone detection) |
| `api-tokens` | No | Scoped personal/service API tokens (`SHA-256` hash-at-rest, configurable prefix, anti-escalation interactive-only management, `ApiTokenStore`, `/auth/tokens` CRUD) |
| `kz` | No | Kazakhstan NCA EDS: mod-11 IIN/BIN validator + Subject DN parser, NCALayer & eGov Mobile QR flows, document signature verification (`verify_kz_document_signature`), `step_up_kz_ncalayer`, plus pluggable `KzEdsVerifier` backends (**OpenNCALayer `oncl-server`**, isolated **KalkanCrypt `unbatch-kalkan-worker`** with optional server-side CMS/XML signing + TSA + offline CRL reload, **NCANode**) |
| `kz-parse` | No | Minimal zero-C pure-Rust ASN.1 BER→DER / CMS / X.509 / XMLDSig / IIN-BIN parser subset (automatically enabled by `kz`; shared internally by `unbatch-kalkan-worker` and `fuzz/`) |
| `axum` | No | Ready-to-mount Axum 0.8 `/auth/*` router (`auth_router`, `mount_auth_routes`), `AuthPrincipal` / `OptionalAuthPrincipal` extractors, fail-closed CSRF (`verify_csrf`, `csrf_middleware`), `ClientIpSource`, RFC 7807 `ProblemDetails` (`urn:unbatch:auth:*`) |
| `postgres` | No | `PgAuthStore` (`tokio-postgres` + `deadpool-postgres` + rustls) with `0001_init_auth.sql` migration, atomic `DELETE ... RETURNING` challenge consumption, append-only `auth_audit_log`, and HA `LISTEN/NOTIFY` session cache invalidation |
| `redb` | No | 100% pure-Rust ACID single-file embedded store (`RedbAuthStore`) implementing `UserStore`, `SessionStore`, `ChallengeStore`, `ApiTokenStore`, and `AuditSink` for single-node services without PostgreSQL |
| `redis` | No | Pure-Rust Valkey / Redis ephemeral store (`RedisAuthStore`) over `tokio-rustls` with atomic Lua scripts for `SessionStore` & `ChallengeStore` and bounded RESP3 pub/sub `SessionCache` invalidation |
| `tls-aws-lc-rs` | No | Opt-in post-quantum (`X25519MLKEM768`) `aws-lc-rs` TLS provider helpers (`build_rustls_provider`, `install_default_rustls_provider`) |
| `test-utils` | No | Exposes deterministic offline `MockKzVerifier` for consumer integration tests (never enable in production) |

---

## Workspace Layout

```text
unbatch-auth/
├── Cargo.toml
├── deny.toml
├── crates/
│   ├── unbatch-auth/                  # Standalone publishable pure-Rust crate (#![forbid(unsafe_code)])
│   │   ├── migrations/0001_init_auth.sql
│   │   ├── examples/
│   │   │   ├── app_integration.rs     # Principal -> AccessScope & step-up policy demo
│   │   │   └── axum_server.rs         # Runnable Axum 0.8 /auth/* server with CEF logging
│   │   └── src/
│   └── unbatch-kalkan-worker/         # Isolated Linux x86_64 UDS worker for libkalkancryptwr-64.so
├── fuzz/                              # libFuzzer targets (cms_der, xmldsig, subject_dn_iin_bin, cef_escape)
└── docs/
    ├── http-api.md                    # Complete /auth/* HTTP API, cookies, CSRF & RFC 7807 reference
    ├── integration-guide.md           # Host application integration (optional iin/bin, AccessScope, step-up)
    ├── kz-client-flows.md             # Browser JS/TS guides for NCALayer WebSocket & eGov Mobile QR
    ├── kz-eds-backends.md             # OpenNCALayer vs KalkanCrypt vs NCANode architecture & compliance
    └── threat-model.md                # Threat -> Defense -> Code & Test Reference security matrix
```

---

## Quick Verification

All unit and integration tests run 100% offline (air-gapped) with local in-process mock servers (PostgreSQL integration runs live against PostgreSQL 16 in CI):

```sh
cargo test --locked --workspace --all-features
cargo test --locked --workspace --doc --all-features
cargo test --locked -p unbatch-auth --no-default-features --features "local,cef,axum"
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo check --locked -p unbatch-auth --example axum_server --all-features
cargo run --locked -p unbatch-auth --example app_integration --all-features
cargo fmt --manifest-path fuzz/Cargo.toml -- --check
cargo check --manifest-path fuzz/Cargo.toml --bins
cargo deny check
cargo package --locked -p unbatch-auth
```

---

## Documentation

- [HTTP API Reference (`/auth/*`, Cookies, CSRF, RFC 7807)](docs/http-api.md)
- [Host Application Integration Guide](docs/integration-guide.md)
- [Security Threat Model](docs/threat-model.md)
- [KZ NCA EDS Browser Client Flows (NCALayer & eGov Mobile QR)](docs/kz-client-flows.md)
- [KZ NCA EDS Backends: OpenNCALayer vs KalkanCrypt vs NCANode](docs/kz-eds-backends.md)
- [Fuzzing Harness](fuzz/README.md)
- [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
