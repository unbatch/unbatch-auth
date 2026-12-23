# unbatch-auth

`unbatch-auth` is a compact, modular, zero-copyleft (`Apache-2.0`) Rust library for authentication, opaque session management, MFA (TOTP + recovery codes), WebAuthn / Passkeys, SAML 2.0, SCIM 2.0, scoped API tokens, SIEM CEF/Syslog audit logging, OIDC, LDAP/Active Directory, embedded `redb` & Valkey/Redis backends, post-quantum TLS helpers, and optional Kazakhstan NCA EDS (`feature = "kz"`) verification.

The core `unbatch-auth` crate enforces `#![forbid(unsafe_code)]`, requires zero system C libraries (no OpenSSL / `libldap` / `libpq`) — TLS (`rustls`), `saml`, and `webauthn` default to `ring` (`tls-aws-lc-rs` is opt-in for PQC `X25519MLKEM768`), while `oidc` uses `jsonwebtoken 10.4` (`aws-lc-rs`, compiled from bundled source; requires NASM or `AWS_LC_SYS_PREBUILT_NASM=1` on Windows x86_64 MSVC; disable `oidc` via `--no-default-features` for `aws-lc-sys`-free builds) — and keeps `Principal`, `UserRecord`, `AuditEvent`, and the PostgreSQL schema strictly product- and country-agnostic.

## Where to Start

| Goal | Recommended Page |
|---|---|
| Wire `AuthService`, Axum routes, custom attributes, and step-up auth | [Integration Guide](integration-guide.md) |
| Inspect `/auth/*` endpoints, cookies, CSRF rules, and RFC 7807 errors | [HTTP API Reference](http-api.md) |
| Integrate desktop NCALayer / OpenNCALayer or eGov Mobile QR in a browser | [KZ Browser Client Flows](kz-client-flows.md) |
| Choose between OpenNCALayer, isolated KalkanCrypt worker, and NCANode | [KZ Verification Backends](kz-eds-backends.md) |
| Review trust boundaries, attack mitigations, and test coverage | [Security Threat Model](threat-model.md) |

## Modular Cargo Features

| Feature | Default | Purpose |
|---|:---:|---|
| `local` | Yes | Argon2id (`m=19456`, `t=2`, `p=1`) in cancel-safe bounded `spawn_blocking`, dummy-hash timing defense, `PasswordPolicy`, `ensure_bootstrap_admin`, `change_password`, per-IP/per-account lockout, opaque SHA-256 sessions, and bounded `SessionCache` |
| `oidc` | Yes | OIDC Relying Party: Authorization Code + PKCE `S256` + provider-bound Login CSRF cookie + `state`/`nonce`, Discovery + resilient JWKS cache, dynamic `OidcProviderResolver`, live `probe()`, custom CA, strict asymmetric JWT checks, and RP-Initiated Logout |
| `cef` | Yes | CEF 0 + Syslog RFC 5424 formatter (log-injection escaped, opt-in PII masking) + bounded `AuditDispatcher` + File, UDP, TCP, and TLS sinks |
| `totp` | No | RFC 6238 HMAC-SHA1 TOTP with `totp_last_step` anti-replay protection, XChaCha20-Poly1305 AEAD secret encryption (HKDF + AAD=`user_id`), keyed HMAC-SHA256 recovery codes, 2-step MFA flow, self-service enroll/confirm/disable, and `step_up_totp` |
| `ldap` | No | Multi-directory Active Directory / FreeIPA / ALD Pro (`ldaps://` or StartTLS + custom CA, plaintext forbidden by default), dynamic `LdapProviderResolver`, live `probe()`, RFC 4515 escaping, immutable `objectGUID`, AD `userAccountControl` disabled check, and nested groups |
| `saml` | No | Pure-Rust, air-gap-safe SAML 2.0 Service Provider (`ring 0.17` + `flate2`, Exclusive C14N, anti-XSW defense, pinned IdP certs, offline IdP metadata parser, SP metadata XML, HTTP-Redirect/POST `AuthnRequest`, `SamlProviderResolver`) |
| `scim` | No | RFC 7643/7644 SCIM 2.0 provisioning (`/Users`, `/Groups`, bounded filters, `PatchOp`, RBAC group sync, instant offboarding revoking sessions/cache/API tokens) |
| `webauthn` | No | Pure-Rust WebAuthn / Passkeys Level 2/3 verifier (`ciborium` + `ring 0.17`: `ES256`, `ES384`, `EdDSA`, `RS256`, discoverable passkeys, L3 `backup_eligible` immutability, post-signature `signCount` clone detection) |
| `api-tokens` | No | Scoped personal/service API tokens (`SHA-256` hash-at-rest, configurable prefix, interactive-only anti-escalation management, `ApiTokenStore`, `/auth/tokens` CRUD) |
| `axum` | No | Ready-to-mount Axum 0.8 `/auth/*` router (`auth_router`, `mount_auth_routes`), `AuthPrincipal` / `OptionalAuthPrincipal` extractors, fail-closed CSRF (`verify_csrf`, `csrf_middleware`), `ClientIpSource`, and RFC 7807 `ProblemDetails` |
| `postgres` | No | `PgAuthStore` (`tokio-postgres` + `deadpool-postgres` + `rustls`) with idempotent SQL migrations (`0001_init_auth.sql` + `0002_audit_append_only_and_indexes.sql`), atomic `DELETE ... RETURNING` challenges, append-only `auth_audit_log` trigger, and HA `LISTEN/NOTIFY` cache invalidation |
| `redb` | No | 100% pure-Rust ACID single-file embedded store (`RedbAuthStore`) implementing `UserStore`, `SessionStore`, `ChallengeStore`, `ApiTokenStore`, and `AuditSink` for single-node services without PostgreSQL |
| `redis` | No | Pure-Rust Valkey / Redis ephemeral store (`RedisAuthStore`) over `tokio-rustls` with atomic Lua scripts for `SessionStore` & `ChallengeStore` and bounded RESP3 pub/sub `SessionCache` invalidation |
| `tls-aws-lc-rs` | No | Opt-in post-quantum (`X25519MLKEM768`) `aws-lc-rs` TLS crypto provider helper and fallback |
| `kz` | No | Kazakhstan NCA EDS: mod-11 IIN/BIN validation, Subject DN parsing, NCALayer & eGov Mobile QR flows, document signature verification, `step_up_kz_ncalayer`, and pluggable `KzEdsVerifier` backends (OpenNCALayer, isolated KalkanCrypt worker, NCANode) |
| `kz-parse` | No | Pure-Rust ASN.1 BER→DER / CMS / X.509 / XMLDSig anti-XSW / IIN-BIN parser subset (automatically enabled by `kz`) |
| `test-utils` | No | Deterministic offline `MockKzVerifier` for consumer integration tests (never enable in production) |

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

For browser integrations using Kazakhstan NCA EDS, the repository also ships the zero-dependency TypeScript client package [`@unbatch/kz-eds`](https://github.com/unbatch/unbatch-auth/tree/main/clients/kz-eds-ts) with NCALayer / OpenNCALayer WebSocket helpers, eGov Mobile QR polling, and an offline ISO/IEC 18004 SVG QR encoder.

## Design Principles

- **Fail-closed defaults everywhere**: CSRF origin checks reject empty allowlists, LDAP forbids plaintext binds, PostgreSQL TLS forbids downgrade to `sslmode=disable`, KZ revocation rejects unknown/unreachable responders when configured fail-closed, and in-memory stores enforce hard cardinality caps.
- **Zero-copyleft supply chain**: Enforced in CI via `cargo deny check` (Apache-2.0 / MIT / BSD / ISC dependencies only).
- **Isolated native FFI**: When Kazakhstan B2G deployments mandate official `libkalkancryptwr-64.so`, all `unsafe` FFI stays strictly inside the separate [`unbatch-kalkan-worker`](https://github.com/unbatch/unbatch-auth/tree/main/crates/unbatch-kalkan-worker) OS process over a `0600` Unix domain socket with `SO_PEERCRED` UID checks and Miri-verified FFI tests.
