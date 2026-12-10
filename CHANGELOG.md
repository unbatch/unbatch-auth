# Changelog

All notable changes to `unbatch-auth` are documented in this file.

## [Unreleased]

### Added
- Core `#![forbid(unsafe_code)]` library crate `unbatch-auth` with country- and product-agnostic `Principal`, `UserRecord`, `SessionRecord`, `AuthError`, `AuthConfig::validate()`, `AuthService::try_new`, and RFC 7807 `ProblemDetails` (`urn:unbatch:auth:*`).
- `local`: OWASP 2024+ Argon2id password hashing in cancel-safe bounded `spawn_blocking`, dummy-hash timing-attack defense, sliding-window per-IP and polling rate limiting, account lockout, opaque 256-bit SHA-256 sessions, live attribute refresh, and atomic session rotation / step-up elevation.
- `totp`: Pure-Rust RFC 6238 HMAC-SHA1 TOTP with `totp_last_step` anti-replay protection, XChaCha20-Poly1305 AEAD secret encryption (HKDF + AAD=`user_id`), 8 keyed HMAC-SHA256 recovery codes, atomic enrollment confirmation, 2-step MFA login, and `step_up_totp`.
- `oidc`: Authorization Code + PKCE `S256` + provider-bound Login CSRF state cookie + `state`/`nonce`, Discovery + resilient rate-limited JWKS cache, custom CA support, strict asymmetric JWT verification (`RS*`/`ES*`/`EdDSA` only), generic `attribute_claims` mapping, optional browser MFA/error redirects (`oidc_mfa_redirect_path`, `oidc_error_redirect_path`), and RP-Initiated Logout (`build_oidc_logout_url`).
- `ldap`: Active Directory / FreeIPA / ALD Pro authentication over LDAPS or StartTLS (plaintext forbidden by default), RFC 4515 filter escaping, immutable `objectGUID` identity binding, AD `userAccountControl` disabled checks, AD nested group resolution, and generic `attribute_map`.
- `cef`: CEF 0 + Syslog RFC 5424 formatter with log-injection escaping, opt-in custom fields with PII masking, bounded async `AuditDispatcher`, and File / UDP / TCP / TLS sinks.
- `kz` & `kz-parse`: Optional Kazakhstan NCA EDS support — two-pass mod-11 IIN/BIN validator, RFC 4514 Subject DN parser, shared pure-Rust ASN.1 BER→DER / CMS / X.509 / XMLDSig anti-XSW parsers (`kz-parse`), NCALayer and eGov Mobile QR flows, `KzVerifyOptions`, document signature verification (`verify_kz_document_signature`), `step_up_kz_ncalayer`, opt-in `iin_attribute`/`bin_attribute` mapping, and pluggable `KzEdsVerifier` backends:
  - `OpenNcaLayerHttpVerifier` (pure-Rust `OpenNCALayer` `oncl-server` HTTP adapter)
  - `KalkanWorkerVerifier` + isolated `unbatch-kalkan-worker` binary wrapping `libkalkancryptwr-64.so` (reusing `unbatch-auth`'s `kz-parse` parsers without code duplication)
  - `NcaNodeVerifier` (HTTP adapter for local NCANode v3)
  - `MockKzVerifier` (`feature = "test-utils"`, offline testing)
- `axum`: Ready-to-mount `/auth/*` router (`auth_router`, `auth_routes`, `mount_auth_routes`), `AuthPrincipal` / `OptionalAuthPrincipal` extractors, `ClientIpSource` (`PeerAddr`, `TrustedProxyHops`, `SingleHeader`), fail-closed CSRF protection (`verify_csrf`, `csrf_middleware`, `build_csrf_cookie_header`), per-route body limits, and RFC 7807 `ProblemDetails`.
- `postgres`: `PgAuthStore` with `0001_init_auth.sql`, GIN-indexed `attrs_json`, ephemeral `session_attrs_json`, typed challenge status/attempts columns, atomic `DELETE ... RETURNING` challenge consumption, and append-only `auth_audit_log`.
- Runnable examples (`crates/unbatch-auth/examples/app_integration.rs` and `crates/unbatch-auth/examples/axum_server.rs`).
- Fuzzing harness (`fuzz/` with `cms_der`, `xmldsig`, `subject_dn_iin_bin`, and `cef_escape` targets).
- Comprehensive documentation: `docs/http-api.md`, `docs/threat-model.md`, `docs/kz-client-flows.md`, `docs/integration-guide.md`, and `docs/kz-eds-backends.md`.
- Hardened CI with SHA-pinned GitHub Actions, multi-OS workspace tests, live PostgreSQL 16 integration tests, Miri strict-provenance verification on `unbatch-kalkan-worker`, `cargo deny check`, and full standalone `cargo package --locked -p unbatch-auth` verification.
