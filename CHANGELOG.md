# Changelog

All notable changes to `unbatch-auth` are documented in this file.

## [Unreleased]

### Added
- Core `#![forbid(unsafe_code)]` library crate `unbatch-auth` with country- and product-agnostic `Principal`, `UserRecord`, `SessionRecord`, `AuthError`, and RFC 7807 `ProblemDetails` (`urn:unbatch:auth:*`).
- `local`: OWASP 2024+ Argon2id password hashing in `spawn_blocking`, dummy-hash timing-attack defense, sliding-window per-IP and polling rate limiting, account lockout, opaque 256-bit SHA-256 sessions, live attribute refresh, and atomic session rotation / step-up elevation.
- `totp`: Pure-Rust RFC 6238 HMAC-SHA1 TOTP with `totp_last_step` anti-replay protection, XChaCha20-Poly1305 AEAD secret encryption (HKDF + AAD=`user_id`), 8 keyed HMAC-SHA256 recovery codes, atomic enrollment confirmation, 2-step MFA login, and `step_up_totp`.
- `oidc`: Authorization Code + PKCE `S256` + `state`/`nonce`, Discovery + rate-limited JWKS cache, custom CA support, strict asymmetric JWT verification (`RS256`/`ES256`/`EdDSA` only), generic `attribute_claims` mapping, optional browser MFA/error redirects, and RP-Initiated Logout.
- `ldap`: Active Directory / FreeIPA / ALD Pro authentication over LDAPS or StartTLS (plaintext forbidden by default), RFC 4515 filter escaping, AD `userAccountControl` disabled checks, AD nested group resolution, and generic `attribute_map`.
- `cef`: CEF 0 + Syslog RFC 5424 formatter with log-injection escaping, opt-in custom fields with PII masking, bounded async dispatcher, and File / UDP / TCP / TLS sinks.
- `kz`: Optional Kazakhstan NCA EDS support — two-pass mod-11 IIN/BIN validator, RFC 4514 Subject DN parser, NCALayer and eGov Mobile QR flows, document signature verification (`verify_kz_document_signature`), `step_up_kz_ncalayer`, opt-in `iin_attribute`/`bin_attribute` mapping, and pluggable `KzEdsVerifier` backends:
  - `OpenNcaLayerHttpVerifier` (pure-Rust `OpenNCALayer` `oncl-server` HTTP adapter)
  - `KalkanWorkerVerifier` + isolated `unbatch-kalkan-worker` binary wrapping `libkalkancryptwr-64.so`
  - `NcaNodeVerifier` (HTTP adapter for local NCANode)
  - `MockKzVerifier` (feature `test-utils`, offline testing)
- `axum`: Ready-to-mount `/auth/*` router (`auth_router`, `mount_auth_routes`), `AuthPrincipal` / `OptionalAuthPrincipal` extractors, fail-closed CSRF protection (`verify_csrf`, `csrf_middleware`, `build_csrf_cookie_header`), and RFC 7807 `ProblemDetails`.
- `postgres`: `PgAuthStore` with `0001_init_auth.sql`, GIN-indexed `attrs_json`, ephemeral `session_attrs_json`, typed challenge status/attempts columns, atomic `DELETE ... RETURNING` challenge consumption, and append-only `auth_audit_log`.
