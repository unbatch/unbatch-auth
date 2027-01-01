# Changelog

All notable changes to `unbatch-auth` are documented in this file.

## [Unreleased]

## [0.3.1] - 2027-01-02

### Fixed
- `postgres` + `webauthn`: Cast `$2` explicitly to `BIGINT` (`$2::bigint`) in `PgAuthStore::update_sign_count` so PostgreSQL prepared-statement parameter type inference binds `$2` as `INT8` (matching Rust `i64` across the full `u32` counter range) instead of inferring `INT4` from `$2 = 0`.

## [0.3.0] - 2026-12-30

### Added
- `postgres`: Added idempotent migration `0003_scim_and_webauthn.sql` (`SCIM_AND_WEBAUTHN_MIGRATION_SQL`) and implemented persistent `ScimGroupStore`, `WebAuthnCredentialStore` (with row-locked per-user quota checks, `u32`-bounded atomic monotonic `sign_count`, and FK `ON DELETE CASCADE`), and atomic `ChallengeStore::put_challenge_if_absent` on `PgAuthStore`.
- `redb`: Implemented transactional persistent `ScimGroupStore`, `WebAuthnCredentialStore`, cascade cleanup on `delete_user`, and atomic `ChallengeStore::put_challenge_if_absent` on `RedbAuthStore`.
- `redis` / `store`: Added atomic `ChallengeStore::put_challenge_if_absent` (via Lua script in `RedisAuthStore` and write-locked check in `MemoryAuthStore`) plus `ScimGroupStore` and `WebAuthnCredentialStore` implementations with user-delete cascade on `MemoryAuthStore`.
- `saml` / `webauthn` / `scim` + `axum`: Mounted HTTP Axum routes in `http_axum` for SAML 2.0 SP (`/saml/{provider}/{metadata,login,acs}` with `unbatch_saml_state` Login CSRF cookie, opaque `RelayState`, anti-open-redirect, `1 MiB` body cap, single-use `InResponseTo`, `Assertion/@ID` replay guard, and CEF audit), WebAuthn / Passkeys (`/webauthn/register/{begin,finish}`, `/webauthn/authenticate/{begin,finish}`, `/webauthn/credentials`, `/webauthn/credentials/{id}` with anti-enumeration, clone detection, ownership isolation, and last-factor lockout protection), and SCIM 2.0 (`/scim/v2/*` in `auth_routes` via `AuthHttpState::with_scim` plus standalone `scim_routes` / `mount_scim_routes`).
- `scim`: Added defense-in-depth `admin` role verification for API tokens using the `"admin"` scope and optional `ScimConfig::required_api_token_owner_role`, plus anti-DoS group/member capacity caps across all group stores.

## [0.2.2] - 2026-12-24

### Fixed
- `ldap` + `totp`: Fixed `AuthService::strip_ldap_collision_suffix` (used during `disable_totp` LDAP re-authentication) so `external_provider = "ldap:<slug>"` strips both `@ldap:<slug>` / `@ldap:<slug>_<8hex>` and short slug suffixes `@<slug>` / `@<slug>_<8hex>` while preserving non-matching UPNs and guarding against empty directory names.

## [0.2.1] - 2026-12-24

### Security
- `oidc`: Upgraded `jsonwebtoken` from `9.3.1` to `10.4.0` (`aws_lc_rs` backend) to resolve `CVE-2026-25537` / `GHSA-h395-gr6q-cpjc`.

### Added
- `oidc`: Added `OidcVerifiedIdentity::amr` (parsed from verified ID token RFC 8176 `amr` claims, gracefully ignoring non-string entries) and `OidcVerifiedIdentity::asserts_strong_mfa()` (fail-closed check for `mfa`, `hwk`, `otp`, `totp`, `fido`).

### Fixed
- `@unbatch/kz-eds` (`clients/kz-eds-ts`): Emit compiled ESM JavaScript and TypeScript declarations (`dist/*.js` + `dist/*.d.ts`) with explicit `.js` relative import specifiers, `main`/`types`/`exports` pointing to `./dist/*`, and automatic `prepack` build so standard Node.js ESM and `tsc --moduleResolution nodenext` consumers work out of the box.
- Updated `docs/index.md` (documenting `saml`, `scim`, `webauthn`, `redb`, `redis` features) and `docs/integration-guide.md` (`0.2` dependency snippets).

## [0.2.0] - 2026-12-22

### Added
- `saml`: Pure-Rust, air-gap-safe SAML 2.0 Service Provider (`SamlProvider`, `SamlProviderConfig`, `SamlProviderResolver`) using `ring 0.17` + `flate2` (`rust_backend`) with Exclusive XML Canonicalization, strict anti-XSW defense, pinned IdP certificate SPKI verification, offline IdP metadata parsing, SP metadata XML generation, and HTTP-Redirect/POST `AuthnRequest` support.
- `scim`: RFC 7643/7644 SCIM 2.0 provisioning (`ScimService`, `ScimGroupStore`, `MemoryScimGroupStore`, `scim_router`) with bounded filter parsing, PATCH operations (including Entra ID string-boolean quirks), RBAC group sync, and instant offboarding (disable -> revoke sessions/API tokens -> evict `SessionCache` -> delete).
- `webauthn`: Minimal pure-Rust WebAuthn / Passkeys Level 2/3 verifier (`WebAuthnProvider`, `WebAuthnConfig`, `WebAuthnCredentialStore`, `MemoryWebAuthnStore`) using `ciborium` + `ring 0.17` (`ES256`, `ES384`, `EdDSA`, `RS256`), W3C L3 `backup_eligible` immutability, discoverable passkeys, and post-signature monotonic `signCount` clone detection.
- `redb`: 100% pure-Rust ACID single-file embedded store (`RedbAuthStore`) implementing `UserStore`, `SessionStore`, `ChallengeStore`, `ApiTokenStore`, and `AuditSink` for single-node services without PostgreSQL.
- `redis`: Pure-Rust Valkey / Redis ephemeral store (`RedisAuthStore`, `RedisAuthConfig`) with TLS-by-default (`rediss://` via `tokio-rustls`), atomic Lua scripts for `SessionStore` & `ChallengeStore`, and bounded RESP3 pub/sub `SessionCache` invalidation.
- `kz` / `unbatch-kalkan-worker`: Opt-in server-side KalkanCrypt CMS/XML signing, TSA timestamping, and atomic offline CRL directory reload (`SignCms`, `SignXml`, `ReloadCrl`) with worker-local `.p12` keystore loading (private keys never cross IPC) and Miri-verified FFI bindings.
- `@unbatch/kz-eds` (`clients/kz-eds-ts`): Added `encapsulate?: boolean` option (default `true`) on `buildNcaLayerSignRequest`, `signWithNcaLayer`, and `loginWithNcaLayer` to support detached CMS document signing alongside login flows.
- Release automation: `.github/workflows/release.yml`, `.github/workflows/docs-next.yml`, and `scripts/release_meta.py` (with `cargo package`, `npm pack`, Linux `unbatch-kalkan-worker` tarballs, and SHA-256 verification).

### Changed
- Upgraded workspace `rand` to `0.10`, `libloading` to `0.9`, `deadpool-postgres` to `0.15`, `tokio-postgres-rustls` to `0.14`, and refreshed minor/patch dependencies.
- Hardened HTTP cookie header builders (`build_session_cookie_header`, `build_csrf_cookie_header`, and clear helpers) with explicit attribute validation against control characters and `;` (compatible with `cookie 0.18.4`).
- Added `UserStore::list_users` and `UserStore::delete_user` (implemented across `MemoryAuthStore`, `PgAuthStore`, and `RedbAuthStore`).

## [0.1.1] - 2026-12-17

### Added
- Post-quantum TLS (`X25519MLKEM768`) helpers (`feature = "tls-aws-lc-rs"`), `@unbatch/kz-eds` browser client (`clients/kz-eds-ts`), `docs/nav.json`, and store hardening.

## [0.1.0] - 2026-12-15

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
