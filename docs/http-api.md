# HTTP API Reference (`feature = "axum"`)

`unbatch-auth` provides an Axum 0.8 router (`auth_router`, `auth_routes`, `mount_auth_routes`) exposing
all authentication endpoints under `AuthHttpConfig::mount_prefix` (default `"/auth"`; `""` or `"/"`
mounts cleanly at root).

Every response emitted by the auth router sets:

```http
Cache-Control: no-store
Pragma: no-cache
```

---

## 1. Security Headers, Cookies, CSRF & Body Limits

### Session & API Token Authentication
Authenticated endpoints accept a 256-bit opaque session token from either:
1. `Authorization: Bearer <token>` (case-insensitive scheme per RFC 7235 — also accepts scoped API tokens prefixed with `ApiTokenConfig::prefix`, default `ubt_`, when `feature = "api-tokens"` is enabled), or
2. `Cookie: <session.cookie_name>=<token>` (default cookie name: `unbatch_sid`).

Interactive account-management endpoints (`POST /password`, `POST /mfa/setup`, `POST /mfa/confirm`,
`POST /mfa/disable`, `GET/POST /tokens`, `DELETE /tokens/{id}`, `POST /logout-all`) reject API tokens
with `403 Forbidden` to prevent token self-escalation.

### Cookies Set by `unbatch-auth`

| Cookie | Default Name | `HttpOnly` | `SameSite` | `Secure` | `Path` | `Max-Age` | Purpose |
|---|---|:---:|---|:---:|---|---|---|
| Session cookie | `unbatch_sid` (`SessionConfig::cookie_name`) | `true` | `Lax` (configurable `Strict`) | `true` (`cookie_secure`) | `/` (`cookie_path`) | `absolute_timeout_secs` (0 on clear) | Opaque 256-bit session token (`SHA-256` stored server-side) |
| Double-submit CSRF cookie (optional helper `build_csrf_cookie_header`) | `unbatch_csrf` (`AuthHttpConfig::csrf_cookie_name`) | `false` | Matches session | Matches session | Matches session | `absolute_timeout_secs` | JS-readable token matched against `X-CSRF-Token` |
| OIDC Login CSRF state cookie | `unbatch_oidc_state` (`AuthHttpConfig::oidc_state_cookie_name`) | `true` | `Lax` | Matches session | Mount prefix (or `/` at root; host-only, no `Domain`) | Provider `challenge_ttl_secs` | Stores `SHA-256("{provider}:{state}")` to bind browser to OIDC flow |
| SAML Login CSRF state cookie | `unbatch_saml_state` (`AuthHttpConfig::saml_state_cookie_name`) | `true` | `None` (when `cookie_secure = true`) / `Lax` (local HTTP) | Matches session | Mount prefix (or `/` at root; host-only, no `Domain`) | Provider `request_ttl_secs` | Stores `SHA-256("{provider}:{relay_state}")` to bind browser to SAML ACS `POST` callback |
| OIDC / SAML MFA redirect cookie | `unbatch_mfa_challenge` (`AuthHttpConfig::oidc_mfa_cookie_name`) | `true` | `Lax` | Matches session | Matches session | `300` | Set when `oidc_mfa_redirect_path` or `saml_mfa_redirect_path` is configured and SSO triggers local TOTP MFA |

### CSRF Protection (`verify_csrf` / `csrf_middleware`)

State-changing browser endpoints (`POST /login`, `POST /password`, `POST /mfa/verify`,
`POST /mfa/setup`, `POST /mfa/confirm`, `POST /mfa/disable`, `POST /tokens`, `DELETE /tokens/{id}`,
`POST /logout`, `POST /logout-all`, `POST /kz/ncalayer/challenge`, `POST /kz/ncalayer/verify`,
`POST /kz/egov-qr/init`, `POST /kz/egov-qr/{id}/exchange`, and any host app route wrapped with
`csrf_middleware`) enforce:

1. **Origin / Referer allowlist (fail-closed):**
   - Duplicate or non-UTF-8 `Origin` or `Referer` headers are unconditionally rejected (`403`).
   - If `AuthHttpConfig::allowed_origins` is empty, requests are **rejected** unless `allow_any_origin_insecure = true` is explicitly set for local dev/testing.
   - Otherwise, normalized `Origin` (or origin extracted from `Referer`) must match an entry in `allowed_origins`.
2. **Custom header or double-submit token** (when `require_csrf_header = true`, the default):
   - Provide either a non-empty `X-Requested-With` header (e.g. `X-Requested-With: fetch`), **or**
   - Provide `X-CSRF-Token` matching the `unbatch_csrf` cookie in constant time.
3. **Bearer bypass:**
   - `POST /logout`, `POST /logout-all`, and host routes using `csrf_middleware` bypass browser CSRF checks when `Authorization: Bearer <token>` is present.
   - Login/challenge/exchange endpoints (`/login`, `/mfa/verify`, `/kz/ncalayer/*`, `/kz/egov-qr/init`, `/kz/egov-qr/{id}/exchange`) always enforce CSRF.
   - `PUT /kz/egov-qr/{id}/data` is invoked directly by the eGov Mobile app (non-browser) and does not require browser CSRF headers.

### Per-Route Request Body Limits

| Route Group | Max Body Size | Oversized Response |
|---|---|---|
| Standard JSON endpoints (`/login`, `/mfa/verify`, `/logout`, `/logout-all`, `/webauthn/*/begin`, `/kz/ncalayer/challenge`, `/kz/egov-qr/init`, `/kz/egov-qr/{id}/exchange`) | **16 KiB** | `413 Payload Too Large` (`urn:unbatch:auth:payload-too-large`) |
| WebAuthn finish endpoints (`POST /webauthn/register/finish`, `POST /webauthn/authenticate/finish`) | **128 KiB** | `413 Payload Too Large` (`urn:unbatch:auth:payload-too-large`) |
| SCIM 2.0 provisioning endpoints (`/scim/v2/*`) | **256 KiB** | `413 Payload Too Large` (`application/scim+json`) |
| SAML 2.0 ACS POST callback (`POST /saml/{provider}/acs`) | **1 MiB** | `413 Payload Too Large` (`urn:unbatch:auth:payload-too-large`) |
| KZ EDS signature endpoints (`POST /kz/ncalayer/verify`, `PUT /kz/egov-qr/{id}/data`) | **3 MiB** | `413 Payload Too Large` (`urn:unbatch:auth:payload-too-large`) |

---

## 2. RFC 7807 `ProblemDetails` Error Format

All errors return `Content-Type: application/problem+json` with non-enumerating public details
(`AccountLocked` and `InvalidCredentials` intentionally return identical `401` responses):

```json
{
  "type": "urn:unbatch:auth:invalid-credentials",
  "title": "Invalid credentials",
  "status": 401,
  "detail": "Authentication failed",
  "code": "invalid_credentials"
}
```

| HTTP Status | `type` URN | `code` | Extra Fields / Headers | When Returned |
|---:|---|---|---|---|
| `202` | `urn:unbatch:auth:mfa-required` | `mfa_required` | `challenge_token` (string) | Primary factor succeeded; TOTP/recovery code required via `POST /auth/mfa/verify` |
| `400` | `urn:unbatch:auth:bad-request` | `bad_request` | — | Malformed JSON/query, unknown fields (`deny_unknown_fields`), or oversized field lengths |
| `401` | `urn:unbatch:auth:invalid-credentials` | `invalid_credentials` | — | Wrong password/MFA code, unknown user, disabled account, or locked account |
| `401` | `urn:unbatch:auth:unauthorized` | `unauthorized` | — | Missing, expired, or revoked session token |
| `401` | `urn:unbatch:auth:invalid-challenge` | `invalid_challenge` | — | Invalid, expired, or already-consumed OIDC/MFA/eGov QR challenge |
| `401` | `urn:unbatch:auth:kz-eds-rejected` | `kz_eds_rejected` | — | KZ EDS signature, certificate, revocation, BIN policy, or account-binding rejection |
| `403` | `urn:unbatch:auth:forbidden` | `forbidden` | — | CSRF check failed, disabled/unknown provider, or authorization policy denial |
| `413` | `urn:unbatch:auth:payload-too-large` | `payload_too_large` | — | Request body exceeds per-route `DefaultBodyLimit` |
| `422` | `urn:unbatch:auth:password-policy-violation` | `password_policy_violation` | — | New password violates `PasswordPolicy` or equals the current password |
| `429` | `urn:unbatch:auth:rate-limited` | `rate_limited` | `retry_after_secs` + `Retry-After` header | Per-IP login or polling rate limit exceeded |
| `500` | `urn:unbatch:auth:internal-error` | `internal_error` | — | Storage or configuration error |
| `503` | `urn:unbatch:auth:provider-unavailable` | `provider_unavailable` | — | Upstream OIDC IdP, LDAP DC, or KZ EDS verifier backend unavailable |

---

## 3. Core Endpoints

### `GET /auth/providers`
Returns active authentication methods configured on the server. No auth or CSRF required.

- **Response `200 OK`**:
```json
{
  "local": true,
  "ldap": false,
  "ldap_providers": [],
  "totp": true,
  "oidc": ["keycloak"],
  "saml": ["corp-idp"],
  "webauthn": true,
  "kz_ncalayer": true,
  "kz_egov_qr": true
}
```

### `POST /auth/login` *(requires `local` or `ldap`)*
Authenticates with username and password. Enforces CSRF and `16 KiB` body limit.

- **Request JSON** (`deny_unknown_fields`):
```json
{
  "username": "alice",
  "password": "secret",
  "provider": "local"
}
```
  - `provider` is optional (`"local"`, `"ldap"`, or a named LDAP directory slug from `ldap_providers`). Explicit `"local"` bypasses dynamic OIDC/LDAP resolvers for break-glass local login. When omitted and both `local` and `ldap` are enabled, uses `login_ldap_or_local` (trying LDAP directories in order, falling back to local only on user-not-found when `ldap_fallback_to_local == true`).
  - Field caps: `username <= 256` bytes, `password <= 4096` bytes.
- **Response `200 OK`**: Sets `Set-Cookie: unbatch_sid=...` (revoking any prior cookie session) and returns the canonical `Principal` JSON:
```json
{
  "user_id": "u-1",
  "subject": "local:u-1",
  "username": "alice",
  "display_name": "Alice Demo",
  "email": "alice@example.com",
  "groups": ["Finance_Analysts"],
  "roles": ["analyst"],
  "attributes": { "region_code": "AST" },
  "auth_method": "local",
  "amr": ["pwd"],
  "amr_verified_at": { "pwd": 1760000000 },
  "session_id": "8e31...",
  "authenticated_at": 1760000000,
  "expires_at": 1760001800
}
```
- **Response `202 Accepted`**: Returned with `ProblemDetails` (`code: "mfa_required"`, `challenge_token`) when the user has TOTP enabled.

### `POST /auth/password` *(requires `local`)*
Changes the authenticated interactive local user's password, clears `must_change_password`, revokes all existing sessions for the user, rotates the session cookie, and emits `AUTH_PASSWORD_CHANGED`. Rejects API tokens (`403`).

- **Request JSON** (`deny_unknown_fields`):
```json
{
  "current_password": "OldPassword!2026",
  "new_password": "NewStrongPassword!2026"
}
```
- **Response `200 OK`**: Sets a rotated `Set-Cookie: unbatch_sid=...` and returns updated `Principal` JSON.
- **Errors**: `401` (`invalid_credentials` / `unauthorized`), `403` (`forbidden`), `422` (`password_policy_violation`), `429` (`rate_limited`).

### `POST /auth/mfa/verify` *(requires `totp`)*
Completes 2-step MFA login using a 6-digit TOTP code or one-time recovery code. Enforces CSRF and `16 KiB` body limit.

- **Request JSON** (`deny_unknown_fields`):
```json
{
  "challenge_token": "opaque-token-from-202-response",
  "code": "123456"
}
```
  - `challenge_token` may be omitted if the browser holds the `HttpOnly` `unbatch_mfa_challenge` cookie set by an OIDC MFA redirect.
- **Response `200 OK`**: Sets `Set-Cookie: unbatch_sid=...` (and clears `unbatch_mfa_challenge` if present) and returns `Principal` JSON with `amr` including `"otp"` or `"recovery_code"`.
- **Errors**: `401` (`invalid_credentials` / `invalid_challenge`), `429` (`rate_limited`).

### `POST /auth/mfa/setup` *(requires `totp`)*
Starts a pending TOTP enrollment for the authenticated interactive user (stored in `ChallengeStore` without mutating `UserRecord` until confirmed). Enforces CSRF, IP rate limiting, and `allow_totp_reenroll` (default `false`). Rejects API tokens (`403`).

- **Response `200 OK`**:
```json
{
  "secret_base32": "JBSWY3DPEHPK3PXP...",
  "otpauth_uri": "otpauth://totp/Unbatch:alice?secret=..."
}
```

### `POST /auth/mfa/confirm` *(requires `totp`)*
Confirms the pending TOTP enrollment with a live 6-digit code, atomically commits the encrypted secret and recovery hashes, optionally revokes other active sessions (`revoke_other_sessions_on_totp_enroll`), and reveals one-time recovery codes once. Rejects API tokens (`403`).

- **Request JSON** (`deny_unknown_fields`): `{ "code": "123456" }`
- **Response `200 OK`**: `{ "recovery_codes": ["ABCD-EFGH", "..."] }`

### `POST /auth/mfa/disable` *(requires `totp`)*
Disables and wipes TOTP MFA for the authenticated interactive user. Local and LDAP accounts require **both** current `password` and a valid TOTP or recovery `code`; passwordless external accounts (OIDC, KZ EDS) require a valid TOTP or recovery `code`. Rejects API tokens (`403`).

- **Request JSON** (`deny_unknown_fields`): `{ "password": "...", "code": "123456" }`
- **Response `204 No Content`**

### `GET /auth/tokens` *(requires `api-tokens`)*
Lists metadata (`ApiTokenSummary[]`, never raw secrets or hashes) for API tokens owned by the authenticated interactive user. Rejects API tokens (`403`).

### `POST /auth/tokens` *(requires `api-tokens`)*
Mints a new scoped API token for the authenticated interactive user (blocked if `must_change_password == true`; rejects API tokens). Stores only `SHA-256(raw_token)`.

- **Request JSON** (`deny_unknown_fields`):
```json
{
  "name": "ci-reader",
  "scopes": ["read:reports"],
  "expires_at": 1790000000
}
```
- **Response `201 Created`**: `{ "token": "ubt_...", "metadata": { ... } }`

### `DELETE /auth/tokens/{id}` *(requires `api-tokens`)*
Revokes an active API token owned by the authenticated interactive user and emits `AUTH_TOKEN_REVOKED` strictly once on transition from active to revoked. Rejects API tokens (`403`).

- **Response `200 OK`**: Updated `ApiTokenSummary` JSON (`is_active: false`).
- **Response `404 Not Found`**: Token not found, not owned by caller, or already revoked.

### `GET /auth/me`
Returns the live `Principal` for the current session (re-checking `!user.disabled` and refreshing mutable `roles`/`groups`/`attributes`). Missing credentials return `401` without emitting a SIEM alert (normal SPA bootstrap); forged/expired tokens emit `AUTH_ACCESS_DENIED`.

- **Response `200 OK`**: `Principal` JSON.
- **Response `401 Unauthorized`**: `ProblemDetails` (`unauthorized`).

### `POST /auth/logout`
Revokes the current session (if present) and clears the session cookie. Enforces CSRF (bypassed when `Authorization: Bearer` is used).

- **Response `204 No Content`** with `Set-Cookie: unbatch_sid=; Max-Age=0; ...`.

### `POST /auth/logout-all`
Revokes **all** active sessions belonging to the authenticated user and clears the session cookie. Enforces CSRF (bypassed with Bearer).

- **Response `200 OK`** with `Set-Cookie` clear header:
```json
{
  "revoked_sessions": 3
}
```

---

## 4. OIDC Endpoints *(requires `oidc`)*

### `GET /auth/oidc/{provider}/start?redirect_to=/dashboard`
Starts an Authorization Code + PKCE `S256` flow for a registered `{provider}`.
- Rate-limited per IP; unknown providers return `403 Forbidden`.
- `redirect_to` is optional and accepted only if it passes `is_safe_relative_redirect` (single leading `/`, printable ASCII, no `//`, `/\`, or `\`).
- **Response `307 Temporary Redirect`**: `Location` points to the IdP authorization URL and sets host-only `Set-Cookie: unbatch_oidc_state=<SHA-256(provider:state)>; HttpOnly; SameSite=Lax; Path=<mount_prefix or />` (plus `Secure` when `cookie_secure = true`).

### `GET /auth/oidc/{provider}/callback?code=...&state=...`
Handles the IdP redirect back to the application.
- Verifies `unbatch_oidc_state` cookie against `SHA-256("{provider}:{state}")` in constant time *before* consuming server-side state.
- Handles IdP `?error=...&error_description=...` redirects cleanly.
- **Response `307 Temporary Redirect`** (on success): Sets `Set-Cookie: unbatch_sid=...`, clears `unbatch_oidc_state`, and redirects to the validated `redirect_to` (or `default_post_login_redirect`).
- **Response `303 See Other`** (on MFA required, when `oidc_mfa_redirect_path` is set): Sets `HttpOnly` `unbatch_mfa_challenge` cookie, clears `unbatch_oidc_state`, and redirects to `oidc_mfa_redirect_path`. Without `oidc_mfa_redirect_path`, returns JSON `202` `ProblemDetails` with `challenge_token`.
- **Response `303 See Other`** (on error, when `oidc_error_redirect_path` is set): Redirects to `<oidc_error_redirect_path>?error=<public_error_code>`. Otherwise returns RFC 7807 `ProblemDetails`.

---

## 4b. SAML 2.0 SP Endpoints *(requires `saml`)*

### `GET /auth/saml/{provider}/metadata`
Returns the SP `<md:EntityDescriptor>` XML (`Content-Type: application/samlmetadata+xml; charset=utf-8`). Rate-limited via the polling limiter; unknown providers return `403 Forbidden`.

### `GET /auth/saml/{provider}/login?redirect_to=/dashboard`
Starts an SP-initiated SAML 2.0 `AuthnRequest` flow for `{provider}`.
- Rate-limited per IP; unknown providers return `403 Forbidden`.
- `redirect_to` is validated with `is_safe_relative_redirect` (open-redirect attempts return `400 Bad Request` and emit `AUTH_ACCESS_DENIED`).
- Generates an opaque 256-bit `RelayState` (never embedding raw redirect URLs), stores `SHA-256(RelayState)` + validated `redirect_to` in `ChallengeStore`, and sets `HttpOnly` `unbatch_saml_state` cookie (`SameSite=None; Secure` when `cookie_secure = true`).
- **Response `307 Temporary Redirect`** (`SamlBinding::HttpRedirect`) or **`200 OK` JSON** (`SamlBinding::HttpPost` with `{ binding, action_url, saml_request, relay_state, request_id, expires_at }`).

### `POST /auth/saml/{provider}/acs`
Handles the IdP `application/x-www-form-urlencoded` POST callback (`1 MiB` body cap).
- Enforces `Content-Type: application/x-www-form-urlencoded`, rejects duplicate `SAMLResponse` / `RelayState` parameters, verifies the `unbatch_saml_state` cookie in constant time before touching `ChallengeStore` (without clearing the cookie on mismatch), and rejects DTD/`<!DOCTYPE`/XXE payloads.
- Verifies XMLDSig, anti-XSW structure, `Destination`, `Issuer`, `InResponseTo`, `Audience`, `NotBefore`/`NotOnOrAfter` (+ `clock_skew_secs`, bounded to `MAX_SAML_ASSERTION_LIFETIME_SECS = 24h` so assertions cannot outlive the replay cache), atomically consumes the single-use `InResponseTo` challenge, and records `Assertion/@ID` atomically via `ChallengeStore::put_challenge_if_absent` to block assertion replay.
- **Response `303 See Other`** (on success): Sets `Set-Cookie: unbatch_sid=...`, clears `unbatch_saml_state`, emits CEF-formatted `AUTH_LOGIN_OK`, and redirects to the validated `redirect_to` (or `default_post_login_redirect`).
- Supports `AuthConfig::enforce_local_mfa_for_saml` (`saml_mfa_redirect_path` + `unbatch_mfa_challenge` cookie or `202` `ProblemDetails`) and `saml_error_redirect_path`.

---

## 4c. WebAuthn / Passkeys Endpoints *(requires `webauthn`)*

Requires configuring `AuthService::with_webauthn(provider, credential_store)` (e.g., `PgAuthStore`, `RedbAuthStore`, or `MemoryAuthStore`).

### `POST /auth/webauthn/register/begin`
Starts a registration ceremony for an authenticated interactive user (`16 KiB` body limit). Enforces CSRF and active session; rejects API tokens (`403`). Returns `{ challenge_id, options }`.

### `POST /auth/webauthn/register/finish`
Atomically consumes the user-bound single-use registration challenge (`128 KiB` body limit), verifies attestation, enforces per-user credential quota and global credential uniqueness, persists the credential, and emits `AUTH_WEBAUTHN_REGISTERED`. Returns `201 Created` with `WebAuthnCredentialSummary` (never raw COSE key bytes).

### `POST /auth/webauthn/authenticate/begin`
Starts a username-first (`{ "username": "alice" }`) or discoverable passkey (empty body / `{}`) authentication ceremony (`16 KiB` body limit, CSRF enforced). Unknown, disabled, locked, or keyless usernames receive indistinguishable synthetic dummy options (anti-enumeration).

### `POST /auth/webauthn/authenticate/finish`
Atomically consumes the single-use authentication challenge (`128 KiB` body limit), rejects cross-user credential substitution before penalizing any account, verifies the assertion signature, enforces atomic monotonic `sign_count` progression in the store (emitting severity-8 `AUTH_WEBAUTHN_CLONE_SUSPECTED` on regression or concurrent race conflict), and returns `200 OK` with a rotated session cookie and `Principal` (`auth_method: "webauthn"`, `amr: ["webauthn"]`).

### `GET /auth/webauthn/credentials`
Lists `WebAuthnCredentialSummary[]` owned by the authenticated interactive user (strict user isolation; rejects API tokens).

### `DELETE /auth/webauthn/credentials/{id}`
Enforces CSRF, interactive session, ownership isolation (returns uniform `404 Not Found` for nonexistent or other users' credentials), and last-factor lockout protection (returns `403 Forbidden` if deleting the credential would remove the user's sole login factor). Returns `204 No Content` and emits `AUTH_WEBAUTHN_REMOVED`.

---

## 4d. SCIM 2.0 Provisioning Endpoints *(requires `scim`)*

Mounted inside `auth_routes` at `/auth/scim/v2/*` when `AuthHttpState::with_scim(Arc<ScimService>)` is configured (fails closed with `403 Forbidden` `application/scim+json` otherwise), and also mountable at any custom prefix (e.g. `/scim/v2`) via `scim_routes()` / `mount_scim_routes(router, "/scim/v2")`.

- Routes: `GET /ServiceProviderConfig`, `GET /ResourceTypes`, `GET /Schemas`, `GET|POST /Users`, `GET|PUT|PATCH|DELETE /Users/{id}`, `GET|POST /Groups`, `GET|PUT|PATCH|DELETE /Groups/{id}`.
- Enforces `256 KiB` body cap, `Cache-Control: no-store` / `Pragma: no-cache`, per-IP rate limiting (`429 Too Many Requests` + `Retry-After`) + `AUTH_ACCESS_DENIED` SIEM audit on auth/rate-limit rejections, Bearer token auth with `scim:read` / `scim:write` scopes (or `admin` scope only when the API token owner also holds the `"admin"` role, plus optional `ScimConfig::required_api_token_owner_role`), bounded filter parsing, and pagination clamping to `ScimConfig::max_page_size`.

---

## 5. Kazakhstan NCA EDS Endpoints *(requires `kz`)*

### Desktop NCALayer / OpenNCALayer

#### `POST /auth/kz/ncalayer/challenge`
Issues a single-use v1 JSON challenge bound to `product` and `origin`. Enforces CSRF and IP rate limit.
- **Response `200 OK`**:
```json
{
  "challenge_id": "550e8400-e29b-41d4-a716-446655440000",
  "payload_b64": "eyJ2IjoxLCJhY3Rpb24iOiJsb2dpbiIsLi4ufQ==",
  "expires_at": 1760000120
}
```

#### `POST /auth/kz/ncalayer/verify`
Atomically consumes `challenge_id`, verifies the signed CMS via the configured `KzEdsVerifier` backend, enforces validity/key-usage/revocation/IIN-BIN/BIN-allowlist/account-binding, and issues a session. Enforces CSRF and `3 MiB` body limit.
- **Request JSON** (`deny_unknown_fields`):
```json
{
  "challenge_id": "550e8400-e29b-41d4-a716-446655440000",
  "cms_b64": "MII..."
}
```
- **Response `200 OK`**: Sets `Set-Cookie: unbatch_sid=...` and returns `Principal` JSON (`auth_method: "kz_eds"`, `amr: ["kz_eds_ncalayer"]`).

### eGov Mobile QR

#### `POST /auth/kz/egov-qr/init`
Starts an eGov Mobile QR session. Enforces CSRF and IP rate limit.
- **Response `200 OK`**:
```json
{
  "session_id": "550e8400-e29b-41d4-a716-446655440000",
  "qr_uri": "mobileSign:https://app.example.kz/auth/kz/egov-qr/550e8400-.../meta",
  "expires_at": 1760000120,
  "exchange_token": "browser-held-256bit-secret"
}
```

#### `GET /auth/kz/egov-qr/{id}/meta`
Polled by the eGov Mobile app after scanning the QR code. Uses the polling rate limiter.
- **Response `200 OK`**:
```json
{
  "description": "Authentication to my-app",
  "expiryDate": "2026-01-01T12:02:00.000Z",
  "organisation": { "nameRu": "...", "nameKz": "...", "nameEn": "...", "bin": "..." },
  "document": { "uri": "https://app.example.kz/auth/kz/egov-qr/{id}/data", "authType": "None" }
}
```

#### `GET /auth/kz/egov-qr/{id}/data`
Called by eGov Mobile to fetch the challenge payload. Uses the polling rate limiter.
- **Response `200 OK`**:
```json
{
  "signMethod": "CMS_WITH_DATA",
  "version": 1,
  "documentsToSign": [
    {
      "id": 1,
      "nameRu": "Вход в my-app",
      "nameKz": "my-app жүйесіне кіру",
      "nameEn": "Sign in to my-app",
      "meta": [
        { "name": "Origin", "value": "https://app.example.kz" },
        { "name": "Challenge", "value": "550e8400-e29b-41d4-a716-446655440000" }
      ],
      "document": { "file": { "mime": "@file/json", "data": "eyJ2IjoxLC4uLn0=" } }
    }
  ]
}
```

#### `PUT /auth/kz/egov-qr/{id}/data`
Called by eGov Mobile with the signed CMS (`3 MiB` body limit, no browser CSRF check). Atomically transitions `pending -> verifying:<claim> -> verified | rejected` (restoring `pending` on transient `503` verifier errors).
- **Request JSON**:
```json
{
  "documentsToSign": [
    { "id": 1, "document": { "file": { "mime": "@file/json", "data": "MII..." } } }
  ]
}
```
- **Response `200 OK`**: `{ "status": "verified" }`

#### `GET /auth/kz/egov-qr/{id}/status`
Polled by the browser (`polling_limiter` budget).
- **Response `200 OK`**:
```json
{
  "session_id": "550e8400-e29b-41d4-a716-446655440000",
  "status": "pending",
  "expires_at": 1760000120
}
```
  - `status` is one of `"pending"`, `"verified"`, or `"rejected"`.

#### `POST /auth/kz/egov-qr/{id}/exchange`
Exchanges a `"verified"` QR session + browser-held `exchange_token` for a real session cookie (single-use atomic consumption). Enforces CSRF and `16 KiB` body limit.
- **Request JSON** (`deny_unknown_fields`):
```json
{
  "exchange_token": "browser-held-256bit-secret"
}
```
- **Response `200 OK`**: Sets `Set-Cookie: unbatch_sid=...` and returns `Principal` JSON (`auth_method: "kz_eds"`, `amr: ["kz_eds_egov_qr"]`).
