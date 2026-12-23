# Integrating `unbatch-auth` into a Host Application

`unbatch-auth` is intentionally product- and country-agnostic: it emits a canonical
[`Principal`](https://github.com/unbatch/unbatch-auth/blob/main/crates/unbatch-auth/src/principal.rs) and a stream of [`AuditEvent`](https://github.com/unbatch/unbatch-auth/blob/main/crates/unbatch-auth/src/audit/mod.rs),
with **no hardcoded product domain types** and **no hardcoded regional `iin`/`bin` columns** in the core library.

Host applications opt in to regional or domain attributes (such as `iin`, `bin`, `region_code`, or `tenant_id`)
purely at the application integration layer.

---

## 1. Cargo Dependency Selection

- **Global / cross-platform build (`#![forbid(unsafe_code)]`, zero system C libraries / no OpenSSL):**
  ```toml
  [dependencies]
  unbatch-auth = { version = "0.2", features = ["local", "oidc", "ldap", "totp", "cef", "axum", "postgres"] }
  ```
- **Kazakhstan B2G / Enterprise build (adds NCALayer + eGov Mobile QR + OpenNCALayer/KalkanCrypt/NCANode):**
  ```toml
  [dependencies]
  unbatch-auth = { version = "0.2", features = ["local", "oidc", "ldap", "totp", "cef", "kz", "axum", "postgres"] }
  ```
- **Dev-dependencies for offline KZ EDS tests (`MockKzVerifier`):**
  ```toml
  [dev-dependencies]
  unbatch-auth = { version = "0.2", features = ["kz", "test-utils"] }
  ```
  > Never enable `test-utils` in production builds; `MockKzVerifier` performs zero cryptographic verification.

---

## 2. Fail-Fast Startup (`AuthConfig::validate` & `AuthService::try_new`)

Always construct [`AuthService`](https://github.com/unbatch/unbatch-auth/blob/main/crates/unbatch-auth/src/lib.rs) via `AuthService::try_new`, which invokes
`AuthConfig::validate()` to reject invalid timeouts, malformed cookie parameters, or empty issuers at boot:

```rust
use std::sync::Arc;
use unbatch_auth::{
    AuditSink, AuthConfig, AuthService, ChallengeStore, MemoryAuditSink, MemoryAuthStore,
    SessionConfig, SessionStore, UserStore,
};

let auth_cfg = AuthConfig::default()
    .with_session(SessionConfig::default().with_timeouts(1_800, 43_200))
    .with_require_durable_audit(true)
    .with_enforce_local_mfa_for_oidc(false);

auth_cfg.validate()?;

let store = Arc::new(MemoryAuthStore::new());
let audit: Arc<dyn AuditSink> = Arc::new(MemoryAuditSink::new());
let service = Arc::new(AuthService::try_new(
    auth_cfg,
    Arc::clone(&store) as Arc<dyn UserStore>,
    Arc::clone(&store) as Arc<dyn SessionStore>,
    Arc::clone(&store) as Arc<dyn ChallengeStore>,
    audit,
)?);
```

---

## 3. Mounting the Axum Router, Client IP Extraction & OIDC Browser Redirects

Configure `AuthHttpConfig` explicitly with `allowed_origins`, `ClientIpSource` matching your network
topology, and optional OIDC browser redirects for SPA login/MFA flows:

```rust
use axum::Router;
use unbatch_auth::http_axum::{
    AuthHttpConfig, AuthHttpState, ClientIpSource, csrf_middleware, mount_auth_routes,
};

let http_cfg = AuthHttpConfig::new()
    .with_allowed_origins(["https://app.example.com"])
    // Direct connection: ClientIpSource::PeerAddr (requires `into_make_service_with_connect_info::<SocketAddr>()`).
    // Behind 1 trusted nginx/Envoy proxy: ClientIpSource::TrustedProxyHops(1).
    // Behind a proxy-overwritten header: ClientIpSource::SingleHeader("x-real-ip".into()).
    .with_client_ip_source(ClientIpSource::TrustedProxyHops(1))
    .with_oidc_mfa_redirect_path(Some("/mfa".into()))
    .with_oidc_error_redirect_path(Some("/login".into()))
    .with_default_post_login_redirect("/dashboard");

let state = AuthHttpState::new(service, http_cfg);
// Apply `csrf_middleware` via `route_layer` ONLY to host application API routes — NOT around
// `mount_auth_routes`, because `/auth/*` enforces its own per-route CSRF rules and intentionally
// exempts non-browser callbacks such as `PUT /auth/kz/egov-qr/{id}/data`.
let host_api = Router::new()
    // .route("/api/orders", axum::routing::post(create_order))
    .route_layer(axum::middleware::from_fn_with_state(state.clone(), csrf_middleware::<AuthHttpState>));

let app: Router = mount_auth_routes(Router::new(), "/auth").merge(host_api).with_state(state);
```

See [`crates/unbatch-auth/examples/axum_server.rs`](https://github.com/unbatch/unbatch-auth/blob/main/crates/unbatch-auth/examples/axum_server.rs)
for a runnable server and [`docs/http-api.md`](http-api.md) for every `/auth/*` endpoint.

### OIDC RP-Initiated Logout

When an OIDC IdP publishes `end_session_endpoint` in discovery metadata, build the logout redirect URL with:

```rust
if let Some(logout_url) = service
    .build_oidc_logout_url("keycloak", None, Some("https://app.example.com/logged-out"))
    .await?
{
    // Redirect browser to `logout_url` after revoking the local session via `service.logout(...)`.
}
```

---

## 4. Optional Application-Side Attributes (`iin` / `bin` / Custom Claims)

Rather than forcing every global `unbatch-auth` consumer to carry regional fields,
an application that needs `iin`/`bin` opts in via configuration and wraps `Principal` in its own type:

```rust
use unbatch_auth::Principal;

/// Optional regional identity wrapper inside the host application.
/// Global deployments simply omit `iin` and `bin` (both `None`).
#[derive(Debug, Clone)]
pub struct AppIdentity {
    pub principal: Principal,
    pub iin: Option<String>,
    pub bin: Option<String>,
}

impl From<Principal> for AppIdentity {
    fn from(principal: Principal) -> Self {
        let iin = principal.attribute("iin").map(str::to_owned);
        let bin = principal.attribute("bin").map(str::to_owned);
        Self { principal, iin, bin }
    }
}
```

### Opting In Across Providers

1. **OIDC (`OidcProviderConfig`):**
   ```rust
   oidc_cfg.attribute_claims.insert("iin".into(), "iin".into());
   oidc_cfg.attribute_claims.insert("region_code".into(), "region_code".into());
   ```
2. **LDAP / Active Directory (`LdapConfig`):**
   ```rust
   ldap_cfg.attribute_map.insert("iin".into(), "employeeID".into());
   ldap_cfg.attribute_map.insert("region_code".into(), "st".into());
   ```
3. **KZ NCA EDS (`KzConfig`, when `feature = "kz"` is enabled):**
   ```rust
   let kz_cfg = KzConfig::new("my-app", "https://app.example.com")
       .with_iin_bin_attributes("iin", "bin");
   ```
4. **CEF SIEM Audit (`CefFormatter`, PII masking for personal data compliance):**
   ```rust
   let cef = CefFormatter::new("my-app", env!("CARGO_PKG_VERSION"))
       .with_custom_field(CefCustomField::new("iin", 2, "IIN", MaskPolicy::Last4));
   ```

In PostgreSQL (`PgAuthStore`), `auth_users.attrs_json` is a GIN-indexed `JSONB` column, so
`UserStore::find_by_attribute("iin", &cert.iin)` executes an indexed `@>` lookup without requiring
regional columns in the core schema.

---

## 5. Fail-Closed Authorization Mapping: `Principal` -> `AccessScope`

Map `Principal` to your application's `AccessScope` in a pure, fail-closed function:
by default a user receives an **empty** allowlist (never `unrestricted`).

```rust
use std::collections::{BTreeMap, BTreeSet};
use unbatch_auth::Principal;

pub struct AppPolicyConfig {
    pub admin_groups: BTreeSet<String>,
    pub group_to_categories: BTreeMap<String, Vec<String>>,
}

pub struct AccessScope {
    pub unrestricted: bool,
    pub allow: BTreeSet<String>,
}

pub fn map_principal_to_access_scope(
    principal: &Principal,
    policy: &AppPolicyConfig,
) -> AccessScope {
    if policy.admin_groups.iter().any(|g| principal.has_group(g)) {
        return AccessScope { unrestricted: true, allow: BTreeSet::new() };
    }
    let mut allow = BTreeSet::new();
    for group in &principal.groups {
        if let Some(categories) = policy.group_to_categories.get(group) {
            allow.extend(categories.iter().cloned());
        }
    }
    if let Some(region) = principal.attribute("region_code") {
        allow.insert(format!("region:{region}"));
    }
    AccessScope { unrestricted: false, allow }
}
```

See also the runnable example in [`crates/unbatch-auth/examples/app_integration.rs`](https://github.com/unbatch/unbatch-auth/blob/main/crates/unbatch-auth/examples/app_integration.rs).

---

## 6. Step-Up Authentication & Document Signature Verification

For privileged actions (admin operations, high-value approvals, session elevation), enforce a
recency gate over `Principal::amr` / `Principal::amr_verified_at`:

```rust
use unbatch_auth::{Amr, AuthError, Principal};

pub fn require_step_up_auth(principal: &Principal, now_unix: i64) -> Result<(), AuthError> {
    const MAX_STEP_UP_AGE_SECS: i64 = 15 * 60;
    let strong = principal.has_recent_amr(Amr::Otp, now_unix, MAX_STEP_UP_AGE_SECS)
        || principal.has_recent_amr(Amr::KzEdsNcalayer, now_unix, MAX_STEP_UP_AGE_SECS)
        || principal.has_recent_amr(Amr::KzEdsEgovQr, now_unix, MAX_STEP_UP_AGE_SECS);
    if strong {
        Ok(())
    } else {
        Err(AuthError::Forbidden("recent MFA or KZ EDS step-up authentication required".into()))
    }
}
```

Elevate an existing authenticated session atomically (revoking the old session and updating `amr_verified_at`):

- **TOTP / Recovery Code Step-Up (`feature = "totp"`):**
  ```rust
  let elevated = service.step_up_totp(&current_principal, &totp_code, &ctx).await?;
  ```
- **KZ NCA EDS NCALayer Step-Up (`feature = "kz"`):**
  ```rust
  let elevated = service
      .step_up_kz_ncalayer(&current_principal, &challenge_id, &cms_b64, &ctx)
      .await?;
  ```
- **Detached/Attached Document Signing Verification (`feature = "kz"`, `SignOnly` policy, no session issued):**
  ```rust
  let verified_cert = service
      .verify_kz_document_signature(&cms_b64, document_bytes, &ctx)
      .await?;
  ```
