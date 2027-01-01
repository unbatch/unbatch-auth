#![forbid(unsafe_code)]

//! `unbatch-auth` — compact, modular, zero-copyleft Rust authentication, session management,
//! MFA (TOTP + recovery codes), SIEM CEF/Syslog audit, OIDC, LDAP/AD, and optional
//! Kazakhstan NCA EDS (`feature = "kz"`) library.
//!
//! # Global, Product-Agnostic Core
//!
//! `Principal`, `UserRecord`, `AuditEvent`, and the PostgreSQL schema contain **no**
//! country-specific or product-specific columns. Products attach optional attributes
//! (such as `tenant_id`, `department`, `region_code`, or regional identifiers like
//! `iin`/`bin`) via `Principal::attributes` and `UserStore::find_by_attribute`.
//!
//! # Examples
//!
//! ```
//! # #[cfg(feature = "local")]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use unbatch_auth::crypto::now_unix_secs;
//! use unbatch_auth::providers::local::hash_password;
//! use unbatch_auth::{AuthConfig, AuthService, RequestContext, SecretString, UserRecord, UserStore};
//!
//! # tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
//! let (svc, store, _audit) = AuthService::in_memory(AuthConfig::default());
//! let mut user = UserRecord::new("u-1", "alice", now_unix_secs());
//! user.password_hash = Some(hash_password(SecretString::new("CorrectHorse!2026")).await?);
//! store.create_user(user).await?;
//!
//! let ctx = RequestContext::new(Some("127.0.0.1".into()), None);
//! let issued = svc.login_local("alice", SecretString::new("CorrectHorse!2026"), &ctx).await?;
//! let principal = svc.authenticate_session_token(issued.token.expose()).await?;
//! assert_eq!(principal.username, "alice");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! # })?;
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "local"))]
//! # fn main() {}
//! ```

#[cfg(feature = "api-tokens")]
pub mod api_tokens;
pub mod audit;
pub mod cache;
pub mod crypto;
pub mod error;
pub mod principal;
pub mod providers;
pub mod rate_limit;
pub mod store;

#[cfg(feature = "kz-parse")]
pub(crate) mod kz_parse;

#[doc(hidden)]
#[cfg(feature = "kz-parse")]
pub mod __kz_parse {
    pub use crate::kz_parse::cms_der::*;
    pub use crate::kz_parse::iin_bin::*;
}

pub mod tls;

#[cfg(feature = "postgres")]
pub mod postgres;

#[cfg(feature = "redb")]
pub mod redb_store;

#[cfg(feature = "redis")]
pub mod redis_store;

#[cfg(feature = "scim")]
pub mod scim;

#[cfg(feature = "axum")]
pub mod http_axum;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[cfg(feature = "api-tokens")]
pub use crate::api_tokens::{ApiTokenConfig, ApiTokenRecord, ApiTokenStore, ApiTokenSummary, IssuedApiToken};
pub use crate::audit::{
    AuditDispatcher, AuditEvent, AuditEventType, AuditOutcome, AuditSink, MemoryAuditSink, NoopAuditSink,
    sanitize_audit_details,
};
pub use crate::cache::{CachedSession, SessionCache};
pub use crate::crypto::{MasterKey, generate_opaque_token, sha256_hex};
pub use crate::error::{AuthError, ProblemDetails, PublicErrorCode};
pub use crate::principal::{
    Amr, AuthMethod, IssuedSession, Principal, RequestContext, SecretString, SessionRecord, UserRecord,
};
#[cfg(feature = "ldap")]
pub use crate::providers::LdapProviderResolver;
#[cfg(feature = "oidc")]
pub use crate::providers::OidcProviderResolver;
#[cfg(feature = "local")]
pub use crate::providers::local::{BootstrapAdminConfig, PasswordPolicy};
#[cfg(feature = "saml")]
pub use crate::providers::saml::{
    MAX_SAML_ASSERTION_LIFETIME_SECS, SamlAuthnRequest, SamlBinding, SamlProvider, SamlProviderConfig,
    SamlProviderResolver, SamlStartResult, SamlVerifiedIdentity,
};
#[cfg(feature = "webauthn")]
pub use crate::providers::webauthn::{
    AssertionOutcome, CoseAlgorithm, CreateCredentialOutcome, DeleteCredentialOutcome, MemoryWebAuthnStore,
    VerifiedAssertion, WebAuthnAuthenticationStartResponse, WebAuthnConfig, WebAuthnCredentialRecord,
    WebAuthnCredentialStore, WebAuthnCredentialSummary, WebAuthnProvider, WebAuthnRegistrationStartResponse,
};
pub use crate::rate_limit::{RateLimitConfig, RateLimiter};
#[cfg(feature = "redb")]
pub use crate::redb_store::RedbAuthStore;
#[cfg(feature = "redis")]
pub use crate::redis_store::{RedisAuthConfig, RedisAuthStore};
#[cfg(all(feature = "scim", feature = "axum"))]
pub use crate::scim::scim_router;
#[cfg(feature = "scim")]
pub use crate::scim::{
    MemoryScimGroupStore, ScimCaller, ScimConfig, ScimError, ScimGroupRecord, ScimGroupStore, ScimService,
};
pub use crate::store::{ChallengeRecord, ChallengeStore, MemoryAuthStore, SessionStore, UserStore};

#[cfg(feature = "kz")]
pub use crate::error::KzRejectCode;
#[cfg(feature = "kz")]
pub use crate::providers::kz::kalkan_ipc::{KalkanSignedOutput, KalkanWorkerHealth};

#[cfg(feature = "totp")]
const MFA_CHALLENGE_KIND: &str = "mfa_totp_pending";
#[cfg(feature = "totp")]
const TOTP_ENROLL_CHALLENGE_KIND: &str = "totp_enrollment_pending";
#[cfg(all(feature = "totp", any(feature = "local", feature = "ldap", feature = "oidc", feature = "saml")))]
const DEFAULT_MFA_CHALLENGE_TTL_SECS: i64 = 300;
#[cfg(feature = "totp")]
const DEFAULT_TOTP_ENROLL_TTL_SECS: i64 = 600;
#[cfg(feature = "totp")]
const MAX_MFA_ATTEMPTS_PER_CHALLENGE: u32 = 5;
const MAX_TOUCH_COALESCE_ENTRIES: usize = 10_000;
#[cfg(feature = "oidc")]
const SESSION_SECRET_DOMAIN_INFO: &[u8] = b"unbatch-auth:session-secret:v1";
/// JS-safe / RFC 3339-safe far-future timestamp (`9999-12-31T23:59:59Z`) used for non-expiring API tokens.
#[cfg(feature = "api-tokens")]
const NON_EXPIRING_API_TOKEN_EXPIRES_AT: i64 = 253_402_300_799;

/// Normalizes an HTTP mount prefix (`""`, `"/"`, `"//auth/"`, `"auth"`) to `""` (root mount) or `"/auth"`.
#[cfg(any(feature = "axum", feature = "kz"))]
pub(crate) fn normalize_mount_prefix(prefix: &str) -> String {
    let trimmed = prefix.trim().trim_matches('/');
    if trimmed.is_empty() { String::new() } else { format!("/{trimmed}") }
}

/// Session cookie `SameSite` policy.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CookieSameSite {
    #[default]
    Lax,
    Strict,
}

impl fmt::Display for CookieSameSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lax => f.write_str("Lax"),
            Self::Strict => f.write_str("Strict"),
        }
    }
}

/// Session timeout and cookie configuration.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionConfig {
    /// Sliding idle timeout in seconds (default 30 min = 1800s; B2B apps may use 8h = 28800s).
    pub idle_timeout_secs: i64,
    /// Hard maximum session lifetime in seconds (default 12h = 43200s).
    pub absolute_timeout_secs: i64,
    /// Minimum interval in seconds between database `touch_session` updates (default 30s).
    /// Prevents PostgreSQL row-lock storms under parallel browser API requests.
    pub touch_interval_secs: i64,
    /// Cookie name (default `"unbatch_sid"`, products can set e.g. `"app_sid"`).
    pub cookie_name: String,
    /// Set `Secure` cookie flag (default `true`; disable ONLY explicitly for localhost HTTP dev).
    pub cookie_secure: bool,
    /// Cookie `SameSite` attribute (default `Lax`; set `Strict` for high-security deployments without cross-site GET landings).
    pub cookie_same_site: CookieSameSite,
    /// Cookie path (default `"/"`).
    pub cookie_path: String,
    /// Optional cookie domain.
    pub cookie_domain: Option<String>,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            idle_timeout_secs: 1_800,
            absolute_timeout_secs: 43_200,
            touch_interval_secs: 30,
            cookie_name: "unbatch_sid".to_owned(),
            cookie_secure: true,
            cookie_same_site: CookieSameSite::Lax,
            cookie_path: "/".to_owned(),
            cookie_domain: None,
        }
    }
}

impl SessionConfig {
    #[must_use]
    pub fn with_cookie_name(mut self, name: impl Into<String>) -> Self {
        self.cookie_name = name.into();
        self
    }

    #[must_use]
    pub fn with_cookie_secure(mut self, secure: bool) -> Self {
        self.cookie_secure = secure;
        self
    }

    #[must_use]
    pub fn with_cookie_same_site(mut self, same_site: CookieSameSite) -> Self {
        self.cookie_same_site = same_site;
        self
    }

    #[must_use]
    pub fn with_timeouts(mut self, idle_timeout_secs: i64, absolute_timeout_secs: i64) -> Self {
        self.idle_timeout_secs = idle_timeout_secs;
        self.absolute_timeout_secs = absolute_timeout_secs;
        self
    }

    #[must_use]
    pub fn with_touch_interval_secs(mut self, touch_interval_secs: i64) -> Self {
        self.touch_interval_secs = touch_interval_secs;
        self
    }
}

/// Top-level configuration for [`AuthService`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "public auth configuration exposes independent opt-in security policy toggles"
)]
pub struct AuthConfig {
    pub session: SessionConfig,
    pub rate_limit: RateLimitConfig,
    /// Local password strength policy enforced by [`AuthService::change_password`] and
    /// [`AuthService::ensure_bootstrap_admin`].
    #[cfg(feature = "local")]
    pub password_policy: providers::local::PasswordPolicy,
    /// Issuer name embedded in TOTP `otpauth://` provisioning URIs.
    pub totp_issuer: String,
    /// Number of one-time recovery codes generated during TOTP enrollment (default `8`, range `1..=32`).
    pub totp_recovery_code_count: usize,
    /// Whether `begin_totp_enrollment` may start a replacement enrollment while TOTP is already enabled
    /// (default `false`; require explicit `disable_totp` before enrolling a new secret unless opted in).
    pub allow_totp_reenroll: bool,
    /// Whether confirming TOTP enrollment revokes the user's other active sessions (default `false`).
    pub revoke_other_sessions_on_totp_enroll: bool,
    /// When both LDAP and local password auth are configured, try LDAP first and fall back to local on miss.
    pub ldap_fallback_to_local: bool,
    /// Require durable audit emission (errors bubble up and revoke newly issued sessions if the primary audit sink fails).
    pub require_durable_audit: bool,
    /// Opt-in: enforce local TOTP MFA on OIDC logins when the bound `UserRecord` has `totp_enabled == true`
    /// (default `false`, since enterprise OIDC `IdPs` typically enforce MFA upstream; `disabled` and `locked_until`
    /// are ALWAYS enforced on OIDC logins regardless of this setting).
    pub enforce_local_mfa_for_oidc: bool,
    /// Opt-in: enforce local TOTP MFA on SAML 2.0 logins when the bound `UserRecord` has `totp_enabled == true`
    /// (default `false`, mirroring [`Self::enforce_local_mfa_for_oidc`]; `disabled` and `locked_until`
    /// are ALWAYS enforced on SAML logins regardless of this setting).
    pub enforce_local_mfa_for_saml: bool,
    /// Scoped API token configuration (`feature = "api-tokens"`).
    #[cfg(feature = "api-tokens")]
    pub api_tokens: api_tokens::ApiTokenConfig,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            session: SessionConfig::default(),
            rate_limit: RateLimitConfig::default(),
            #[cfg(feature = "local")]
            password_policy: providers::local::PasswordPolicy::default(),
            totp_issuer: "Unbatch".to_owned(),
            totp_recovery_code_count: 8,
            allow_totp_reenroll: false,
            revoke_other_sessions_on_totp_enroll: false,
            ldap_fallback_to_local: true,
            require_durable_audit: false,
            enforce_local_mfa_for_oidc: false,
            enforce_local_mfa_for_saml: false,
            #[cfg(feature = "api-tokens")]
            api_tokens: api_tokens::ApiTokenConfig::default(),
        }
    }
}

impl AuthConfig {
    #[must_use]
    pub fn with_session(mut self, session: SessionConfig) -> Self {
        self.session = session;
        self
    }

    #[must_use]
    pub fn with_rate_limit(mut self, rate_limit: RateLimitConfig) -> Self {
        self.rate_limit = rate_limit;
        self
    }

    #[cfg(feature = "local")]
    #[must_use]
    pub fn with_password_policy(mut self, policy: providers::local::PasswordPolicy) -> Self {
        self.password_policy = policy;
        self
    }

    #[must_use]
    pub fn with_totp_recovery_code_count(mut self, count: usize) -> Self {
        self.totp_recovery_code_count = count;
        self
    }

    #[must_use]
    pub fn with_allow_totp_reenroll(mut self, allow: bool) -> Self {
        self.allow_totp_reenroll = allow;
        self
    }

    #[must_use]
    pub fn with_revoke_other_sessions_on_totp_enroll(mut self, revoke: bool) -> Self {
        self.revoke_other_sessions_on_totp_enroll = revoke;
        self
    }

    #[must_use]
    pub fn with_require_durable_audit(mut self, required: bool) -> Self {
        self.require_durable_audit = required;
        self
    }

    #[must_use]
    pub fn with_enforce_local_mfa_for_oidc(mut self, enforce: bool) -> Self {
        self.enforce_local_mfa_for_oidc = enforce;
        self
    }

    #[must_use]
    pub fn with_enforce_local_mfa_for_saml(mut self, enforce: bool) -> Self {
        self.enforce_local_mfa_for_saml = enforce;
        self
    }

    #[cfg(feature = "api-tokens")]
    #[must_use]
    pub fn with_api_tokens(mut self, cfg: api_tokens::ApiTokenConfig) -> Self {
        self.api_tokens = cfg;
        self
    }

    /// Validates configuration invariants before constructing [`AuthService`].
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if any timeout, cookie attribute, rate-limit, TOTP, password policy,
    /// or API-token setting violates invariants.
    pub fn validate(&self) -> Result<(), AuthError> {
        if self.session.idle_timeout_secs < 1 {
            return Err(AuthError::config("session.idle_timeout_secs must be >= 1"));
        }
        if self.session.absolute_timeout_secs < 1 {
            return Err(AuthError::config("session.absolute_timeout_secs must be >= 1"));
        }
        if self.session.idle_timeout_secs > self.session.absolute_timeout_secs {
            return Err(AuthError::config("session.idle_timeout_secs cannot exceed session.absolute_timeout_secs"));
        }
        if self.session.touch_interval_secs < 0 {
            return Err(AuthError::config("session.touch_interval_secs must be >= 0"));
        }
        if self.session.cookie_name.trim().is_empty()
            || self.session.cookie_name.chars().any(|c| c.is_control() || c == ';')
        {
            return Err(AuthError::config(
                "session.cookie_name cannot be empty or contain control/semicolon characters",
            ));
        }
        if self.session.cookie_path.trim().is_empty()
            || self.session.cookie_path.chars().any(|c| c.is_control() || c == ';')
        {
            return Err(AuthError::config(
                "session.cookie_path cannot be empty or contain control/semicolon characters",
            ));
        }
        if let Some(domain) = &self.session.cookie_domain
            && (domain.trim().is_empty() || domain.chars().any(|c| c.is_control() || c == ';'))
        {
            return Err(AuthError::config(
                "session.cookie_domain cannot be empty or contain control/semicolon characters",
            ));
        }
        if self.rate_limit.window_secs < 1 {
            return Err(AuthError::config("rate_limit.window_secs must be >= 1"));
        }
        if self.rate_limit.polling_window_secs < 1 {
            return Err(AuthError::config("rate_limit.polling_window_secs must be >= 1"));
        }
        if self.rate_limit.lockout_secs < 1 {
            return Err(AuthError::config("rate_limit.lockout_secs must be >= 1"));
        }
        if self.totp_issuer.trim().is_empty() {
            return Err(AuthError::config("totp_issuer cannot be empty"));
        }
        if self.totp_recovery_code_count == 0 || self.totp_recovery_code_count > 32 {
            return Err(AuthError::config("totp_recovery_code_count must be between 1 and 32"));
        }
        #[cfg(feature = "local")]
        if self.password_policy.min_len == 0 || self.password_policy.min_len > self.password_policy.max_len {
            return Err(AuthError::config("password_policy.min_len must be >= 1 and <= max_len"));
        }
        #[cfg(feature = "api-tokens")]
        self.api_tokens.validate()?;
        Ok(())
    }
}

/// Summary of active authentication methods exposed to client UIs (`GET /auth/providers`).
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "public JSON DTO exposes independent boolean capability flags for client UIs"
)]
pub struct ActiveProvidersInfo {
    pub local: bool,
    pub ldap: bool,
    #[serde(default)]
    pub ldap_providers: Vec<String>,
    pub totp: bool,
    pub oidc: Vec<String>,
    #[serde(default)]
    pub saml: Vec<String>,
    #[serde(default)]
    pub webauthn: bool,
    pub kz_ncalayer: bool,
    pub kz_egov_qr: bool,
}

#[cfg(feature = "saml")]
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredSamlRequest {
    provider: String,
    request_id: String,
    relay_state_hash: String,
    #[serde(default)]
    redirect_to: Option<String>,
}

#[cfg(feature = "totp")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingMfaChallenge {
    user_id: String,
    auth_method: AuthMethod,
    initial_amr: Vec<Amr>,
    #[serde(default)]
    provider_name: Option<String>,
}

#[cfg(feature = "totp")]
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingTotpEnrollment {
    user_id: String,
    encrypted_secret: String,
    recovery_hashes: Vec<String>,
}

/// Central authentication, session, MFA, and audit orchestrator.
pub struct AuthService {
    config: AuthConfig,
    users: Arc<dyn UserStore>,
    sessions: Arc<dyn SessionStore>,
    challenges: Arc<dyn ChallengeStore>,
    audit: Arc<dyn AuditSink>,
    session_cache: Option<Arc<SessionCache>>,
    #[cfg(feature = "api-tokens")]
    api_tokens: Option<Arc<dyn api_tokens::ApiTokenStore>>,
    ip_limiter: RateLimiter,
    polling_limiter: RateLimiter,
    recent_touches: Mutex<HashMap<String, i64>>,
    master_key: Option<MasterKey>,
    #[cfg(feature = "local")]
    local_enabled: bool,
    #[cfg(feature = "oidc")]
    oidc_providers: BTreeMap<String, Arc<providers::oidc::OidcProvider>>,
    #[cfg(feature = "oidc")]
    oidc_resolver: Option<Arc<dyn providers::OidcProviderResolver>>,
    #[cfg(feature = "ldap")]
    ldap_providers: Vec<(String, Arc<providers::ldap::LdapProvider>)>,
    #[cfg(feature = "ldap")]
    ldap_resolver: Option<Arc<dyn providers::LdapProviderResolver>>,
    #[cfg(feature = "saml")]
    saml_providers: BTreeMap<String, Arc<providers::saml::SamlProvider>>,
    #[cfg(feature = "saml")]
    saml_resolver: Option<Arc<dyn providers::saml::SamlProviderResolver>>,
    #[cfg(feature = "webauthn")]
    webauthn:
        Option<(Arc<providers::webauthn::WebAuthnProvider>, Arc<dyn providers::webauthn::WebAuthnCredentialStore>)>,
    /// Per-service CSPRNG fallback key used to derive deterministic anti-enumeration dummy
    /// WebAuthn credential IDs when `master_key` is not configured.
    #[cfg(feature = "webauthn")]
    webauthn_dummy_key: MasterKey,
    #[cfg(feature = "kz")]
    kz_backend: Option<(providers::kz::KzConfig, Arc<dyn providers::kz::KzEdsVerifier>)>,
}

impl fmt::Debug for AuthService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthService")
            .field("config", &self.config)
            .field("has_master_key", &self.master_key.is_some())
            .finish_non_exhaustive()
    }
}

impl AuthService {
    /// Validates `config` and constructs a new `AuthService` backed by the provided stores and audit sink.
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if `config.validate()` fails.
    pub fn try_new(
        config: AuthConfig,
        users: Arc<dyn UserStore>,
        sessions: Arc<dyn SessionStore>,
        challenges: Arc<dyn ChallengeStore>,
        audit: Arc<dyn AuditSink>,
    ) -> Result<Self, AuthError> {
        config.validate()?;
        Ok(Self::new(config, users, sessions, challenges, audit))
    }

    /// Creates a new `AuthService` backed by the provided stores and audit sink.
    ///
    /// Prefer [`Self::try_new`] in production startup paths to fail fast on invalid config.
    #[must_use]
    pub fn new(
        config: AuthConfig,
        users: Arc<dyn UserStore>,
        sessions: Arc<dyn SessionStore>,
        challenges: Arc<dyn ChallengeStore>,
        audit: Arc<dyn AuditSink>,
    ) -> Self {
        let ip_limiter = RateLimiter::new(config.rate_limit.max_attempts_per_ip, config.rate_limit.window_secs);
        let polling_limiter =
            RateLimiter::new(config.rate_limit.max_polling_per_ip, config.rate_limit.polling_window_secs);
        Self {
            config,
            users,
            sessions,
            challenges,
            audit,
            session_cache: None,
            #[cfg(feature = "api-tokens")]
            api_tokens: None,
            ip_limiter,
            polling_limiter,
            recent_touches: Mutex::new(HashMap::new()),
            master_key: None,
            #[cfg(feature = "local")]
            local_enabled: true,
            #[cfg(feature = "oidc")]
            oidc_providers: BTreeMap::new(),
            #[cfg(feature = "oidc")]
            oidc_resolver: None,
            #[cfg(feature = "ldap")]
            ldap_providers: Vec::new(),
            #[cfg(feature = "ldap")]
            ldap_resolver: None,
            #[cfg(feature = "saml")]
            saml_providers: BTreeMap::new(),
            #[cfg(feature = "saml")]
            saml_resolver: None,
            #[cfg(feature = "webauthn")]
            webauthn: None,
            #[cfg(feature = "webauthn")]
            webauthn_dummy_key: MasterKey::generate(),
            #[cfg(feature = "kz")]
            kz_backend: None,
        }
    }

    /// Convenience constructor using a shared [`MemoryAuthStore`] and [`MemoryAuditSink`].
    #[must_use]
    pub fn in_memory(config: AuthConfig) -> (Self, Arc<MemoryAuthStore>, Arc<MemoryAuditSink>) {
        let store = Arc::new(MemoryAuthStore::new());
        let audit = Arc::new(MemoryAuditSink::new());
        #[cfg(feature = "api-tokens")]
        let svc = Self::new(
            config,
            Arc::clone(&store) as Arc<dyn UserStore>,
            Arc::clone(&store) as Arc<dyn SessionStore>,
            Arc::clone(&store) as Arc<dyn ChallengeStore>,
            Arc::clone(&audit) as Arc<dyn AuditSink>,
        )
        .with_api_token_store(Arc::clone(&store) as Arc<dyn api_tokens::ApiTokenStore>);
        #[cfg(not(feature = "api-tokens"))]
        let svc = Self::new(
            config,
            Arc::clone(&store) as Arc<dyn UserStore>,
            Arc::clone(&store) as Arc<dyn SessionStore>,
            Arc::clone(&store) as Arc<dyn ChallengeStore>,
            Arc::clone(&audit) as Arc<dyn AuditSink>,
        );
        (svc, store, audit)
    }

    /// Configures the 256-bit [`MasterKey`] required for encrypting TOTP secrets and OIDC session hints at rest.
    #[must_use]
    pub fn with_master_key(mut self, key: MasterKey) -> Self {
        self.master_key = Some(key);
        self
    }

    /// Attaches an optional bounded LRU + short-TTL [`SessionCache`] for reducing store lookups.
    /// Revocation, rotation, logout, password change, and TOTP reset automatically evict entries.
    #[must_use]
    pub fn with_session_cache(mut self, cache: Arc<SessionCache>) -> Self {
        self.session_cache = Some(cache);
        self
    }

    #[cfg(feature = "api-tokens")]
    #[must_use]
    pub fn with_api_token_store(mut self, store: Arc<dyn api_tokens::ApiTokenStore>) -> Self {
        self.api_tokens = Some(store);
        self
    }

    #[cfg(feature = "local")]
    #[must_use]
    pub fn with_local_enabled(mut self, enabled: bool) -> Self {
        self.local_enabled = enabled;
        self
    }

    #[cfg(feature = "oidc")]
    #[must_use]
    pub fn with_oidc_provider(mut self, provider: providers::oidc::OidcProvider) -> Self {
        let name = provider.config().name.clone();
        self.oidc_providers.insert(name, Arc::new(provider));
        self
    }

    /// Attaches a dynamic runtime [`OidcProviderResolver`] checked whenever a provider name is not
    /// in the static map (enables DB-backed `IdP` CRUD and warm JWKS caching without restarts).
    #[cfg(feature = "oidc")]
    #[must_use]
    pub fn with_oidc_provider_resolver(mut self, resolver: Arc<dyn providers::OidcProviderResolver>) -> Self {
        self.oidc_resolver = Some(resolver);
        self
    }

    /// Registers a static LDAP / Active Directory provider. May be called multiple times to configure
    /// several directories in priority order (identified by `LdapConfig::name`, default `"ldap"`).
    #[cfg(feature = "ldap")]
    #[must_use]
    pub fn with_ldap_provider(mut self, provider: providers::ldap::LdapProvider) -> Self {
        let name = provider.config().name.clone();
        self.ldap_providers.retain(|(existing, _)| existing != &name);
        self.ldap_providers.push((name, Arc::new(provider)));
        self
    }

    /// Attaches a dynamic runtime [`LdapProviderResolver`] for multi-directory LDAP/AD support.
    #[cfg(feature = "ldap")]
    #[must_use]
    pub fn with_ldap_provider_resolver(mut self, resolver: Arc<dyn providers::LdapProviderResolver>) -> Self {
        self.ldap_resolver = Some(resolver);
        self
    }

    /// Registers a static SAML 2.0 Service Provider (`SP`) configuration.
    #[cfg(feature = "saml")]
    #[must_use]
    pub fn with_saml_provider(mut self, provider: providers::saml::SamlProvider) -> Self {
        let name = provider.config().name.clone();
        self.saml_providers.insert(name, Arc::new(provider));
        self
    }

    /// Attaches a dynamic runtime [`SamlProviderResolver`] checked whenever a provider name is not
    /// in the static map (enables DB-backed multi-tenant SAML `IdP` CRUD without restarts).
    #[cfg(feature = "saml")]
    #[must_use]
    pub fn with_saml_provider_resolver(mut self, resolver: Arc<dyn providers::saml::SamlProviderResolver>) -> Self {
        self.saml_resolver = Some(resolver);
        self
    }

    /// Configures the WebAuthn / Passkeys verifier and persistent credential store.
    #[cfg(feature = "webauthn")]
    #[must_use]
    pub fn with_webauthn(
        mut self,
        provider: providers::webauthn::WebAuthnProvider,
        store: Arc<dyn providers::webauthn::WebAuthnCredentialStore>,
    ) -> Self {
        self.webauthn = Some((Arc::new(provider), store));
        self
    }

    #[cfg(feature = "kz")]
    #[must_use]
    pub fn with_kz_eds(
        mut self,
        config: providers::kz::KzConfig,
        verifier: Arc<dyn providers::kz::KzEdsVerifier>,
    ) -> Self {
        self.kz_backend = Some((config, verifier));
        self
    }

    #[must_use]
    pub fn config(&self) -> &AuthConfig {
        &self.config
    }

    #[must_use]
    pub fn users(&self) -> &Arc<dyn UserStore> {
        &self.users
    }

    #[must_use]
    pub fn sessions(&self) -> &Arc<dyn SessionStore> {
        &self.sessions
    }

    #[must_use]
    pub fn challenges(&self) -> &Arc<dyn ChallengeStore> {
        &self.challenges
    }

    #[must_use]
    pub fn audit(&self) -> &Arc<dyn AuditSink> {
        &self.audit
    }

    #[must_use]
    pub fn session_cache(&self) -> Option<&Arc<SessionCache>> {
        self.session_cache.as_ref()
    }

    #[cfg(feature = "api-tokens")]
    #[must_use]
    pub fn api_tokens(&self) -> Option<&Arc<dyn api_tokens::ApiTokenStore>> {
        self.api_tokens.as_ref()
    }

    #[cfg(feature = "webauthn")]
    #[must_use]
    pub fn webauthn_credentials(&self) -> Option<&Arc<dyn providers::webauthn::WebAuthnCredentialStore>> {
        self.webauthn.as_ref().map(|(_, store)| store)
    }

    /// Purges expired/revoked sessions and expired challenges from the underlying stores.
    /// Returns `(sessions_purged, challenges_purged)`.
    ///
    /// # Errors
    /// Returns [`AuthError::Storage`] if purging sessions or challenges fails.
    pub async fn purge_expired(&self) -> Result<(u64, u64), AuthError> {
        let now = crypto::now_unix_secs();
        let sessions = self.sessions.purge_expired(now).await?;
        let challenges = self.challenges.purge_expired(now).await?;
        if let Ok(mut guard) = self.recent_touches.lock() {
            let cutoff = now.saturating_sub(self.config.session.touch_interval_secs.max(1));
            guard.retain(|_, &mut ts| ts > cutoff);
        }
        Ok((sessions, challenges))
    }

    /// Returns metadata describing statically registered authentication methods on this instance.
    ///
    /// When dynamic provider resolvers (`OidcProviderResolver` / `LdapProviderResolver`) are attached,
    /// prefer [`Self::active_providers_async`] so runtime-configured providers are included.
    #[must_use]
    pub fn active_providers(&self) -> ActiveProvidersInfo {
        #[cfg(feature = "local")]
        let local = self.local_enabled;
        #[cfg(not(feature = "local"))]
        let local = false;

        #[cfg(feature = "ldap")]
        let ldap_providers: Vec<String> = self.ldap_providers.iter().map(|(n, _)| n.clone()).collect();
        #[cfg(not(feature = "ldap"))]
        let ldap_providers = Vec::new();
        #[cfg(feature = "ldap")]
        let ldap = !ldap_providers.is_empty() || self.ldap_resolver.is_some();
        #[cfg(not(feature = "ldap"))]
        let ldap = false;

        #[cfg(feature = "totp")]
        let totp = self.master_key.is_some();
        #[cfg(not(feature = "totp"))]
        let totp = false;

        #[cfg(feature = "oidc")]
        let oidc: Vec<String> = self.oidc_providers.keys().cloned().collect();
        #[cfg(not(feature = "oidc"))]
        let oidc = Vec::new();

        #[cfg(feature = "saml")]
        let saml: Vec<String> = self.saml_providers.keys().cloned().collect();
        #[cfg(not(feature = "saml"))]
        let saml = Vec::new();

        #[cfg(feature = "webauthn")]
        let webauthn = self.webauthn.is_some();
        #[cfg(not(feature = "webauthn"))]
        let webauthn = false;

        #[cfg(feature = "kz")]
        let (kz_ncalayer, kz_egov_qr) =
            self.kz_backend.as_ref().map_or((false, false), |(cfg, _)| (cfg.enable_ncalayer, cfg.enable_egov_qr));
        #[cfg(not(feature = "kz"))]
        let (kz_ncalayer, kz_egov_qr) = (false, false);

        ActiveProvidersInfo { local, ldap, ldap_providers, totp, oidc, saml, webauthn, kz_ncalayer, kz_egov_qr }
    }

    /// Returns metadata describing all active authentication methods, including dynamic OIDC/LDAP/SAML resolvers.
    ///
    /// # Errors
    /// Returns [`AuthError`] if querying a dynamic OIDC, LDAP, or SAML provider resolver fails.
    #[cfg_attr(
        not(any(feature = "oidc", feature = "ldap", feature = "saml")),
        expect(
            clippy::unused_async,
            clippy::unused_async_trait_impl,
            reason = "public async API awaits dynamic OIDC/LDAP/SAML resolvers when those features are enabled"
        )
    )]
    pub async fn active_providers_async(&self) -> Result<ActiveProvidersInfo, AuthError> {
        #[cfg(any(feature = "oidc", feature = "ldap", feature = "saml"))]
        let mut info = self.active_providers();
        #[cfg(not(any(feature = "oidc", feature = "ldap", feature = "saml")))]
        let info = self.active_providers();

        #[cfg(feature = "oidc")]
        if let Some(resolver) = &self.oidc_resolver {
            let dynamic = resolver.list_oidc_provider_names().await?;
            for name in dynamic {
                if !info.oidc.contains(&name) {
                    info.oidc.push(name);
                }
            }
        }

        #[cfg(feature = "ldap")]
        if let Some(resolver) = &self.ldap_resolver {
            let dynamic = resolver.list_ldap_providers().await?;
            for (name, _) in dynamic {
                if !info.ldap_providers.contains(&name) {
                    info.ldap_providers.push(name);
                }
            }
            info.ldap = !info.ldap_providers.is_empty();
        }

        #[cfg(feature = "saml")]
        if let Some(resolver) = &self.saml_resolver {
            let dynamic = resolver.list_saml_provider_names().await?;
            for name in dynamic {
                if !info.saml.contains(&name) {
                    info.saml.push(name);
                }
            }
        }

        Ok(info)
    }

    #[cfg(feature = "saml")]
    async fn resolve_saml_provider(&self, name: &str) -> Result<Option<Arc<providers::saml::SamlProvider>>, AuthError> {
        if let Some(p) = self.saml_providers.get(name) {
            return Ok(Some(Arc::clone(p)));
        }
        if let Some(resolver) = &self.saml_resolver {
            return resolver.resolve_saml_provider(name).await;
        }
        Ok(None)
    }

    #[cfg(feature = "oidc")]
    async fn resolve_oidc_provider(&self, name: &str) -> Result<Option<Arc<providers::oidc::OidcProvider>>, AuthError> {
        if let Some(p) = self.oidc_providers.get(name) {
            return Ok(Some(Arc::clone(p)));
        }
        if let Some(resolver) = &self.oidc_resolver {
            return resolver.resolve_oidc_provider(name).await;
        }
        Ok(None)
    }

    #[cfg(feature = "ldap")]
    async fn resolve_ldap_provider(&self, name: &str) -> Result<Option<Arc<providers::ldap::LdapProvider>>, AuthError> {
        if let Some((_, p)) = self.ldap_providers.iter().find(|(n, _)| n == name) {
            return Ok(Some(Arc::clone(p)));
        }
        if let Some(resolver) = &self.ldap_resolver {
            return resolver.resolve_ldap_provider(name).await;
        }
        Ok(None)
    }

    #[cfg(feature = "ldap")]
    async fn list_all_ldap_providers(&self) -> Result<Vec<(String, Arc<providers::ldap::LdapProvider>)>, AuthError> {
        let mut out = self.ldap_providers.clone();
        if let Some(resolver) = &self.ldap_resolver {
            for (name, provider) in resolver.list_ldap_providers().await? {
                if !out.iter().any(|(existing, _)| existing == &name) {
                    out.push((name, provider));
                }
            }
        }
        Ok(out)
    }

    /// Emits an audit event (automatically redacting sensitive detail keys/URL passwords),
    /// failing closed when `require_durable_audit == true`.
    ///
    /// # Errors
    /// Returns [`AuthError`] if `require_durable_audit` is enabled and the underlying audit sink fails.
    pub async fn emit_audit_event(&self, event: AuditEvent) -> Result<(), AuthError> {
        self.emit_audit(event).await
    }

    async fn emit_audit(&self, mut event: AuditEvent) -> Result<(), AuthError> {
        event.sanitize_details();
        if let Err(err) = self.audit.emit(event).await {
            if self.config.require_durable_audit {
                return Err(err);
            }
            tracing::warn!(error = %err, "audit sink emission failed");
        }
        Ok(())
    }

    /// Emits an audit event for a newly created session, revoking the orphaned session if
    /// `require_durable_audit == true` and durable emission fails.
    async fn emit_audit_or_revoke_session(&self, event: AuditEvent, session_id: &str) -> Result<(), AuthError> {
        if let Err(err) = self.emit_audit(event).await {
            let _ = self.sessions.revoke_session(session_id, crypto::now_unix_secs()).await;
            self.cache_invalidate_session_id(session_id);
            return Err(err);
        }
        Ok(())
    }

    fn cache_invalidate_token_hash(&self, token_hash: &str) {
        if let Some(cache) = &self.session_cache {
            cache.invalidate_token(token_hash);
        }
    }

    fn cache_invalidate_session_id(&self, session_id: &str) {
        if let Some(cache) = &self.session_cache {
            cache.invalidate_session_id(session_id);
        }
    }

    fn cache_invalidate_user(&self, user_id: &str) {
        if let Some(cache) = &self.session_cache {
            cache.invalidate_user(user_id);
        }
    }

    /// Enforces per-IP sliding-window rate limiting for authentication attempts (`ctx.ip_addr` at `now`).
    ///
    /// # Errors
    /// Returns [`AuthError::RateLimited`] if the IP bucket is exhausted, or [`AuthError::Storage`] on lock failure.
    pub fn check_ip_rate_limit(&self, ctx: &RequestContext, now: i64) -> Result<(), AuthError> {
        if let Some(ip) = ctx.ip_addr.as_deref()
            && !ip.is_empty()
        {
            self.ip_limiter.check_and_record(ip, now)?;
        }
        Ok(())
    }

    /// Enforces the dedicated higher-budget per-IP rate limiter for read/polling endpoints
    /// (e.g., eGov Mobile QR status/meta/data polling) without exhausting login attempts.
    ///
    /// # Errors
    /// Returns [`AuthError::RateLimited`] if the polling IP bucket is exhausted, or [`AuthError::Storage`] on lock failure.
    pub fn check_polling_rate_limit(&self, ctx: &RequestContext, now: i64) -> Result<(), AuthError> {
        if let Some(ip) = ctx.ip_addr.as_deref()
            && !ip.is_empty()
        {
            self.polling_limiter.check_and_record(ip, now)?;
        }
        Ok(())
    }

    /// Claims a coalesced touch slot when `touch_interval_secs > 0`, ensuring bursty parallel
    /// requests for the same session issue at most one `touch_session` DB write per interval.
    fn should_coalesce_touch(&self, session_id: &str, now: i64, interval: i64) -> bool {
        if interval <= 0 {
            return true;
        }
        let Ok(mut guard) = self.recent_touches.lock() else {
            return true;
        };
        if let Some(&prev) = guard.get(session_id)
            && now.saturating_sub(prev) < interval
        {
            return false;
        }
        if guard.len() >= MAX_TOUCH_COALESCE_ENTRIES {
            let cutoff = now.saturating_sub(interval);
            guard.retain(|_, &mut ts| ts > cutoff);
            if guard.len() >= MAX_TOUCH_COALESCE_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(session_id.to_owned(), now);
        true
    }

    fn clear_touch_coalesce(&self, session_id: &str) {
        if let Ok(mut guard) = self.recent_touches.lock() {
            guard.remove(session_id);
        }
    }

    /// Creates and persists a brand-new opaque session (storing ONLY `SHA-256(token)`).
    ///
    /// # Errors
    /// Returns [`AuthError::Storage`] if persisting the session fails.
    #[tracing::instrument(skip_all, fields(user_id = %user.id, auth_method = %auth_method))]
    pub async fn issue_session(
        &self,
        user: &UserRecord,
        auth_method: AuthMethod,
        amr: Vec<Amr>,
        subject: String,
        extra_attrs: BTreeMap<String, String>,
        ctx: &RequestContext,
    ) -> Result<IssuedSession, AuthError> {
        let now = crypto::now_unix_secs();
        let amr_verified_at: BTreeMap<Amr, i64> = amr.iter().copied().map(|a| (a, now)).collect();
        self.issue_session_with_amr_times(user, auth_method, amr, amr_verified_at, subject, extra_attrs, ctx, now).await
    }

    #[expect(clippy::too_many_arguments, reason = "internal session issuance preserving step-up AMR timestamps")]
    async fn issue_session_with_amr_times(
        &self,
        user: &UserRecord,
        auth_method: AuthMethod,
        amr: Vec<Amr>,
        amr_verified_at: BTreeMap<Amr, i64>,
        subject: String,
        extra_attrs: BTreeMap<String, String>,
        ctx: &RequestContext,
        now: i64,
    ) -> Result<IssuedSession, AuthError> {
        self.issue_session_with_metadata(
            user,
            auth_method,
            amr,
            amr_verified_at,
            subject,
            extra_attrs,
            None,
            None,
            ctx,
            now,
        )
        .await
    }

    #[expect(clippy::too_many_arguments, reason = "internal session issuance carrying provider & encrypted hint")]
    async fn issue_session_with_metadata(
        &self,
        user: &UserRecord,
        auth_method: AuthMethod,
        amr: Vec<Amr>,
        amr_verified_at: BTreeMap<Amr, i64>,
        subject: String,
        extra_attrs: BTreeMap<String, String>,
        provider_name: Option<String>,
        session_secret_plaintext: Option<&str>,
        ctx: &RequestContext,
        now: i64,
    ) -> Result<IssuedSession, AuthError> {
        let token = generate_opaque_token();
        let token_hash = sha256_hex(token.expose().as_bytes());
        let session_id = Uuid::new_v4().to_string();
        let idle_expires_at = now.saturating_add(self.config.session.idle_timeout_secs);
        let absolute_expires_at = now.saturating_add(self.config.session.absolute_timeout_secs);
        let expires_at = idle_expires_at.min(absolute_expires_at);

        let mut attributes = user.attributes.clone();
        attributes.extend(extra_attrs.clone());

        #[cfg(feature = "oidc")]
        let session_secret_enc = match (self.master_key.as_ref(), session_secret_plaintext) {
            (Some(mk), Some(raw)) if !raw.is_empty() => {
                Some(mk.encrypt_aead(SESSION_SECRET_DOMAIN_INFO, session_id.as_bytes(), raw.as_bytes())?)
            }
            _ => None,
        };
        #[cfg(not(feature = "oidc"))]
        let session_secret_enc = {
            let _ = session_secret_plaintext;
            None
        };

        let principal = Principal {
            user_id: user.id.clone(),
            subject,
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            email: user.email.clone(),
            groups: user.groups.clone(),
            roles: user.roles.clone(),
            attributes,
            must_change_password: user.must_change_password,
            token_scopes: None,
            auth_method,
            amr,
            amr_verified_at,
            session_id: session_id.clone(),
            authenticated_at: now,
            expires_at,
        };

        let record = SessionRecord {
            session_id,
            token_hash,
            user_id: user.id.clone(),
            principal_snapshot: principal.clone(),
            session_attributes: extra_attrs,
            provider_name,
            session_secret_enc,
            created_at: now,
            last_seen_at: now,
            idle_expires_at,
            absolute_expires_at,
            revoked_at: None,
            ip_addr: ctx.ip_addr.clone(),
            user_agent: ctx.user_agent.clone(),
        };
        self.sessions.create_session(record.clone()).await?;

        Ok(IssuedSession { token, session: record, principal })
    }

    /// Mandatory atomic session rotation: verifies `!user.disabled`, atomically revokes
    /// `old_session_id` ONLY if active, unexpired, and owned by `user.id`, issues a fresh
    /// `session_id` + opaque token, and emits an `AUTH_SESSION_REVOKED` audit event.
    ///
    /// # Errors
    /// Returns [`AuthError::Unauthorized`] if `user` is disabled or `old_session_id` is inactive,
    /// or [`AuthError::Storage`] if store or durable audit operations fail.
    #[expect(clippy::too_many_arguments, reason = "public session rotation API mirrors issue_session parameters")]
    #[tracing::instrument(skip_all, fields(old_session_id = %old_session_id, user_id = %user.id))]
    pub async fn rotate_session(
        &self,
        old_session_id: &str,
        user: &UserRecord,
        auth_method: AuthMethod,
        amr: Vec<Amr>,
        subject: String,
        extra_attrs: BTreeMap<String, String>,
        ctx: &RequestContext,
    ) -> Result<IssuedSession, AuthError> {
        if user.disabled {
            return Err(AuthError::Unauthorized);
        }
        let now = crypto::now_unix_secs();
        let revoked = self.sessions.revoke_active_user_session(old_session_id, &user.id, now).await?;
        if !revoked {
            return Err(AuthError::Unauthorized);
        }
        self.clear_touch_coalesce(old_session_id);
        self.cache_invalidate_session_id(old_session_id);

        let issued = self.issue_session(user, auth_method, amr, subject, extra_attrs, ctx).await?;
        self.emit_audit_or_revoke_session(
            AuditEvent::new(AuditEventType::AuthSessionRevoked, AuditOutcome::Success)
                .with_actor(Some(user.id.clone()), Some(user.username.clone()))
                .with_method(auth_method)
                .with_session_id(old_session_id)
                .with_ip(ctx.ip_addr.clone())
                .with_reason("session_rotated")
                .with_detail("new_session_id", issued.session.session_id.clone()),
            &issued.session.session_id,
        )
        .await?;
        Ok(issued)
    }

    /// Performs in-session step-up TOTP (or recovery code) verification for an already
    /// authenticated [`Principal`], atomically rotating the session and recording a fresh
    /// `amr_verified_at` timestamp for [`Amr::Otp`] or [`Amr::RecoveryCode`].
    ///
    /// # Errors
    /// Returns [`AuthError`] on rate-limiting, missing `MasterKey`, invalid/replayed code, lockout,
    /// inactive session, or store/audit failure.
    #[cfg(feature = "totp")]
    #[expect(
        clippy::too_many_lines,
        reason = "atomic step-up TOTP/recovery verification, lockout, rotation, and audit"
    )]
    #[tracing::instrument(skip_all, fields(user_id = %current_principal.user_id, session_id = %current_principal.session_id))]
    pub async fn step_up_totp(
        &self,
        current_principal: &Principal,
        code: &str,
        ctx: &RequestContext,
    ) -> Result<IssuedSession, AuthError> {
        let now = crypto::now_unix_secs();
        self.check_ip_rate_limit(ctx, now)?;

        let master_key = self
            .master_key
            .as_ref()
            .ok_or_else(|| AuthError::config("MasterKey is required for TOTP step-up verification"))?;
        let user = self.users.find_by_id(&current_principal.user_id).await?.ok_or(AuthError::Unauthorized)?;
        if user.disabled || !user.totp_enabled {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthMfaFail, AuditOutcome::Failure)
                    .with_actor(Some(user.id), Some(user.username))
                    .with_method(current_principal.auth_method)
                    .with_session_id(current_principal.session_id.clone())
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("step_up_account_disabled_or_totp_disabled"),
            )
            .await?;
            return Err(AuthError::Unauthorized);
        }
        if let Some(until) = user.locked_until
            && now < until
        {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthMfaFail, AuditOutcome::Failure)
                    .with_actor(Some(user.id), Some(user.username))
                    .with_method(current_principal.auth_method)
                    .with_session_id(current_principal.session_id.clone())
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("step_up_account_locked"),
            )
            .await?;
            return Err(AuthError::AccountLocked { until_unix: until });
        }

        enum StepUpFactorCandidate {
            Totp(i64),
            Recovery(String),
        }

        // Validate candidate factor read-only FIRST so an expired/revoked session never burns a
        // one-time recovery code or advances `totp_last_step`, and a wrong code never revokes the session.
        let mut candidate: Option<StepUpFactorCandidate> = None;
        if let Some(enc) = user.totp_secret_enc.as_deref()
            && let Some(step) =
                providers::totp::verify_encrypted_totp(master_key, &user.id, enc, code, now, user.totp_last_step)?
        {
            candidate = Some(StepUpFactorCandidate::Totp(step));
        }
        if candidate.is_none()
            && let Some(matched_entry) =
                providers::totp::match_recovery_code_keyed(master_key, code, &user.recovery_hashes)?
        {
            candidate = Some(StepUpFactorCandidate::Recovery(matched_entry));
        }

        let Some(factor) = candidate else {
            let (_attempts, locked_until) = self
                .users
                .record_login_failure(
                    &user.id,
                    now,
                    self.config.rate_limit.max_failed_per_account,
                    self.config.rate_limit.lockout_secs,
                )
                .await?;
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthMfaFail, AuditOutcome::Failure)
                    .with_actor(Some(user.id.clone()), Some(user.username.clone()))
                    .with_method(current_principal.auth_method)
                    .with_session_id(current_principal.session_id.clone())
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("step_up_invalid_or_replayed_mfa_code"),
            )
            .await?;
            if let Some(until) = locked_until {
                self.emit_audit(
                    AuditEvent::new(AuditEventType::AuthLockout, AuditOutcome::Failure)
                        .with_actor(Some(user.id), Some(user.username))
                        .with_method(current_principal.auth_method)
                        .with_ip(ctx.ip_addr.clone())
                        .with_reason("max_failed_attempts_exceeded")
                        .with_detail("locked_until", until.to_string()),
                )
                .await?;
                return Err(AuthError::AccountLocked { until_unix: until });
            }
            return Err(AuthError::InvalidCredentials);
        };

        let revoked = self.sessions.revoke_active_user_session(&current_principal.session_id, &user.id, now).await?;
        if !revoked {
            return Err(AuthError::Unauthorized);
        }
        self.clear_touch_coalesce(&current_principal.session_id);
        self.cache_invalidate_session_id(&current_principal.session_id);

        let step_up_amr = match factor {
            StepUpFactorCandidate::Totp(step) => {
                if !self.users.update_totp_last_step(&user.id, step).await? {
                    return Err(AuthError::InvalidCredentials);
                }
                Amr::Otp
            }
            StepUpFactorCandidate::Recovery(entry) => {
                if !self.users.consume_recovery_hash(&user.id, &entry).await? {
                    return Err(AuthError::InvalidCredentials);
                }
                Amr::RecoveryCode
            }
        };

        if user.failed_attempts > 0 || user.locked_until.is_some() {
            self.users.reset_login_failures(&user.id).await?;
        }

        let mut amr = current_principal.amr.clone();
        if !amr.contains(&step_up_amr) {
            amr.push(step_up_amr);
        }
        let mut amr_verified_at = current_principal.amr_verified_at.clone();
        amr_verified_at.insert(step_up_amr, now);

        // Preserve ephemeral session-scoped KZ BIN attribute across step-up without leaking
        // any stale persisted `bin_attribute` from `UserRecord.attributes`.
        #[cfg(feature = "kz")]
        let (session_user, extra_attrs) = {
            let mut su = user.clone();
            let mut ea = BTreeMap::new();
            if current_principal.auth_method == AuthMethod::KzEds
                && let Some((kz_cfg, _)) = &self.kz_backend
                && let Some(bin_key) = &kz_cfg.bin_attribute
            {
                su.attributes.remove(bin_key);
                if let Some(bin_val) = current_principal.attributes.get(bin_key) {
                    ea.insert(bin_key.clone(), bin_val.clone());
                }
            }
            (su, ea)
        };
        #[cfg(not(feature = "kz"))]
        let (session_user, extra_attrs) = (user.clone(), BTreeMap::new());

        let issued = self
            .issue_session_with_amr_times(
                &session_user,
                current_principal.auth_method,
                amr,
                amr_verified_at,
                current_principal.subject.clone(),
                extra_attrs,
                ctx,
                now,
            )
            .await?;

        self.emit_audit_or_revoke_session(
            AuditEvent::new(AuditEventType::AuthMfaOk, AuditOutcome::Success)
                .with_actor(Some(user.id), Some(user.username))
                .with_method(current_principal.auth_method)
                .with_session_id(issued.session.session_id.clone())
                .with_ip(ctx.ip_addr.clone())
                .with_detail("action", "step_up_totp")
                .with_detail("mfa_amr", step_up_amr.as_str()),
            &issued.session.session_id,
        )
        .await?;
        Ok(issued)
    }

    /// Performs in-session step-up KZ NCA EDS verification via `NCALayer` for an already
    /// authenticated [`Principal`], verifying the signed certificate binds to the SAME user,
    /// atomically rotating the session, and recording a fresh `amr_verified_at` timestamp for
    /// [`Amr::KzEdsNcalayer`].
    ///
    /// # Errors
    /// Returns [`AuthError`] on rate-limiting, disabled/unconfigured KZ backend, signature rejection,
    /// user mismatch, inactive session, or store/audit failure.
    #[cfg(feature = "kz")]
    #[tracing::instrument(skip_all, fields(user_id = %current_principal.user_id, session_id = %current_principal.session_id))]
    pub async fn step_up_kz_ncalayer(
        &self,
        current_principal: &Principal,
        challenge_id: &str,
        cms_b64: &str,
        ctx: &RequestContext,
    ) -> Result<IssuedSession, AuthError> {
        let now = crypto::now_unix_secs();
        self.check_ip_rate_limit(ctx, now)?;

        let (cfg, verifier) =
            self.kz_backend.as_ref().ok_or_else(|| AuthError::config("KZ EDS provider is not configured"))?;
        if !cfg.enable_ncalayer {
            return Err(AuthError::Forbidden("KZ NCALayer login is disabled".into()));
        }

        let (user, cert, extra_attrs) = providers::kz::ncalayer::verify_ncalayer_cms(
            cfg,
            verifier.as_ref(),
            self.challenges.as_ref(),
            self.users.as_ref(),
            self.audit.as_ref(),
            self.config.require_durable_audit,
            challenge_id,
            cms_b64,
            ctx,
        )
        .await?;

        if user.id != current_principal.user_id {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthKzEdsFail, AuditOutcome::Failure)
                    .with_actor(Some(current_principal.user_id.clone()), Some(current_principal.username.clone()))
                    .with_method(AuthMethod::KzEds)
                    .with_session_id(current_principal.session_id.clone())
                    .with_ip(ctx.ip_addr.clone())
                    .with_detail("cert_serial", cert.cert_serial)
                    .with_reason("step_up_certificate_belongs_to_different_user"),
            )
            .await?;
            return Err(AuthError::Forbidden("step-up certificate does not match current authenticated user".into()));
        }

        let revoked = self.sessions.revoke_active_user_session(&current_principal.session_id, &user.id, now).await?;
        if !revoked {
            return Err(AuthError::Unauthorized);
        }
        self.clear_touch_coalesce(&current_principal.session_id);
        self.cache_invalidate_session_id(&current_principal.session_id);

        let mut amr = current_principal.amr.clone();
        if !amr.contains(&Amr::KzEdsNcalayer) {
            amr.push(Amr::KzEdsNcalayer);
        }
        let mut amr_verified_at = current_principal.amr_verified_at.clone();
        amr_verified_at.insert(Amr::KzEdsNcalayer, now);

        let issued = self
            .issue_session_with_amr_times(
                &user,
                current_principal.auth_method,
                amr,
                amr_verified_at,
                current_principal.subject.clone(),
                extra_attrs.clone(),
                ctx,
                now,
            )
            .await?;

        let mut ev = AuditEvent::new(AuditEventType::AuthKzEdsOk, AuditOutcome::Success)
            .with_actor(Some(user.id), Some(user.username))
            .with_method(AuthMethod::KzEds)
            .with_session_id(issued.session.session_id.clone())
            .with_ip(ctx.ip_addr.clone())
            .with_detail("cert_serial", cert.cert_serial)
            .with_detail("action", "step_up_kz_ncalayer");
        for (k, v) in extra_attrs {
            ev = ev.with_actor_attribute(k, v);
        }
        self.emit_audit_or_revoke_session(ev, &issued.session.session_id).await?;
        Ok(issued)
    }

    /// Authenticates an opaque session token (`SHA-256` lookup), enforces `!user.disabled`,
    /// refreshes mutable authorization and profile fields (`roles`, `groups`, `display_name`,
    /// `email`, `must_change_password`, and `attributes = user.attributes + session.session_attributes`)
    /// from `UserStore`, checks revocation & idle/absolute expiry, slides the idle timeout window
    /// (throttled and coalesced by `touch_interval_secs`), and returns [`Principal`].
    ///
    /// When an optional [`SessionCache`] is attached via [`Self::with_session_cache`], valid entries
    /// within the cache TTL and `touch_interval_secs` window are served directly from memory.
    ///
    /// # Errors
    /// Returns [`AuthError::Unauthorized`] if the token is missing, expired, revoked, or belongs to
    /// a disabled/deleted user, or [`AuthError::Storage`] on store failure.
    #[tracing::instrument(skip_all)]
    pub async fn authenticate_session_token(&self, raw_token: &str) -> Result<Principal, AuthError> {
        if raw_token.trim().is_empty() {
            return Err(AuthError::Unauthorized);
        }
        let token_hash = sha256_hex(raw_token.as_bytes());
        let now = crypto::now_unix_secs();
        let interval = self.config.session.touch_interval_secs;

        if interval > 0
            && let Some(cache) = &self.session_cache
            && let Some(mut cached) = cache.get(&token_hash)
            && now.saturating_sub(cached.session.last_seen_at) < interval
        {
            cached.principal.expires_at = cached.session.effective_expires_at();
            return Ok(cached.principal);
        }

        let Some(mut session) = self.sessions.find_by_token_hash(&token_hash).await? else {
            self.cache_invalidate_token_hash(&token_hash);
            return Err(AuthError::Unauthorized);
        };
        if !session.is_active_at(now) {
            self.cache_invalidate_token_hash(&token_hash);
            return Err(AuthError::Unauthorized);
        }

        // Verify the bound user still exists and is NOT disabled, and refresh all mutable
        // authorization/profile attributes immediately from the already-fetched UserRecord.
        let Some(user) = self.users.find_by_id(&session.user_id).await? else {
            let _ = self.sessions.revoke_session(&session.session_id, now).await;
            self.clear_touch_coalesce(&session.session_id);
            self.cache_invalidate_token_hash(&token_hash);
            return Err(AuthError::Unauthorized);
        };
        if user.disabled {
            let _ = self.sessions.revoke_session(&session.session_id, now).await;
            self.clear_touch_coalesce(&session.session_id);
            self.cache_invalidate_user(&user.id);
            return Err(AuthError::Unauthorized);
        }

        // Always synchronize mutable authorization & profile fields while preserving ephemeral
        // session-only attributes (e.g. presented KZ certificate BIN) and never leaking a stale
        // persisted `bin_attribute` from `UserRecord.attributes` onto a personal-cert KZ session.
        let mut merged_attrs = user.attributes;
        #[cfg(feature = "kz")]
        if session.principal_snapshot.auth_method == AuthMethod::KzEds
            && let Some((kz_cfg, _)) = &self.kz_backend
            && let Some(bin_key) = &kz_cfg.bin_attribute
        {
            merged_attrs.remove(bin_key);
        }
        merged_attrs.extend(session.session_attributes.clone());
        session.principal_snapshot.roles = user.roles;
        session.principal_snapshot.groups = user.groups;
        session.principal_snapshot.display_name = user.display_name;
        session.principal_snapshot.email = user.email;
        session.principal_snapshot.attributes = merged_attrs;
        session.principal_snapshot.must_change_password = user.must_change_password;
        session.principal_snapshot.token_scopes = None;

        // Throttle and coalesce DB touch writes to prevent row-lock contention on parallel API requests,
        // while still failing closed if `touch_session` reports concurrent revocation/expiry.
        let should_touch = (interval <= 0 || now.saturating_sub(session.last_seen_at) >= interval)
            && self.should_coalesce_touch(&session.session_id, now, interval);
        if should_touch {
            let new_idle = now.saturating_add(self.config.session.idle_timeout_secs);
            match self.sessions.touch_session(&session.session_id, now, new_idle).await {
                Ok(true) => {
                    session.last_seen_at = now;
                    session.idle_expires_at = new_idle;
                }
                Ok(false) => {
                    self.clear_touch_coalesce(&session.session_id);
                    self.cache_invalidate_token_hash(&token_hash);
                    return Err(AuthError::Unauthorized);
                }
                Err(err) => {
                    self.clear_touch_coalesce(&session.session_id);
                    return Err(err);
                }
            }
        }
        // Always reflect the authoritative effective session expiry (min of idle and absolute),
        // even within `touch_interval_secs` when `principal_snapshot.expires_at` in storage may lag.
        session.principal_snapshot.expires_at = session.effective_expires_at();
        if interval > 0
            && let Some(cache) = &self.session_cache
        {
            cache.insert(session.clone(), session.principal_snapshot.clone());
        }
        Ok(session.principal_snapshot)
    }

    /// Revokes the session identified by `raw_token` locally and emits `AUTH_LOGOUT` (strictly once
    /// per session). Performs zero OIDC discovery HTTP I/O and never decrypts `session_secret_enc`.
    ///
    /// # Errors
    /// Returns [`AuthError::Storage`] if revoking the session or durable audit emission fails.
    #[tracing::instrument(skip_all)]
    pub async fn logout(&self, raw_token: &str, ctx: &RequestContext) -> Result<(), AuthError> {
        let _ = self.logout_local_inner(raw_token, ctx).await?;
        Ok(())
    }

    /// Strictly local session revocation helper. Returns `Ok(Some(session))` ONLY when the session
    /// was active at `now` AND transitioned from unrevoked to revoked (`revoke_session == Ok(true)`).
    async fn logout_local_inner(
        &self,
        raw_token: &str,
        ctx: &RequestContext,
    ) -> Result<Option<SessionRecord>, AuthError> {
        let token_hash = sha256_hex(raw_token.as_bytes());
        self.cache_invalidate_token_hash(&token_hash);

        let Some(session) = self.sessions.find_by_token_hash(&token_hash).await? else {
            return Ok(None);
        };

        let now = crypto::now_unix_secs();
        let was_active = session.is_active_at(now);
        if self.sessions.revoke_session(&session.session_id, now).await? {
            self.clear_touch_coalesce(&session.session_id);
            self.cache_invalidate_session_id(&session.session_id);
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthLogout, AuditOutcome::Success)
                    .with_actor(Some(session.user_id.clone()), Some(session.principal_snapshot.username.clone()))
                    .with_method(session.principal_snapshot.auth_method)
                    .with_session_id(session.session_id.clone())
                    .with_ip(ctx.ip_addr.clone()),
            )
            .await?;
            return Ok(was_active.then_some(session));
        }

        Ok(None)
    }

    /// Revokes the session identified by `raw_token` locally FIRST, emits `AUTH_LOGOUT`, and ONLY
    /// when an active session transitioned from unrevoked to revoked for an OIDC provider, decrypts
    /// any stored `id_token_hint` and returns the `IdP`'s RP-Initiated Logout URL if configured/discovered.
    ///
    /// Local session revocation always completes even if the OIDC `IdP` is unreachable or removed.
    ///
    /// # Errors
    /// Returns [`AuthError::Storage`] if local session revocation or durable audit emission fails.
    #[tracing::instrument(skip_all)]
    pub async fn logout_with_redirect(
        &self,
        raw_token: &str,
        post_logout_redirect_uri: Option<&str>,
        ctx: &RequestContext,
    ) -> Result<Option<String>, AuthError> {
        let Some(session) = self.logout_local_inner(raw_token, ctx).await? else {
            return Ok(None);
        };

        #[cfg(feature = "oidc")]
        let oidc_logout_url = if session.principal_snapshot.auth_method == AuthMethod::Oidc
            && let Some(provider_name) = session.provider_name.as_deref()
        {
            let id_token_hint = match (self.master_key.as_ref(), session.session_secret_enc.as_deref()) {
                (Some(mk), Some(enc)) => {
                    match mk.decrypt_aead(SESSION_SECRET_DOMAIN_INFO, session.session_id.as_bytes(), enc) {
                        Ok(bytes) => String::from_utf8(bytes.to_vec()).ok().map(SecretString::new),
                        Err(err) => {
                            tracing::warn!(
                                session_id = %session.session_id,
                                error = %err,
                                "failed to decrypt stored OIDC id_token_hint"
                            );
                            None
                        }
                    }
                }
                _ => None,
            };
            match self
                .build_oidc_logout_url(
                    provider_name,
                    id_token_hint.as_ref().map(SecretString::expose),
                    post_logout_redirect_uri,
                )
                .await
            {
                Ok(url) => url,
                Err(err) => {
                    tracing::warn!(
                        provider = provider_name,
                        error = %err,
                        "failed to build OIDC RP-initiated logout URL; continuing local logout"
                    );
                    None
                }
            }
        } else {
            None
        };
        #[cfg(not(feature = "oidc"))]
        let oidc_logout_url = {
            let _ = (session, post_logout_redirect_uri);
            None
        };

        Ok(oidc_logout_url)
    }

    /// Revokes ALL active sessions for `user_id` and emits `AUTH_SESSION_REVOKED`.
    ///
    /// # Errors
    /// Returns [`AuthError::Storage`] if session revocation or durable audit emission fails.
    #[tracing::instrument(skip_all, fields(user_id = %user_id))]
    pub async fn logout_all(
        &self,
        user_id: &str,
        username: Option<String>,
        ctx: &RequestContext,
    ) -> Result<u64, AuthError> {
        let now = crypto::now_unix_secs();
        let revoked = self.sessions.revoke_all_user_sessions(user_id, now).await?;
        self.cache_invalidate_user(user_id);
        self.emit_audit(
            AuditEvent::new(AuditEventType::AuthSessionRevoked, AuditOutcome::Success)
                .with_actor(Some(user_id.to_owned()), username)
                .with_ip(ctx.ip_addr.clone())
                .with_detail("revoked_count", revoked.to_string()),
        )
        .await?;
        Ok(revoked)
    }

    /// Changes the authenticated local user's password after verifying `current_password` and
    /// validating `new_password` against [`AuthConfig::password_policy`].
    ///
    /// Atomically clears `must_change_password`, revokes all existing sessions for the user,
    /// issues a freshly rotated session, and emits `AUTH_PASSWORD_CHANGED`.
    /// Rejects API tokens (`AuthMethod::ApiToken`).
    ///
    /// # Errors
    /// Returns [`AuthError`] on API-token rejection, rate-limiting, invalid current password,
    /// password policy violation, lockout, inactive session, or store/audit failure.
    #[cfg(feature = "local")]
    #[tracing::instrument(skip_all, fields(user_id = %principal.user_id, session_id = %principal.session_id))]
    pub async fn change_password(
        &self,
        principal: &Principal,
        current_password: SecretString,
        new_password: SecretString,
        ctx: &RequestContext,
    ) -> Result<IssuedSession, AuthError> {
        if principal.is_api_token() {
            return Err(AuthError::Forbidden("API tokens cannot change user passwords".into()));
        }
        let now = crypto::now_unix_secs();
        self.check_ip_rate_limit(ctx, now)?;

        let user = self.users.find_by_id(&principal.user_id).await?.ok_or(AuthError::Unauthorized)?;
        if user.disabled {
            return Err(AuthError::Unauthorized);
        }
        if let Some(until) = user.locked_until
            && now < until
        {
            return Err(AuthError::AccountLocked { until_unix: until });
        }
        let Some(stored_hash) = user.password_hash.clone() else {
            return Err(AuthError::Forbidden("password change is only available for local accounts".into()));
        };

        let same_as_current = crypto::ct_eq(current_password.expose().as_bytes(), new_password.expose().as_bytes());
        let valid = providers::local::verify_password(current_password, stored_hash).await?;
        if !valid {
            let (attempts, locked_until) = self
                .users
                .record_login_failure(
                    &user.id,
                    now,
                    self.config.rate_limit.max_failed_per_account,
                    self.config.rate_limit.lockout_secs,
                )
                .await?;
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                    .with_actor(Some(user.id.clone()), Some(user.username.clone()))
                    .with_method(AuthMethod::Local)
                    .with_session_id(principal.session_id.clone())
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("invalid_current_password")
                    .with_detail("failed_attempts", attempts.to_string()),
            )
            .await?;
            if let Some(until) = locked_until {
                self.emit_audit(
                    AuditEvent::new(AuditEventType::AuthLockout, AuditOutcome::Failure)
                        .with_actor(Some(user.id), Some(user.username))
                        .with_method(AuthMethod::Local)
                        .with_ip(ctx.ip_addr.clone())
                        .with_reason("max_failed_attempts_exceeded")
                        .with_detail("locked_until", until.to_string()),
                )
                .await?;
                return Err(AuthError::AccountLocked { until_unix: until });
            }
            return Err(AuthError::InvalidCredentials);
        }

        if same_as_current {
            return Err(AuthError::PasswordPolicyViolation("new password must differ from current password".into()));
        }

        let new_hash = providers::local::hash_password_with_policy(new_password, &self.config.password_policy).await?;

        // Verify the caller's session is still active before mutating credentials.
        let current_revoked = self.sessions.revoke_active_user_session(&principal.session_id, &user.id, now).await?;
        if !current_revoked {
            return Err(AuthError::Unauthorized);
        }
        self.clear_touch_coalesce(&principal.session_id);
        self.cache_invalidate_session_id(&principal.session_id);

        self.users.update_password_and_clear_must_change(&user.id, new_hash).await?;
        let revoked_other = self.sessions.revoke_all_user_sessions(&user.id, now).await?;
        self.cache_invalidate_user(&user.id);

        let mut updated_user = user;
        updated_user.must_change_password = false;
        updated_user.failed_attempts = 0;
        updated_user.locked_until = None;

        let issued = self
            .issue_session_with_amr_times(
                &updated_user,
                principal.auth_method,
                principal.amr.clone(),
                principal.amr_verified_at.clone(),
                principal.subject.clone(),
                BTreeMap::new(),
                ctx,
                now,
            )
            .await?;

        self.emit_audit_or_revoke_session(
            AuditEvent::new(AuditEventType::AuthPasswordChanged, AuditOutcome::Success)
                .with_actor(Some(updated_user.id), Some(updated_user.username))
                .with_method(AuthMethod::Local)
                .with_session_id(issued.session.session_id.clone())
                .with_ip(ctx.ip_addr.clone())
                .with_detail("revoked_sessions", (revoked_other + 1).to_string()),
            &issued.session.session_id,
        )
        .await?;

        Ok(issued)
    }

    /// Idempotently creates an initial local administrator account if no user currently holds
    /// `cfg.role` (default `"admin"`).
    ///
    /// Returns `Ok(Some(user))` when created, or `Ok(None)` when an admin already exists (or the
    /// username is already taken). Enforces [`AuthConfig::password_policy`].
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] for empty username/role, [`AuthError::PasswordPolicyViolation`]
    /// if the password violates policy, or [`AuthError::Storage`] on store failure.
    #[cfg(feature = "local")]
    #[tracing::instrument(skip_all, fields(username = %cfg.username, role = %cfg.role))]
    pub async fn ensure_bootstrap_admin(
        &self,
        cfg: providers::local::BootstrapAdminConfig,
    ) -> Result<Option<UserRecord>, AuthError> {
        let username = cfg.username.trim();
        let role = cfg.role.trim();
        if username.is_empty() {
            return Err(AuthError::config("bootstrap admin username cannot be empty"));
        }
        if role.is_empty() {
            return Err(AuthError::config("bootstrap admin role cannot be empty"));
        }
        if self.users.has_user_with_role(role).await? {
            return Ok(None);
        }
        if self.users.find_by_username(username).await?.is_some() {
            return Ok(None);
        }

        let password_hash =
            providers::local::hash_password_with_policy(cfg.password, &self.config.password_policy).await?;
        let now = crypto::now_unix_secs();
        let mut user = UserRecord::new(Uuid::new_v4().to_string(), username.to_owned(), now);
        user.password_hash = Some(password_hash);
        user.email = cfg.email;
        user.display_name = cfg.display_name;
        user.roles.insert(role.to_owned());
        user.must_change_password = cfg.must_change_password;

        match self.users.create_user(user.clone()).await {
            Ok(()) => Ok(Some(user)),
            Err(err) => {
                // Handle concurrent multi-replica startup race cleanly.
                if self.users.has_user_with_role(role).await? || self.users.find_by_username(username).await?.is_some()
                {
                    Ok(None)
                } else {
                    Err(err)
                }
            }
        }
    }

    /// Local username/password authentication (Argon2id + constant-work timing defense + lockout + optional 2-step TOTP).
    ///
    /// # Errors
    /// Returns [`AuthError`] on rate-limiting, disabled local auth, invalid credentials, lockout,
    /// [`AuthError::MfaRequired`] when 2-step TOTP is required, or store/audit failure.
    #[cfg(feature = "local")]
    #[tracing::instrument(skip_all)]
    pub async fn login_local(
        &self,
        username: &str,
        password: SecretString,
        ctx: &RequestContext,
    ) -> Result<IssuedSession, AuthError> {
        let now = crypto::now_unix_secs();
        self.check_ip_rate_limit(ctx, now)?;
        self.login_local_inner(username, password, ctx, now).await
    }

    #[cfg(feature = "local")]
    #[expect(clippy::too_many_lines, reason = "constant-work local password login with lockout, MFA check, and audit")]
    pub(crate) async fn login_local_inner(
        &self,
        username: &str,
        password: SecretString,
        ctx: &RequestContext,
        now: i64,
    ) -> Result<IssuedSession, AuthError> {
        if !self.local_enabled {
            return Err(AuthError::Forbidden("local authentication is disabled".into()));
        }

        let Some(user) = self.users.find_by_username(username).await? else {
            providers::local::verify_dummy_password(password).await;
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                    .with_actor(None, Some(username.to_owned()))
                    .with_method(AuthMethod::Local)
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("user_not_found"),
            )
            .await?;
            return Err(AuthError::InvalidCredentials);
        };

        if user.disabled {
            providers::local::verify_dummy_password(password).await;
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                    .with_actor(Some(user.id), Some(user.username))
                    .with_method(AuthMethod::Local)
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("account_disabled"),
            )
            .await?;
            return Err(AuthError::InvalidCredentials);
        }

        if let Some(until) = user.locked_until
            && now < until
        {
            providers::local::verify_dummy_password(password).await;
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                    .with_actor(Some(user.id), Some(user.username))
                    .with_method(AuthMethod::Local)
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("account_locked"),
            )
            .await?;
            return Err(AuthError::AccountLocked { until_unix: until });
        }

        let Some(stored_hash) = user.password_hash.clone() else {
            providers::local::verify_dummy_password(password).await;
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                    .with_actor(Some(user.id), Some(user.username))
                    .with_method(AuthMethod::Local)
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("no_local_password"),
            )
            .await?;
            return Err(AuthError::InvalidCredentials);
        };

        let valid = providers::local::verify_password(password, stored_hash).await?;
        if !valid {
            let (attempts, locked_until) = self
                .users
                .record_login_failure(
                    &user.id,
                    now,
                    self.config.rate_limit.max_failed_per_account,
                    self.config.rate_limit.lockout_secs,
                )
                .await?;
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                    .with_actor(Some(user.id.clone()), Some(user.username.clone()))
                    .with_method(AuthMethod::Local)
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("invalid_password")
                    .with_detail("failed_attempts", attempts.to_string()),
            )
            .await?;
            if let Some(until) = locked_until {
                self.emit_audit(
                    AuditEvent::new(AuditEventType::AuthLockout, AuditOutcome::Failure)
                        .with_actor(Some(user.id), Some(user.username))
                        .with_method(AuthMethod::Local)
                        .with_ip(ctx.ip_addr.clone())
                        .with_reason("max_failed_attempts_exceeded")
                        .with_detail("locked_until", until.to_string()),
                )
                .await?;
                return Err(AuthError::AccountLocked { until_unix: until });
            }
            return Err(AuthError::InvalidCredentials);
        }

        // [H-CORE-3] Fail closed if account requires TOTP MFA but crate was compiled without `totp`.
        #[cfg(not(feature = "totp"))]
        if user.totp_enabled {
            return Err(AuthError::config("user has TOTP MFA enabled but crate was built without feature 'totp'"));
        }

        // [H-CORE-1] Check TOTP BEFORE resetting `failed_attempts` so password knowledge cannot reset
        // MFA brute-force failure counters!
        #[cfg(feature = "totp")]
        if user.totp_enabled {
            let challenge_token = self.create_mfa_challenge(&user.id, AuthMethod::Local, vec![Amr::Pwd], None).await?;
            return Err(AuthError::MfaRequired { challenge_token });
        }

        if user.failed_attempts > 0 || user.locked_until.is_some() {
            self.users.reset_login_failures(&user.id).await?;
        }

        let issued =
            self.issue_session(&user, AuthMethod::Local, vec![Amr::Pwd], user.id.clone(), BTreeMap::new(), ctx).await?;

        self.emit_audit_or_revoke_session(
            AuditEvent::new(AuditEventType::AuthLoginOk, AuditOutcome::Success)
                .with_actor(Some(user.id), Some(user.username))
                .with_method(AuthMethod::Local)
                .with_session_id(issued.session.session_id.clone())
                .with_ip(ctx.ip_addr.clone()),
            &issued.session.session_id,
        )
        .await?;

        Ok(issued)
    }

    /// Unified LDAP-with-local-fallback login that charges IP rate limiting ONCE, tries all
    /// registered and dynamically resolved LDAP directories in order, and avoids emitting spurious
    /// LDAP failure alerts when falling back to a local account.
    ///
    /// # Errors
    /// Returns [`AuthError`] on rate-limiting, authentication failure, lockout, [`AuthError::MfaRequired`],
    /// or provider/store failure.
    #[cfg(all(feature = "ldap", feature = "local"))]
    #[tracing::instrument(skip_all)]
    pub async fn login_ldap_or_local(
        &self,
        username: &str,
        password: SecretString,
        ctx: &RequestContext,
    ) -> Result<IssuedSession, AuthError> {
        let now = crypto::now_unix_secs();
        self.check_ip_rate_limit(ctx, now)?;
        self.login_ldap_or_local_inner(username, password, ctx, now).await
    }

    #[cfg(all(feature = "ldap", feature = "local"))]
    pub(crate) async fn login_ldap_or_local_inner(
        &self,
        username: &str,
        password: SecretString,
        ctx: &RequestContext,
        now: i64,
    ) -> Result<IssuedSession, AuthError> {
        let providers = self.list_all_ldap_providers().await?;
        let fallback_allowed = self.config.ldap_fallback_to_local && self.local_enabled;
        if !providers.is_empty() {
            let total = providers.len();
            for (idx, (name, provider)) in providers.into_iter().enumerate() {
                let has_next_ldap = idx + 1 < total;
                let suppress_miss = has_next_ldap || fallback_allowed;
                match self
                    .login_ldap_with_provider(&name, &provider, username, &password, ctx, now, suppress_miss)
                    .await
                {
                    Ok(session) => return Ok(session),
                    Err((AuthError::InvalidCredentials, true)) if has_next_ldap => {}
                    Err((AuthError::InvalidCredentials, true)) if fallback_allowed => {
                        return self.login_local_inner(username, password, ctx, now).await;
                    }
                    Err((err, _)) => return Err(err),
                }
            }
        }
        self.login_local_inner(username, password, ctx, now).await
    }

    /// Creates a short-lived single-use MFA challenge token (TTL 5 min), storing ONLY `SHA-256(token)` as the challenge ID.
    #[cfg(all(feature = "totp", any(feature = "local", feature = "ldap", feature = "oidc", feature = "saml")))]
    async fn create_mfa_challenge(
        &self,
        user_id: &str,
        auth_method: AuthMethod,
        initial_amr: Vec<Amr>,
        provider_name: Option<String>,
    ) -> Result<SecretString, AuthError> {
        let token = generate_opaque_token();
        let storage_key = sha256_hex(token.expose().as_bytes());
        let expires_at = crypto::now_unix_secs().saturating_add(DEFAULT_MFA_CHALLENGE_TTL_SECS);
        let pending = PendingMfaChallenge { user_id: user_id.to_owned(), auth_method, initial_amr, provider_name };
        let payload = serde_json::to_value(&pending)
            .map_err(|e| AuthError::storage_with_source("failed to serialize MFA challenge", e))?;
        self.challenges.put_challenge(&storage_key, MFA_CHALLENGE_KIND, "", payload, expires_at).await?;
        Ok(token)
    }

    #[cfg(feature = "totp")]
    fn totp_enroll_storage_key(user_id: &str) -> String {
        format!("totp_enroll:{}", sha256_hex(user_id.as_bytes()))
    }

    /// Generates a new pending TOTP enrollment for `user_id` stored in `ChallengeStore` (TTL 10 min)
    /// WITHOUT mutating `UserRecord` until confirmed via `confirm_totp_enrollment` or
    /// `confirm_totp_enrollment_and_issue_recovery_codes` (H-CORE-6).
    ///
    /// # Errors
    /// Returns [`AuthError`] if `MasterKey` is missing, the user is unauthorized/locked/already enrolled,
    /// or persisting the pending enrollment fails.
    #[cfg(feature = "totp")]
    #[tracing::instrument(skip_all, fields(user_id = %user_id))]
    pub async fn begin_totp_enrollment(&self, user_id: &str) -> Result<providers::totp::TotpEnrollment, AuthError> {
        let master_key =
            self.master_key.as_ref().ok_or_else(|| AuthError::config("MasterKey is required for TOTP encryption"))?;
        let user = self.users.find_by_id(user_id).await?.ok_or(AuthError::Unauthorized)?;
        if user.disabled {
            return Err(AuthError::Unauthorized);
        }
        if !self.config.allow_totp_reenroll && user.totp_enabled {
            return Err(AuthError::Forbidden(
                "TOTP MFA is already enabled; disable it before enrolling a new secret".into(),
            ));
        }
        let now = crypto::now_unix_secs();
        if let Some(until) = user.locked_until
            && now < until
        {
            return Err(AuthError::AccountLocked { until_unix: until });
        }

        let created = providers::totp::create_enrollment_internal(
            master_key,
            &user.id,
            &self.config.totp_issuer,
            &user.username,
            self.config.totp_recovery_code_count,
        )?;

        let pending = PendingTotpEnrollment {
            user_id: user.id.clone(),
            encrypted_secret: created.encrypted_secret,
            recovery_hashes: created.recovery_hashes,
        };
        let payload = serde_json::to_value(&pending)
            .map_err(|e| AuthError::storage_with_source("failed to serialize pending TOTP enrollment", e))?;
        let key = Self::totp_enroll_storage_key(&user.id);
        let expires_at = now.saturating_add(DEFAULT_TOTP_ENROLL_TTL_SECS);
        self.challenges.put_challenge(&key, TOTP_ENROLL_CHALLENGE_KIND, "", payload, expires_at).await?;
        Ok(created.enrollment)
    }

    /// Confirms and atomically commits pending TOTP enrollment once the user supplies a valid 6-digit code.
    /// Enforces per-IP rate limiting, `!user.disabled`, `!locked_until`, per-enrollment attempt limit,
    /// atomic [`UserStore::commit_totp_enrollment`], and audit logging.
    ///
    /// # Errors
    /// Returns [`AuthError`] on rate-limiting, invalid/expired enrollment challenge, invalid code,
    /// lockout, or store/audit failure.
    #[cfg(feature = "totp")]
    #[tracing::instrument(skip_all, fields(user_id = %user_id))]
    pub async fn confirm_totp_enrollment(
        &self,
        user_id: &str,
        code: &str,
        ctx: &RequestContext,
    ) -> Result<(), AuthError> {
        let (user, pending, step) = self.verify_pending_totp_enrollment(user_id, code, ctx).await?;

        // Atomically commit TOTP secret, recovery hashes, monotonic replay step, and enable flag.
        self.users.commit_totp_enrollment(&user.id, pending.encrypted_secret, pending.recovery_hashes, step).await?;

        self.emit_audit(
            AuditEvent::new(AuditEventType::AuthMfaEnabled, AuditOutcome::Success)
                .with_actor(Some(user.id), Some(user.username))
                .with_ip(ctx.ip_addr.clone())
                .with_detail("action", "totp_enrolled"),
        )
        .await?;
        Ok(())
    }

    /// Confirms pending TOTP enrollment for an interactive authenticated [`Principal`], generates a
    /// fresh set of recovery codes (revealed ONLY upon successful confirmation), optionally revokes
    /// the user's other active sessions when [`AuthConfig::revoke_other_sessions_on_totp_enroll`] is
    /// `true`, and emits `AUTH_MFA_ENABLED`. Rejects API tokens.
    ///
    /// # Errors
    /// Returns [`AuthError`] on API-token rejection, missing `MasterKey`, invalid enrollment/code,
    /// lockout, or store/audit failure.
    #[cfg(feature = "totp")]
    #[tracing::instrument(skip_all, fields(user_id = %principal.user_id, session_id = %principal.session_id))]
    pub async fn confirm_totp_enrollment_and_issue_recovery_codes(
        &self,
        principal: &Principal,
        code: &str,
        ctx: &RequestContext,
    ) -> Result<Vec<SecretString>, AuthError> {
        if principal.is_api_token() {
            return Err(AuthError::Forbidden("API tokens cannot manage TOTP MFA".into()));
        }
        let master_key = self.master_key.as_ref().ok_or_else(|| AuthError::config("MasterKey is required for TOTP"))?;
        let (user, pending, step) = self.verify_pending_totp_enrollment(&principal.user_id, code, ctx).await?;

        let (recovery_codes, recovery_hashes) =
            providers::totp::generate_recovery_codes_keyed(master_key, self.config.totp_recovery_code_count)?;

        self.users.commit_totp_enrollment(&user.id, pending.encrypted_secret, recovery_hashes, step).await?;

        let mut revoked_other = 0u64;
        if self.config.revoke_other_sessions_on_totp_enroll {
            let now = crypto::now_unix_secs();
            revoked_other = self.sessions.revoke_other_user_sessions(&user.id, &principal.session_id, now).await?;
            self.cache_invalidate_user(&user.id);
        }

        self.emit_audit(
            AuditEvent::new(AuditEventType::AuthMfaEnabled, AuditOutcome::Success)
                .with_actor(Some(user.id), Some(user.username))
                .with_method(principal.auth_method)
                .with_session_id(principal.session_id.clone())
                .with_ip(ctx.ip_addr.clone())
                .with_detail("action", "totp_enrolled")
                .with_detail("revoked_other_sessions", revoked_other.to_string()),
        )
        .await?;
        Ok(recovery_codes)
    }

    #[cfg(feature = "totp")]
    async fn verify_pending_totp_enrollment(
        &self,
        user_id: &str,
        code: &str,
        ctx: &RequestContext,
    ) -> Result<(UserRecord, PendingTotpEnrollment, i64), AuthError> {
        let now = crypto::now_unix_secs();
        self.check_ip_rate_limit(ctx, now)?;

        let master_key = self.master_key.as_ref().ok_or_else(|| AuthError::config("MasterKey is required for TOTP"))?;
        let user = self.users.find_by_id(user_id).await?.ok_or(AuthError::Unauthorized)?;
        if user.disabled {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthMfaFail, AuditOutcome::Failure)
                    .with_actor(Some(user.id), Some(user.username))
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("totp_enrollment_account_disabled"),
            )
            .await?;
            return Err(AuthError::Unauthorized);
        }
        if let Some(until) = user.locked_until
            && now < until
        {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthMfaFail, AuditOutcome::Failure)
                    .with_actor(Some(user.id), Some(user.username))
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("totp_enrollment_account_locked"),
            )
            .await?;
            return Err(AuthError::AccountLocked { until_unix: until });
        }
        if !self.config.allow_totp_reenroll && user.totp_enabled {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthMfaFail, AuditOutcome::Failure)
                    .with_actor(Some(user.id), Some(user.username))
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("totp_already_enabled"),
            )
            .await?;
            return Err(AuthError::Forbidden(
                "TOTP MFA is already enabled; disable it before enrolling a new secret".into(),
            ));
        }

        let key = Self::totp_enroll_storage_key(&user.id);
        let Some((raw, attempt)) = self
            .challenges
            .increment_challenge_attempts(&key, TOTP_ENROLL_CHALLENGE_KIND, MAX_MFA_ATTEMPTS_PER_CHALLENGE)
            .await?
        else {
            return Err(AuthError::InvalidChallenge);
        };
        let pending: PendingTotpEnrollment = serde_json::from_value(raw).map_err(|_| AuthError::InvalidChallenge)?;
        if pending.user_id != user.id {
            return Err(AuthError::InvalidChallenge);
        }

        let Some(step) =
            providers::totp::verify_encrypted_totp(master_key, &user.id, &pending.encrypted_secret, code, now, None)?
        else {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthMfaFail, AuditOutcome::Failure)
                    .with_actor(Some(user.id.clone()), Some(user.username.clone()))
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("invalid_totp_enrollment_code"),
            )
            .await?;
            return Err(AuthError::InvalidCredentials);
        };

        // Atomically consume pending enrollment if not already consumed on the final allowed attempt.
        if attempt < MAX_MFA_ATTEMPTS_PER_CHALLENGE
            && self.challenges.consume_challenge_once(&key, TOTP_ENROLL_CHALLENGE_KIND).await?.is_none()
        {
            return Err(AuthError::InvalidChallenge);
        }

        Ok((user, pending, step))
    }

    /// Disables TOTP MFA for the authenticated interactive user after verifying strong factors:
    /// - Local password accounts (`password_hash.is_some()`): require BOTH the current `password`
    ///   AND a valid current TOTP or recovery code.
    /// - LDAP accounts (`external_provider` `"ldap"` / `"ldap:<slug>"`): require BOTH a valid LDAP
    ///   directory `password` AND a valid current TOTP or recovery code.
    /// - Passwordless external accounts (OIDC, KZ EDS): require a valid current TOTP or recovery code.
    ///
    /// Missing required verification inputs return [`AuthError::Forbidden`] without incrementing
    /// the account lockout counter; actually verified invalid passwords or codes increment
    /// `failed_attempts` and enforce account lockout. Clears TOTP secrets/recovery hashes atomically
    /// and emits `AUTH_MFA_DISABLED`. Rejects API tokens.
    ///
    /// # Errors
    /// Returns [`AuthError`] on API-token rejection, missing required verification factors, invalid
    /// credentials/codes, lockout, missing feature/provider, or store/audit failure.
    #[cfg(feature = "totp")]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies account-type-specific factors (local password / LDAP / TOTP) with lockout and audit"
    )]
    #[tracing::instrument(skip_all, fields(user_id = %principal.user_id, session_id = %principal.session_id))]
    pub async fn disable_totp(
        &self,
        principal: &Principal,
        password: Option<SecretString>,
        totp_or_recovery_code: Option<&str>,
        ctx: &RequestContext,
    ) -> Result<(), AuthError> {
        if principal.is_api_token() {
            return Err(AuthError::Forbidden("API tokens cannot manage TOTP MFA".into()));
        }
        let now = crypto::now_unix_secs();
        self.check_ip_rate_limit(ctx, now)?;

        let master_key =
            self.master_key.as_ref().ok_or_else(|| AuthError::config("MasterKey is required for TOTP verification"))?;
        let user = self.users.find_by_id(&principal.user_id).await?.ok_or(AuthError::Unauthorized)?;
        if user.disabled {
            return Err(AuthError::Unauthorized);
        }
        if let Some(until) = user.locked_until
            && now < until
        {
            return Err(AuthError::AccountLocked { until_unix: until });
        }
        if !user.totp_enabled {
            return Err(AuthError::Forbidden("TOTP MFA is not enabled".into()));
        }

        let password = password.filter(|p| !p.is_empty());
        let code_trimmed = totp_or_recovery_code.map(str::trim).filter(|s| !s.is_empty());
        let verify_code = |c: &str| -> Result<bool, AuthError> {
            let totp_ok = match user.totp_secret_enc.as_deref() {
                Some(enc) => {
                    providers::totp::verify_encrypted_totp(master_key, &user.id, enc, c, now, user.totp_last_step)?
                        .is_some()
                }
                None => false,
            };
            if totp_ok {
                return Ok(true);
            }
            Ok(providers::totp::match_recovery_code_keyed(master_key, c, &user.recovery_hashes)?.is_some())
        };

        let is_ldap_account = user.password_hash.is_none()
            && user.external_provider.as_deref().is_some_and(|p| p == "ldap" || p.starts_with("ldap:"));

        match (user.password_hash.clone(), is_ldap_account) {
            (Some(stored_hash), _) => {
                #[cfg(feature = "local")]
                {
                    let (Some(pw), Some(code)) = (password, code_trimmed) else {
                        self.emit_audit(
                            AuditEvent::new(AuditEventType::AuthMfaFail, AuditOutcome::Failure)
                                .with_actor(Some(user.id), Some(user.username))
                                .with_method(principal.auth_method)
                                .with_session_id(principal.session_id.clone())
                                .with_ip(ctx.ip_addr.clone())
                                .with_reason("missing_verification_factor_for_mfa_disable"),
                        )
                        .await?;
                        return Err(AuthError::Forbidden(
                            "current password and TOTP or recovery code are required to disable MFA".into(),
                        ));
                    };
                    if !providers::local::verify_password(pw, stored_hash).await? {
                        return self
                            .record_mfa_disable_failure(&user, principal, "invalid_password_for_mfa_disable", now, ctx)
                            .await;
                    }
                    if !verify_code(code)? {
                        return self
                            .record_mfa_disable_failure(&user, principal, "invalid_totp_code_for_mfa_disable", now, ctx)
                            .await;
                    }
                }
                #[cfg(not(feature = "local"))]
                {
                    let _ = (stored_hash, password, code_trimmed);
                    return Err(AuthError::config("local feature is required to verify password for MFA disable"));
                }
            }
            (None, true) => {
                #[cfg(feature = "ldap")]
                {
                    let (Some(pw), Some(code)) = (password, code_trimmed) else {
                        self.emit_audit(
                            AuditEvent::new(AuditEventType::AuthMfaFail, AuditOutcome::Failure)
                                .with_actor(Some(user.id), Some(user.username))
                                .with_method(principal.auth_method)
                                .with_session_id(principal.session_id.clone())
                                .with_ip(ctx.ip_addr.clone())
                                .with_reason("missing_verification_factor_for_mfa_disable"),
                        )
                        .await?;
                        return Err(AuthError::Forbidden(
                            "current LDAP password and TOTP or recovery code are required to disable MFA".into(),
                        ));
                    };
                    let ext_prov = user.external_provider.as_deref().unwrap_or("ldap");
                    let dir_name = ext_prov.strip_prefix("ldap:").unwrap_or("ldap");
                    let Some(ldap) = self.resolve_ldap_provider(dir_name).await? else {
                        self.emit_audit(
                            AuditEvent::new(AuditEventType::AuthMfaFail, AuditOutcome::Failure)
                                .with_actor(Some(user.id), Some(user.username))
                                .with_method(principal.auth_method)
                                .with_session_id(principal.session_id.clone())
                                .with_ip(ctx.ip_addr.clone())
                                .with_reason("ldap_provider_unavailable_for_mfa_disable"),
                        )
                        .await?;
                        return Err(AuthError::provider_unavailable("LDAP provider is unavailable for MFA disable"));
                    };
                    let ldap_user = Self::strip_ldap_collision_suffix(&user.username, ext_prov);
                    let auth_res = match ldap.authenticate_with_reason(ldap_user, &pw).await {
                        Ok(id) => Ok(id),
                        Err((AuthError::InvalidCredentials, ref reason, _))
                            if ldap_user != user.username && reason == "ldap_user_not_found_or_ambiguous" =>
                        {
                            ldap.authenticate_with_reason(&user.username, &pw).await
                        }
                        Err(e) => Err(e),
                    };
                    match auth_res {
                        Ok(id) => {
                            if user.external_sub.as_deref() != Some(id.subject.as_str()) {
                                return self
                                    .record_mfa_disable_failure(
                                        &user,
                                        principal,
                                        "ldap_subject_mismatch_for_mfa_disable",
                                        now,
                                        ctx,
                                    )
                                    .await;
                            }
                        }
                        Err((AuthError::ProviderUnavailable { message, source }, _, _)) => {
                            return Err(AuthError::ProviderUnavailable { message, source });
                        }
                        Err(_) => {
                            return self
                                .record_mfa_disable_failure(
                                    &user,
                                    principal,
                                    "invalid_ldap_password_for_mfa_disable",
                                    now,
                                    ctx,
                                )
                                .await;
                        }
                    }
                    if !verify_code(code)? {
                        return self
                            .record_mfa_disable_failure(&user, principal, "invalid_totp_code_for_mfa_disable", now, ctx)
                            .await;
                    }
                }
                #[cfg(not(feature = "ldap"))]
                {
                    let _ = (password, code_trimmed);
                    return Err(AuthError::config("LDAP feature is required to disable TOTP for an LDAP account"));
                }
            }
            (None, false) => {
                let _ = password;
                let Some(code) = code_trimmed else {
                    self.emit_audit(
                        AuditEvent::new(AuditEventType::AuthMfaFail, AuditOutcome::Failure)
                            .with_actor(Some(user.id), Some(user.username))
                            .with_method(principal.auth_method)
                            .with_session_id(principal.session_id.clone())
                            .with_ip(ctx.ip_addr.clone())
                            .with_reason("missing_mfa_code_for_mfa_disable"),
                    )
                    .await?;
                    return Err(AuthError::Forbidden("TOTP or recovery code is required to disable MFA".into()));
                };
                if !verify_code(code)? {
                    return self
                        .record_mfa_disable_failure(&user, principal, "invalid_totp_code_for_mfa_disable", now, ctx)
                        .await;
                }
            }
        }

        self.users.clear_totp(&user.id).await?;
        if user.failed_attempts > 0 || user.locked_until.is_some() {
            self.users.reset_login_failures(&user.id).await?;
        }

        self.emit_audit(
            AuditEvent::new(AuditEventType::AuthMfaDisabled, AuditOutcome::Success)
                .with_actor(Some(user.id), Some(user.username))
                .with_method(principal.auth_method)
                .with_session_id(principal.session_id.clone())
                .with_ip(ctx.ip_addr.clone())
                .with_detail("action", "self_disable"),
        )
        .await?;
        Ok(())
    }

    #[cfg(feature = "totp")]
    async fn record_mfa_disable_failure(
        &self,
        user: &UserRecord,
        principal: &Principal,
        reason: &str,
        now: i64,
        ctx: &RequestContext,
    ) -> Result<(), AuthError> {
        let (_attempts, locked_until) = self
            .users
            .record_login_failure(
                &user.id,
                now,
                self.config.rate_limit.max_failed_per_account,
                self.config.rate_limit.lockout_secs,
            )
            .await?;
        self.emit_audit(
            AuditEvent::new(AuditEventType::AuthMfaFail, AuditOutcome::Failure)
                .with_actor(Some(user.id.clone()), Some(user.username.clone()))
                .with_method(principal.auth_method)
                .with_session_id(principal.session_id.clone())
                .with_ip(ctx.ip_addr.clone())
                .with_reason(reason),
        )
        .await?;
        if let Some(until) = locked_until {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthLockout, AuditOutcome::Failure)
                    .with_actor(Some(user.id.clone()), Some(user.username.clone()))
                    .with_method(principal.auth_method)
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("max_failed_attempts_exceeded")
                    .with_detail("locked_until", until.to_string()),
            )
            .await?;
            return Err(AuthError::AccountLocked { until_unix: until });
        }
        Err(AuthError::InvalidCredentials)
    }

    /// Administratively resets (disables & wipes) TOTP MFA for `target_user_id`, revokes ALL of
    /// the target user's active sessions, evicts cached sessions, and emits `AUTH_MFA_DISABLED`.
    ///
    /// Callers (host application handlers) MUST verify admin authorization before invoking this.
    /// Rejects API tokens (`AuthMethod::ApiToken`). Returns the number of revoked sessions.
    ///
    /// # Errors
    /// Returns [`AuthError::Forbidden`] if called with an API token or unknown target user,
    /// or [`AuthError::Storage`] on store/audit failure.
    #[cfg(feature = "totp")]
    #[tracing::instrument(skip_all, fields(target_user_id = %target_user_id, actor_id = %actor.user_id))]
    pub async fn admin_reset_totp(
        &self,
        target_user_id: &str,
        actor: &Principal,
        ctx: &RequestContext,
    ) -> Result<u64, AuthError> {
        if actor.is_api_token() {
            return Err(AuthError::Forbidden("API tokens cannot administratively reset MFA".into()));
        }
        let target = self
            .users
            .find_by_id(target_user_id)
            .await?
            .ok_or_else(|| AuthError::Forbidden("target user not found".into()))?;
        let now = crypto::now_unix_secs();
        self.users.clear_totp(&target.id).await?;
        let revoked = self.sessions.revoke_all_user_sessions(&target.id, now).await?;
        self.cache_invalidate_user(&target.id);

        self.emit_audit(
            AuditEvent::new(AuditEventType::AuthMfaDisabled, AuditOutcome::Success)
                .with_actor(Some(actor.user_id.clone()), Some(actor.username.clone()))
                .with_method(actor.auth_method)
                .with_session_id(actor.session_id.clone())
                .with_ip(ctx.ip_addr.clone())
                .with_detail("action", "admin_reset")
                .with_detail("target_user_id", target.id)
                .with_detail("target_username", target.username)
                .with_detail("revoked_sessions", revoked.to_string()),
        )
        .await?;
        Ok(revoked)
    }

    /// Completes 2-step MFA verification (`POST /auth/mfa/verify`) using either a 6-digit TOTP code
    /// or a one-time recovery code (`XXXX-XXXX`), issuing a fresh rotated session with `Amr::Otp` or `Amr::RecoveryCode`.
    ///
    /// # Errors
    /// Returns [`AuthError`] on rate-limiting, invalid/expired challenge, invalid/replayed code,
    /// lockout, or store/audit failure.
    #[cfg(feature = "totp")]
    #[expect(
        clippy::too_many_lines,
        reason = "atomic 2-step MFA challenge consumption, factor verification, lockout, and issuance"
    )]
    #[tracing::instrument(skip_all)]
    pub async fn verify_mfa(
        &self,
        challenge_token: &str,
        code: &str,
        ctx: &RequestContext,
    ) -> Result<IssuedSession, AuthError> {
        let now = crypto::now_unix_secs();
        self.check_ip_rate_limit(ctx, now)?;

        let master_key =
            self.master_key.as_ref().ok_or_else(|| AuthError::config("MasterKey is required for TOTP verification"))?;

        // [H-CORE-5 + M1] Hash challenge_token before lookup AND atomically increment attempts
        // BEFORE verifying the code so parallel requests cannot bypass MAX_MFA_ATTEMPTS_PER_CHALLENGE.
        let storage_key = sha256_hex(challenge_token.as_bytes());
        let Some((raw, attempt)) = self
            .challenges
            .increment_challenge_attempts(&storage_key, MFA_CHALLENGE_KIND, MAX_MFA_ATTEMPTS_PER_CHALLENGE)
            .await?
        else {
            return Err(AuthError::InvalidChallenge);
        };
        let pending: PendingMfaChallenge = serde_json::from_value(raw).map_err(|_| AuthError::InvalidChallenge)?;

        let user = self.users.find_by_id(&pending.user_id).await?.ok_or(AuthError::InvalidChallenge)?;
        if user.disabled || !user.totp_enabled {
            if attempt < MAX_MFA_ATTEMPTS_PER_CHALLENGE {
                let _ = self.challenges.consume_challenge_once(&storage_key, MFA_CHALLENGE_KIND).await;
            }
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthMfaFail, AuditOutcome::Failure)
                    .with_actor(Some(user.id), Some(user.username))
                    .with_method(pending.auth_method)
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason(if user.disabled { "account_disabled" } else { "totp_not_enabled" }),
            )
            .await?;
            return Err(AuthError::Unauthorized);
        }
        if let Some(until) = user.locked_until
            && now < until
        {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthMfaFail, AuditOutcome::Failure)
                    .with_actor(Some(user.id), Some(user.username))
                    .with_method(pending.auth_method)
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("account_locked"),
            )
            .await?;
            return Err(AuthError::AccountLocked { until_unix: until });
        }

        enum MfaFactorCandidate {
            Totp(i64),
            Recovery(String),
        }

        let mut candidate: Option<MfaFactorCandidate> = None;
        if let Some(enc) = user.totp_secret_enc.as_deref()
            && let Some(step) =
                providers::totp::verify_encrypted_totp(master_key, &user.id, enc, code, now, user.totp_last_step)?
        {
            candidate = Some(MfaFactorCandidate::Totp(step));
        }
        if candidate.is_none()
            && let Some(matched_entry) =
                providers::totp::match_recovery_code_keyed(master_key, code, &user.recovery_hashes)?
        {
            candidate = Some(MfaFactorCandidate::Recovery(matched_entry));
        }

        let mut verified_amr: Option<Amr> = None;
        if let Some(factor) = candidate {
            // Atomically consume the pending MFA challenge BEFORE burning the one-time factor
            // so a losing concurrent request can NEVER destroy a valid recovery code!
            if attempt < MAX_MFA_ATTEMPTS_PER_CHALLENGE {
                let consumed = self.challenges.consume_challenge_once(&storage_key, MFA_CHALLENGE_KIND).await?;
                if consumed.is_none() {
                    return Err(AuthError::InvalidChallenge);
                }
            }
            match factor {
                MfaFactorCandidate::Totp(step) => {
                    if self.users.update_totp_last_step(&user.id, step).await? {
                        verified_amr = Some(Amr::Otp);
                    }
                }
                MfaFactorCandidate::Recovery(entry) => {
                    if self.users.consume_recovery_hash(&user.id, &entry).await? {
                        verified_amr = Some(Amr::RecoveryCode);
                    }
                }
            }
        }

        let Some(mfa_amr) = verified_amr else {
            let (_attempts, locked_until) = self
                .users
                .record_login_failure(
                    &user.id,
                    now,
                    self.config.rate_limit.max_failed_per_account,
                    self.config.rate_limit.lockout_secs,
                )
                .await?;
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthMfaFail, AuditOutcome::Failure)
                    .with_actor(Some(user.id.clone()), Some(user.username.clone()))
                    .with_method(pending.auth_method)
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("invalid_or_replayed_mfa_code"),
            )
            .await?;
            if let Some(until) = locked_until {
                self.emit_audit(
                    AuditEvent::new(AuditEventType::AuthLockout, AuditOutcome::Failure)
                        .with_actor(Some(user.id), Some(user.username))
                        .with_method(pending.auth_method)
                        .with_ip(ctx.ip_addr.clone())
                        .with_reason("max_failed_attempts_exceeded")
                        .with_detail("locked_until", until.to_string()),
                )
                .await?;
                return Err(AuthError::AccountLocked { until_unix: until });
            }
            return Err(AuthError::InvalidCredentials);
        };

        if user.failed_attempts > 0 || user.locked_until.is_some() {
            self.users.reset_login_failures(&user.id).await?;
        }

        let mut amr = pending.initial_amr;
        amr.push(mfa_amr);

        let subject = if matches!(pending.auth_method, AuthMethod::Ldap | AuthMethod::Oidc | AuthMethod::Saml) {
            user.external_sub.clone().unwrap_or_else(|| user.id.clone())
        } else {
            user.id.clone()
        };

        let amr_verified_at: BTreeMap<Amr, i64> = amr.iter().copied().map(|a| (a, now)).collect();
        let issued = self
            .issue_session_with_metadata(
                &user,
                pending.auth_method,
                amr,
                amr_verified_at,
                subject,
                BTreeMap::new(),
                pending.provider_name,
                None,
                ctx,
                now,
            )
            .await?;

        self.emit_audit_or_revoke_session(
            AuditEvent::new(AuditEventType::AuthMfaOk, AuditOutcome::Success)
                .with_actor(Some(user.id), Some(user.username))
                .with_method(pending.auth_method)
                .with_session_id(issued.session.session_id.clone())
                .with_ip(ctx.ip_addr.clone())
                .with_detail("mfa_amr", mfa_amr.as_str()),
            &issued.session.session_id,
        )
        .await?;

        Ok(issued)
    }

    #[cfg(feature = "ldap")]
    fn ldap_external_provider_key(name: &str) -> String {
        if name == "ldap" { "ldap".to_owned() } else { format!("ldap:{name}") }
    }

    #[cfg(all(feature = "ldap", feature = "totp"))]
    fn strip_ldap_collision_suffix<'a>(username: &'a str, ext_prov: &str) -> &'a str {
        fn strip_for_tag<'a>(username: &'a str, tag: &str) -> Option<&'a str> {
            if tag.is_empty() {
                return None;
            }
            let exact_marker = format!("@{tag}");
            if let Some(base) = username.strip_suffix(&exact_marker)
                && !base.is_empty()
            {
                return Some(base);
            }
            let suffixed_marker = format!("@{tag}_");
            if let Some(pos) = username.rfind(&suffixed_marker) {
                let base = &username[..pos];
                let suffix = &username[pos + suffixed_marker.len()..];
                if !base.is_empty() && suffix.len() == 8 && suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Some(base);
                }
            }
            None
        }

        if let Some(base) = strip_for_tag(username, ext_prov) {
            return base;
        }
        if let Some(dir_name) = ext_prov.strip_prefix("ldap:")
            && let Some(base) = strip_for_tag(username, dir_name)
        {
            return base;
        }
        username
    }

    #[cfg(all(feature = "ldap", feature = "axum"))]
    pub(crate) async fn has_ldap_providers(&self) -> Result<bool, AuthError> {
        if !self.ldap_providers.is_empty() {
            return Ok(true);
        }
        if let Some(resolver) = &self.ldap_resolver {
            return Ok(!resolver.list_ldap_providers().await?.is_empty());
        }
        Ok(false)
    }

    /// LDAP / Active Directory authentication trying all statically registered and dynamically
    /// resolved directories in order, with automatic scoped local user sync.
    ///
    /// # Errors
    /// Returns [`AuthError`] on rate-limiting, unconfigured LDAP, invalid credentials, lockout,
    /// [`AuthError::MfaRequired`], or directory/store failure.
    #[cfg(feature = "ldap")]
    #[tracing::instrument(skip_all)]
    pub async fn login_ldap(
        &self,
        username: &str,
        password: SecretString,
        ctx: &RequestContext,
    ) -> Result<IssuedSession, AuthError> {
        let now = crypto::now_unix_secs();
        self.check_ip_rate_limit(ctx, now)?;
        self.login_ldap_inner(username, password, ctx, now).await
    }

    #[cfg(feature = "ldap")]
    pub(crate) async fn login_ldap_inner(
        &self,
        username: &str,
        password: SecretString,
        ctx: &RequestContext,
        now: i64,
    ) -> Result<IssuedSession, AuthError> {
        let providers = self.list_all_ldap_providers().await?;
        if providers.is_empty() {
            return Err(AuthError::config("LDAP provider is not configured"));
        }
        let total = providers.len();
        for (idx, (name, provider)) in providers.into_iter().enumerate() {
            let has_next = idx + 1 < total;
            match self.login_ldap_with_provider(&name, &provider, username, &password, ctx, now, has_next).await {
                Ok(session) => return Ok(session),
                Err((AuthError::InvalidCredentials, true)) if has_next => {}
                Err((err, _)) => return Err(err),
            }
        }
        Err(AuthError::InvalidCredentials)
    }

    /// LDAP / Active Directory authentication targeting a specific named directory (`LdapConfig::name`).
    ///
    /// # Errors
    /// Returns [`AuthError::Forbidden`] if `provider_name` is unknown, or any error from directory authentication.
    #[cfg(feature = "ldap")]
    #[tracing::instrument(skip_all, fields(provider = %provider_name))]
    pub async fn login_ldap_provider(
        &self,
        provider_name: &str,
        username: &str,
        password: SecretString,
        ctx: &RequestContext,
    ) -> Result<IssuedSession, AuthError> {
        let now = crypto::now_unix_secs();
        self.check_ip_rate_limit(ctx, now)?;
        match self.login_ldap_provider_if_exists(provider_name, username, password, ctx, now).await? {
            Some(issued) => Ok(issued),
            None => Err(AuthError::Forbidden("unknown LDAP provider".into())),
        }
    }

    #[cfg(feature = "ldap")]
    pub(crate) async fn login_ldap_provider_if_exists(
        &self,
        provider_name: &str,
        username: &str,
        password: SecretString,
        ctx: &RequestContext,
        now: i64,
    ) -> Result<Option<IssuedSession>, AuthError> {
        let Some(provider) = self.resolve_ldap_provider(provider_name).await? else {
            return Ok(None);
        };
        let issued = self
            .login_ldap_with_provider(provider_name, &provider, username, &password, ctx, now, false)
            .await
            .map_err(|(err, _)| err)?;
        Ok(Some(issued))
    }

    /// Returns `Err((auth_error, can_fallback_to_local))` so multi-LDAP and `login_ldap_or_local`
    /// only fall back on genuine directory misses (`ldap_user_not_found_or_ambiguous`), never on
    /// `invalid_password`, disabled accounts, JIT denials, or group denials.
    #[cfg(feature = "ldap")]
    #[expect(clippy::too_many_arguments, reason = "internal multi-directory LDAP login helper")]
    #[expect(
        clippy::too_many_lines,
        reason = "LDAP lockout pre-check, bind, profile upsert, MFA check, and session issuance"
    )]
    async fn login_ldap_with_provider(
        &self,
        provider_name: &str,
        provider: &providers::ldap::LdapProvider,
        username: &str,
        password: &SecretString,
        ctx: &RequestContext,
        now: i64,
        suppress_miss_audit: bool,
    ) -> Result<IssuedSession, (AuthError, bool)> {
        let ext_provider = Self::ldap_external_provider_key(provider_name);

        // Pre-check local lockout / disabled state for an existing LDAP account BEFORE hitting the DC.
        // Also check `"{username}@{ext_provider}"` when a local account occupies the bare `username`,
        // preventing lockout bypass on `alice` / `alice@ldap` collisions.
        let existing_ldap = match self.users.find_by_username(username).await.map_err(|e| (e, false))? {
            Some(u) if u.external_provider.as_deref() == Some(ext_provider.as_str()) => Some(u),
            Some(_) | None => self
                .users
                .find_by_username(&format!("{username}@{ext_provider}"))
                .await
                .map_err(|e| (e, false))?
                .filter(|u| u.external_provider.as_deref() == Some(ext_provider.as_str())),
        };
        if let Some(existing_local) = &existing_ldap {
            if existing_local.disabled {
                self.emit_audit(
                    AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                        .with_actor(Some(existing_local.id.clone()), Some(existing_local.username.clone()))
                        .with_method(AuthMethod::Ldap)
                        .with_ip(ctx.ip_addr.clone())
                        .with_detail("provider", provider_name)
                        .with_reason("account_disabled"),
                )
                .await
                .map_err(|e| (e, false))?;
                return Err((AuthError::InvalidCredentials, false));
            }
            if let Some(until) = existing_local.locked_until
                && now < until
            {
                self.emit_audit(
                    AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                        .with_actor(Some(existing_local.id.clone()), Some(existing_local.username.clone()))
                        .with_method(AuthMethod::Ldap)
                        .with_ip(ctx.ip_addr.clone())
                        .with_detail("provider", provider_name)
                        .with_reason("account_locked"),
                )
                .await
                .map_err(|e| (e, false))?;
                return Err((AuthError::AccountLocked { until_unix: until }, false));
            }
        }

        let identity = match provider.authenticate_with_reason(username, password).await {
            Ok(id) => id,
            Err((err, reason, maybe_subject)) => {
                // Resolve exact LDAP user via immutable subject if username lookup missed (e.g., collision suffix).
                let target_ldap = match (&existing_ldap, maybe_subject.as_deref()) {
                    (Some(u), _) => Some(u.clone()),
                    (None, Some(sub)) => {
                        self.users.find_by_external_sub(&ext_provider, sub).await.map_err(|e| (e, false))?
                    }
                    (None, None) => None,
                };

                // Record failed LDAP password attempt against existing LDAP user for local lockout defense.
                if matches!(err, AuthError::InvalidCredentials)
                    && reason == "invalid_password"
                    && let Some(existing_local) = &target_ldap
                {
                    let (_attempts, locked_until) = self
                        .users
                        .record_login_failure(
                            &existing_local.id,
                            now,
                            self.config.rate_limit.max_failed_per_account,
                            self.config.rate_limit.lockout_secs,
                        )
                        .await
                        .map_err(|e| (e, false))?;
                    if let Some(until) = locked_until {
                        self.emit_audit(
                            AuditEvent::new(AuditEventType::AuthLockout, AuditOutcome::Failure)
                                .with_actor(Some(existing_local.id.clone()), Some(existing_local.username.clone()))
                                .with_method(AuthMethod::Ldap)
                                .with_ip(ctx.ip_addr.clone())
                                .with_detail("provider", provider_name)
                                .with_reason("max_failed_attempts_exceeded")
                                .with_detail("locked_until", until.to_string()),
                        )
                        .await
                        .map_err(|e| (e, false))?;
                        return Err((AuthError::AccountLocked { until_unix: until }, false));
                    }
                }
                // Strictly allow fallback to next directory / local password ONLY when LDAP reported user not found / ambiguous!
                let can_fallback = target_ldap.is_none()
                    && matches!(err, AuthError::InvalidCredentials)
                    && reason == "ldap_user_not_found_or_ambiguous";
                if !(suppress_miss_audit && can_fallback) {
                    self.emit_audit(
                        AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                            .with_actor(
                                target_ldap.as_ref().map(|u| u.id.clone()),
                                Some(target_ldap.as_ref().map_or_else(|| username.to_owned(), |u| u.username.clone())),
                            )
                            .with_method(AuthMethod::Ldap)
                            .with_ip(ctx.ip_addr.clone())
                            .with_detail("provider", provider_name)
                            .with_reason(reason),
                    )
                    .await
                    .map_err(|e| (e, false))?;
                }
                return Err((err, can_fallback));
            }
        };

        let managed_keys: Vec<String> = provider.config().attribute_map.keys().cloned().collect();
        let user = self
            .upsert_external_user(
                &ext_provider,
                &identity.subject,
                &identity.username,
                identity.display_name,
                identity.email,
                identity.groups,
                &managed_keys,
                identity.attributes,
                provider.config().allow_jit_provisioning,
                now,
                AuthMethod::Ldap,
                ctx,
            )
            .await
            .map_err(|e| (e, false))?;

        if let Some(until) = user.locked_until
            && now < until
        {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                    .with_actor(Some(user.id), Some(user.username))
                    .with_method(AuthMethod::Ldap)
                    .with_ip(ctx.ip_addr.clone())
                    .with_detail("provider", provider_name)
                    .with_reason("account_locked"),
            )
            .await
            .map_err(|e| (e, false))?;
            return Err((AuthError::AccountLocked { until_unix: until }, false));
        }

        #[cfg(not(feature = "totp"))]
        if user.totp_enabled {
            return Err((
                AuthError::config("user has TOTP MFA enabled but crate was built without feature 'totp'"),
                false,
            ));
        }

        #[cfg(feature = "totp")]
        if user.totp_enabled {
            let challenge_token = self
                .create_mfa_challenge(&user.id, AuthMethod::Ldap, vec![Amr::Pwd], Some(provider_name.to_owned()))
                .await
                .map_err(|e| (e, false))?;
            return Err((AuthError::MfaRequired { challenge_token }, false));
        }

        if user.failed_attempts > 0 || user.locked_until.is_some() {
            self.users.reset_login_failures(&user.id).await.map_err(|e| (e, false))?;
        }

        let amr = vec![Amr::Pwd];
        let amr_verified_at: BTreeMap<Amr, i64> = amr.iter().copied().map(|a| (a, now)).collect();
        let issued = self
            .issue_session_with_metadata(
                &user,
                AuthMethod::Ldap,
                amr,
                amr_verified_at,
                identity.subject,
                BTreeMap::new(),
                Some(provider_name.to_owned()),
                None,
                ctx,
                now,
            )
            .await
            .map_err(|e| (e, false))?;

        self.emit_audit_or_revoke_session(
            AuditEvent::new(AuditEventType::AuthLoginOk, AuditOutcome::Success)
                .with_actor(Some(user.id), Some(user.username))
                .with_method(AuthMethod::Ldap)
                .with_session_id(issued.session.session_id.clone())
                .with_ip(ctx.ip_addr.clone())
                .with_detail("provider", provider_name),
            &issued.session.session_id,
        )
        .await
        .map_err(|e| (e, false))?;

        Ok(issued)
    }

    /// Returns the configured challenge TTL for a static or dynamically resolved OIDC provider,
    /// or `Ok(None)` if unknown.
    #[cfg(all(feature = "oidc", feature = "axum"))]
    pub(crate) async fn oidc_provider_challenge_ttl_secs(&self, provider_name: &str) -> Result<Option<i64>, AuthError> {
        Ok(self.resolve_oidc_provider(provider_name).await?.map(|p| p.config().challenge_ttl_secs))
    }

    /// Emits an `AUTH_LOGIN_FAIL` audit event for an OIDC flow failure (e.g., `IdP` error redirect or state cookie mismatch).
    #[cfg(all(feature = "oidc", feature = "axum"))]
    pub(crate) async fn audit_oidc_failure(
        &self,
        provider_name: &str,
        reason: &str,
        idp_error: Option<&str>,
        ctx: &RequestContext,
    ) -> Result<(), AuthError> {
        let mut ev = AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
            .with_method(AuthMethod::Oidc)
            .with_ip(ctx.ip_addr.clone())
            .with_detail("provider", provider_name)
            .with_reason(reason);
        if let Some(err) = idp_error {
            ev = ev.with_detail("idp_error", err);
        }
        self.emit_audit(ev).await
    }

    /// Consumes and discards a pending OIDC `state` challenge strictly scoped to `provider_name`.
    #[cfg(all(feature = "oidc", feature = "axum"))]
    pub(crate) async fn discard_oidc_state(&self, provider_name: &str, state: &str) -> Result<(), AuthError> {
        if state.trim().is_empty() {
            return Ok(());
        }
        let storage_key = providers::oidc::oidc_state_storage_key(state);
        let kind = providers::oidc::oidc_challenge_kind(provider_name);
        let _ = self.challenges.consume_challenge_once(&storage_key, &kind).await?;
        Ok(())
    }

    /// Builds an OIDC RP-Initiated Logout URL for `provider_name` if the `IdP` exposes `end_session_endpoint`
    /// (or has an explicit `end_session_endpoint_override`).
    ///
    /// # Errors
    /// Returns [`AuthError::Forbidden`] if `provider_name` is unknown, or [`AuthError::ProviderUnavailable`]
    /// if discovery fails.
    #[cfg(feature = "oidc")]
    pub async fn build_oidc_logout_url(
        &self,
        provider_name: &str,
        id_token_hint: Option<&str>,
        post_logout_redirect_uri: Option<&str>,
    ) -> Result<Option<String>, AuthError> {
        let provider = self
            .resolve_oidc_provider(provider_name)
            .await?
            .ok_or_else(|| AuthError::Forbidden("unknown OIDC provider".into()))?;
        provider.build_logout_url(id_token_hint, post_logout_redirect_uri).await
    }

    /// Starts an OIDC Authorization Code + PKCE S256 login flow for `provider_name`.
    ///
    /// # Errors
    /// Returns [`AuthError::Forbidden`] if `provider_name` is unknown, or [`AuthError`] on discovery/store failure.
    #[cfg(feature = "oidc")]
    #[tracing::instrument(skip_all, fields(provider = %provider_name))]
    pub async fn start_oidc_login(
        &self,
        provider_name: &str,
        redirect_to: Option<String>,
    ) -> Result<providers::oidc::OidcStartResult, AuthError> {
        let provider = self
            .resolve_oidc_provider(provider_name)
            .await?
            .ok_or_else(|| AuthError::Forbidden("unknown OIDC provider".into()))?;
        provider.start_login(self.challenges.as_ref(), redirect_to).await
    }

    /// Completes an OIDC callback, upserts the federated user (checking `disabled`, `locked_until`,
    /// `allow_jit_provisioning`, and optionally enforcing local TOTP MFA when
    /// `AuthConfig::enforce_local_mfa_for_oidc` is `true`), persists `provider_name` and an
    /// AEAD-encrypted `id_token_hint` (when `MasterKey` is configured), and issues a rotated session
    /// with `Amr::Sso`.
    ///
    /// # Errors
    /// Returns [`AuthError`] on rate-limiting, unknown provider, invalid state/token, lockout,
    /// [`AuthError::MfaRequired`], or store/audit failure.
    #[cfg(feature = "oidc")]
    #[tracing::instrument(skip_all, fields(provider = %provider_name))]
    pub async fn complete_oidc_callback(
        &self,
        provider_name: &str,
        code: &str,
        state: &str,
        ctx: &RequestContext,
    ) -> Result<(IssuedSession, Option<String>), AuthError> {
        let now = crypto::now_unix_secs();
        self.check_ip_rate_limit(ctx, now)?;
        self.complete_oidc_callback_inner(provider_name, code, state, ctx, now).await
    }

    #[cfg(feature = "oidc")]
    pub(crate) async fn complete_oidc_callback_inner(
        &self,
        provider_name: &str,
        code: &str,
        state: &str,
        ctx: &RequestContext,
        now: i64,
    ) -> Result<(IssuedSession, Option<String>), AuthError> {
        let provider = self
            .resolve_oidc_provider(provider_name)
            .await?
            .ok_or_else(|| AuthError::Forbidden("unknown OIDC provider".into()))?;

        let identity = match provider.complete_callback(self.challenges.as_ref(), code, state).await {
            Ok(id) => id,
            Err(err) => {
                self.emit_audit(
                    AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                        .with_method(AuthMethod::Oidc)
                        .with_ip(ctx.ip_addr.clone())
                        .with_detail("provider", provider_name)
                        .with_reason(format!("oidc_callback_failed: {err}")),
                )
                .await?;
                return Err(err);
            }
        };

        let ext_provider = format!("oidc:{provider_name}");
        let managed_keys: Vec<String> = provider.config().attribute_claims.keys().cloned().collect();
        let user = self
            .upsert_external_user(
                &ext_provider,
                &identity.subject,
                &identity.username,
                identity.display_name,
                identity.email,
                identity.groups,
                &managed_keys,
                identity.attributes,
                provider.config().allow_jit_provisioning,
                now,
                AuthMethod::Oidc,
                ctx,
            )
            .await?;

        if let Some(until) = user.locked_until
            && now < until
        {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                    .with_actor(Some(user.id), Some(user.username))
                    .with_method(AuthMethod::Oidc)
                    .with_ip(ctx.ip_addr.clone())
                    .with_detail("provider", provider_name)
                    .with_reason("account_locked"),
            )
            .await?;
            return Err(AuthError::AccountLocked { until_unix: until });
        }

        if self.config.enforce_local_mfa_for_oidc && user.totp_enabled {
            #[cfg(not(feature = "totp"))]
            return Err(AuthError::config(
                "enforce_local_mfa_for_oidc is enabled for a TOTP user, but crate was built without feature 'totp'",
            ));

            #[cfg(feature = "totp")]
            {
                let challenge_token = self
                    .create_mfa_challenge(&user.id, AuthMethod::Oidc, vec![Amr::Sso], Some(provider_name.to_owned()))
                    .await?;
                return Err(AuthError::MfaRequired { challenge_token });
            }
        }

        let amr = vec![Amr::Sso];
        let amr_verified_at: BTreeMap<Amr, i64> = amr.iter().copied().map(|a| (a, now)).collect();
        let issued = self
            .issue_session_with_metadata(
                &user,
                AuthMethod::Oidc,
                amr,
                amr_verified_at,
                identity.subject,
                BTreeMap::new(),
                Some(provider_name.to_owned()),
                Some(identity.id_token_raw.expose()),
                ctx,
                now,
            )
            .await?;

        self.emit_audit_or_revoke_session(
            AuditEvent::new(AuditEventType::AuthLoginOk, AuditOutcome::Success)
                .with_actor(Some(user.id), Some(user.username))
                .with_method(AuthMethod::Oidc)
                .with_session_id(issued.session.session_id.clone())
                .with_ip(ctx.ip_addr.clone())
                .with_detail("provider", provider_name),
            &issued.session.session_id,
        )
        .await?;

        Ok((issued, identity.redirect_to))
    }

    #[cfg(any(feature = "oidc", feature = "ldap", feature = "saml"))]
    #[expect(clippy::too_many_arguments, reason = "internal federated user upsert helper")]
    async fn upsert_external_user(
        &self,
        provider: &str,
        sub: &str,
        username: &str,
        display_name: Option<String>,
        email: Option<String>,
        groups: std::collections::BTreeSet<String>,
        managed_attr_keys: &[String],
        attributes: BTreeMap<String, String>,
        allow_jit_provisioning: bool,
        now: i64,
        auth_method: AuthMethod,
        ctx: &RequestContext,
    ) -> Result<UserRecord, AuthError> {
        if let Some(existing) = self.users.find_by_external_sub(provider, sub).await? {
            if existing.disabled {
                self.emit_audit(
                    AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                        .with_actor(Some(existing.id), Some(existing.username))
                        .with_method(auth_method)
                        .with_ip(ctx.ip_addr.clone())
                        .with_reason("account_disabled"),
                )
                .await?;
                return Err(AuthError::InvalidCredentials);
            }
            // [H-CORE-4] Scoped profile sync: NEVER overwrites disabled/roles/totp_*/recovery_hashes/lockout!
            let Some(synced) = self
                .users
                .sync_external_profile(&existing.id, display_name, email, groups, managed_attr_keys, attributes)
                .await?
            else {
                self.emit_audit(
                    AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                        .with_actor(Some(existing.id), Some(existing.username))
                        .with_method(auth_method)
                        .with_ip(ctx.ip_addr.clone())
                        .with_reason("account_disabled"),
                )
                .await?;
                return Err(AuthError::InvalidCredentials);
            };
            return Ok(synced);
        }

        if !allow_jit_provisioning {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                    .with_actor(None, Some(username.to_owned()))
                    .with_method(auth_method)
                    .with_ip(ctx.ip_addr.clone())
                    .with_detail("provider", provider)
                    .with_reason("jit_provisioning_disabled"),
            )
            .await?;
            return Err(AuthError::Forbidden("user account is not provisioned".into()));
        }

        let final_username = if self.users.find_by_username(username).await?.is_some() {
            format!("{username}@{provider}")
        } else {
            username.to_owned()
        };

        let mut user = UserRecord::new(Uuid::new_v4().to_string(), final_username, now);
        user.external_provider = Some(provider.to_owned());
        user.external_sub = Some(sub.to_owned());
        user.display_name = display_name.clone();
        user.email = email.clone();
        user.groups = groups.clone();
        user.attributes = attributes.clone();

        match self.users.create_user(user.clone()).await {
            Ok(()) => Ok(user),
            Err(create_err) => {
                // Concurrent first-login race on (provider, sub) OR username collision with another account.
                if let Some(existing) = self.users.find_by_external_sub(provider, sub).await? {
                    if existing.disabled {
                        self.emit_audit(
                            AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                                .with_actor(Some(existing.id), Some(existing.username))
                                .with_method(auth_method)
                                .with_ip(ctx.ip_addr.clone())
                                .with_reason("account_disabled"),
                        )
                        .await?;
                        return Err(AuthError::InvalidCredentials);
                    }
                    let Some(synced) = self
                        .users
                        .sync_external_profile(&existing.id, display_name, email, groups, managed_attr_keys, attributes)
                        .await?
                    else {
                        self.emit_audit(
                            AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                                .with_actor(Some(existing.id), Some(existing.username))
                                .with_method(auth_method)
                                .with_ip(ctx.ip_addr.clone())
                                .with_reason("account_disabled"),
                        )
                        .await?;
                        return Err(AuthError::InvalidCredentials);
                    };
                    return Ok(synced);
                }
                if self.users.find_by_username(&user.username).await?.is_some() {
                    let suffix = &Uuid::new_v4().simple().to_string()[..8];
                    user.id = Uuid::new_v4().to_string();
                    user.username = format!("{username}@{provider}_{suffix}");
                    self.users.create_user(user.clone()).await?;
                    return Ok(user);
                }
                Err(create_err)
            }
        }
    }

    /// Verifies a Kazakhstan NCA RK CMS document signature (`SignOnly` key usage policy)
    /// without creating a login session. Enforces payload match, certificate validity window,
    /// `SignOnly` key usage, revocation, mod-11 IIN/BIN validation, BIN allowlist, and emits audit.
    ///
    /// # Errors
    /// Returns [`AuthError`] on rate-limiting, unconfigured KZ backend, signature/policy rejection,
    /// or verifier/audit failure.
    #[cfg(feature = "kz")]
    #[tracing::instrument(skip_all)]
    pub async fn verify_kz_document_signature(
        &self,
        cms_base64: &str,
        expected_payload: &[u8],
        ctx: &RequestContext,
    ) -> Result<providers::kz::KzVerifiedCert, AuthError> {
        let now = crypto::now_unix_secs();
        self.check_ip_rate_limit(ctx, now)?;

        let (cfg, verifier) =
            self.kz_backend.as_ref().ok_or_else(|| AuthError::config("KZ EDS provider is not configured"))?;
        let opts = cfg.sign_verify_options();

        let cert = match verifier.verify_cms(cms_base64, expected_payload, opts).await {
            Ok(c) => c,
            Err(err) => {
                let reason = match &err {
                    AuthError::KzEdsRejected { code, reason } => format!("{}: {reason}", code.as_str()),
                    other => format!("verifier_error: {other}"),
                };
                self.emit_audit(
                    AuditEvent::new(AuditEventType::AuthKzEdsFail, AuditOutcome::Failure)
                        .with_method(AuthMethod::KzEds)
                        .with_ip(ctx.ip_addr.clone())
                        .with_detail("flow", "document_sign")
                        .with_reason(reason),
                )
                .await?;
                return Err(err);
            }
        };

        let build_reject_event = |code: KzRejectCode, reason: &str, cert_serial: &str, iin: &str| {
            let mut ev = AuditEvent::new(AuditEventType::AuthKzEdsFail, AuditOutcome::Failure)
                .with_method(AuthMethod::KzEds)
                .with_ip(ctx.ip_addr.clone())
                .with_detail("flow", "document_sign")
                .with_detail("cert_serial", cert_serial)
                .with_reason(format!("{}: {reason}", code.as_str()));
            if let Some(iin_key) = &cfg.iin_attribute {
                ev = ev.with_actor_attribute(iin_key.clone(), iin);
            }
            ev
        };

        let reject_reason: Option<(KzRejectCode, &'static str)> =
            if !crypto::ct_eq(&cert.payload_bytes, expected_payload) {
                Some((
                    KzRejectCode::PayloadMismatch,
                    "signed document CMS payload does not match expected document bytes",
                ))
            } else if now < cert.not_before || now > cert.not_after {
                Some((KzRejectCode::CertificateExpired, "signing certificate is expired or not yet valid"))
            } else if !cert.key_usage.satisfies(providers::kz::KzKeyUsagePolicy::SignOnly) {
                Some((KzRejectCode::InvalidKeyUsage, "signing certificate does not satisfy SignOnly key usage policy"))
            } else if opts.revocation_required() && !cert.revocation_checked {
                Some((
                    KzRejectCode::RevocationCheckFailed,
                    "signing certificate revocation status was not verified (fail-closed)",
                ))
            } else if !providers::kz::iin_bin::is_valid_iin(&cert.iin) {
                Some((KzRejectCode::InvalidIinBin, "signing certificate IIN failed mod-11 validation"))
            } else if cert.bin.as_deref().is_some_and(|bin| !providers::kz::iin_bin::is_valid_bin(bin)) {
                Some((KzRejectCode::InvalidIinBin, "signing certificate BIN failed mod-11 validation"))
            } else if !cfg.allowed_bins.is_empty() && !cert.bin.as_ref().is_some_and(|b| cfg.allowed_bins.contains(b)) {
                Some((KzRejectCode::BinNotAllowed, "signing certificate BIN is not in allowed_bins"))
            } else {
                None
            };
        if let Some((code, reason)) = reject_reason {
            self.emit_audit(build_reject_event(code, reason, &cert.cert_serial, &cert.iin)).await?;
            return Err(AuthError::KzEdsRejected { code, reason: reason.to_owned() });
        }

        let mut ev = AuditEvent::new(AuditEventType::AuthKzEdsOk, AuditOutcome::Success)
            .with_method(AuthMethod::KzEds)
            .with_ip(ctx.ip_addr.clone())
            .with_detail("flow", "document_sign")
            .with_detail("cert_serial", cert.cert_serial.clone());
        if let Some(iin_key) = &cfg.iin_attribute {
            ev = ev.with_actor_attribute(iin_key.clone(), cert.iin.clone());
        }
        if let Some(bin_key) = &cfg.bin_attribute
            && let Some(bin) = &cert.bin
        {
            ev = ev.with_actor_attribute(bin_key.clone(), bin.clone());
        }
        self.emit_audit(ev).await?;
        Ok(cert)
    }

    /// Issues an `NCALayer` / `OpenNCALayer` desktop login challenge (`POST /auth/kz/ncalayer/challenge`).
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] / [`AuthError::Forbidden`] if KZ `NCALayer` is unconfigured or disabled,
    /// or [`AuthError::Storage`] on store failure.
    #[cfg(feature = "kz")]
    pub async fn kz_ncalayer_challenge(&self) -> Result<providers::kz::ncalayer::NcaLayerChallengeResponse, AuthError> {
        let (cfg, _) =
            self.kz_backend.as_ref().ok_or_else(|| AuthError::config("KZ EDS provider is not configured"))?;
        if !cfg.enable_ncalayer {
            return Err(AuthError::Forbidden("KZ NCALayer login is disabled".into()));
        }
        providers::kz::ncalayer::create_ncalayer_challenge(cfg, self.challenges.as_ref()).await
    }

    /// Verifies a signed `NCALayer` CMS response and issues a rotated session (`POST /auth/kz/ncalayer/verify`).
    ///
    /// # Errors
    /// Returns [`AuthError`] on rate-limiting, disabled/unconfigured KZ backend, invalid challenge/CMS,
    /// or store/audit failure.
    #[cfg(feature = "kz")]
    #[tracing::instrument(skip_all)]
    pub async fn kz_ncalayer_verify(
        &self,
        challenge_id: &str,
        cms_b64: &str,
        ctx: &RequestContext,
    ) -> Result<IssuedSession, AuthError> {
        let now = crypto::now_unix_secs();
        self.check_ip_rate_limit(ctx, now)?;

        let (cfg, verifier) =
            self.kz_backend.as_ref().ok_or_else(|| AuthError::config("KZ EDS provider is not configured"))?;
        if !cfg.enable_ncalayer {
            return Err(AuthError::Forbidden("KZ NCALayer login is disabled".into()));
        }

        let (user, cert, extra_attrs) = providers::kz::ncalayer::verify_ncalayer_cms(
            cfg,
            verifier.as_ref(),
            self.challenges.as_ref(),
            self.users.as_ref(),
            self.audit.as_ref(),
            self.config.require_durable_audit,
            challenge_id,
            cms_b64,
            ctx,
        )
        .await?;

        let issued = self
            .issue_session(
                &user,
                AuthMethod::KzEds,
                vec![Amr::KzEdsNcalayer],
                format!("kz:iin:{}", cert.iin),
                extra_attrs.clone(),
                ctx,
            )
            .await?;

        let mut ev = AuditEvent::new(AuditEventType::AuthKzEdsOk, AuditOutcome::Success)
            .with_actor(Some(user.id), Some(user.username))
            .with_method(AuthMethod::KzEds)
            .with_session_id(issued.session.session_id.clone())
            .with_ip(ctx.ip_addr.clone())
            .with_detail("cert_serial", cert.cert_serial)
            .with_detail("flow", "ncalayer");
        for (k, v) in extra_attrs {
            ev = ev.with_actor_attribute(k, v);
        }
        self.emit_audit_or_revoke_session(ev, &issued.session.session_id).await?;

        Ok(issued)
    }

    /// Initiates an eGov Mobile QR login flow (`POST /auth/kz/egov-qr/init`).
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] / [`AuthError::Forbidden`] if eGov QR is unconfigured or disabled,
    /// or [`AuthError::Storage`] on store failure.
    #[cfg(feature = "kz")]
    pub async fn kz_egov_qr_init(
        &self,
        mount_prefix: &str,
    ) -> Result<providers::kz::egov_qr::EgovQrInitResponse, AuthError> {
        let (cfg, _) =
            self.kz_backend.as_ref().ok_or_else(|| AuthError::config("KZ EDS provider is not configured"))?;
        if !cfg.enable_egov_qr {
            return Err(AuthError::Forbidden("KZ eGov Mobile QR login is disabled".into()));
        }
        providers::kz::egov_qr::init_egov_qr(cfg, self.challenges.as_ref(), mount_prefix).await
    }

    /// Returns eGov Mobile QR metadata (`GET /auth/kz/egov-qr/{id}/meta`).
    ///
    /// # Errors
    /// Returns [`AuthError`] if eGov QR is unconfigured/disabled, the session is invalid/expired, or store fails.
    #[cfg(feature = "kz")]
    pub async fn kz_egov_qr_meta(
        &self,
        session_id: &str,
        mount_prefix: &str,
    ) -> Result<providers::kz::egov_qr::EgovQrMetaResponse, AuthError> {
        let (cfg, _) =
            self.kz_backend.as_ref().ok_or_else(|| AuthError::config("KZ EDS provider is not configured"))?;
        if !cfg.enable_egov_qr {
            return Err(AuthError::Forbidden("KZ eGov Mobile QR login is disabled".into()));
        }
        providers::kz::egov_qr::get_egov_qr_meta(cfg, self.challenges.as_ref(), session_id, mount_prefix).await
    }

    /// Returns eGov Mobile QR `documentsToSign` payload (`GET /auth/kz/egov-qr/{id}/data`).
    ///
    /// # Errors
    /// Returns [`AuthError`] if eGov QR is unconfigured/disabled, the session is invalid/expired, or store fails.
    #[cfg(feature = "kz")]
    pub async fn kz_egov_qr_data(
        &self,
        session_id: &str,
    ) -> Result<providers::kz::egov_qr::EgovQrDataResponse, AuthError> {
        let (cfg, _) =
            self.kz_backend.as_ref().ok_or_else(|| AuthError::config("KZ EDS provider is not configured"))?;
        if !cfg.enable_egov_qr {
            return Err(AuthError::Forbidden("KZ eGov Mobile QR login is disabled".into()));
        }
        providers::kz::egov_qr::get_egov_qr_data(cfg, self.challenges.as_ref(), session_id).await
    }

    /// Receives and verifies signed CMS from eGov Mobile (`PUT /auth/kz/egov-qr/{id}/data`).
    ///
    /// # Errors
    /// Returns [`AuthError`] on rate-limiting, disabled/unconfigured eGov QR, invalid challenge/CMS,
    /// or verifier/store failure.
    #[cfg(feature = "kz")]
    #[tracing::instrument(skip_all)]
    pub async fn kz_egov_qr_put_data(
        &self,
        session_id: &str,
        body: providers::kz::egov_qr::EgovQrPutDataRequest,
        ctx: &RequestContext,
    ) -> Result<providers::kz::egov_qr::EgovQrStatus, AuthError> {
        let now = crypto::now_unix_secs();
        self.check_ip_rate_limit(ctx, now)?;
        let (cfg, verifier) =
            self.kz_backend.as_ref().ok_or_else(|| AuthError::config("KZ EDS provider is not configured"))?;
        if !cfg.enable_egov_qr {
            return Err(AuthError::Forbidden("KZ eGov Mobile QR login is disabled".into()));
        }
        providers::kz::egov_qr::put_egov_qr_data(
            cfg,
            verifier.as_ref(),
            self.challenges.as_ref(),
            self.users.as_ref(),
            self.audit.as_ref(),
            self.config.require_durable_audit,
            session_id,
            body,
            ctx,
        )
        .await
    }

    /// Returns current eGov Mobile QR session status (`GET /auth/kz/egov-qr/{id}/status`).
    ///
    /// # Errors
    /// Returns [`AuthError`] if eGov QR is unconfigured/disabled, the session is invalid/expired, or store fails.
    #[cfg(feature = "kz")]
    pub async fn kz_egov_qr_status(
        &self,
        session_id: &str,
    ) -> Result<providers::kz::egov_qr::EgovQrStatusResponse, AuthError> {
        let (cfg, _) =
            self.kz_backend.as_ref().ok_or_else(|| AuthError::config("KZ EDS provider is not configured"))?;
        if !cfg.enable_egov_qr {
            return Err(AuthError::Forbidden("KZ eGov Mobile QR login is disabled".into()));
        }
        providers::kz::egov_qr::get_egov_qr_status(self.challenges.as_ref(), session_id).await
    }

    /// Exchanges a verified eGov Mobile QR session + browser-bound `exchange_token` for a real session cookie.
    ///
    /// # Errors
    /// Returns [`AuthError`] on rate-limiting, disabled/unconfigured eGov QR, invalid session/token,
    /// or store/audit failure.
    #[cfg(feature = "kz")]
    #[tracing::instrument(skip_all)]
    pub async fn kz_egov_qr_exchange(
        &self,
        session_id: &str,
        exchange_token: &str,
        ctx: &RequestContext,
    ) -> Result<IssuedSession, AuthError> {
        let now = crypto::now_unix_secs();
        self.check_ip_rate_limit(ctx, now)?;
        let (cfg, _) =
            self.kz_backend.as_ref().ok_or_else(|| AuthError::config("KZ EDS provider is not configured"))?;
        if !cfg.enable_egov_qr {
            return Err(AuthError::Forbidden("KZ eGov Mobile QR login is disabled".into()));
        }
        let (user, cert, extra_attrs) = providers::kz::egov_qr::exchange_egov_qr(
            cfg,
            self.challenges.as_ref(),
            self.users.as_ref(),
            self.audit.as_ref(),
            self.config.require_durable_audit,
            session_id,
            exchange_token,
            ctx,
        )
        .await?;

        let issued = self
            .issue_session(
                &user,
                AuthMethod::KzEds,
                vec![Amr::KzEdsEgovQr],
                format!("kz:iin:{}", cert.iin),
                extra_attrs.clone(),
                ctx,
            )
            .await?;

        let mut ev = AuditEvent::new(AuditEventType::AuthKzEdsOk, AuditOutcome::Success)
            .with_actor(Some(user.id), Some(user.username))
            .with_method(AuthMethod::KzEds)
            .with_session_id(issued.session.session_id.clone())
            .with_ip(ctx.ip_addr.clone())
            .with_detail("cert_serial", cert.cert_serial)
            .with_detail("flow", "egov_qr");
        for (k, v) in extra_attrs {
            ev = ev.with_actor_attribute(k, v);
        }
        self.emit_audit_or_revoke_session(ev, &issued.session.session_id).await?;

        Ok(issued)
    }

    // ── Scoped API Tokens (`feature = "api-tokens"`) ───────────────────────

    #[cfg(feature = "api-tokens")]
    fn require_api_token_store(&self) -> Result<&Arc<dyn api_tokens::ApiTokenStore>, AuthError> {
        self.api_tokens.as_ref().ok_or_else(|| AuthError::config("ApiTokenStore is not configured"))
    }

    /// Mints a new scoped API token for the authenticated interactive [`Principal`].
    ///
    /// Security invariants:
    /// - Rejects API tokens (`AuthMethod::ApiToken`) to prevent token self-escalation.
    /// - Enforces non-empty validated `name`, non-empty validated `scopes`, and `expires_at` within
    ///   [`ApiTokenConfig::max_expiry_days`].
    /// - Stores ONLY `SHA-256(raw_token)` and returns the plaintext token once inside [`IssuedApiToken`].
    ///
    /// # Errors
    /// Returns [`AuthError`] on API-token rejection, unconfigured store, unauthorized/disabled user,
    /// invalid name/scopes/expiry, or store/audit failure.
    #[cfg(feature = "api-tokens")]
    #[tracing::instrument(skip_all, fields(user_id = %principal.user_id))]
    pub async fn create_api_token(
        &self,
        principal: &Principal,
        name: &str,
        scopes: std::collections::BTreeSet<String>,
        expires_at: Option<i64>,
        ctx: &RequestContext,
    ) -> Result<IssuedApiToken, AuthError> {
        if principal.is_api_token() {
            return Err(AuthError::Forbidden("API tokens cannot create other API tokens".into()));
        }
        let store = self.require_api_token_store()?;
        let user = self.users.find_by_id(&principal.user_id).await?.ok_or(AuthError::Unauthorized)?;
        if user.disabled {
            return Err(AuthError::Unauthorized);
        }
        if user.must_change_password {
            return Err(AuthError::Forbidden("password change is required before creating API tokens".into()));
        }

        let clean_name = name.trim();
        if clean_name.is_empty() || clean_name.chars().count() > 128 || clean_name.chars().any(char::is_control) {
            return Err(AuthError::Forbidden("API token name must be 1..=128 printable characters".into()));
        }
        let clean_scopes: std::collections::BTreeSet<String> =
            scopes.into_iter().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect();
        if clean_scopes.is_empty()
            || clean_scopes.iter().any(|s| s.len() > 128 || s.chars().any(|c| c.is_control() || c.is_whitespace()))
        {
            return Err(AuthError::Forbidden("API token requires at least one valid non-whitespace scope".into()));
        }

        let now = crypto::now_unix_secs();
        if let Some(exp) = expires_at {
            let max_exp = now.saturating_add(i64::from(self.config.api_tokens.max_expiry_days).saturating_mul(86_400));
            if exp <= now || exp > max_exp {
                return Err(AuthError::Forbidden(format!(
                    "API token expires_at must be in the future and within {} days",
                    self.config.api_tokens.max_expiry_days
                )));
            }
        }

        let raw_body = generate_opaque_token();
        let raw_token = SecretString::new(format!("{}{}", self.config.api_tokens.prefix, raw_body.expose()));
        let body_preview: String = raw_body.expose().chars().take(8).collect();
        let token_prefix = format!("{}{body_preview}", self.config.api_tokens.prefix);
        let token_hash = sha256_hex(raw_token.expose().as_bytes());
        let token_id = Uuid::new_v4().to_string();

        let record = ApiTokenRecord {
            id: token_id.clone(),
            user_id: user.id.clone(),
            name: clean_name.to_owned(),
            token_prefix: token_prefix.clone(),
            token_hash,
            scopes: clean_scopes.clone(),
            last_used_at: None,
            expires_at,
            revoked_at: None,
            created_at: now,
        };
        let metadata = record.to_summary(now);
        store.create_api_token(record).await?;

        let scopes_csv = clean_scopes.into_iter().collect::<Vec<_>>().join(",");
        if let Err(err) = self
            .emit_audit(
                AuditEvent::new(AuditEventType::AuthTokenCreated, AuditOutcome::Success)
                    .with_actor(Some(user.id.clone()), Some(user.username))
                    .with_method(principal.auth_method)
                    .with_session_id(principal.session_id.clone())
                    .with_ip(ctx.ip_addr.clone())
                    .with_detail("token_id", token_id.clone())
                    .with_detail("token_prefix", token_prefix)
                    .with_detail("token_name", clean_name)
                    .with_detail("scopes", scopes_csv),
            )
            .await
        {
            let _ = store.revoke_api_token(&token_id, Some(&user.id), crypto::now_unix_secs()).await;
            return Err(err);
        }

        Ok(IssuedApiToken { token: raw_token, metadata })
    }

    /// Authenticates a raw scoped API token (`SHA-256` lookup), checks revocation/expiry and
    /// `!user.disabled`, throttles `last_used_at` updates, and returns a [`Principal`] with
    /// `auth_method == AuthMethod::ApiToken` and `token_scopes == Some(scopes)`.
    ///
    /// # Errors
    /// Returns [`AuthError::Unauthorized`] if the token is invalid, expired, revoked, or belongs to a
    /// disabled/deleted user, or [`AuthError::Storage`] on store failure.
    #[cfg(feature = "api-tokens")]
    #[tracing::instrument(skip_all)]
    pub async fn authenticate_api_token(&self, raw_token: &str) -> Result<Principal, AuthError> {
        let trimmed = raw_token.trim();
        if trimmed.is_empty() || !trimmed.starts_with(&self.config.api_tokens.prefix) {
            return Err(AuthError::Unauthorized);
        }
        let Some(store) = &self.api_tokens else {
            return Err(AuthError::Unauthorized);
        };
        let token_hash = sha256_hex(trimmed.as_bytes());
        let Some(record) = store.find_api_token_by_hash(&token_hash).await? else {
            return Err(AuthError::Unauthorized);
        };
        let now = crypto::now_unix_secs();
        if !record.is_active_at(now) {
            return Err(AuthError::Unauthorized);
        }

        let Some(user) = self.users.find_by_id(&record.user_id).await? else {
            return Err(AuthError::Unauthorized);
        };
        if user.disabled {
            return Err(AuthError::Unauthorized);
        }

        let interval = self.config.api_tokens.touch_interval_secs;
        let should_touch = interval <= 0 || record.last_used_at.is_none_or(|prev| now.saturating_sub(prev) >= interval);
        if should_touch && let Err(err) = store.touch_api_token(&record.id, now).await {
            tracing::warn!(token_id = %record.id, error = %err, "failed to update API token last_used_at");
        }

        Ok(Principal {
            user_id: user.id.clone(),
            subject: user.external_sub.unwrap_or(user.id),
            username: user.username,
            display_name: user.display_name,
            email: user.email,
            groups: user.groups,
            roles: user.roles,
            attributes: user.attributes,
            must_change_password: user.must_change_password,
            token_scopes: Some(record.scopes),
            auth_method: AuthMethod::ApiToken,
            amr: Vec::new(),
            amr_verified_at: BTreeMap::new(),
            session_id: format!("tok:{}", record.id),
            authenticated_at: record.created_at,
            expires_at: record.expires_at.unwrap_or(NON_EXPIRING_API_TOKEN_EXPIRES_AT),
        })
    }

    /// Authenticates either an opaque session token or a scoped API token (dispatched by
    /// [`ApiTokenConfig::prefix`] when an [`ApiTokenStore`] is configured).
    ///
    /// # Errors
    /// Returns [`AuthError::Unauthorized`] if the token is empty or invalid, or [`AuthError::Storage`] on store failure.
    #[cfg(feature = "api-tokens")]
    #[tracing::instrument(skip_all)]
    pub async fn authenticate_session_or_api_token(&self, raw_token: &str) -> Result<Principal, AuthError> {
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return Err(AuthError::Unauthorized);
        }
        if self.api_tokens.is_some() && trimmed.starts_with(&self.config.api_tokens.prefix) {
            self.authenticate_api_token(trimmed).await
        } else {
            self.authenticate_session_token(trimmed).await
        }
    }

    /// Lists all API tokens owned by `principal.user_id` (metadata only; never returns hashes).
    /// Rejects API tokens (`AuthMethod::ApiToken`).
    ///
    /// # Errors
    /// Returns [`AuthError::Forbidden`] if called with an API token, [`AuthError::Config`] if no token store
    /// is configured, or [`AuthError::Storage`] on store failure.
    #[cfg(feature = "api-tokens")]
    pub async fn list_api_tokens(&self, principal: &Principal) -> Result<Vec<ApiTokenSummary>, AuthError> {
        if principal.is_api_token() {
            return Err(AuthError::Forbidden("API tokens cannot manage API tokens".into()));
        }
        let store = self.require_api_token_store()?;
        let now = crypto::now_unix_secs();
        let records = store.list_api_tokens_for_user(&principal.user_id).await?;
        Ok(records.into_iter().map(|r| r.to_summary(now)).collect())
    }

    /// Lists all API tokens across all users (administrative view; caller must verify admin role).
    /// Rejects API tokens (`AuthMethod::ApiToken`).
    ///
    /// # Errors
    /// Returns [`AuthError::Forbidden`] if called with an API token, [`AuthError::Config`] if no token store
    /// is configured, or [`AuthError::Storage`] on store failure.
    #[cfg(feature = "api-tokens")]
    pub async fn list_all_api_tokens(&self, actor: &Principal) -> Result<Vec<ApiTokenSummary>, AuthError> {
        if actor.is_api_token() {
            return Err(AuthError::Forbidden("API tokens cannot manage API tokens".into()));
        }
        let store = self.require_api_token_store()?;
        let now = crypto::now_unix_secs();
        let records = store.list_all_api_tokens().await?;
        Ok(records.into_iter().map(|r| r.to_summary(now)).collect())
    }

    /// Revokes a single API token by `token_id`. When `allow_any_owner` is `false`, only revokes
    /// tokens owned by `principal.user_id`. Rejects API tokens (`AuthMethod::ApiToken`).
    ///
    /// # Errors
    /// Returns [`AuthError::Forbidden`] if called with an API token, [`AuthError::Config`] if no token store
    /// is configured, or [`AuthError::Storage`] on store/audit failure.
    #[cfg(feature = "api-tokens")]
    #[tracing::instrument(skip_all, fields(token_id = %token_id, actor_id = %principal.user_id))]
    pub async fn revoke_api_token(
        &self,
        principal: &Principal,
        token_id: &str,
        allow_any_owner: bool,
        ctx: &RequestContext,
    ) -> Result<Option<ApiTokenSummary>, AuthError> {
        if principal.is_api_token() {
            return Err(AuthError::Forbidden("API tokens cannot revoke API tokens".into()));
        }
        let store = self.require_api_token_store()?;
        let now = crypto::now_unix_secs();
        let owner = if allow_any_owner { None } else { Some(principal.user_id.as_str()) };
        let Some(rec) = store.revoke_api_token(token_id, owner, now).await? else {
            return Ok(None);
        };
        let summary = rec.to_summary(now);
        self.emit_audit(
            AuditEvent::new(AuditEventType::AuthTokenRevoked, AuditOutcome::Success)
                .with_actor(Some(principal.user_id.clone()), Some(principal.username.clone()))
                .with_method(principal.auth_method)
                .with_session_id(principal.session_id.clone())
                .with_ip(ctx.ip_addr.clone())
                .with_detail("token_id", rec.id)
                .with_detail("token_prefix", rec.token_prefix)
                .with_detail("target_user_id", rec.user_id),
        )
        .await?;
        Ok(Some(summary))
    }

    /// Revokes all active API tokens belonging to `target_user_id` (e.g., on user offboarding).
    /// Rejects API tokens (`AuthMethod::ApiToken`).
    ///
    /// # Errors
    /// Returns [`AuthError::Forbidden`] if called with an API token, [`AuthError::Config`] if no token store
    /// is configured, or [`AuthError::Storage`] on store/audit failure.
    #[cfg(feature = "api-tokens")]
    #[tracing::instrument(skip_all, fields(target_user_id = %target_user_id, actor_id = %actor.user_id))]
    pub async fn revoke_all_user_api_tokens(
        &self,
        target_user_id: &str,
        actor: &Principal,
        ctx: &RequestContext,
    ) -> Result<u64, AuthError> {
        if actor.is_api_token() {
            return Err(AuthError::Forbidden("API tokens cannot revoke API tokens".into()));
        }
        let store = self.require_api_token_store()?;
        let now = crypto::now_unix_secs();
        let revoked = store.revoke_all_user_api_tokens(target_user_id, now).await?;
        self.emit_audit(
            AuditEvent::new(AuditEventType::AuthTokenRevoked, AuditOutcome::Success)
                .with_actor(Some(actor.user_id.clone()), Some(actor.username.clone()))
                .with_method(actor.auth_method)
                .with_session_id(actor.session_id.clone())
                .with_ip(ctx.ip_addr.clone())
                .with_detail("target_user_id", target_user_id)
                .with_detail("revoked_count", revoked.to_string()),
        )
        .await?;
        Ok(revoked)
    }

    // ── SAML 2.0 Service Provider (`feature = "saml"`) ─────────────────────

    /// Returns the configured `AuthnRequest` TTL for a static or dynamically resolved SAML provider,
    /// or `Ok(None)` if unknown.
    #[cfg(all(feature = "saml", feature = "axum"))]
    pub(crate) async fn saml_provider_request_ttl_secs(&self, provider_name: &str) -> Result<Option<i64>, AuthError> {
        Ok(self.resolve_saml_provider(provider_name).await?.map(|p| p.config().request_ttl_secs))
    }

    /// Emits an `AUTH_LOGIN_FAIL` audit event for a SAML 2.0 flow failure.
    #[cfg(all(feature = "saml", feature = "axum"))]
    pub(crate) async fn audit_saml_failure(
        &self,
        provider_name: &str,
        reason: &str,
        ctx: &RequestContext,
    ) -> Result<(), AuthError> {
        self.emit_audit(
            AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                .with_method(AuthMethod::Saml)
                .with_ip(ctx.ip_addr.clone())
                .with_detail("provider", provider_name)
                .with_reason(reason),
        )
        .await
    }

    /// Returns the XML-escaped SAML 2.0 Service Provider Metadata document for `provider_name`.
    ///
    /// # Errors
    /// Returns [`AuthError::Forbidden`] if `provider_name` is unknown, or [`AuthError`] if resolving fails.
    #[cfg(feature = "saml")]
    #[tracing::instrument(skip_all, fields(provider = %provider_name))]
    pub async fn saml_sp_metadata_xml(&self, provider_name: &str) -> Result<String, AuthError> {
        let provider = self
            .resolve_saml_provider(provider_name)
            .await?
            .ok_or_else(|| AuthError::Forbidden("unknown SAML provider".into()))?;
        Ok(provider.sp_metadata_xml())
    }

    /// Starts an SP-initiated SAML 2.0 login flow for `provider_name`.
    ///
    /// Generates a cryptographically random `AuthnRequest/@ID` and an opaque 256-bit `RelayState`
    /// token, persists only `SHA-256(relay_state)` + `redirect_to` in [`ChallengeStore`] with the
    /// provider's `request_ttl_secs`, and returns [`SamlStartResult`].
    ///
    /// # Errors
    /// Returns [`AuthError::Forbidden`] if `provider_name` is unknown, or [`AuthError`] on config/store failure.
    #[cfg(feature = "saml")]
    #[tracing::instrument(skip_all, fields(provider = %provider_name))]
    pub async fn start_saml_login(
        &self,
        provider_name: &str,
        redirect_to: Option<String>,
    ) -> Result<SamlStartResult, AuthError> {
        let provider = self
            .resolve_saml_provider(provider_name)
            .await?
            .ok_or_else(|| AuthError::Forbidden("unknown SAML provider".into()))?;
        let now = crypto::now_unix_secs();
        let relay_state = generate_opaque_token();
        let authn_req = provider.build_authn_request(Some(relay_state.expose()), now)?;

        let stored = StoredSamlRequest {
            provider: provider_name.to_owned(),
            request_id: authn_req.id.clone(),
            relay_state_hash: sha256_hex(relay_state.expose().as_bytes()),
            redirect_to,
        };
        let payload = serde_json::to_value(&stored)
            .map_err(|e| AuthError::storage_with_source("failed to serialize SAML request challenge", e))?;
        let key = providers::saml::saml_request_storage_key(provider_name, &authn_req.id);
        let kind = providers::saml::saml_request_challenge_kind(provider_name);
        self.challenges.put_challenge(&key, &kind, "", payload, authn_req.expires_at).await?;

        Ok(SamlStartResult {
            request_id: authn_req.id,
            binding: authn_req.binding,
            redirect_url: authn_req.redirect_url,
            post_action_url: authn_req.post_action_url,
            post_saml_request_b64: authn_req.post_saml_request_b64,
            relay_state,
            expires_at: authn_req.expires_at,
        })
    }

    /// Verifies a SAML 2.0 ACS POST callback (`SAMLResponse` + `RelayState`), enforces single-use
    /// `InResponseTo` consumption and atomic `Assertion/@ID` replay protection, upserts the federated
    /// user, and issues a rotated session with `AuthMethod::Saml` and `Amr::Sso`.
    ///
    /// # Errors
    /// Returns [`AuthError`] on rate-limiting, unknown provider, invalid/replayed challenge or
    /// assertion, XML/signature/condition verification failure, account disabled/locked,
    /// [`AuthError::MfaRequired`], or store/audit failure.
    #[cfg(feature = "saml")]
    #[tracing::instrument(skip_all, fields(provider = %provider_name))]
    pub async fn complete_saml_acs(
        &self,
        provider_name: &str,
        saml_response_b64: &str,
        relay_state: Option<&str>,
        ctx: &RequestContext,
    ) -> Result<(IssuedSession, Option<String>), AuthError> {
        let now = crypto::now_unix_secs();
        self.check_ip_rate_limit(ctx, now)?;
        self.complete_saml_acs_inner(provider_name, saml_response_b64, relay_state, ctx, now).await
    }

    #[cfg(feature = "saml")]
    #[expect(
        clippy::too_many_lines,
        reason = "linear SAML ACS verification, single-use InResponseTo, assertion replay guard, upsert, and audit"
    )]
    pub(crate) async fn complete_saml_acs_inner(
        &self,
        provider_name: &str,
        saml_response_b64: &str,
        relay_state: Option<&str>,
        ctx: &RequestContext,
        now: i64,
    ) -> Result<(IssuedSession, Option<String>), AuthError> {
        let provider = self
            .resolve_saml_provider(provider_name)
            .await?
            .ok_or_else(|| AuthError::Forbidden("unknown SAML provider".into()))?;

        let fail_audit = |reason: &str| {
            AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                .with_method(AuthMethod::Saml)
                .with_ip(ctx.ip_addr.clone())
                .with_detail("provider", provider_name)
                .with_reason(reason)
        };

        let in_response_to = match providers::saml::extract_saml_in_response_to(saml_response_b64) {
            Ok(irt) => irt,
            Err(err) => {
                self.emit_audit(fail_audit("saml_invalid_xml_or_missing_in_response_to")).await?;
                return Err(err);
            }
        };

        let req_key = providers::saml::saml_request_storage_key(provider_name, &in_response_to);
        let req_kind = providers::saml::saml_request_challenge_kind(provider_name);
        let Some(challenge) = self.challenges.get_challenge(&req_key, &req_kind).await? else {
            self.emit_audit(fail_audit("saml_request_not_found_or_expired")).await?;
            return Err(AuthError::InvalidChallenge);
        };
        let Ok(pending): Result<StoredSamlRequest, _> = serde_json::from_value(challenge.payload) else {
            self.emit_audit(fail_audit("saml_corrupt_request_challenge")).await?;
            return Err(AuthError::InvalidChallenge);
        };
        if pending.provider != provider_name || pending.request_id != in_response_to {
            self.emit_audit(fail_audit("saml_request_provider_mismatch")).await?;
            return Err(AuthError::InvalidChallenge);
        }

        // Verify opaque RelayState hash in constant time (prevents RelayState forgery / stripping).
        let relay_ok = relay_state
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some_and(|rs| crypto::ct_eq(sha256_hex(rs.as_bytes()).as_bytes(), pending.relay_state_hash.as_bytes()));
        if !relay_ok {
            self.emit_audit(fail_audit("saml_relay_state_mismatch")).await?;
            return Err(AuthError::InvalidChallenge);
        }

        // Cryptographically verify XMLDSig, anti-XSW, Destination, Issuer, InResponseTo, Conditions, Audience.
        let identity = match provider.verify_saml_response(saml_response_b64, Some(&pending.request_id), now) {
            Ok(id) => id,
            Err(err) => {
                self.emit_audit(fail_audit("saml_response_verification_failed")).await?;
                return Err(err);
            }
        };

        // Atomically consume the single-use AuthnRequest challenge (blocks concurrent InResponseTo replay).
        if self.challenges.consume_challenge_once(&req_key, &req_kind).await?.is_none() {
            self.emit_audit(fail_audit("saml_request_replayed")).await?;
            return Err(AuthError::InvalidChallenge);
        }

        // Atomically insert Assertion/@ID into replay protection cache covering the full
        // valid lifetime of the assertion (+ clock skew), matching `MAX_SAML_ASSERTION_LIFETIME_SECS`.
        let replay_key = providers::saml::saml_replay_storage_key(provider_name, &identity.assertion_id);
        let replay_kind = providers::saml::saml_replay_challenge_kind(provider_name);
        let skew = provider.config().clock_skew_secs;
        let max_replay_exp = now
            .saturating_add(providers::saml::MAX_SAML_ASSERTION_LIFETIME_SECS)
            .saturating_add(skew.saturating_mul(2));
        let default_replay_exp = now.saturating_add(provider.config().request_ttl_secs.max(3_600));
        let raw_replay_exp = identity.not_on_or_after.map_or(default_replay_exp, |exp| exp.saturating_add(skew));
        let replay_expires_at = raw_replay_exp.clamp(now.saturating_add(60), max_replay_exp);
        let fresh_assertion = self
            .challenges
            .put_challenge_if_absent(
                &replay_key,
                &replay_kind,
                "",
                serde_json::json!({ "provider": provider_name }),
                replay_expires_at,
            )
            .await?;
        if !fresh_assertion {
            self.emit_audit(fail_audit("saml_assertion_replayed")).await?;
            return Err(AuthError::InvalidChallenge);
        }

        let ext_provider = format!("saml:{provider_name}");
        let managed_keys: Vec<String> = provider.config().attribute_map.keys().cloned().collect();
        let user = self
            .upsert_external_user(
                &ext_provider,
                &identity.name_id,
                &identity.username,
                identity.display_name,
                identity.email,
                identity.groups,
                &managed_keys,
                identity.attributes,
                provider.config().allow_jit_provisioning,
                now,
                AuthMethod::Saml,
                ctx,
            )
            .await?;

        if let Some(until) = user.locked_until
            && now < until
        {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                    .with_actor(Some(user.id), Some(user.username))
                    .with_method(AuthMethod::Saml)
                    .with_ip(ctx.ip_addr.clone())
                    .with_detail("provider", provider_name)
                    .with_reason("account_locked"),
            )
            .await?;
            return Err(AuthError::AccountLocked { until_unix: until });
        }

        if self.config.enforce_local_mfa_for_saml && user.totp_enabled {
            #[cfg(not(feature = "totp"))]
            return Err(AuthError::config(
                "enforce_local_mfa_for_saml is enabled for a TOTP user, but crate was built without feature 'totp'",
            ));

            #[cfg(feature = "totp")]
            {
                let challenge_token = self
                    .create_mfa_challenge(&user.id, AuthMethod::Saml, vec![Amr::Sso], Some(provider_name.to_owned()))
                    .await?;
                return Err(AuthError::MfaRequired { challenge_token });
            }
        }

        let amr = vec![Amr::Sso];
        let amr_verified_at: BTreeMap<Amr, i64> = amr.iter().copied().map(|a| (a, now)).collect();
        let issued = self
            .issue_session_with_metadata(
                &user,
                AuthMethod::Saml,
                amr,
                amr_verified_at,
                identity.name_id,
                BTreeMap::new(),
                Some(provider_name.to_owned()),
                None,
                ctx,
                now,
            )
            .await?;

        self.emit_audit_or_revoke_session(
            AuditEvent::new(AuditEventType::AuthLoginOk, AuditOutcome::Success)
                .with_actor(Some(user.id), Some(user.username))
                .with_method(AuthMethod::Saml)
                .with_session_id(issued.session.session_id.clone())
                .with_ip(ctx.ip_addr.clone())
                .with_detail("provider", provider_name)
                .with_detail("assertion_id", identity.assertion_id),
            &issued.session.session_id,
        )
        .await?;

        Ok((issued, pending.redirect_to))
    }

    // ── WebAuthn / Passkeys (`feature = "webauthn"`) ───────────────────────

    #[cfg(feature = "webauthn")]
    fn require_webauthn(
        &self,
    ) -> Result<
        (&Arc<providers::webauthn::WebAuthnProvider>, &Arc<dyn providers::webauthn::WebAuthnCredentialStore>),
        AuthError,
    > {
        self.webauthn
            .as_ref()
            .map(|(p, s)| (p, s))
            .ok_or_else(|| AuthError::Forbidden("WebAuthn provider is not configured".into()))
    }

    #[cfg(feature = "webauthn")]
    fn webauthn_reg_storage_key(user_id: &str, challenge_id: &str) -> String {
        format!("webauthn_reg:{}", sha256_hex(format!("{user_id}:{challenge_id}").as_bytes()))
    }

    #[cfg(feature = "webauthn")]
    fn webauthn_auth_storage_key(challenge_id: &str) -> String {
        format!("webauthn_auth:{}", sha256_hex(challenge_id.as_bytes()))
    }

    #[cfg(feature = "webauthn")]
    fn webauthn_audit_prefix(credential_id_b64: &str) -> String {
        credential_id_b64.chars().take(12).collect()
    }

    /// Starts a WebAuthn / Passkey registration ceremony for an authenticated interactive user.
    ///
    /// Persists the single-use registration challenge in [`ChallengeStore`] scoped strictly to
    /// `principal.user_id` with the provider's `challenge_ttl_secs`. Rejects API tokens.
    ///
    /// # Errors
    /// Returns [`AuthError`] on API-token rejection, rate-limiting, unconfigured WebAuthn,
    /// disabled/locked user, credential quota reached, or store failure.
    #[cfg(feature = "webauthn")]
    #[tracing::instrument(skip_all, fields(user_id = %principal.user_id))]
    pub async fn begin_webauthn_registration(
        &self,
        principal: &Principal,
        ctx: &RequestContext,
    ) -> Result<WebAuthnRegistrationStartResponse, AuthError> {
        if principal.is_api_token() {
            return Err(AuthError::Forbidden("API tokens cannot register WebAuthn credentials".into()));
        }
        let now = crypto::now_unix_secs();
        self.check_ip_rate_limit(ctx, now)?;
        let (provider, cred_store) = self.require_webauthn()?;

        let user = self.users.find_by_id(&principal.user_id).await?.ok_or(AuthError::Unauthorized)?;
        if user.disabled {
            return Err(AuthError::Unauthorized);
        }
        if let Some(until) = user.locked_until
            && now < until
        {
            return Err(AuthError::AccountLocked { until_unix: until });
        }
        if user.must_change_password {
            return Err(AuthError::Forbidden("password change is required before registering passkeys".into()));
        }

        let existing = cred_store.list_for_user(&user.id).await?;
        let existing_ids: Vec<String> = existing.into_iter().map(|c| c.credential_id_b64).collect();
        let display_name = user.display_name.as_deref().unwrap_or(&user.username);
        let (state, options) =
            provider.start_registration(&user.id, &user.username, display_name, &existing_ids, now)?;

        let key = Self::webauthn_reg_storage_key(&user.id, &state.challenge_id);
        let payload = serde_json::to_value(&state)
            .map_err(|e| AuthError::storage_with_source("failed to serialize WebAuthn registration challenge", e))?;
        self.challenges
            .put_challenge(&key, providers::webauthn::WEBAUTHN_REG_CHALLENGE_KIND, "", payload, state.expires_at)
            .await?;

        Ok(WebAuthnRegistrationStartResponse { challenge_id: state.challenge_id, options })
    }

    /// Completes a WebAuthn / Passkey registration ceremony for an authenticated interactive user.
    ///
    /// Atomically consumes the user-bound single-use challenge before verifying the attestation,
    /// re-checks per-user credential quotas, enforces global credential uniqueness, persists the
    /// credential, and emits `AUTH_WEBAUTHN_REGISTERED`. Rejects API tokens.
    ///
    /// # Errors
    /// Returns [`AuthError`] on API-token rejection, rate-limiting, unconfigured WebAuthn,
    /// invalid/replayed challenge, attestation verification failure, quota exceeded, or store/audit failure.
    #[cfg(feature = "webauthn")]
    #[tracing::instrument(skip_all, fields(user_id = %principal.user_id))]
    pub async fn finish_webauthn_registration(
        &self,
        principal: &Principal,
        challenge_id: &str,
        response: &providers::webauthn::RegistrationCredentialResponse,
        label: Option<String>,
        ctx: &RequestContext,
    ) -> Result<WebAuthnCredentialSummary, AuthError> {
        if principal.is_api_token() {
            return Err(AuthError::Forbidden("API tokens cannot register WebAuthn credentials".into()));
        }
        let now = crypto::now_unix_secs();
        self.check_ip_rate_limit(ctx, now)?;
        let (provider, cred_store) = self.require_webauthn()?;

        let user = self.users.find_by_id(&principal.user_id).await?.ok_or(AuthError::Unauthorized)?;
        if user.disabled {
            return Err(AuthError::Unauthorized);
        }
        if let Some(until) = user.locked_until
            && now < until
        {
            return Err(AuthError::AccountLocked { until_unix: until });
        }
        if user.must_change_password {
            return Err(AuthError::Forbidden("password change is required before registering passkeys".into()));
        }

        let key = Self::webauthn_reg_storage_key(&user.id, challenge_id);
        let Some(raw_state) =
            self.challenges.consume_challenge_once(&key, providers::webauthn::WEBAUTHN_REG_CHALLENGE_KIND).await?
        else {
            return Err(AuthError::InvalidChallenge);
        };
        let state: providers::webauthn::RegistrationChallengeState =
            serde_json::from_value(raw_state).map_err(|_| AuthError::InvalidChallenge)?;
        if state.user_id != user.id || state.challenge_id != challenge_id {
            return Err(AuthError::InvalidChallenge);
        }

        let record = provider.finish_registration(&state, response, label, now)?;

        let summary = record.to_summary();
        let alg_str = record.algorithm.as_str();
        let backup_eligible = record.backup_eligible;
        let prefix = Self::webauthn_audit_prefix(&record.credential_id_b64);
        match cred_store.create_credential_bounded(record, provider.config().max_credentials_per_user).await? {
            providers::webauthn::CreateCredentialOutcome::Created => {}
            providers::webauthn::CreateCredentialOutcome::AlreadyExists => {
                return Err(AuthError::Forbidden("WebAuthn credential is already registered".into()));
            }
            providers::webauthn::CreateCredentialOutcome::QuotaExceeded => {
                return Err(AuthError::Forbidden("maximum number of WebAuthn credentials reached".into()));
            }
        }

        self.emit_audit(
            AuditEvent::new(AuditEventType::AuthWebAuthnRegistered, AuditOutcome::Success)
                .with_actor(Some(user.id), Some(user.username))
                .with_method(principal.auth_method)
                .with_session_id(principal.session_id.clone())
                .with_ip(ctx.ip_addr.clone())
                .with_detail("authenticator_prefix", prefix)
                .with_detail("algorithm", alg_str)
                .with_detail("backup_eligible", backup_eligible.to_string()),
        )
        .await?;

        Ok(summary)
    }

    /// Starts a WebAuthn / Passkey authentication ceremony (`POST /webauthn/authenticate/begin`).
    ///
    /// - When `username` is `None`, starts a discoverable / resident passkey ceremony (requires
    ///   `WebAuthnConfig::allow_discoverable_login == true`).
    /// - When `username` is `Some(name)`, returns a uniform synthetic dummy challenge if the user
    ///   does not exist, is disabled, is locked, or has no registered passkeys (preventing account
    ///   enumeration).
    ///
    /// # Errors
    /// Returns [`AuthError`] on rate-limiting, unconfigured WebAuthn, disabled discoverable login,
    /// or store failure.
    #[cfg(feature = "webauthn")]
    #[tracing::instrument(skip_all)]
    pub async fn begin_webauthn_authentication(
        &self,
        username: Option<&str>,
        ctx: &RequestContext,
    ) -> Result<WebAuthnAuthenticationStartResponse, AuthError> {
        let now = crypto::now_unix_secs();
        self.check_ip_rate_limit(ctx, now)?;
        let (provider, cred_store) = self.require_webauthn()?;

        let trimmed_user = username.map(str::trim).filter(|s| !s.is_empty());
        let (state, options) = if let Some(uname) = trimmed_user {
            let user_opt = self.users.find_by_username(uname).await?;
            let eligible = match user_opt {
                Some(u) if !u.disabled && u.locked_until.is_none_or(|until| now >= until) => {
                    let creds = cred_store.list_for_user(&u.id).await?;
                    if creds.is_empty() { None } else { Some((u, creds)) }
                }
                _ => None,
            };
            if let Some((user, creds)) = eligible {
                provider.start_authentication(Some(&user.id), &creds, now)?
            } else {
                // Anti-enumeration: emit an indistinguishable dummy challenge that is never persisted
                // in ChallengeStore so any finish attempt fails closed with 401.
                // Derive `dummy_cred_id` deterministically via keyed HMAC-SHA256 from normalized
                // `username` so repeated probes for the same username return a stable ID (blocking
                // the 2-request randomness oracle).
                let dummy_id = generate_opaque_token().expose().to_owned();
                let dummy_challenge = generate_opaque_token().expose().to_owned();
                let hmac_key = self.master_key.as_ref().unwrap_or(&self.webauthn_dummy_key);
                let normalized_uname = uname.trim().to_lowercase();
                let dummy_cred_id =
                    hmac_key.hmac_sha256_b64url(b"webauthn:dummy-cred:v1", normalized_uname.as_bytes())?;
                let timeout_ms =
                    u64::try_from(provider.config().challenge_ttl_secs).unwrap_or(300).saturating_mul(1_000);
                let dummy_opts = providers::webauthn::PublicKeyCredentialRequestOptions {
                    challenge: dummy_challenge,
                    timeout: timeout_ms,
                    rp_id: provider.config().rp_id.clone(),
                    allow_credentials: vec![providers::webauthn::PublicKeyCredentialDescriptor {
                        cred_type: "public-key".to_owned(),
                        id: dummy_cred_id,
                        transports: Vec::new(),
                    }],
                    user_verification: if provider.config().require_user_verification {
                        "required".to_owned()
                    } else {
                        "preferred".to_owned()
                    },
                };
                return Ok(WebAuthnAuthenticationStartResponse { challenge_id: dummy_id, options: dummy_opts });
            }
        } else {
            provider.start_authentication(None, &[], now)?
        };

        let key = Self::webauthn_auth_storage_key(&state.challenge_id);
        let payload = serde_json::to_value(&state)
            .map_err(|e| AuthError::storage_with_source("failed to serialize WebAuthn auth challenge", e))?;
        self.challenges
            .put_challenge(&key, providers::webauthn::WEBAUTHN_AUTH_CHALLENGE_KIND, "", payload, state.expires_at)
            .await?;

        Ok(WebAuthnAuthenticationStartResponse { challenge_id: state.challenge_id, options })
    }

    /// Completes a WebAuthn / Passkey authentication ceremony (`POST /webauthn/authenticate/finish`).
    ///
    /// Atomically consumes the single-use challenge before verification, validates signature and
    /// `signCount` monotonic progression (emitting severity-8 `AUTH_WEBAUTHN_CLONE_SUSPECTED` and
    /// refusing login on clone or concurrent counter conflict), and issues a rotated session with
    /// `AuthMethod::WebAuthn` and `Amr::WebAuthn`.
    ///
    /// # Errors
    /// Returns [`AuthError`] on rate-limiting, unconfigured WebAuthn, invalid/replayed challenge,
    /// invalid/cloned assertion, disabled/locked user, or store/audit failure.
    #[cfg(feature = "webauthn")]
    #[expect(
        clippy::too_many_lines,
        reason = "linear WebAuthn assertion consumption, verification, clone detection, atomic counter, and issuance"
    )]
    #[tracing::instrument(skip_all)]
    pub async fn finish_webauthn_authentication(
        &self,
        challenge_id: &str,
        response: &providers::webauthn::AuthenticationCredentialResponse,
        ctx: &RequestContext,
    ) -> Result<IssuedSession, AuthError> {
        let now = crypto::now_unix_secs();
        self.check_ip_rate_limit(ctx, now)?;
        let (provider, cred_store) = self.require_webauthn()?;

        let key = Self::webauthn_auth_storage_key(challenge_id);
        let Some(raw_state) =
            self.challenges.consume_challenge_once(&key, providers::webauthn::WEBAUTHN_AUTH_CHALLENGE_KIND).await?
        else {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                    .with_method(AuthMethod::WebAuthn)
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("webauthn_invalid_or_expired_challenge"),
            )
            .await?;
            return Err(AuthError::InvalidChallenge);
        };
        let state: providers::webauthn::AuthenticationChallengeState =
            serde_json::from_value(raw_state).map_err(|_| AuthError::InvalidChallenge)?;
        if state.challenge_id != challenge_id {
            return Err(AuthError::InvalidChallenge);
        }

        let Ok(canonical_cred_id) = providers::webauthn::canonicalize_credential_id_b64(&response.id) else {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                    .with_method(AuthMethod::WebAuthn)
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("webauthn_malformed_credential_id"),
            )
            .await?;
            return Err(AuthError::InvalidCredentials);
        };

        let Some(cred) = cred_store.find_by_credential_id(&canonical_cred_id).await? else {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                    .with_method(AuthMethod::WebAuthn)
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("webauthn_credential_not_found"),
            )
            .await?;
            return Err(AuthError::InvalidCredentials);
        };

        // Reject cross-user credential substitution BEFORE querying or penalizing `cred.user_id`
        // (prevents cross-user lockout DoS using a victim's public credential ID).
        if let Some(expected_uid) = state.user_id.as_deref()
            && expected_uid != cred.user_id
        {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                    .with_method(AuthMethod::WebAuthn)
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("webauthn_credential_user_mismatch"),
            )
            .await?;
            return Err(AuthError::InvalidCredentials);
        }

        let Some(user) = self.users.find_by_id(&cred.user_id).await? else {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                    .with_method(AuthMethod::WebAuthn)
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("user_not_found"),
            )
            .await?;
            return Err(AuthError::InvalidCredentials);
        };

        // Verify the asymmetric WebAuthn signature FIRST before exposing account lock status or
        // mutating any account state (prevents remote lockout DoS via discoverable login and
        // eliminates unauthenticated `locked_until` status oracles via public credential IDs).
        // Asymmetric 256-bit signatures over single-use 256-bit challenges cannot be brute-forced,
        // so failed assertions are throttled by IP rate limiting + single-use challenges and NEVER
        // call `record_login_failure`.
        let outcome = match provider.finish_authentication(&state, &cred, response, now) {
            Ok(out) => out,
            Err(err) => {
                let reason = if matches!(err, AuthError::InvalidCredentials) {
                    "webauthn_assertion_verification_failed"
                } else {
                    "webauthn_assertion_rejected"
                };
                self.emit_audit(
                    AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                        .with_actor(Some(user.id), Some(user.username))
                        .with_method(AuthMethod::WebAuthn)
                        .with_ip(ctx.ip_addr.clone())
                        .with_reason(reason),
                )
                .await?;
                return Err(if matches!(err, AuthError::InvalidChallenge) {
                    AuthError::InvalidChallenge
                } else {
                    AuthError::InvalidCredentials
                });
            }
        };

        let verified = match outcome {
            AssertionOutcome::Verified(v) => v,
            AssertionOutcome::ClonedAuthenticator {
                credential_id_b64,
                stored_sign_count,
                presented_sign_count,
                ..
            } => {
                self.emit_audit(
                    AuditEvent::new(AuditEventType::AuthWebAuthnCloneSuspected, AuditOutcome::Failure)
                        .with_actor(Some(user.id), Some(user.username))
                        .with_method(AuthMethod::WebAuthn)
                        .with_ip(ctx.ip_addr.clone())
                        .with_reason("webauthn_sign_count_regression")
                        .with_detail("authenticator_prefix", Self::webauthn_audit_prefix(&credential_id_b64))
                        .with_detail("stored_sign_count", stored_sign_count.to_string())
                        .with_detail("presented_sign_count", presented_sign_count.to_string()),
                )
                .await?;
                return Err(AuthError::InvalidCredentials);
            }
        };

        if user.disabled {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                    .with_actor(Some(user.id), Some(user.username))
                    .with_method(AuthMethod::WebAuthn)
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("account_disabled"),
            )
            .await?;
            return Err(AuthError::InvalidCredentials);
        }
        if let Some(until) = user.locked_until
            && now < until
        {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
                    .with_actor(Some(user.id), Some(user.username))
                    .with_method(AuthMethod::WebAuthn)
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("account_locked"),
            )
            .await?;
            return Err(AuthError::AccountLocked { until_unix: until });
        }

        // Atomically enforce monotonic sign_count in the store to defeat concurrent replay races.
        let updated = cred_store
            .update_sign_count(&verified.credential_id_b64, verified.new_sign_count, verified.backup_state, now)
            .await?;
        if !updated {
            self.emit_audit(
                AuditEvent::new(AuditEventType::AuthWebAuthnCloneSuspected, AuditOutcome::Failure)
                    .with_actor(Some(user.id), Some(user.username))
                    .with_method(AuthMethod::WebAuthn)
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason("webauthn_concurrent_sign_count_conflict")
                    .with_detail("authenticator_prefix", Self::webauthn_audit_prefix(&verified.credential_id_b64))
                    .with_detail("presented_sign_count", verified.new_sign_count.to_string()),
            )
            .await?;
            return Err(AuthError::InvalidCredentials);
        }

        if user.failed_attempts > 0 || user.locked_until.is_some() {
            self.users.reset_login_failures(&user.id).await?;
        }

        let issued = self
            .issue_session(&user, AuthMethod::WebAuthn, vec![Amr::WebAuthn], user.id.clone(), BTreeMap::new(), ctx)
            .await?;

        self.emit_audit_or_revoke_session(
            AuditEvent::new(AuditEventType::AuthLoginOk, AuditOutcome::Success)
                .with_actor(Some(user.id), Some(user.username))
                .with_method(AuthMethod::WebAuthn)
                .with_session_id(issued.session.session_id.clone())
                .with_ip(ctx.ip_addr.clone())
                .with_detail("authenticator_prefix", Self::webauthn_audit_prefix(&verified.credential_id_b64))
                .with_detail("user_verified", verified.user_verified.to_string())
                .with_detail("backup_state", verified.backup_state.to_string()),
            &issued.session.session_id,
        )
        .await?;

        Ok(issued)
    }

    /// Lists WebAuthn / Passkey credential summaries owned by `principal.user_id`.
    /// Rejects API tokens (`AuthMethod::ApiToken`).
    ///
    /// # Errors
    /// Returns [`AuthError::Forbidden`] on API tokens or unconfigured WebAuthn,
    /// [`AuthError::Unauthorized`] if the user is missing/disabled, or [`AuthError::Storage`] on store failure.
    #[cfg(feature = "webauthn")]
    pub async fn list_webauthn_credentials(
        &self,
        principal: &Principal,
    ) -> Result<Vec<WebAuthnCredentialSummary>, AuthError> {
        if principal.is_api_token() {
            return Err(AuthError::Forbidden("API tokens cannot manage WebAuthn credentials".into()));
        }
        let (_, cred_store) = self.require_webauthn()?;
        let user = self.users.find_by_id(&principal.user_id).await?.ok_or(AuthError::Unauthorized)?;
        if user.disabled {
            return Err(AuthError::Unauthorized);
        }
        let creds = cred_store.list_for_user(&user.id).await?;
        Ok(creds.iter().map(WebAuthnCredentialRecord::to_summary).collect())
    }

    /// Deletes a WebAuthn / Passkey credential owned by `principal.user_id`, enforcing ownership
    /// isolation and last-factor lockout protection.
    ///
    /// Returns `Ok(true)` if removed, `Ok(false)` if not found or owned by another user (uniform
    /// non-existence semantics), or `Err(AuthError::Forbidden)` if deleting the credential would
    /// remove the user's sole authentication factor (no local password, no external identity, and
    /// no other passkeys). Rejects API tokens.
    ///
    /// # Errors
    /// Returns [`AuthError`] on API-token rejection, unconfigured WebAuthn, lockout protection,
    /// disabled user, or store/audit failure.
    #[cfg(feature = "webauthn")]
    #[tracing::instrument(skip_all, fields(user_id = %principal.user_id))]
    pub async fn delete_webauthn_credential(
        &self,
        principal: &Principal,
        credential_id_b64: &str,
        ctx: &RequestContext,
    ) -> Result<bool, AuthError> {
        if principal.is_api_token() {
            return Err(AuthError::Forbidden("API tokens cannot delete WebAuthn credentials".into()));
        }
        let (_, cred_store) = self.require_webauthn()?;
        let user = self.users.find_by_id(&principal.user_id).await?.ok_or(AuthError::Unauthorized)?;
        if user.disabled {
            return Err(AuthError::Unauthorized);
        }
        let Ok(canonical_id) = providers::webauthn::canonicalize_credential_id_b64(credential_id_b64) else {
            return Ok(false);
        };

        // Atomically enforce ownership AND last-factor lockout protection inside the store
        // (eliminates concurrent DELETE TOCTOU races on passwordless accounts).
        let has_local_password = user.password_hash.is_some();
        let has_external_identity = user.external_provider.is_some() && user.external_sub.is_some();
        let min_remaining = usize::from(!has_local_password && !has_external_identity);

        match cred_store.delete_credential_if_above_min(&user.id, &canonical_id, min_remaining).await? {
            providers::webauthn::DeleteCredentialOutcome::NotFound => Ok(false),
            providers::webauthn::DeleteCredentialOutcome::BelowMinimum => {
                self.emit_audit(
                    AuditEvent::new(AuditEventType::AuthAccessDenied, AuditOutcome::Failure)
                        .with_actor(Some(user.id), Some(user.username))
                        .with_method(principal.auth_method)
                        .with_session_id(principal.session_id.clone())
                        .with_ip(ctx.ip_addr.clone())
                        .with_reason("webauthn_last_factor_lockout_prevented"),
                )
                .await?;
                Err(AuthError::Forbidden(
                    "cannot delete the last authentication factor; configure another passkey or password first".into(),
                ))
            }
            providers::webauthn::DeleteCredentialOutcome::Deleted => {
                self.emit_audit(
                    AuditEvent::new(AuditEventType::AuthWebAuthnRemoved, AuditOutcome::Success)
                        .with_actor(Some(user.id), Some(user.username))
                        .with_method(principal.auth_method)
                        .with_session_id(principal.session_id.clone())
                        .with_ip(ctx.ip_addr.clone())
                        .with_detail("authenticator_prefix", Self::webauthn_audit_prefix(&canonical_id)),
                )
                .await?;
                Ok(true)
            }
        }
    }
}

#[cfg(all(test, any(feature = "axum", feature = "kz")))]
mod tests {
    use super::normalize_mount_prefix;

    #[test]
    fn normalize_mount_prefix_handles_empty_root_and_double_slashes() {
        assert_eq!(normalize_mount_prefix(""), "");
        assert_eq!(normalize_mount_prefix("/"), "");
        assert_eq!(normalize_mount_prefix("///"), "");
        assert_eq!(normalize_mount_prefix("auth"), "/auth");
        assert_eq!(normalize_mount_prefix("/auth/"), "/auth");
        assert_eq!(normalize_mount_prefix("//auth"), "/auth");
        assert_eq!(normalize_mount_prefix(" //auth/// "), "/auth");
    }
}

#[cfg(all(test, feature = "ldap", feature = "totp"))]
mod ldap_collision_suffix_tests {
    use super::AuthService;

    #[test]
    fn strip_ldap_collision_suffix_handles_prefixed_slug_and_guards() {
        assert_eq!(AuthService::strip_ldap_collision_suffix("alice@ldap:corp-ad", "ldap:corp-ad"), "alice");
        assert_eq!(AuthService::strip_ldap_collision_suffix("alice@ldap:corp-ad_deadbeef", "ldap:corp-ad"), "alice");
        assert_eq!(AuthService::strip_ldap_collision_suffix("alice@corp-ad", "ldap:corp-ad"), "alice");
        assert_eq!(AuthService::strip_ldap_collision_suffix("alice@corp-ad_deadbeef", "ldap:corp-ad"), "alice");
        assert_eq!(AuthService::strip_ldap_collision_suffix("alice@ldap", "ldap"), "alice");
        assert_eq!(AuthService::strip_ldap_collision_suffix("alice@ldap_0123abcd", "ldap"), "alice");

        // Non-matching UPN must be preserved verbatim.
        assert_eq!(AuthService::strip_ldap_collision_suffix("alice@example.com", "ldap:corp-ad"), "alice@example.com");
        // Empty directory name / empty provider guard must never strip `@` or `@_<8hex>`.
        assert_eq!(AuthService::strip_ldap_collision_suffix("alice@corp-ad", "ldap:"), "alice@corp-ad");
        assert_eq!(AuthService::strip_ldap_collision_suffix("alice@_deadbeef", "ldap:"), "alice@_deadbeef");
        assert_eq!(AuthService::strip_ldap_collision_suffix("alice@", "ldap:"), "alice@");
        assert_eq!(AuthService::strip_ldap_collision_suffix("alice@_deadbeef", ""), "alice@_deadbeef");
        // Empty base or malformed hex suffix must not be stripped.
        assert_eq!(AuthService::strip_ldap_collision_suffix("@corp-ad", "ldap:corp-ad"), "@corp-ad");
        assert_eq!(
            AuthService::strip_ldap_collision_suffix("alice@corp-ad_nothex00", "ldap:corp-ad"),
            "alice@corp-ad_nothex00"
        );
        assert_eq!(
            AuthService::strip_ldap_collision_suffix("alice@corp-ad_deadbee", "ldap:corp-ad"),
            "alice@corp-ad_deadbee"
        );
    }
}

#[cfg(all(test, feature = "totp", not(feature = "local")))]
#[expect(clippy::unwrap_used, reason = "unit test assertions")]
mod totp_without_local_tests {
    use super::*;

    #[tokio::test]
    async fn disable_totp_fails_closed_for_password_account_without_local_feature() {
        let (svc, store, _audit) = AuthService::in_memory(AuthConfig::default());
        let mk = MasterKey::generate();
        let svc = svc.with_master_key(mk);
        let now = crypto::now_unix_secs();
        let mut user = UserRecord::new("u-pw-nolocal", "alice", now);
        user.password_hash = Some("$argon2id$v=19$m=19456,t=2,p=1$fake$hash".into());
        store.create_user(user.clone()).await.unwrap();

        let enroll = svc.begin_totp_enrollment(&user.id).await.unwrap();
        let raw = providers::totp::base32_decode(enroll.secret_base32.expose()).unwrap();
        let prev = providers::totp::totp_at_time(&raw, now - 30).unwrap();
        let ctx = RequestContext::new(Some("127.0.0.1".into()), None);
        svc.confirm_totp_enrollment(&user.id, &prev, &ctx).await.unwrap();

        let principal =
            Principal::new(&user.id, &user.id, &user.username, AuthMethod::Local, vec![], "sid-1", now, now + 600);
        let live = providers::totp::totp_at_time(&raw, crypto::now_unix_secs()).unwrap();
        let err = svc.disable_totp(&principal, None, Some(&live), &ctx).await.unwrap_err();
        assert!(matches!(err, AuthError::Config { .. }));
        assert!(store.find_by_id(&user.id).await.unwrap().unwrap().totp_enabled);
    }
}
