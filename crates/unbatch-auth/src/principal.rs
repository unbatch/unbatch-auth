use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Wrapper around sensitive strings (passwords, tokens, client secrets, TOTP secrets).
///
/// Guarantees:
/// - Zeroized in memory on drop.
/// - `Debug` always prints `"[REDACTED]"`.
/// - Never implements `Display` or `Serialize` accidentally.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Canonical authenticated identity returned by `unbatch-auth` to the host product.
///
/// Product-specific attributes (such as regional identifiers like IIN/BIN, tenant IDs,
/// branch IDs, or department codes) live in `attributes` rather than being hardcoded
/// on `Principal`, keeping the core contract global and product-agnostic.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    /// Stable internal user identifier (`UUIDv4`).
    pub user_id: String,
    /// External or provider-scoped subject identifier (OIDC `sub`, LDAP DN/GUID, etc.).
    pub subject: String,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Groups sourced from AD/LDAP/OIDC or local storage (used by products for RBAC/RLS).
    #[serde(default)]
    pub groups: BTreeSet<String>,
    /// Explicitly assigned roles at the auth-store level.
    #[serde(default)]
    pub roles: BTreeSet<String>,
    /// Arbitrary product-defined attributes (e.g., `region_code`, `branch_id`, optional `iin`/`bin`).
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
    /// Indicates whether the user must change their local password before accessing full application routes.
    #[serde(default)]
    pub must_change_password: bool,
    /// Granted scopes when authenticated via [`AuthMethod::ApiToken`]; `None` for interactive sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_scopes: Option<BTreeSet<String>>,
    pub auth_method: AuthMethod,
    /// Authentication Methods References (e.g., `[Pwd, Otp]` or `[KzEdsNcalayer]`).
    #[serde(default)]
    pub amr: Vec<Amr>,
    /// Per-factor Unix timestamps (seconds) recording when each [`Amr`] was most recently verified
    /// (enables accurate step-up authentication recency checks independently of initial login time).
    #[serde(default)]
    pub amr_verified_at: BTreeMap<Amr, i64>,
    pub session_id: String,
    /// Unix timestamp (seconds) when authentication completed.
    pub authenticated_at: i64,
    /// Unix timestamp (seconds) when the current session expires.
    pub expires_at: i64,
}

impl Principal {
    /// Creates a new [`Principal`] with default empty groups/roles/attributes and an `amr_verified_at`
    /// map initialized to `authenticated_at` for every entry in `amr`.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit Principal constructor fields for custom SessionStore impls"
    )]
    pub fn new(
        user_id: impl Into<String>,
        subject: impl Into<String>,
        username: impl Into<String>,
        auth_method: AuthMethod,
        amr: Vec<Amr>,
        session_id: impl Into<String>,
        authenticated_at: i64,
        expires_at: i64,
    ) -> Self {
        let amr_verified_at = amr.iter().copied().map(|a| (a, authenticated_at)).collect();
        Self {
            user_id: user_id.into(),
            subject: subject.into(),
            username: username.into(),
            display_name: None,
            email: None,
            groups: BTreeSet::new(),
            roles: BTreeSet::new(),
            attributes: BTreeMap::new(),
            must_change_password: false,
            token_scopes: None,
            auth_method,
            amr,
            amr_verified_at,
            session_id: session_id.into(),
            authenticated_at,
            expires_at,
        }
    }

    /// Convenience accessor for a product-defined attribute stored in `self.attributes`.
    #[must_use]
    pub fn attribute(&self, key: &str) -> Option<&str> {
        self.attributes.get(key).map(String::as_str)
    }

    /// Returns `true` if the principal holds the given group.
    #[must_use]
    pub fn has_group(&self, group: &str) -> bool {
        self.groups.contains(group)
    }

    /// Returns `true` if the principal holds the given role.
    #[must_use]
    pub fn has_role(&self, role: &str) -> bool {
        self.roles.contains(role)
    }

    /// Returns `true` if the principal was authenticated via [`AuthMethod::ApiToken`].
    #[must_use]
    pub fn is_api_token(&self) -> bool {
        self.auth_method == AuthMethod::ApiToken
    }

    /// Returns `true` if the principal satisfies `required_scope`: `true` for interactive
    /// sessions (`token_scopes == None` and not `AuthMethod::ApiToken`), checks membership when
    /// `token_scopes == Some(scopes)`, and fails closed (`false`) if an API token carries no scopes.
    #[must_use]
    pub fn has_scope(&self, required_scope: &str) -> bool {
        match &self.token_scopes {
            None => !self.is_api_token(),
            Some(scopes) => scopes.contains(required_scope),
        }
    }

    /// Returns `true` if the session was authenticated with the given `Amr`
    /// within `max_age_secs` relative to `now_unix` (fails closed on negative `max_age_secs`
    /// or future verification timestamps `> now_unix`).
    ///
    /// Uses the per-factor timestamp in [`Self::amr_verified_at`] when present, falling back
    /// to [`Self::authenticated_at`] for backward compatibility with older snapshots.
    #[must_use]
    pub fn has_recent_amr(&self, required: Amr, now_unix: i64, max_age_secs: i64) -> bool {
        if max_age_secs < 0 || !self.amr.contains(&required) {
            return false;
        }
        let verified_at = self.amr_verified_at.get(&required).copied().unwrap_or(self.authenticated_at);
        match now_unix.checked_sub(verified_at) {
            Some(age) => age >= 0 && age <= max_age_secs,
            None => false,
        }
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    Local,
    Oidc,
    Ldap,
    Saml,
    WebAuthn,
    KzEds,
    ApiToken,
}

impl AuthMethod {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Oidc => "oidc",
            Self::Ldap => "ldap",
            Self::Saml => "saml",
            Self::WebAuthn => "webauthn",
            Self::KzEds => "kz_eds",
            Self::ApiToken => "api_token",
        }
    }
}

impl fmt::Display for AuthMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Amr {
    Pwd,
    Otp,
    RecoveryCode,
    Sso,
    WebAuthn,
    KzEdsNcalayer,
    KzEdsEgovQr,
}

impl Amr {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pwd => "pwd",
            Self::Otp => "otp",
            Self::RecoveryCode => "recovery_code",
            Self::Sso => "sso",
            Self::WebAuthn => "webauthn",
            Self::KzEdsNcalayer => "kz_eds_ncalayer",
            Self::KzEdsEgovQr => "kz_eds_egov_qr",
        }
    }
}

impl fmt::Display for Amr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Persisted user account record in `UserStore`.
///
/// Secret fields (`password_hash`, `totp_secret_enc`, `recovery_hashes`) are redacted in `Debug`.
#[non_exhaustive]
#[derive(Clone, Serialize, Deserialize)]
pub struct UserRecord {
    pub id: String,
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub password_hash: Option<String>,
    pub external_provider: Option<String>,
    pub external_sub: Option<String>,
    #[serde(default)]
    pub groups: BTreeSet<String>,
    #[serde(default)]
    pub roles: BTreeSet<String>,
    /// Arbitrary product-defined attributes (e.g., tenant, department, optional `iin`/`bin`).
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
    /// AEAD-encrypted TOTP secret (base64 encoded nonce || ciphertext).
    pub totp_secret_enc: Option<String>,
    pub totp_enabled: bool,
    pub totp_last_step: Option<i64>,
    /// Keyed HMAC-SHA256 hashes of one-time recovery codes (`hmac:<salt_hex>:<mac_hex>`).
    #[serde(default)]
    pub recovery_hashes: Vec<String>,
    /// Requires the user to change their local password on next login.
    #[serde(default)]
    pub must_change_password: bool,
    pub disabled: bool,
    pub failed_attempts: u32,
    pub locked_until: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl fmt::Debug for UserRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserRecord")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("email", &self.email)
            .field("display_name", &self.display_name)
            .field("password_hash", &self.password_hash.as_ref().map(|_| "[REDACTED]"))
            .field("external_provider", &self.external_provider)
            .field("external_sub", &self.external_sub)
            .field("groups", &self.groups)
            .field("roles", &self.roles)
            .field("attributes", &self.attributes)
            .field("totp_secret_enc", &self.totp_secret_enc.as_ref().map(|_| "[REDACTED]"))
            .field("totp_enabled", &self.totp_enabled)
            .field("totp_last_step", &self.totp_last_step)
            .field("recovery_hashes_count", &self.recovery_hashes.len())
            .field("must_change_password", &self.must_change_password)
            .field("disabled", &self.disabled)
            .field("failed_attempts", &self.failed_attempts)
            .field("locked_until", &self.locked_until)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish_non_exhaustive()
    }
}

impl UserRecord {
    /// Creates a new enabled user with default empty collections.
    #[must_use]
    pub fn new(id: impl Into<String>, username: impl Into<String>, now_unix: i64) -> Self {
        Self {
            id: id.into(),
            username: username.into(),
            email: None,
            display_name: None,
            password_hash: None,
            external_provider: None,
            external_sub: None,
            groups: BTreeSet::new(),
            roles: BTreeSet::new(),
            attributes: BTreeMap::new(),
            totp_secret_enc: None,
            totp_enabled: false,
            totp_last_step: None,
            recovery_hashes: Vec::new(),
            must_change_password: false,
            disabled: false,
            failed_attempts: 0,
            locked_until: None,
            created_at: now_unix,
            updated_at: now_unix,
        }
    }
}

/// Persisted opaque session record. Stores ONLY `SHA-256(token)` (`token_hash`), never the raw token.
#[non_exhaustive]
#[derive(Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub session_id: String,
    pub token_hash: String,
    pub user_id: String,
    pub principal_snapshot: Principal,
    /// Ephemeral session-only attributes (e.g., presented KZ certificate `bin`) merged over
    /// `UserRecord::attributes` during live session refreshes without persisting onto `UserRecord`.
    #[serde(default)]
    pub session_attributes: BTreeMap<String, String>,
    /// Optional logical provider name/slug (e.g., OIDC provider or LDAP directory slug) used for
    /// RP-Initiated Logout and provider-aware re-authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_name: Option<String>,
    /// Optional AEAD-encrypted session secret (e.g., OIDC `id_token_hint` for RP-Initiated Logout)
    /// encrypted under `MasterKey` with AAD = `session_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_secret_enc: Option<String>,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub idle_expires_at: i64,
    pub absolute_expires_at: i64,
    pub revoked_at: Option<i64>,
    pub ip_addr: Option<String>,
    pub user_agent: Option<String>,
}

impl fmt::Debug for SessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionRecord")
            .field("session_id", &self.session_id)
            .field("token_hash", &"[REDACTED]")
            .field("user_id", &self.user_id)
            .field("provider_name", &self.provider_name)
            .field("has_session_secret", &self.session_secret_enc.is_some())
            .field("created_at", &self.created_at)
            .field("last_seen_at", &self.last_seen_at)
            .field("idle_expires_at", &self.idle_expires_at)
            .field("absolute_expires_at", &self.absolute_expires_at)
            .field("revoked_at", &self.revoked_at)
            .field("ip_addr", &self.ip_addr)
            .finish_non_exhaustive()
    }
}

impl SessionRecord {
    /// Creates a new active [`SessionRecord`] with empty `session_attributes` and `revoked_at = None`.
    #[must_use]
    pub fn new(
        session_id: impl Into<String>,
        token_hash: impl Into<String>,
        user_id: impl Into<String>,
        principal_snapshot: Principal,
        created_at: i64,
        idle_expires_at: i64,
        absolute_expires_at: i64,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            token_hash: token_hash.into(),
            user_id: user_id.into(),
            principal_snapshot,
            session_attributes: BTreeMap::new(),
            provider_name: None,
            session_secret_enc: None,
            created_at,
            last_seen_at: created_at,
            idle_expires_at,
            absolute_expires_at,
            revoked_at: None,
            ip_addr: None,
            user_agent: None,
        }
    }

    /// Returns the effective expiration timestamp (`min(idle_expires_at, absolute_expires_at)`).
    #[must_use]
    pub fn effective_expires_at(&self) -> i64 {
        self.idle_expires_at.min(self.absolute_expires_at)
    }

    /// Returns `true` if the session is neither revoked nor expired at `now_unix`.
    #[must_use]
    pub fn is_active_at(&self, now_unix: i64) -> bool {
        self.revoked_at.is_none() && now_unix < self.idle_expires_at && now_unix < self.absolute_expires_at
    }
}

/// Result of issuing a new session: raw opaque token (for cookie/header) + canonical `Principal`.
#[non_exhaustive]
pub struct IssuedSession {
    pub token: SecretString,
    pub session: SessionRecord,
    pub principal: Principal,
}

impl fmt::Debug for IssuedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedSession")
            .field("token", &"[REDACTED]")
            .field("session_id", &self.session.session_id)
            .field("user_id", &self.principal.user_id)
            .finish_non_exhaustive()
    }
}

/// Request metadata captured from the client connection for audit and rate limiting.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestContext {
    pub ip_addr: Option<String>,
    pub user_agent: Option<String>,
}

impl RequestContext {
    #[must_use]
    pub fn new(ip_addr: Option<String>, user_agent: Option<String>) -> Self {
        Self { ip_addr, user_agent }
    }
}
