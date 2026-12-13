use std::collections::BTreeSet;
use std::fmt;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::error::AuthError;
use crate::principal::SecretString;

/// Default prefix for generated API tokens (enables secret scanning and UI identification).
pub const DEFAULT_API_TOKEN_PREFIX: &str = "ubt_";
/// Default maximum token lifetime in days (10 years).
pub const DEFAULT_API_TOKEN_MAX_EXPIRY_DAYS: u32 = 3650;
/// Default minimum interval in seconds between `touch_api_token` persistence writes.
pub const DEFAULT_API_TOKEN_TOUCH_INTERVAL_SECS: i64 = 60;

/// Configuration for scoped personal/service API tokens (`feature = "api-tokens"`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiTokenConfig {
    /// Prefix prepended to newly generated raw tokens (default `"ubt_"`, products may set e.g. `"rcb_"`).
    pub prefix: String,
    /// Maximum permitted expiry horizon in days when `expires_at` is set (default `3650`).
    pub max_expiry_days: u32,
    /// Minimum interval in seconds between `last_used_at` updates (default `60`).
    pub touch_interval_secs: i64,
}

impl Default for ApiTokenConfig {
    fn default() -> Self {
        Self {
            prefix: DEFAULT_API_TOKEN_PREFIX.to_owned(),
            max_expiry_days: DEFAULT_API_TOKEN_MAX_EXPIRY_DAYS,
            touch_interval_secs: DEFAULT_API_TOKEN_TOUCH_INTERVAL_SECS,
        }
    }
}

impl ApiTokenConfig {
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    #[must_use]
    pub fn with_max_expiry_days(mut self, days: u32) -> Self {
        self.max_expiry_days = days;
        self
    }

    #[must_use]
    pub fn with_touch_interval_secs(mut self, secs: i64) -> Self {
        self.touch_interval_secs = secs;
        self
    }

    /// Validates API token configuration invariants.
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if `prefix`, `max_expiry_days`, or `touch_interval_secs` is out of range.
    pub fn validate(&self) -> Result<(), AuthError> {
        let p = self.prefix.as_str();
        if p.len() < 2 || p.len() > 16 || !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
            return Err(AuthError::config(
                "api_tokens.prefix must be 2..=16 ASCII alphanumeric/'_'/'-' characters without whitespace",
            ));
        }
        if self.max_expiry_days == 0 {
            return Err(AuthError::config("api_tokens.max_expiry_days must be >= 1"));
        }
        if self.touch_interval_secs < 0 {
            return Err(AuthError::config("api_tokens.touch_interval_secs must be >= 0"));
        }
        Ok(())
    }
}

/// Persisted API token record. Stores ONLY `SHA-256(raw_token)` (`token_hash`), never the raw secret.
#[non_exhaustive]
#[derive(Clone, Serialize, Deserialize)]
pub struct ApiTokenRecord {
    pub id: String,
    pub user_id: String,
    pub name: String,
    /// Short non-secret prefix (e.g. first 12 chars of the raw token) for display in UI and audit logs.
    pub token_prefix: String,
    /// Lowercase hex SHA-256 of the raw token.
    pub token_hash: String,
    #[serde(default)]
    pub scopes: BTreeSet<String>,
    pub last_used_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

impl fmt::Debug for ApiTokenRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiTokenRecord")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("name", &self.name)
            .field("token_prefix", &self.token_prefix)
            .field("token_hash", &"[REDACTED]")
            .field("scopes", &self.scopes)
            .field("last_used_at", &self.last_used_at)
            .field("expires_at", &self.expires_at)
            .field("revoked_at", &self.revoked_at)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

impl ApiTokenRecord {
    /// Creates a new active [`ApiTokenRecord`] with `last_used_at = None`, `expires_at = None`,
    /// and `revoked_at = None`.
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        user_id: impl Into<String>,
        name: impl Into<String>,
        token_prefix: impl Into<String>,
        token_hash: impl Into<String>,
        scopes: BTreeSet<String>,
        created_at: i64,
    ) -> Self {
        Self {
            id: id.into(),
            user_id: user_id.into(),
            name: name.into(),
            token_prefix: token_prefix.into(),
            token_hash: token_hash.into(),
            scopes,
            last_used_at: None,
            expires_at: None,
            revoked_at: None,
            created_at,
        }
    }

    /// Returns `true` if the token is neither revoked nor expired at `now_unix`.
    #[must_use]
    pub fn is_active_at(&self, now_unix: i64) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|exp| now_unix < exp)
    }

    /// Converts into a non-secret [`ApiTokenSummary`] evaluated at `now_unix`.
    #[must_use]
    pub fn to_summary(&self, now_unix: i64) -> ApiTokenSummary {
        ApiTokenSummary {
            id: self.id.clone(),
            user_id: self.user_id.clone(),
            name: self.name.clone(),
            token_prefix: self.token_prefix.clone(),
            scopes: self.scopes.clone(),
            last_used_at: self.last_used_at,
            expires_at: self.expires_at,
            revoked_at: self.revoked_at,
            created_at: self.created_at,
            is_active: self.is_active_at(now_unix),
        }
    }
}

/// Public, non-secret metadata for an API token (safe to return in HTTP list/create responses).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiTokenSummary {
    pub id: String,
    pub user_id: String,
    pub name: String,
    pub token_prefix: String,
    pub scopes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<i64>,
    pub created_at: i64,
    pub is_active: bool,
}

/// Result of minting a new API token: raw secret (shown once) + public metadata.
#[non_exhaustive]
pub struct IssuedApiToken {
    pub token: SecretString,
    pub metadata: ApiTokenSummary,
}

impl fmt::Debug for IssuedApiToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedApiToken")
            .field("token", &"[REDACTED]")
            .field("metadata", &self.metadata)
            .finish_non_exhaustive()
    }
}

/// Persistent store for scoped API tokens storing ONLY `SHA-256(raw_token)` hashes.
#[async_trait]
pub trait ApiTokenStore: Send + Sync {
    async fn create_api_token(&self, record: ApiTokenRecord) -> Result<(), AuthError>;

    async fn find_api_token_by_hash(&self, token_hash: &str) -> Result<Option<ApiTokenRecord>, AuthError>;

    async fn list_api_tokens_for_user(&self, user_id: &str) -> Result<Vec<ApiTokenRecord>, AuthError>;

    async fn list_all_api_tokens(&self) -> Result<Vec<ApiTokenRecord>, AuthError>;

    async fn touch_api_token(&self, token_id: &str, last_used_at: i64) -> Result<(), AuthError>;

    /// Revokes an active API token by `token_id`. When `owner_user_id` is `Some(uid)`, revokes ONLY
    /// if the token belongs to `uid`; when `None`, revokes regardless of owner (admin path).
    /// Returns the updated record ONLY if the token transitioned from active (`revoked_at IS NULL`)
    /// to revoked, or `Ok(None)` if not found, not owned, or already revoked.
    async fn revoke_api_token(
        &self,
        token_id: &str,
        owner_user_id: Option<&str>,
        revoked_at: i64,
    ) -> Result<Option<ApiTokenRecord>, AuthError>;

    /// Revokes all active API tokens belonging to `user_id`. Returns count revoked.
    async fn revoke_all_user_api_tokens(&self, user_id: &str, revoked_at: i64) -> Result<u64, AuthError>;
}
