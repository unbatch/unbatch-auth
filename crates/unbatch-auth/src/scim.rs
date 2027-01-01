//! RFC 7643 / RFC 7644 SCIM 2.0 Directory Provisioning Service (`feature = "scim"`).
//!
//! Features:
//! - Full Users & Groups CRUD + RFC 7644 `PatchOp` engine (including Microsoft Entra ID string
//!   booleans such as `"False"` / `"True"` and value-path selectors like
//!   `emails[type eq "work"].value` and `members[value eq "..."]`).
//! - Instant offboarding invariant: deactivating (`active = false`) or deleting a user
//!   immediately disables/deletes the account, revokes all active sessions, evicts [`SessionCache`],
//!   revokes all user API tokens (when `feature = "api-tokens"` is attached), and emits
//!   [`AuditEventType::AuthScimDeprovisioned`].
//! - Automatic group membership sync into `UserRecord::groups` via
//!   [`UserStore::update_user_roles_groups_attrs`] so RBAC reflects SCIM group changes immediately.
//! - Bounded recursive-descent RFC 7644 filter parser (`eq`, `ne`, `co`, `sw`, `ew`, `pr`,
//!   `and`, `or`, `not`, parentheses) with hard token and nesting depth limits (anti-`DoS`).
//! - Optional `#[cfg(feature = "axum")]` router returning `Content-Type: application/scim+json`,
//!   `Cache-Control: no-store`, strict 256 KiB body cap, RFC 7644 error envelopes, and
//!   constant-time Bearer authentication.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use uuid::Uuid;

#[cfg(feature = "api-tokens")]
use crate::api_tokens::ApiTokenStore;
use crate::audit::{AuditEvent, AuditEventType, AuditOutcome, AuditSink};
use crate::cache::SessionCache;
use crate::crypto::{ct_eq, now_unix_secs, sha256_hex};
use crate::error::AuthError;
use crate::principal::{RequestContext, SecretString, UserRecord};
use crate::store::{SessionStore, UserStore};

/// RFC 7643 Core User schema URN.
pub const SCIM_SCHEMA_USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
/// RFC 7643 Core Group schema URN.
pub const SCIM_SCHEMA_GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
/// RFC 7644 `ListResponse` schema URN.
pub const SCIM_SCHEMA_LIST_RESPONSE: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
/// RFC 7644 `PatchOp` schema URN.
pub const SCIM_SCHEMA_PATCH_OP: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
/// RFC 7644 Error schema URN.
pub const SCIM_SCHEMA_ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
/// RFC 7643 `ServiceProviderConfig` schema URN.
pub const SCIM_SCHEMA_SERVICE_PROVIDER_CONFIG: &str = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";
/// RFC 7643 `ResourceType` schema URN.
pub const SCIM_SCHEMA_RESOURCE_TYPE: &str = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
/// RFC 7643 Schema definition URN.
pub const SCIM_SCHEMA_DEFINITION: &str = "urn:ietf:params:scim:schemas:core:2.0:Schema";

/// Hard upper bound for SCIM pagination `count`.
pub const SCIM_HARD_MAX_PAGE_SIZE: usize = 500;
/// Maximum HTTP request body size accepted by the SCIM Axum router (256 KiB).
pub const SCIM_MAX_BODY_BYTES: usize = 256 * 1024;
/// Maximum SCIM filter string length (4 KiB).
const MAX_FILTER_BYTES: usize = 4096;
/// Maximum lexer tokens permitted in a single SCIM filter (anti-`DoS`).
const MAX_FILTER_TOKENS: usize = 256;
/// Maximum operations permitted in a single SCIM `PatchOp` request.
const MAX_PATCH_OPERATIONS: usize = 128;
/// Maximum directory records scanned in-memory for filtered queries.
const MAX_FILTER_SCAN_RECORDS: usize = 50_000;
/// Maximum member entries processed on a single group payload or stored per SCIM group.
pub const MAX_SCIM_GROUP_MEMBERS: usize = 5_000;
/// Maximum total SCIM groups permitted by bounded stores (anti-`DoS`).
pub const MAX_SCIM_GROUPS: usize = MAX_FILTER_SCAN_RECORDS;
/// Maximum member entries processed on a single group payload.
const MAX_GROUP_MEMBERS_PER_OP: usize = MAX_SCIM_GROUP_MEMBERS;
/// Attribute key used to store SCIM `externalId` when a user already has a non-SCIM `external_provider`.
const SCIM_EXTERNAL_ID_ATTR: &str = "scim_external_id";

/// Validates field lengths, control characters, and anti-`DoS` member limits on a [`ScimGroupRecord`]
/// before persistence in any [`ScimGroupStore`].
pub(crate) fn validate_scim_group_record(group: &ScimGroupRecord) -> Result<(), AuthError> {
    if group.id.trim().is_empty() || group.id.len() > 128 || group.id.chars().any(char::is_control) {
        return Err(AuthError::storage("scim group id must be 1..=128 printable bytes"));
    }
    if group.display_name.trim().is_empty()
        || group.display_name.len() > 256
        || group.display_name.chars().any(char::is_control)
    {
        return Err(AuthError::storage("scim group display_name must be 1..=256 printable bytes"));
    }
    if let Some(ext) = &group.external_id
        && (ext.len() > 256 || ext.chars().any(char::is_control))
    {
        return Err(AuthError::storage("scim group external_id must be <= 256 printable bytes"));
    }
    if group.member_user_ids.len() > MAX_SCIM_GROUP_MEMBERS {
        return Err(AuthError::storage(format!(
            "scim group member count exceeds maximum limit of {MAX_SCIM_GROUP_MEMBERS}"
        )));
    }
    for uid in &group.member_user_ids {
        if uid.trim().is_empty() || uid.len() > 128 || uid.chars().any(char::is_control) {
            return Err(AuthError::storage("scim group member user_id must be 1..=128 printable bytes"));
        }
    }
    Ok(())
}

/// Persisted SCIM 2.0 Group directory record.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimGroupRecord {
    pub id: String,
    pub display_name: String,
    pub external_id: Option<String>,
    #[serde(default)]
    pub member_user_ids: BTreeSet<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl ScimGroupRecord {
    /// Creates a new SCIM group with no members.
    #[must_use]
    pub fn new(id: impl Into<String>, display_name: impl Into<String>, now_unix: i64) -> Self {
        Self {
            id: id.into(),
            display_name: display_name.into(),
            external_id: None,
            member_user_ids: BTreeSet::new(),
            created_at: now_unix,
            updated_at: now_unix,
        }
    }
}

/// Persistent store abstraction for SCIM 2.0 groups.
#[async_trait]
pub trait ScimGroupStore: Send + Sync {
    /// Creates a new group, enforcing case-insensitive `display_name` uniqueness.
    async fn create_group(&self, group: ScimGroupRecord) -> Result<(), AuthError>;
    async fn find_group_by_id(&self, id: &str) -> Result<Option<ScimGroupRecord>, AuthError>;
    /// Case-insensitive lookup by `display_name`.
    async fn find_group_by_name(&self, display_name: &str) -> Result<Option<ScimGroupRecord>, AuthError>;
    /// Deterministic pagination ordered by `(created_at, id)`. Returns `(page_items, total_count)`.
    async fn list_groups(&self, offset: usize, limit: usize) -> Result<(Vec<ScimGroupRecord>, usize), AuthError>;
    /// Updates an existing group, enforcing case-insensitive `display_name` uniqueness.
    async fn update_group(&self, group: ScimGroupRecord) -> Result<(), AuthError>;
    /// Deletes a group by `id`, returning `true` if it existed.
    async fn delete_group(&self, id: &str) -> Result<bool, AuthError>;
}

/// Thread-safe in-memory [`ScimGroupStore`] enforcing case-insensitive `display_name` uniqueness.
#[derive(Default)]
pub struct MemoryScimGroupStore {
    groups: RwLock<HashMap<String, ScimGroupRecord>>,
}

impl fmt::Debug for MemoryScimGroupStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryScimGroupStore")
            .field("groups_count", &self.groups.read().map_or(0, |g| g.len()))
            .finish_non_exhaustive()
    }
}

impl MemoryScimGroupStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl ScimGroupStore for MemoryScimGroupStore {
    async fn create_group(&self, group: ScimGroupRecord) -> Result<(), AuthError> {
        validate_scim_group_record(&group)?;
        let mut guard = self.groups.write().map_err(|_| AuthError::storage("scim group lock poisoned"))?;
        if guard.len() >= MAX_SCIM_GROUPS {
            return Err(AuthError::storage("scim group store capacity exceeded"));
        }
        if guard.contains_key(&group.id) {
            return Err(AuthError::storage(format!("scim group id already exists: {}", group.id)));
        }
        let needle = group.display_name.to_lowercase();
        if guard.values().any(|g| g.display_name.to_lowercase() == needle) {
            return Err(AuthError::storage(format!("scim group displayName already exists: {}", group.display_name)));
        }
        guard.insert(group.id.clone(), group);
        Ok(())
    }

    async fn find_group_by_id(&self, id: &str) -> Result<Option<ScimGroupRecord>, AuthError> {
        let guard = self.groups.read().map_err(|_| AuthError::storage("scim group lock poisoned"))?;
        Ok(guard.get(id).cloned())
    }

    async fn find_group_by_name(&self, display_name: &str) -> Result<Option<ScimGroupRecord>, AuthError> {
        let guard = self.groups.read().map_err(|_| AuthError::storage("scim group lock poisoned"))?;
        let needle = display_name.to_lowercase();
        Ok(guard.values().find(|g| g.display_name.to_lowercase() == needle).cloned())
    }

    async fn list_groups(&self, offset: usize, limit: usize) -> Result<(Vec<ScimGroupRecord>, usize), AuthError> {
        let guard = self.groups.read().map_err(|_| AuthError::storage("scim group lock poisoned"))?;
        let mut all: Vec<ScimGroupRecord> = guard.values().cloned().collect();
        all.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.id.cmp(&b.id)));
        let total = all.len();
        let page = all.into_iter().skip(offset).take(limit).collect();
        Ok((page, total))
    }

    async fn update_group(&self, group: ScimGroupRecord) -> Result<(), AuthError> {
        validate_scim_group_record(&group)?;
        let mut guard = self.groups.write().map_err(|_| AuthError::storage("scim group lock poisoned"))?;
        if !guard.contains_key(&group.id) {
            return Err(AuthError::storage(format!("scim group not found: {}", group.id)));
        }
        let needle = group.display_name.to_lowercase();
        if guard.values().any(|g| g.id != group.id && g.display_name.to_lowercase() == needle) {
            return Err(AuthError::storage(format!("scim group displayName already exists: {}", group.display_name)));
        }
        guard.insert(group.id.clone(), group);
        Ok(())
    }

    async fn delete_group(&self, id: &str) -> Result<bool, AuthError> {
        let mut guard = self.groups.write().map_err(|_| AuthError::storage("scim group lock poisoned"))?;
        Ok(guard.remove(id).is_some())
    }
}

/// Configuration for [`ScimService`].
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct ScimConfig {
    /// Lowercase hex SHA-256 hashes of dedicated SCIM Bearer tokens (constant-time verified).
    pub bearer_token_hashes: Vec<String>,
    /// Allow scoped API tokens (`feature = "api-tokens"`) carrying `"scim:read"`, `"scim:write"`,
    /// or `"admin"` (when the token owner also holds the `"admin"` role).
    pub allow_scoped_api_tokens: bool,
    /// Optional domain role required on the owning [`UserRecord::roles`] whenever a scoped API token
    /// authenticates to SCIM (defense-in-depth when self-service API tokens are enabled).
    pub required_api_token_owner_role: Option<String>,
    /// Maximum `count` returned per list response (default `200`, hard-capped at `500`).
    pub max_page_size: usize,
    /// Maximum filter parenthesis / `not` nesting depth (default `8`, hard-capped at `16`).
    pub max_filter_depth: usize,
    /// `UserRecord::external_provider` tag assigned to SCIM-created accounts (default `"scim"`).
    pub external_provider_tag: String,
}

impl Default for ScimConfig {
    fn default() -> Self {
        Self {
            bearer_token_hashes: Vec::new(),
            allow_scoped_api_tokens: false,
            required_api_token_owner_role: None,
            max_page_size: 200,
            max_filter_depth: 8,
            external_provider_tag: "scim".to_owned(),
        }
    }
}

impl fmt::Debug for ScimConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScimConfig")
            .field("bearer_token_hashes_count", &self.bearer_token_hashes.len())
            .field("allow_scoped_api_tokens", &self.allow_scoped_api_tokens)
            .field("required_api_token_owner_role", &self.required_api_token_owner_role)
            .field("max_page_size", &self.max_page_size)
            .field("max_filter_depth", &self.max_filter_depth)
            .field("external_provider_tag", &self.external_provider_tag)
            .finish_non_exhaustive()
    }
}

impl ScimConfig {
    /// Hashes a dedicated SCIM Bearer token with SHA-256 and appends it to `bearer_token_hashes`.
    #[must_use]
    pub fn with_bearer_token(mut self, token: &SecretString) -> Self {
        let raw = token.expose();
        if !raw.is_empty() {
            self.bearer_token_hashes.push(sha256_hex(raw.as_bytes()));
        }
        self
    }

    #[must_use]
    pub fn with_allow_scoped_api_tokens(mut self, allow: bool) -> Self {
        self.allow_scoped_api_tokens = allow;
        self
    }

    #[must_use]
    pub fn with_required_api_token_owner_role(mut self, role: Option<String>) -> Self {
        self.required_api_token_owner_role = role;
        self
    }

    #[must_use]
    pub fn with_max_page_size(mut self, max_page_size: usize) -> Self {
        self.max_page_size = max_page_size;
        self
    }

    #[must_use]
    pub fn with_max_filter_depth(mut self, max_filter_depth: usize) -> Self {
        self.max_filter_depth = max_filter_depth;
        self
    }

    #[must_use]
    pub fn with_external_provider_tag(mut self, tag: impl Into<String>) -> Self {
        self.external_provider_tag = tag.into();
        self
    }

    /// Validates SCIM configuration invariants.
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if page size, filter depth, provider tag, or token hashes are invalid.
    pub fn validate(&self) -> Result<(), AuthError> {
        if self.max_page_size == 0 || self.max_page_size > SCIM_HARD_MAX_PAGE_SIZE {
            return Err(AuthError::config(format!(
                "scim.max_page_size must be between 1 and {SCIM_HARD_MAX_PAGE_SIZE}"
            )));
        }
        if self.max_filter_depth == 0 || self.max_filter_depth > 16 {
            return Err(AuthError::config("scim.max_filter_depth must be between 1 and 16"));
        }
        if self.external_provider_tag.trim().is_empty()
            || self.external_provider_tag.len() > 64
            || self.external_provider_tag.chars().any(char::is_control)
        {
            return Err(AuthError::config("scim.external_provider_tag must be 1..=64 printable characters"));
        }
        if let Some(role) = &self.required_api_token_owner_role
            && (role.trim().is_empty() || role.len() > 64 || role.chars().any(char::is_control))
        {
            return Err(AuthError::config("scim.required_api_token_owner_role must be 1..=64 printable characters"));
        }
        for hash in &self.bearer_token_hashes {
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(AuthError::config("scim.bearer_token_hashes entries must be 64-char SHA-256 hex"));
            }
        }
        Ok(())
    }
}

/// Authenticated SCIM caller identity returned by [`ScimService::authenticate_bearer`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScimCaller {
    /// Authenticated via a dedicated configured SCIM Bearer token (full read/write).
    DedicatedBearer,
    /// Authenticated via a scoped API token (`scim:read` / `scim:write`).
    ScopedApiToken { token_id: String, user_id: String, can_write: bool },
}

/// RFC 7644 §3.12 structured SCIM error.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScimError {
    #[error("SCIM bad request: {detail}")]
    BadRequest { scim_type: Option<&'static str>, detail: String },
    #[error("SCIM unauthorized: {0}")]
    Unauthorized(String),
    #[error("SCIM forbidden: {0}")]
    Forbidden(String),
    #[error("SCIM not found: {0}")]
    NotFound(String),
    #[error("SCIM conflict: {detail}")]
    Conflict { scim_type: Option<&'static str>, detail: String },
    #[error("SCIM payload too large: {0}")]
    PayloadTooLarge(String),
    #[error("SCIM internal error: {0}")]
    Internal(String),
}

impl ScimError {
    #[must_use]
    pub fn bad_request(scim_type: &'static str, detail: impl Into<String>) -> Self {
        Self::BadRequest { scim_type: Some(scim_type), detail: detail.into() }
    }

    #[must_use]
    pub fn conflict(scim_type: &'static str, detail: impl Into<String>) -> Self {
        Self::Conflict { scim_type: Some(scim_type), detail: detail.into() }
    }

    /// HTTP status code corresponding to this SCIM error.
    #[must_use]
    pub fn status_code(&self) -> u16 {
        match self {
            Self::BadRequest { .. } => 400,
            Self::Unauthorized(_) => 401,
            Self::Forbidden(_) => 403,
            Self::NotFound(_) => 404,
            Self::Conflict { .. } => 409,
            Self::PayloadTooLarge(_) => 413,
            Self::Internal(_) => 500,
        }
    }

    /// Serializes into an RFC 7644 §3.12 `urn:ietf:params:scim:api:messages:2.0:Error` JSON payload.
    #[must_use]
    pub fn to_scim_json(&self) -> Value {
        let (status, scim_type, detail) = match self {
            Self::BadRequest { scim_type, detail } => ("400", *scim_type, detail.as_str()),
            Self::Unauthorized(detail) => ("401", None, detail.as_str()),
            Self::Forbidden(detail) => ("403", None, detail.as_str()),
            Self::NotFound(detail) => ("404", None, detail.as_str()),
            Self::Conflict { scim_type, detail } => ("409", *scim_type, detail.as_str()),
            Self::PayloadTooLarge(detail) => ("413", Some("tooMany"), detail.as_str()),
            Self::Internal(_) => ("500", None, "internal server error"),
        };
        let mut obj = Map::new();
        obj.insert("schemas".to_owned(), json!([SCIM_SCHEMA_ERROR]));
        obj.insert("status".to_owned(), Value::String(status.to_owned()));
        if let Some(st) = scim_type {
            obj.insert("scimType".to_owned(), Value::String(st.to_owned()));
        }
        obj.insert("detail".to_owned(), Value::String(detail.to_owned()));
        Value::Object(obj)
    }
}

impl From<AuthError> for ScimError {
    fn from(err: AuthError) -> Self {
        tracing::error!(error = %err, "SCIM underlying auth/storage error");
        Self::Internal("storage error".to_owned())
    }
}

/// Maps concurrent unique `displayName` collisions returned by `ScimGroupStore` writes into
/// RFC 7644 `409 Conflict` (`uniqueness`) instead of `500 Internal Server Error`.
fn map_group_store_write_error(err: AuthError) -> ScimError {
    if let AuthError::Storage { ref message, .. } = err {
        let lower = message.to_ascii_lowercase();
        if lower.contains("displayname already exists") || lower.contains("idx_auth_scim_groups_display_name_lower") {
            return ScimError::conflict("uniqueness", "Group displayName already exists");
        }
    }
    ScimError::from(err)
}

/// RFC 7644 `PatchOp` request body.
#[non_exhaustive]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScimPatchRequest {
    #[serde(default)]
    pub schemas: Vec<String>,
    #[serde(rename = "Operations", alias = "operations", default)]
    pub operations: Vec<ScimPatchOperation>,
}

/// Single operation inside an RFC 7644 `PatchOp` payload.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimPatchOperation {
    pub op: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub value: Option<Value>,
}

/// SCIM 2.0 Provisioning Service orchestrating user/group directory lifecycle, RBAC group sync,
/// and instant offboarding across sessions, caches, and API tokens.
pub struct ScimService {
    users: Arc<dyn UserStore>,
    sessions: Arc<dyn SessionStore>,
    groups: Arc<dyn ScimGroupStore>,
    audit: Arc<dyn AuditSink>,
    session_cache: Option<Arc<SessionCache>>,
    #[cfg(feature = "api-tokens")]
    api_tokens: Option<Arc<dyn ApiTokenStore>>,
    config: ScimConfig,
}

impl fmt::Debug for ScimService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScimService")
            .field("config", &self.config)
            .field("has_session_cache", &self.session_cache.is_some())
            .finish_non_exhaustive()
    }
}

impl ScimService {
    /// Validates `config` and constructs a new [`ScimService`].
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if `config.validate()` fails.
    pub fn try_new(
        users: Arc<dyn UserStore>,
        sessions: Arc<dyn SessionStore>,
        groups: Arc<dyn ScimGroupStore>,
        audit: Arc<dyn AuditSink>,
        config: ScimConfig,
    ) -> Result<Self, AuthError> {
        config.validate()?;
        Ok(Self::new(users, sessions, groups, audit, config))
    }

    /// Constructs a new [`ScimService`] (prefer [`Self::try_new`] in production startup paths).
    #[must_use]
    pub fn new(
        users: Arc<dyn UserStore>,
        sessions: Arc<dyn SessionStore>,
        groups: Arc<dyn ScimGroupStore>,
        audit: Arc<dyn AuditSink>,
        config: ScimConfig,
    ) -> Self {
        Self {
            users,
            sessions,
            groups,
            audit,
            session_cache: None,
            #[cfg(feature = "api-tokens")]
            api_tokens: None,
            config,
        }
    }

    /// Attaches an optional [`SessionCache`] so instant offboarding evicts cached sessions immediately.
    #[must_use]
    pub fn with_session_cache(mut self, cache: Arc<SessionCache>) -> Self {
        self.session_cache = Some(cache);
        self
    }

    /// Attaches an optional [`ApiTokenStore`] so instant offboarding revokes user API tokens and
    /// scoped API tokens (`scim:read` / `scim:write`) can authenticate when enabled in [`ScimConfig`].
    #[cfg(feature = "api-tokens")]
    #[must_use]
    pub fn with_api_token_store(mut self, store: Arc<dyn ApiTokenStore>) -> Self {
        self.api_tokens = Some(store);
        self
    }

    #[must_use]
    pub fn config(&self) -> &ScimConfig {
        &self.config
    }

    /// Authenticates a raw Bearer token in constant time against configured SCIM bearer hashes
    /// and (if enabled) scoped API tokens (`"scim:read"` / `"scim:write"`).
    ///
    /// # Errors
    /// Returns [`ScimError::Unauthorized`] for missing/invalid tokens or [`ScimError::Forbidden`]
    /// when a valid scoped API token lacks the required read/write scope.
    #[cfg_attr(
        not(feature = "api-tokens"),
        expect(
            clippy::unused_async,
            clippy::unused_async_trait_impl,
            reason = "awaits ApiTokenStore lookup when feature = api-tokens is enabled"
        )
    )]
    pub async fn authenticate_bearer(&self, raw_token: &str, require_write: bool) -> Result<ScimCaller, ScimError> {
        let token = raw_token.trim();
        if token.is_empty() || token.len() > 1024 {
            return Err(ScimError::Unauthorized("missing or invalid bearer token".to_owned()));
        }
        let presented_hash = sha256_hex(token.as_bytes());
        let presented_bytes = presented_hash.as_bytes();

        // Constant-time scan over ALL configured bearer token hashes (never short-circuit).
        let mut matched_dedicated = false;
        for configured_hash in &self.config.bearer_token_hashes {
            let eq = ct_eq(presented_bytes, configured_hash.to_ascii_lowercase().as_bytes());
            matched_dedicated |= eq;
        }
        if matched_dedicated {
            return Ok(ScimCaller::DedicatedBearer);
        }

        #[cfg(feature = "api-tokens")]
        if self.config.allow_scoped_api_tokens
            && let Some(api_store) = &self.api_tokens
            && let Some(record) = api_store.find_api_token_by_hash(&presented_hash).await?
        {
            let now = now_unix_secs();
            if !record.is_active_at(now) {
                return Err(ScimError::Unauthorized("token expired or revoked".to_owned()));
            }
            let Some(user) = self.users.find_by_id(&record.user_id).await? else {
                return Err(ScimError::Unauthorized("token owner not found".to_owned()));
            };
            if user.disabled {
                return Err(ScimError::Unauthorized("token owner disabled".to_owned()));
            }
            if let Some(required_role) = self.config.required_api_token_owner_role.as_deref()
                && !user.roles.iter().any(|r| r.eq_ignore_ascii_case(required_role))
            {
                return Err(ScimError::Forbidden("API token owner lacks required SCIM role".to_owned()));
            }
            let has_admin_write =
                record.scopes.contains("admin") && user.roles.iter().any(|r| r.eq_ignore_ascii_case("admin"));
            let has_write = record.scopes.contains("scim:write") || has_admin_write;
            let has_read = has_write || record.scopes.contains("scim:read");
            if (require_write && !has_write) || (!require_write && !has_read) {
                return Err(ScimError::Forbidden("API token lacks required SCIM scope".to_owned()));
            }
            let _ = api_store.touch_api_token(&record.id, now).await;
            return Ok(ScimCaller::ScopedApiToken {
                token_id: record.id,
                user_id: record.user_id,
                can_write: has_write,
            });
        }

        let _ = require_write;
        Err(ScimError::Unauthorized("invalid bearer token".to_owned()))
    }

    // ------------------------------------------------------------------------
    // RFC 7643 / 7644 Discovery Payloads
    // ------------------------------------------------------------------------

    /// Returns the RFC 7643 §5 `ServiceProviderConfig` discovery document.
    #[must_use]
    pub fn service_provider_config(&self) -> Value {
        let max_results = self.config.max_page_size.min(SCIM_HARD_MAX_PAGE_SIZE);
        json!({
            "schemas": [SCIM_SCHEMA_SERVICE_PROVIDER_CONFIG],
            "patch": { "supported": true },
            "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
            "filter": { "supported": true, "maxResults": max_results },
            "changePassword": { "supported": false },
            "sort": { "supported": false },
            "etag": { "supported": false },
            "authenticationSchemes": [
                {
                    "type": "oauthbearertoken",
                    "name": "OAuth Bearer Token",
                    "description": "Authentication scheme using the HTTP Authorization Bearer token",
                    "primary": true
                }
            ],
            "meta": {
                "resourceType": "ServiceProviderConfig",
                "location": "/ServiceProviderConfig"
            }
        })
    }

    /// Returns the RFC 7643 §6 `ResourceTypes` discovery document.
    #[must_use]
    pub fn resource_types(&self) -> Value {
        let resources = vec![
            json!({
                "schemas": [SCIM_SCHEMA_RESOURCE_TYPE],
                "id": "User",
                "name": "User",
                "endpoint": "/Users",
                "description": "User Account",
                "schema": SCIM_SCHEMA_USER,
                "meta": { "resourceType": "ResourceType", "location": "/ResourceTypes/User" }
            }),
            json!({
                "schemas": [SCIM_SCHEMA_RESOURCE_TYPE],
                "id": "Group",
                "name": "Group",
                "endpoint": "/Groups",
                "description": "Group",
                "schema": SCIM_SCHEMA_GROUP,
                "meta": { "resourceType": "ResourceType", "location": "/ResourceTypes/Group" }
            }),
        ];
        list_response(resources, 2, 1)
    }

    /// Returns the RFC 7643 §7 `Schemas` discovery document.
    #[must_use]
    pub fn schemas(&self) -> Value {
        let resources = vec![
            json!({
                "schemas": [SCIM_SCHEMA_DEFINITION],
                "id": SCIM_SCHEMA_USER,
                "name": "User",
                "description": "User Account",
                "attributes": [
                    { "name": "userName", "type": "string", "multiValued": false, "required": true, "uniqueness": "server" },
                    { "name": "externalId", "type": "string", "multiValued": false, "required": false },
                    { "name": "displayName", "type": "string", "multiValued": false, "required": false },
                    { "name": "name", "type": "complex", "multiValued": false, "required": false },
                    { "name": "emails", "type": "complex", "multiValued": true, "required": false },
                    { "name": "active", "type": "boolean", "multiValued": false, "required": false },
                    { "name": "groups", "type": "complex", "multiValued": true, "required": false, "mutability": "readOnly" }
                ],
                "meta": { "resourceType": "Schema", "location": format!("/Schemas/{SCIM_SCHEMA_USER}") }
            }),
            json!({
                "schemas": [SCIM_SCHEMA_DEFINITION],
                "id": SCIM_SCHEMA_GROUP,
                "name": "Group",
                "description": "Group",
                "attributes": [
                    { "name": "displayName", "type": "string", "multiValued": false, "required": true, "uniqueness": "server" },
                    { "name": "externalId", "type": "string", "multiValued": false, "required": false },
                    { "name": "members", "type": "complex", "multiValued": true, "required": false }
                ],
                "meta": { "resourceType": "Schema", "location": format!("/Schemas/{SCIM_SCHEMA_GROUP}") }
            }),
        ];
        list_response(resources, 2, 1)
    }

    // ------------------------------------------------------------------------
    // SCIM 2.0 Users Operations
    // ------------------------------------------------------------------------

    /// Lists users with optional RFC 7644 filter and 1-based `start_index` / `count` pagination.
    ///
    /// # Errors
    /// Returns [`ScimError::BadRequest`] on invalid filter syntax or depth overflow, or [`ScimError::Internal`] on store errors.
    pub async fn list_users(
        &self,
        filter: Option<&str>,
        start_index: Option<usize>,
        count: Option<usize>,
    ) -> Result<Value, ScimError> {
        let start = start_index.unwrap_or(1).max(1);
        let limit = self.clamp_page_count(count);
        let offset = start.saturating_sub(1);

        let trimmed_filter = filter.map(str::trim).filter(|s| !s.is_empty());
        if let Some(f_str) = trimmed_filter {
            let expr = parse_scim_filter(f_str, self.effective_max_filter_depth())?;
            let all = self.scan_all_users().await?;
            let matched: Vec<UserRecord> =
                all.into_iter().filter(|u| eval_user_filter(&expr, u, &self.config.external_provider_tag)).collect();
            let total = matched.len();
            let page: Vec<Value> =
                matched.into_iter().skip(offset).take(limit).map(|u| self.user_to_scim(&u)).collect();
            return Ok(list_response(page, total, start));
        }

        let (page_users, total) = self.users.list_users(offset, limit).await?;
        let resources: Vec<Value> = page_users.iter().map(|u| self.user_to_scim(u)).collect();
        Ok(list_response(resources, total, start))
    }

    /// Retrieves a single user by `id`.
    ///
    /// # Errors
    /// Returns [`ScimError::NotFound`] if the user does not exist.
    pub async fn get_user(&self, id: &str) -> Result<Value, ScimError> {
        let user =
            self.users.find_by_id(id).await?.ok_or_else(|| ScimError::NotFound(format!("User {id} not found")))?;
        Ok(self.user_to_scim(&user))
    }

    /// Creates a new user from an RFC 7643 User JSON payload.
    ///
    /// # Errors
    /// Returns [`ScimError::BadRequest`] for invalid payloads or [`ScimError::Conflict`] on duplicate `userName`.
    pub async fn create_user(&self, payload: &Value, ctx: &RequestContext) -> Result<Value, ScimError> {
        let obj = payload
            .as_object()
            .ok_or_else(|| ScimError::bad_request("invalidSyntax", "User payload must be a JSON object"))?;

        let username = obj
            .get("userName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ScimError::bad_request("invalidValue", "userName is required"))?;
        validate_scim_text(username, 256, "userName")?;

        if self.users.find_by_username(username).await?.is_some() {
            return Err(ScimError::conflict("uniqueness", format!("userName '{username}' already exists")));
        }

        let active = match obj.get("active") {
            Some(v) => parse_scim_bool(v)?,
            None => true,
        };
        let external_id = extract_optional_string(obj, "externalId", 256)?;
        self.ensure_external_id_unique(external_id.as_deref(), None).await?;
        let display_name = extract_display_name(obj)?;
        let email = extract_primary_email(obj)?;

        let now = now_unix_secs();
        let mut user = UserRecord::new(Uuid::new_v4().to_string(), username, now);
        user.email = email;
        user.display_name = display_name;
        user.external_provider = Some(self.config.external_provider_tag.clone());
        user.external_sub = external_id;
        user.disabled = !active;

        self.users.create_user(user.clone()).await?;
        self.emit_audit(AuditEventType::AuthScimProvisioned, &user, ctx, "user_create", BTreeMap::new()).await;
        Ok(self.user_to_scim(&user))
    }

    /// Replaces a user's directory attributes (`PUT /Users/{id}`).
    ///
    /// Preserves credentials, MFA state, roles, and group memberships while enforcing instant
    /// offboarding whenever `active` becomes `false`.
    ///
    /// # Errors
    /// Returns [`ScimError::NotFound`], [`ScimError::BadRequest`], or [`ScimError::Conflict`].
    pub async fn replace_user(&self, id: &str, payload: &Value, ctx: &RequestContext) -> Result<Value, ScimError> {
        let obj = payload
            .as_object()
            .ok_or_else(|| ScimError::bad_request("invalidSyntax", "User payload must be a JSON object"))?;

        let mut user =
            self.users.find_by_id(id).await?.ok_or_else(|| ScimError::NotFound(format!("User {id} not found")))?;

        let username = obj
            .get("userName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ScimError::bad_request("invalidValue", "userName is required"))?;
        validate_scim_text(username, 256, "userName")?;

        if !user.username.eq_ignore_ascii_case(username)
            && let Some(other) = self.users.find_by_username(username).await?
            && other.id != user.id
        {
            return Err(ScimError::conflict("uniqueness", format!("userName '{username}' already exists")));
        }

        let active = match obj.get("active") {
            Some(v) => parse_scim_bool(v)?,
            None => true,
        };
        let external_id = extract_optional_string(obj, "externalId", 256)?;
        self.ensure_external_id_unique(external_id.as_deref(), Some(&user.id)).await?;
        let display_name = extract_display_name(obj)?;
        let email = extract_primary_email(obj)?;

        let was_disabled = user.disabled;
        user.username = username.to_owned();
        user.display_name = display_name;
        user.email = email;
        user.disabled = !active;
        set_scim_external_id(&mut user, external_id, &self.config.external_provider_tag);
        user.updated_at = now_unix_secs();

        self.users.update_user(user.clone()).await?;

        if active {
            self.emit_audit(AuditEventType::AuthScimProvisioned, &user, ctx, "user_replace", BTreeMap::new()).await;
        } else {
            self.offboard_user_sessions_and_tokens(
                &user,
                ctx,
                if was_disabled { "user_put_disabled" } else { "user_deactivated" },
            )
            .await?;
        }
        Ok(self.user_to_scim(&user))
    }

    /// Applies RFC 7644 `PatchOp` mutations to a user (`PATCH /Users/{id}`).
    ///
    /// Supports pathless maps, dotted paths (`name.formatted`, `emails[type eq "work"].value`),
    /// Entra ID string booleans (`"False"` / `"True"`), and instant offboarding when `active`
    /// transitions to `false`.
    ///
    /// # Errors
    /// Returns [`ScimError::NotFound`], [`ScimError::BadRequest`], or [`ScimError::Conflict`].
    pub async fn patch_user(
        &self,
        id: &str,
        patch: &ScimPatchRequest,
        ctx: &RequestContext,
    ) -> Result<Value, ScimError> {
        validate_patch_request(patch)?;
        let mut user =
            self.users.find_by_id(id).await?.ok_or_else(|| ScimError::NotFound(format!("User {id} not found")))?;

        let orig_username = user.username.clone();
        let was_disabled = user.disabled;

        let mut ops_remaining = MAX_PATCH_OPERATIONS;
        for op in &patch.operations {
            apply_user_patch_op(&mut user, op, &self.config.external_provider_tag, true, &mut ops_remaining)?;
        }

        if !user.username.eq_ignore_ascii_case(&orig_username)
            && let Some(other) = self.users.find_by_username(&user.username).await?
            && other.id != user.id
        {
            return Err(ScimError::conflict("uniqueness", format!("userName '{}' already exists", user.username)));
        }
        let next_ext = scim_external_id_of(&user, &self.config.external_provider_tag).map(str::to_owned);
        self.ensure_external_id_unique(next_ext.as_deref(), Some(&user.id)).await?;

        user.updated_at = now_unix_secs();
        self.users.update_user(user.clone()).await?;

        if user.disabled && !was_disabled {
            self.offboard_user_sessions_and_tokens(&user, ctx, "user_patch_deactivated").await?;
        } else if user.disabled {
            self.offboard_user_sessions_and_tokens(&user, ctx, "user_patch_disabled").await?;
        } else {
            self.emit_audit(AuditEventType::AuthScimProvisioned, &user, ctx, "user_patch", BTreeMap::new()).await;
        }
        Ok(self.user_to_scim(&user))
    }

    /// Permanently deletes a user (`DELETE /Users/{id}`) with immediate offboarding:
    /// revokes all sessions, evicts [`SessionCache`], revokes all API tokens, cleans up SCIM
    /// group memberships, deletes the user record, and emits [`AuditEventType::AuthScimDeprovisioned`].
    ///
    /// # Errors
    /// Returns [`ScimError::NotFound`] if the user does not exist.
    pub async fn delete_user(&self, id: &str, ctx: &RequestContext) -> Result<(), ScimError> {
        let user =
            self.users.find_by_id(id).await?.ok_or_else(|| ScimError::NotFound(format!("User {id} not found")))?;

        // 1. Disable user FIRST so concurrent logins/refreshes cannot mint new sessions or cache entries.
        self.users.set_user_disabled(&user.id, true).await?;

        // 2. Revoke all active sessions, API tokens, and evict SessionCache immediately.
        let (sessions_revoked, tokens_revoked) = self.revoke_user_credentials(&user.id).await?;

        // 3. Remove user from any SCIM groups containing them.
        let all_groups = self.scan_all_groups().await?;
        for mut g in all_groups {
            if g.member_user_ids.remove(&user.id) {
                g.updated_at = now_unix_secs();
                self.groups.update_group(g).await?;
            }
        }

        // 4. Delete user record and run final cache invalidation to close any narrow race window.
        let _ = self.users.delete_user(&user.id).await?;
        if let Some(cache) = &self.session_cache {
            cache.invalidate_user(&user.id);
        }

        // 5. Emit deprovisioning audit event.
        let mut details = BTreeMap::new();
        details.insert("sessions_revoked".to_owned(), sessions_revoked.to_string());
        details.insert("tokens_revoked".to_owned(), tokens_revoked.to_string());
        self.emit_audit(AuditEventType::AuthScimDeprovisioned, &user, ctx, "user_delete", details).await;
        Ok(())
    }

    // ------------------------------------------------------------------------
    // SCIM 2.0 Groups Operations & Membership Sync
    // ------------------------------------------------------------------------

    /// Lists SCIM groups with optional RFC 7644 filter and pagination.
    ///
    /// # Errors
    /// Returns [`ScimError::BadRequest`] on invalid filter syntax or depth overflow.
    pub async fn list_groups(
        &self,
        filter: Option<&str>,
        start_index: Option<usize>,
        count: Option<usize>,
    ) -> Result<Value, ScimError> {
        let start = start_index.unwrap_or(1).max(1);
        let limit = self.clamp_page_count(count);
        let offset = start.saturating_sub(1);

        let trimmed_filter = filter.map(str::trim).filter(|s| !s.is_empty());
        if let Some(f_str) = trimmed_filter {
            let expr = parse_scim_filter(f_str, self.effective_max_filter_depth())?;
            let all = self.scan_all_groups().await?;
            let matched: Vec<ScimGroupRecord> = all.into_iter().filter(|g| eval_group_filter(&expr, g)).collect();
            let total = matched.len();
            let page: Vec<Value> = matched.into_iter().skip(offset).take(limit).map(|g| group_to_scim(&g)).collect();
            return Ok(list_response(page, total, start));
        }

        let (page_groups, total) = self.groups.list_groups(offset, limit).await?;
        let resources: Vec<Value> = page_groups.iter().map(group_to_scim).collect();
        Ok(list_response(resources, total, start))
    }

    /// Retrieves a single SCIM group by `id`.
    ///
    /// # Errors
    /// Returns [`ScimError::NotFound`] if the group does not exist.
    pub async fn get_group(&self, id: &str) -> Result<Value, ScimError> {
        let group = self
            .groups
            .find_group_by_id(id)
            .await?
            .ok_or_else(|| ScimError::NotFound(format!("Group {id} not found")))?;
        Ok(group_to_scim(&group))
    }

    /// Creates a SCIM group and syncs its `displayName` into every member's `UserRecord::groups`.
    ///
    /// # Errors
    /// Returns [`ScimError::BadRequest`] or [`ScimError::Conflict`].
    pub async fn create_group(&self, payload: &Value, ctx: &RequestContext) -> Result<Value, ScimError> {
        let obj = payload
            .as_object()
            .ok_or_else(|| ScimError::bad_request("invalidSyntax", "Group payload must be a JSON object"))?;

        let display_name = obj
            .get("displayName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ScimError::bad_request("invalidValue", "displayName is required"))?;
        validate_scim_text(display_name, 256, "displayName")?;

        if self.groups.find_group_by_name(display_name).await?.is_some() {
            return Err(ScimError::conflict(
                "uniqueness",
                format!("Group displayName '{display_name}' already exists"),
            ));
        }

        let external_id = extract_optional_string(obj, "externalId", 256)?;
        let member_ids = extract_member_ids(obj.get("members"))?;
        self.verify_users_exist(&member_ids).await?;

        let now = now_unix_secs();
        let mut group = ScimGroupRecord::new(Uuid::new_v4().to_string(), display_name, now);
        group.external_id = external_id;
        group.member_user_ids = member_ids;

        self.groups.create_group(group.clone()).await.map_err(map_group_store_write_error)?;
        self.sync_group_membership_delta(None, &BTreeSet::new(), Some(&group.display_name), &group.member_user_ids)
            .await?;

        self.emit_group_audit(&group, ctx, "group_create").await;
        Ok(group_to_scim(&group))
    }

    /// Replaces a SCIM group (`PUT /Groups/{id}`) and syncs `UserRecord::groups` for affected users.
    ///
    /// # Errors
    /// Returns [`ScimError::NotFound`], [`ScimError::BadRequest`], or [`ScimError::Conflict`].
    pub async fn replace_group(&self, id: &str, payload: &Value, ctx: &RequestContext) -> Result<Value, ScimError> {
        let obj = payload
            .as_object()
            .ok_or_else(|| ScimError::bad_request("invalidSyntax", "Group payload must be a JSON object"))?;

        let existing = self
            .groups
            .find_group_by_id(id)
            .await?
            .ok_or_else(|| ScimError::NotFound(format!("Group {id} not found")))?;

        let display_name = obj
            .get("displayName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ScimError::bad_request("invalidValue", "displayName is required"))?;
        validate_scim_text(display_name, 256, "displayName")?;

        if !existing.display_name.eq_ignore_ascii_case(display_name)
            && let Some(other) = self.groups.find_group_by_name(display_name).await?
            && other.id != existing.id
        {
            return Err(ScimError::conflict(
                "uniqueness",
                format!("Group displayName '{display_name}' already exists"),
            ));
        }

        let external_id = extract_optional_string(obj, "externalId", 256)?;
        let member_ids = extract_member_ids(obj.get("members"))?;
        self.verify_users_exist(&member_ids).await?;

        let mut updated = existing.clone();
        updated.display_name = display_name.to_owned();
        updated.external_id = external_id;
        updated.member_user_ids = member_ids;
        updated.updated_at = now_unix_secs();

        self.groups.update_group(updated.clone()).await.map_err(map_group_store_write_error)?;
        self.sync_group_membership_delta(
            Some(&existing.display_name),
            &existing.member_user_ids,
            Some(&updated.display_name),
            &updated.member_user_ids,
        )
        .await?;

        self.emit_group_audit(&updated, ctx, "group_replace").await;
        Ok(group_to_scim(&updated))
    }

    /// Patches a SCIM group (`PATCH /Groups/{id}`) and syncs `UserRecord::groups` for affected users.
    ///
    /// # Errors
    /// Returns [`ScimError::NotFound`], [`ScimError::BadRequest`], or [`ScimError::Conflict`].
    pub async fn patch_group(
        &self,
        id: &str,
        patch: &ScimPatchRequest,
        ctx: &RequestContext,
    ) -> Result<Value, ScimError> {
        validate_patch_request(patch)?;
        let existing = self
            .groups
            .find_group_by_id(id)
            .await?
            .ok_or_else(|| ScimError::NotFound(format!("Group {id} not found")))?;

        let mut updated = existing.clone();
        let mut ops_remaining = MAX_PATCH_OPERATIONS;
        for op in &patch.operations {
            apply_group_patch_op(&mut updated, op, true, &mut ops_remaining)?;
        }

        if !existing.display_name.eq_ignore_ascii_case(&updated.display_name)
            && let Some(other) = self.groups.find_group_by_name(&updated.display_name).await?
            && other.id != existing.id
        {
            return Err(ScimError::conflict(
                "uniqueness",
                format!("Group displayName '{}' already exists", updated.display_name),
            ));
        }

        let added_members: BTreeSet<String> =
            updated.member_user_ids.difference(&existing.member_user_ids).cloned().collect();
        self.verify_users_exist(&added_members).await?;

        updated.updated_at = now_unix_secs();
        self.groups.update_group(updated.clone()).await.map_err(map_group_store_write_error)?;
        self.sync_group_membership_delta(
            Some(&existing.display_name),
            &existing.member_user_ids,
            Some(&updated.display_name),
            &updated.member_user_ids,
        )
        .await?;

        self.emit_group_audit(&updated, ctx, "group_patch").await;
        Ok(group_to_scim(&updated))
    }

    /// Deletes a SCIM group (`DELETE /Groups/{id}`) and removes its `displayName` from all members'
    /// `UserRecord::groups`.
    ///
    /// # Errors
    /// Returns [`ScimError::NotFound`] if the group does not exist.
    pub async fn delete_group(&self, id: &str, ctx: &RequestContext) -> Result<(), ScimError> {
        let existing = self
            .groups
            .find_group_by_id(id)
            .await?
            .ok_or_else(|| ScimError::NotFound(format!("Group {id} not found")))?;

        let _ = self.groups.delete_group(&existing.id).await?;
        self.sync_group_membership_delta(
            Some(&existing.display_name),
            &existing.member_user_ids,
            None,
            &BTreeSet::new(),
        )
        .await?;

        self.emit_group_audit(&existing, ctx, "group_delete").await;
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Internal Helpers: Offboarding, Group Sync, Scanning, Serialization
    // ------------------------------------------------------------------------

    async fn revoke_user_credentials(&self, user_id: &str) -> Result<(u64, u64), ScimError> {
        let now = now_unix_secs();
        let sessions_revoked = self.sessions.revoke_all_user_sessions(user_id, now).await?;
        if let Some(cache) = &self.session_cache {
            cache.invalidate_user(user_id);
        }
        #[cfg(feature = "api-tokens")]
        let tokens_revoked = if let Some(api_store) = &self.api_tokens {
            api_store.revoke_all_user_api_tokens(user_id, now).await?
        } else {
            0
        };
        #[cfg(not(feature = "api-tokens"))]
        let tokens_revoked = 0u64;

        Ok((sessions_revoked, tokens_revoked))
    }

    async fn offboard_user_sessions_and_tokens(
        &self,
        user: &UserRecord,
        ctx: &RequestContext,
        operation: &str,
    ) -> Result<(), ScimError> {
        let (sessions_revoked, tokens_revoked) = self.revoke_user_credentials(&user.id).await?;
        let mut details = BTreeMap::new();
        details.insert("sessions_revoked".to_owned(), sessions_revoked.to_string());
        details.insert("tokens_revoked".to_owned(), tokens_revoked.to_string());
        self.emit_audit(AuditEventType::AuthScimDeprovisioned, user, ctx, operation, details).await;
        Ok(())
    }

    async fn verify_users_exist(&self, member_ids: &BTreeSet<String>) -> Result<(), ScimError> {
        for uid in member_ids {
            if self.users.find_by_id(uid).await?.is_none() {
                return Err(ScimError::bad_request("invalidValue", format!("member user '{uid}' does not exist")));
            }
        }
        Ok(())
    }

    async fn sync_group_membership_delta(
        &self,
        old_name: Option<&str>,
        old_members: &BTreeSet<String>,
        new_name: Option<&str>,
        new_members: &BTreeSet<String>,
    ) -> Result<(), ScimError> {
        let affected: BTreeSet<&String> = old_members.union(new_members).collect();
        for uid in affected {
            let Some(user) = self.users.find_by_id(uid).await? else {
                continue;
            };
            let mut next_groups = user.groups.clone();
            let was_in_old = old_members.contains(uid);
            let is_in_new = new_members.contains(uid);
            if was_in_old
                && let Some(old_n) = old_name
                && (!is_in_new || new_name != Some(old_n))
            {
                next_groups.remove(old_n);
            }
            if is_in_new && let Some(new_n) = new_name {
                next_groups.insert(new_n.to_owned());
            }
            if next_groups != user.groups {
                self.users.update_user_roles_groups_attrs(&user.id, user.roles, next_groups, user.attributes).await?;
            }
        }
        Ok(())
    }

    async fn scan_all_users(&self) -> Result<Vec<UserRecord>, ScimError> {
        let mut all = Vec::new();
        let mut offset = 0usize;
        let batch = SCIM_HARD_MAX_PAGE_SIZE;
        loop {
            let (page, total) = self.users.list_users(offset, batch).await?;
            let count = page.len();
            all.extend(page);
            offset = offset.saturating_add(count);
            if count == 0 || offset >= total || all.len() >= MAX_FILTER_SCAN_RECORDS {
                break;
            }
        }
        Ok(all)
    }

    async fn scan_all_groups(&self) -> Result<Vec<ScimGroupRecord>, ScimError> {
        let mut all = Vec::new();
        let mut offset = 0usize;
        let batch = SCIM_HARD_MAX_PAGE_SIZE;
        loop {
            let (page, total) = self.groups.list_groups(offset, batch).await?;
            let count = page.len();
            all.extend(page);
            offset = offset.saturating_add(count);
            if count == 0 || offset >= total || all.len() >= MAX_FILTER_SCAN_RECORDS {
                break;
            }
        }
        Ok(all)
    }

    fn effective_max_filter_depth(&self) -> usize {
        self.config.max_filter_depth.clamp(1, 16)
    }

    async fn ensure_external_id_unique(
        &self,
        external_id: Option<&str>,
        exclude_user_id: Option<&str>,
    ) -> Result<(), ScimError> {
        let Some(ext) = external_id else {
            return Ok(());
        };
        if let Some(other) = self.users.find_by_external_sub(&self.config.external_provider_tag, ext).await?
            && Some(other.id.as_str()) != exclude_user_id
        {
            return Err(ScimError::conflict("uniqueness", format!("externalId '{ext}' already exists")));
        }
        if let Some(other) = self.users.find_by_attribute(SCIM_EXTERNAL_ID_ATTR, ext).await?
            && Some(other.id.as_str()) != exclude_user_id
        {
            return Err(ScimError::conflict("uniqueness", format!("externalId '{ext}' already exists")));
        }
        Ok(())
    }

    fn clamp_page_count(&self, count: Option<usize>) -> usize {
        let cap = self.config.max_page_size.min(SCIM_HARD_MAX_PAGE_SIZE);
        count.map_or(cap, |c| c.min(cap))
    }

    fn user_to_scim(&self, user: &UserRecord) -> Value {
        let mut obj = Map::new();
        obj.insert("schemas".to_owned(), json!([SCIM_SCHEMA_USER]));
        obj.insert("id".to_owned(), Value::String(user.id.clone()));
        if let Some(ext_id) = scim_external_id_of(user, &self.config.external_provider_tag) {
            obj.insert("externalId".to_owned(), Value::String(ext_id.to_owned()));
        }
        obj.insert("userName".to_owned(), Value::String(user.username.clone()));
        if let Some(dn) = &user.display_name {
            obj.insert("displayName".to_owned(), Value::String(dn.clone()));
            obj.insert("name".to_owned(), json!({ "formatted": dn }));
        }
        if let Some(email) = &user.email {
            obj.insert("emails".to_owned(), json!([{ "value": email, "type": "work", "primary": true }]));
        }
        obj.insert("active".to_owned(), Value::Bool(!user.disabled));
        if !user.groups.is_empty() {
            let groups_val: Vec<Value> = user.groups.iter().map(|g| json!({ "display": g, "value": g })).collect();
            obj.insert("groups".to_owned(), Value::Array(groups_val));
        }
        obj.insert(
            "meta".to_owned(),
            json!({
                "resourceType": "User",
                "created": format_rfc3339_utc(user.created_at),
                "lastModified": format_rfc3339_utc(user.updated_at),
                "location": format!("/Users/{}", user.id)
            }),
        );
        Value::Object(obj)
    }

    async fn emit_audit(
        &self,
        event_type: AuditEventType,
        user: &UserRecord,
        ctx: &RequestContext,
        operation: &str,
        extra_details: BTreeMap<String, String>,
    ) {
        let mut ev = AuditEvent::new(event_type, AuditOutcome::Success)
            .with_actor(Some(user.id.clone()), Some(user.username.clone()))
            .with_ip(ctx.ip_addr.clone())
            .with_detail("scim_operation", operation);
        for (k, v) in extra_details {
            ev = ev.with_detail(k, v);
        }
        ev.sanitize_details();
        if let Err(err) = self.audit.emit(ev).await {
            tracing::warn!(error = %err, operation, "SCIM audit emit failed");
        }
    }

    async fn emit_group_audit(&self, group: &ScimGroupRecord, ctx: &RequestContext, operation: &str) {
        let mut ev = AuditEvent::new(AuditEventType::AuthScimProvisioned, AuditOutcome::Success)
            .with_ip(ctx.ip_addr.clone())
            .with_detail("scim_operation", operation)
            .with_detail("scim_group_id", &group.id)
            .with_detail("scim_group_name", &group.display_name)
            .with_detail("scim_group_members", group.member_user_ids.len().to_string());
        ev.sanitize_details();
        if let Err(err) = self.audit.emit(ev).await {
            tracing::warn!(error = %err, operation, "SCIM group audit emit failed");
        }
    }
}

fn group_to_scim(group: &ScimGroupRecord) -> Value {
    let mut obj = Map::new();
    obj.insert("schemas".to_owned(), json!([SCIM_SCHEMA_GROUP]));
    obj.insert("id".to_owned(), Value::String(group.id.clone()));
    if let Some(ext) = &group.external_id {
        obj.insert("externalId".to_owned(), Value::String(ext.clone()));
    }
    obj.insert("displayName".to_owned(), Value::String(group.display_name.clone()));
    let members: Vec<Value> =
        group.member_user_ids.iter().map(|uid| json!({ "value": uid, "$ref": format!("/Users/{uid}") })).collect();
    obj.insert("members".to_owned(), Value::Array(members));
    obj.insert(
        "meta".to_owned(),
        json!({
            "resourceType": "Group",
            "created": format_rfc3339_utc(group.created_at),
            "lastModified": format_rfc3339_utc(group.updated_at),
            "location": format!("/Groups/{}", group.id)
        }),
    );
    Value::Object(obj)
}

fn list_response(resources: Vec<Value>, total_results: usize, start_index: usize) -> Value {
    let items_per_page = resources.len();
    let mut obj = Map::new();
    obj.insert("schemas".to_owned(), json!([SCIM_SCHEMA_LIST_RESPONSE]));
    obj.insert("totalResults".to_owned(), json!(total_results));
    obj.insert("startIndex".to_owned(), json!(start_index));
    obj.insert("itemsPerPage".to_owned(), json!(items_per_page));
    obj.insert("Resources".to_owned(), Value::Array(resources));
    Value::Object(obj)
}

fn scim_external_id_of<'a>(user: &'a UserRecord, provider_tag: &str) -> Option<&'a str> {
    if let Some(v) = user.attributes.get(SCIM_EXTERNAL_ID_ATTR) {
        return Some(v.as_str());
    }
    if user.external_provider.as_deref() == Some(provider_tag) {
        return user.external_sub.as_deref();
    }
    None
}

fn set_scim_external_id(user: &mut UserRecord, external_id: Option<String>, provider_tag: &str) {
    match user.external_provider.as_deref() {
        None => {
            if external_id.is_some() {
                user.external_provider = Some(provider_tag.to_owned());
                user.external_sub = external_id;
            }
            user.attributes.remove(SCIM_EXTERNAL_ID_ATTR);
        }
        Some(existing) if existing == provider_tag => {
            user.external_sub = external_id;
            user.attributes.remove(SCIM_EXTERNAL_ID_ATTR);
        }
        Some(_) => {
            // Preserve upstream SSO provider/sub (e.g. OIDC/SAML) and store SCIM externalId separately.
            if let Some(ext) = external_id {
                user.attributes.insert(SCIM_EXTERNAL_ID_ATTR.to_owned(), ext);
            } else {
                user.attributes.remove(SCIM_EXTERNAL_ID_ATTR);
            }
        }
    }
}

fn validate_scim_text(s: &str, max_len: usize, field: &str) -> Result<(), ScimError> {
    if s.is_empty() || s.len() > max_len || s.chars().any(char::is_control) {
        return Err(ScimError::bad_request(
            "invalidValue",
            format!("{field} must be 1..={max_len} bytes without control characters"),
        ));
    }
    Ok(())
}

fn extract_optional_string(obj: &Map<String, Value>, key: &str, max_len: usize) -> Result<Option<String>, ScimError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            validate_scim_text(trimmed, max_len, key)?;
            Ok(Some(trimmed.to_owned()))
        }
        Some(_) => Err(ScimError::bad_request("invalidValue", format!("{key} must be a string"))),
    }
}

fn extract_display_name(obj: &Map<String, Value>) -> Result<Option<String>, ScimError> {
    if let Some(dn) = extract_optional_string(obj, "displayName", 256)? {
        return Ok(Some(dn));
    }
    if let Some(name_obj) = obj.get("name").and_then(Value::as_object) {
        if let Some(fmt_name) = extract_optional_string(name_obj, "formatted", 256)? {
            return Ok(Some(fmt_name));
        }
        let given = extract_optional_string(name_obj, "givenName", 128)?;
        let family = extract_optional_string(name_obj, "familyName", 128)?;
        match (given, family) {
            (Some(g), Some(f)) => return Ok(Some(format!("{g} {f}"))),
            (Some(g), None) => return Ok(Some(g)),
            (None, Some(f)) => return Ok(Some(f)),
            (None, None) => {}
        }
    }
    Ok(None)
}

fn extract_primary_email(obj: &Map<String, Value>) -> Result<Option<String>, ScimError> {
    let Some(emails_val) = obj.get("emails") else {
        return Ok(None);
    };
    if emails_val.is_null() {
        return Ok(None);
    }
    let arr = emails_val.as_array().ok_or_else(|| ScimError::bad_request("invalidValue", "emails must be an array"))?;
    let mut fallback: Option<String> = None;
    let mut work_email: Option<String> = None;
    for entry in arr {
        let Some(eobj) = entry.as_object() else {
            return Err(ScimError::bad_request("invalidValue", "emails entries must be JSON objects"));
        };
        let Some(val) = extract_optional_string(eobj, "value", 320)? else {
            continue;
        };
        let is_primary = eobj.get("primary").and_then(|v| parse_scim_bool(v).ok()).unwrap_or(false);
        if is_primary {
            return Ok(Some(val));
        }
        let is_work = eobj.get("type").and_then(Value::as_str).is_some_and(|t| t.eq_ignore_ascii_case("work"));
        if is_work && work_email.is_none() {
            work_email = Some(val.clone());
        }
        if fallback.is_none() {
            fallback = Some(val);
        }
    }
    Ok(work_email.or(fallback))
}

fn extract_member_ids(val: Option<&Value>) -> Result<BTreeSet<String>, ScimError> {
    let Some(v) = val else {
        return Ok(BTreeSet::new());
    };
    if v.is_null() {
        return Ok(BTreeSet::new());
    }
    let mut out = BTreeSet::new();
    match v {
        Value::Array(arr) => {
            if arr.len() > MAX_GROUP_MEMBERS_PER_OP {
                return Err(ScimError::bad_request("tooMany", "too many group members in single operation"));
            }
            for item in arr {
                let uid = extract_single_member_id(item)?;
                out.insert(uid);
            }
        }
        Value::Object(_) => {
            out.insert(extract_single_member_id(v)?);
        }
        _ => return Err(ScimError::bad_request("invalidValue", "members must be an array of member objects")),
    }
    Ok(out)
}

fn extract_single_member_id(item: &Value) -> Result<String, ScimError> {
    let obj =
        item.as_object().ok_or_else(|| ScimError::bad_request("invalidValue", "member entry must be a JSON object"))?;
    let val = obj
        .get("value")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ScimError::bad_request("invalidValue", "member.value is required"))?;
    validate_scim_text(val, 128, "member.value")?;
    Ok(val.to_owned())
}

/// Parses a SCIM boolean accepting both native JSON booleans and Entra ID string booleans
/// (`"True"` / `"False"` / `"true"` / `"false"`).
fn parse_scim_bool(val: &Value) -> Result<bool, ScimError> {
    match val {
        Value::Bool(b) => Ok(*b),
        Value::String(s) if s.eq_ignore_ascii_case("true") => Ok(true),
        Value::String(s) if s.eq_ignore_ascii_case("false") => Ok(false),
        _ => Err(ScimError::bad_request("invalidValue", "expected boolean value")),
    }
}

// ============================================================================
// RFC 7644 PatchOp Engine (Users & Groups)
// ============================================================================

fn validate_patch_request(patch: &ScimPatchRequest) -> Result<(), ScimError> {
    if !patch.schemas.is_empty() && !patch.schemas.iter().any(|s| s == SCIM_SCHEMA_PATCH_OP) {
        return Err(ScimError::bad_request("invalidSyntax", "PatchOp schemas must include PatchOp URN"));
    }
    if patch.operations.is_empty() {
        return Err(ScimError::bad_request("invalidSyntax", "PatchOp Operations array cannot be empty"));
    }
    if patch.operations.len() > MAX_PATCH_OPERATIONS {
        return Err(ScimError::bad_request("tooMany", "too many PatchOp operations in single request"));
    }
    Ok(())
}

#[expect(clippy::too_many_lines, reason = "RFC 7644 User PatchOp path and value dispatcher")]
fn apply_user_patch_op(
    user: &mut UserRecord,
    op: &ScimPatchOperation,
    provider_tag: &str,
    allow_pathless: bool,
    ops_remaining: &mut usize,
) -> Result<(), ScimError> {
    if *ops_remaining == 0 {
        return Err(ScimError::bad_request("tooMany", "SCIM PatchOp exceeds maximum operation budget"));
    }
    *ops_remaining -= 1;

    let verb = op.op.trim().to_ascii_lowercase();
    if !matches!(verb.as_str(), "add" | "replace" | "remove") {
        return Err(ScimError::bad_request("invalidSyntax", format!("unsupported PatchOp verb '{}'", op.op)));
    }
    let path = op.path.as_deref().map(str::trim).filter(|s| !s.is_empty());

    // Pathless add/replace with JSON object map (Entra ID / Okta style, including dotted keys)
    if path.is_none() {
        if !allow_pathless {
            return Err(ScimError::bad_request("invalidPath", "nested pathless PATCH operation is not allowed"));
        }
        if verb == "remove" {
            return Err(ScimError::bad_request("noTarget", "remove operation requires a path"));
        }
        let Some(Value::Object(map)) = &op.value else {
            return Err(ScimError::bad_request("invalidValue", "pathless add/replace requires a JSON object value"));
        };
        for (k, v) in map {
            if k.trim().is_empty() {
                return Err(ScimError::bad_request("invalidPath", "empty PATCH attribute key"));
            }
            let synthetic = ScimPatchOperation { op: verb.clone(), path: Some(k.clone()), value: Some(v.clone()) };
            apply_user_patch_op(user, &synthetic, provider_tag, false, ops_remaining)?;
        }
        return Ok(());
    }

    let raw_path = path.unwrap_or_default();
    let lower_path = raw_path.to_ascii_lowercase();

    if lower_path == "active" {
        if verb == "remove" {
            return Err(ScimError::bad_request("invalidPath", "cannot remove required active attribute"));
        }
        let val =
            op.value.as_ref().ok_or_else(|| ScimError::bad_request("invalidValue", "missing value for active"))?;
        user.disabled = !parse_scim_bool(val)?;
        return Ok(());
    }

    if lower_path == "username" {
        if verb == "remove" {
            return Err(ScimError::bad_request("mutability", "cannot remove required userName"));
        }
        let s = op
            .value
            .as_ref()
            .and_then(Value::as_str)
            .map(str::trim)
            .ok_or_else(|| ScimError::bad_request("invalidValue", "userName must be a non-empty string"))?;
        validate_scim_text(s, 256, "userName")?;
        s.clone_into(&mut user.username);
        return Ok(());
    }

    if lower_path == "externalid" {
        if verb == "remove" {
            set_scim_external_id(user, None, provider_tag);
            return Ok(());
        }
        let val = match op.value.as_ref() {
            Some(Value::Null) | None => None,
            Some(Value::String(s)) => {
                let t = s.trim();
                if t.is_empty() {
                    None
                } else {
                    validate_scim_text(t, 256, "externalId")?;
                    Some(t.to_owned())
                }
            }
            Some(_) => return Err(ScimError::bad_request("invalidValue", "externalId must be a string")),
        };
        set_scim_external_id(user, val, provider_tag);
        return Ok(());
    }

    if lower_path == "displayname" || lower_path == "name.formatted" {
        if verb == "remove" {
            user.display_name = None;
            return Ok(());
        }
        let val = match op.value.as_ref() {
            Some(Value::Null) | None => None,
            Some(Value::String(s)) => {
                let t = s.trim();
                if t.is_empty() {
                    None
                } else {
                    validate_scim_text(t, 256, raw_path)?;
                    Some(t.to_owned())
                }
            }
            Some(_) => return Err(ScimError::bad_request("invalidValue", format!("{raw_path} must be a string"))),
        };
        user.display_name = val;
        return Ok(());
    }

    if lower_path == "name" {
        if verb == "remove" {
            user.display_name = None;
            return Ok(());
        }
        let obj = op
            .value
            .as_ref()
            .and_then(Value::as_object)
            .ok_or_else(|| ScimError::bad_request("invalidValue", "name must be a JSON object"))?;
        let mut wrapper = Map::new();
        wrapper.insert("name".to_owned(), Value::Object(obj.clone()));
        user.display_name = extract_display_name(&wrapper)?;
        return Ok(());
    }

    if lower_path == "name.givenname" || lower_path == "name.familyname" {
        if verb == "remove" {
            return Ok(());
        }
        if let Some(Value::String(s)) = op.value.as_ref() {
            let t = s.trim();
            if !t.is_empty() {
                validate_scim_text(t, 128, raw_path)?;
                if user.display_name.is_none() {
                    user.display_name = Some(t.to_owned());
                }
            }
        }
        return Ok(());
    }

    if lower_path == "emails"
        || lower_path == "emails.value"
        || (lower_path.starts_with("emails[") && (lower_path.ends_with("].value") || lower_path.ends_with(']')))
    {
        if verb == "remove" {
            user.email = None;
            return Ok(());
        }
        match op.value.as_ref() {
            Some(Value::String(s)) => {
                let t = s.trim();
                if t.is_empty() {
                    user.email = None;
                } else {
                    validate_scim_text(t, 320, "emails")?;
                    user.email = Some(t.to_owned());
                }
            }
            Some(Value::Array(_)) => {
                let mut wrapper = Map::new();
                if let Some(v) = &op.value {
                    wrapper.insert("emails".to_owned(), v.clone());
                }
                user.email = extract_primary_email(&wrapper)?;
            }
            Some(Value::Object(eobj)) => {
                user.email = extract_optional_string(eobj, "value", 320)?;
            }
            Some(Value::Null) | None => {
                user.email = None;
            }
            Some(_) => return Err(ScimError::bad_request("invalidValue", "invalid emails patch value")),
        }
        return Ok(());
    }

    Err(ScimError::bad_request("invalidPath", format!("unsupported user PATCH path '{raw_path}'")))
}

#[expect(clippy::too_many_lines, reason = "RFC 7644 Group PatchOp path and value dispatcher")]
fn apply_group_patch_op(
    group: &mut ScimGroupRecord,
    op: &ScimPatchOperation,
    allow_pathless: bool,
    ops_remaining: &mut usize,
) -> Result<(), ScimError> {
    if *ops_remaining == 0 {
        return Err(ScimError::bad_request("tooMany", "SCIM PatchOp exceeds maximum operation budget"));
    }
    *ops_remaining -= 1;

    let verb = op.op.trim().to_ascii_lowercase();
    if !matches!(verb.as_str(), "add" | "replace" | "remove") {
        return Err(ScimError::bad_request("invalidSyntax", format!("unsupported PatchOp verb '{}'", op.op)));
    }
    let path = op.path.as_deref().map(str::trim).filter(|s| !s.is_empty());

    if path.is_none() {
        if !allow_pathless {
            return Err(ScimError::bad_request("invalidPath", "nested pathless PATCH operation is not allowed"));
        }
        if verb == "remove" {
            return Err(ScimError::bad_request("noTarget", "remove operation requires a path"));
        }
        let Some(Value::Object(map)) = &op.value else {
            return Err(ScimError::bad_request("invalidValue", "pathless add/replace requires a JSON object value"));
        };
        for (k, v) in map {
            if k.trim().is_empty() {
                return Err(ScimError::bad_request("invalidPath", "empty PATCH attribute key"));
            }
            let synthetic = ScimPatchOperation { op: verb.clone(), path: Some(k.clone()), value: Some(v.clone()) };
            apply_group_patch_op(group, &synthetic, false, ops_remaining)?;
        }
        return Ok(());
    }

    let raw_path = path.unwrap_or_default();
    let lower_path = raw_path.to_ascii_lowercase();

    if lower_path == "displayname" {
        if verb == "remove" {
            return Err(ScimError::bad_request("mutability", "cannot remove required displayName"));
        }
        let s = op
            .value
            .as_ref()
            .and_then(Value::as_str)
            .map(str::trim)
            .ok_or_else(|| ScimError::bad_request("invalidValue", "displayName must be a non-empty string"))?;
        validate_scim_text(s, 256, "displayName")?;
        s.clone_into(&mut group.display_name);
        return Ok(());
    }

    if lower_path == "externalid" {
        if verb == "remove" {
            group.external_id = None;
            return Ok(());
        }
        group.external_id = match op.value.as_ref() {
            Some(Value::Null) | None => None,
            Some(Value::String(s)) => {
                let t = s.trim();
                if t.is_empty() {
                    None
                } else {
                    validate_scim_text(t, 256, "externalId")?;
                    Some(t.to_owned())
                }
            }
            Some(_) => return Err(ScimError::bad_request("invalidValue", "externalId must be a string")),
        };
        return Ok(());
    }

    if lower_path == "members" {
        match verb.as_str() {
            "add" => {
                let ids = extract_member_ids(op.value.as_ref())?;
                group.member_user_ids.extend(ids);
            }
            "replace" => {
                let ids = extract_member_ids(op.value.as_ref())?;
                group.member_user_ids = ids;
            }
            "remove" => {
                if op.value.is_some() {
                    let ids = extract_member_ids(op.value.as_ref())?;
                    for uid in ids {
                        group.member_user_ids.remove(&uid);
                    }
                } else {
                    group.member_user_ids.clear();
                }
            }
            _ => {}
        }
        return Ok(());
    }

    // Handle `members[value eq "<user_id>"]` (Entra ID & Okta standard member removal/replacement)
    if let Some(target_uid) = parse_member_selector_path(raw_path)? {
        match verb.as_str() {
            "remove" => {
                group.member_user_ids.remove(&target_uid);
            }
            "add" | "replace" => {
                group.member_user_ids.insert(target_uid);
            }
            _ => {}
        }
        return Ok(());
    }

    Err(ScimError::bad_request("invalidPath", format!("unsupported group PATCH path '{raw_path}'")))
}

fn parse_member_selector_path(raw_path: &str) -> Result<Option<String>, ScimError> {
    let lower = raw_path.to_ascii_lowercase();
    if !lower.starts_with("members[") || !raw_path.ends_with(']') {
        return Ok(None);
    }
    let inner = &raw_path["members[".len()..raw_path.len() - 1];
    let expr = parse_scim_filter(inner, 4)?;
    if let FilterExpr::Compare { attr, op: CompareOp::Eq, value: FilterValue::Str(uid) } = expr
        && attr.eq_ignore_ascii_case("value")
    {
        validate_scim_text(&uid, 128, "members selector value")?;
        return Ok(Some(uid));
    }
    Err(ScimError::bad_request("invalidPath", format!("unsupported members selector '{raw_path}'")))
}

// ============================================================================
// Bounded RFC 7644 SCIM 2.0 Filter Parser & Evaluator
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum FilterToken {
    LParen,
    RParen,
    Ident(String),
    Str(String),
    Bool(bool),
    Number(String),
    Null,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompareOp {
    Eq,
    Ne,
    Co,
    Sw,
    Ew,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FilterValue {
    Str(String),
    Bool(bool),
    Number(String),
    Null,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FilterExpr {
    And(Box<Self>, Box<Self>),
    Or(Box<Self>, Box<Self>),
    Not(Box<Self>),
    Present(String),
    Compare { attr: String, op: CompareOp, value: FilterValue },
}

#[expect(clippy::too_many_lines, reason = "bounded RFC 7644 filter lexer state machine")]
fn tokenize_scim_filter(input: &str) -> Result<Vec<FilterToken>, ScimError> {
    if input.len() > MAX_FILTER_BYTES {
        return Err(ScimError::bad_request("invalidFilter", "SCIM filter exceeds maximum length"));
    }
    let mut tokens = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if tokens.len() >= MAX_FILTER_TOKENS {
            return Err(ScimError::bad_request("invalidFilter", "SCIM filter exceeds token limit"));
        }
        match ch {
            '(' => {
                tokens.push(FilterToken::LParen);
                i += 1;
            }
            ')' => {
                tokens.push(FilterToken::RParen);
                i += 1;
            }
            '"' => {
                i += 1;
                let mut buf = String::new();
                let mut closed = false;
                while i < chars.len() {
                    let c = chars[i];
                    if c == '\\' {
                        i += 1;
                        let Some(&esc) = chars.get(i) else {
                            return Err(ScimError::bad_request(
                                "invalidFilter",
                                "unterminated escape in filter string",
                            ));
                        };
                        match esc {
                            '"' => buf.push('"'),
                            '\\' => buf.push('\\'),
                            'n' => buf.push('\n'),
                            'r' => buf.push('\r'),
                            't' => buf.push('\t'),
                            other => buf.push(other),
                        }
                        i += 1;
                    } else if c == '"' {
                        closed = true;
                        i += 1;
                        break;
                    } else {
                        buf.push(c);
                        i += 1;
                    }
                }
                if !closed {
                    return Err(ScimError::bad_request("invalidFilter", "unterminated string literal in filter"));
                }
                tokens.push(FilterToken::Str(buf));
            }
            _ => {
                let start = i;
                let mut bracket_depth = 0usize;
                while i < chars.len() {
                    let c = chars[i];
                    if c == '[' {
                        bracket_depth += 1;
                        i += 1;
                    } else if c == ']' && bracket_depth > 0 {
                        bracket_depth -= 1;
                        i += 1;
                    } else if bracket_depth > 0 {
                        i += 1;
                    } else if c.is_ascii_whitespace() || c == '(' || c == ')' || c == '"' {
                        break;
                    } else {
                        i += 1;
                    }
                }
                if bracket_depth != 0 {
                    return Err(ScimError::bad_request("invalidFilter", "unclosed '[' in attribute path"));
                }
                let word: String = chars[start..i].iter().collect();
                if word.eq_ignore_ascii_case("true") {
                    tokens.push(FilterToken::Bool(true));
                } else if word.eq_ignore_ascii_case("false") {
                    tokens.push(FilterToken::Bool(false));
                } else if word.eq_ignore_ascii_case("null") {
                    tokens.push(FilterToken::Null);
                } else if word.bytes().all(|b| b.is_ascii_digit() || b == b'-' || b == b'.')
                    && word.bytes().any(|b| b.is_ascii_digit())
                    && !word.contains(':')
                {
                    tokens.push(FilterToken::Number(word));
                } else {
                    tokens.push(FilterToken::Ident(word));
                }
            }
        }
    }
    Ok(tokens)
}

struct FilterParser {
    tokens: Vec<FilterToken>,
    pos: usize,
    max_depth: usize,
}

impl FilterParser {
    fn parse(tokens: Vec<FilterToken>, max_depth: usize) -> Result<FilterExpr, ScimError> {
        let mut p = Self { tokens, pos: 0, max_depth };
        let expr = p.parse_or(0)?;
        if p.pos != p.tokens.len() {
            return Err(ScimError::bad_request("invalidFilter", "unexpected trailing tokens in SCIM filter"));
        }
        Ok(expr)
    }

    fn peek(&self) -> Option<&FilterToken> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<FilterToken> {
        if self.pos < self.tokens.len() {
            let tok = self.tokens[self.pos].clone();
            self.pos += 1;
            Some(tok)
        } else {
            None
        }
    }

    fn peek_keyword(&self, kw: &str) -> bool {
        matches!(self.peek(), Some(FilterToken::Ident(s)) if s.eq_ignore_ascii_case(kw))
    }

    fn parse_or(&mut self, depth: usize) -> Result<FilterExpr, ScimError> {
        let mut left = self.parse_and(depth)?;
        while self.peek_keyword("or") {
            let _ = self.next();
            let right = self.parse_and(depth)?;
            left = FilterExpr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self, depth: usize) -> Result<FilterExpr, ScimError> {
        let mut left = self.parse_not(depth)?;
        while self.peek_keyword("and") {
            let _ = self.next();
            let right = self.parse_not(depth)?;
            left = FilterExpr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self, depth: usize) -> Result<FilterExpr, ScimError> {
        if self.peek_keyword("not") {
            let next_depth = depth + 1;
            if next_depth > self.max_depth {
                return Err(ScimError::bad_request("invalidFilter", "SCIM filter nesting depth exceeded"));
            }
            let _ = self.next();
            let inner = self.parse_not(next_depth)?;
            return Ok(FilterExpr::Not(Box::new(inner)));
        }
        self.parse_primary(depth)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<FilterExpr, ScimError> {
        match self.peek() {
            Some(FilterToken::LParen) => {
                let next_depth = depth + 1;
                if next_depth > self.max_depth {
                    return Err(ScimError::bad_request("invalidFilter", "SCIM filter nesting depth exceeded"));
                }
                let _ = self.next();
                let inner = self.parse_or(next_depth)?;
                match self.next() {
                    Some(FilterToken::RParen) => Ok(inner),
                    _ => Err(ScimError::bad_request("invalidFilter", "missing closing ')' in SCIM filter")),
                }
            }
            Some(FilterToken::Ident(_)) => self.parse_attr_expr(),
            _ => Err(ScimError::bad_request("invalidFilter", "expected attribute expression or '(' in SCIM filter")),
        }
    }

    fn parse_attr_expr(&mut self) -> Result<FilterExpr, ScimError> {
        let Some(FilterToken::Ident(attr)) = self.next() else {
            return Err(ScimError::bad_request("invalidFilter", "expected attribute name in SCIM filter"));
        };
        let Some(FilterToken::Ident(op_str)) = self.next() else {
            return Err(ScimError::bad_request("invalidFilter", "expected operator after attribute name"));
        };
        let lower_op = op_str.to_ascii_lowercase();
        if lower_op == "pr" {
            return Ok(FilterExpr::Present(attr));
        }
        let op = match lower_op.as_str() {
            "eq" => CompareOp::Eq,
            "ne" => CompareOp::Ne,
            "co" => CompareOp::Co,
            "sw" => CompareOp::Sw,
            "ew" => CompareOp::Ew,
            _ => {
                return Err(ScimError::bad_request(
                    "invalidFilter",
                    format!("unsupported SCIM filter operator '{op_str}'"),
                ));
            }
        };
        let value = match self.next() {
            Some(FilterToken::Str(s)) => FilterValue::Str(s),
            Some(FilterToken::Bool(b)) => FilterValue::Bool(b),
            Some(FilterToken::Number(n)) => FilterValue::Number(n),
            Some(FilterToken::Null) => FilterValue::Null,
            _ => return Err(ScimError::bad_request("invalidFilter", "expected comparison value in SCIM filter")),
        };
        Ok(FilterExpr::Compare { attr, op, value })
    }
}

fn parse_scim_filter(input: &str, max_depth: usize) -> Result<FilterExpr, ScimError> {
    let tokens = tokenize_scim_filter(input)?;
    if tokens.is_empty() {
        return Err(ScimError::bad_request("invalidFilter", "SCIM filter is empty"));
    }
    FilterParser::parse(tokens, max_depth)
}

fn normalize_filter_attr(attr: &str) -> String {
    let lower = attr.to_ascii_lowercase();
    if lower.starts_with("emails[") && (lower.ends_with("].value") || lower.ends_with(']')) {
        return "emails.value".to_owned();
    }
    lower
}

fn eval_user_filter(expr: &FilterExpr, user: &UserRecord, provider_tag: &str) -> bool {
    match expr {
        FilterExpr::And(a, b) => eval_user_filter(a, user, provider_tag) && eval_user_filter(b, user, provider_tag),
        FilterExpr::Or(a, b) => eval_user_filter(a, user, provider_tag) || eval_user_filter(b, user, provider_tag),
        FilterExpr::Not(a) => !eval_user_filter(a, user, provider_tag),
        FilterExpr::Present(attr) => {
            let norm = normalize_filter_attr(attr);
            match norm.as_str() {
                "id" | "username" | "active" => true,
                "externalid" => scim_external_id_of(user, provider_tag).is_some(),
                "displayname" | "name.formatted" => user.display_name.is_some(),
                "emails" | "emails.value" => user.email.is_some(),
                "groups" | "groups.display" | "groups.value" => !user.groups.is_empty(),
                _ => false,
            }
        }
        FilterExpr::Compare { attr, op, value } => {
            let norm = normalize_filter_attr(attr);
            match norm.as_str() {
                "id" => compare_opt_str(Some(user.id.as_str()), *op, value),
                "username" => compare_opt_str(Some(user.username.as_str()), *op, value),
                "externalid" => compare_opt_str(scim_external_id_of(user, provider_tag), *op, value),
                "displayname" | "name.formatted" => compare_opt_str(user.display_name.as_deref(), *op, value),
                "emails" | "emails.value" => compare_opt_str(user.email.as_deref(), *op, value),
                "active" => compare_bool(!user.disabled, *op, value),
                "groups.display" | "groups.value" => match op {
                    CompareOp::Ne => user.groups.iter().all(|g| compare_opt_str(Some(g.as_str()), *op, value)),
                    _ => user.groups.iter().any(|g| compare_opt_str(Some(g.as_str()), *op, value)),
                },
                _ => false,
            }
        }
    }
}

fn eval_group_filter(expr: &FilterExpr, group: &ScimGroupRecord) -> bool {
    match expr {
        FilterExpr::And(a, b) => eval_group_filter(a, group) && eval_group_filter(b, group),
        FilterExpr::Or(a, b) => eval_group_filter(a, group) || eval_group_filter(b, group),
        FilterExpr::Not(a) => !eval_group_filter(a, group),
        FilterExpr::Present(attr) => match attr.to_ascii_lowercase().as_str() {
            "id" | "displayname" => true,
            "externalid" => group.external_id.is_some(),
            "members" | "members.value" => !group.member_user_ids.is_empty(),
            _ => false,
        },
        FilterExpr::Compare { attr, op, value } => match attr.to_ascii_lowercase().as_str() {
            "id" => compare_opt_str(Some(group.id.as_str()), *op, value),
            "displayname" => compare_opt_str(Some(group.display_name.as_str()), *op, value),
            "externalid" => compare_opt_str(group.external_id.as_deref(), *op, value),
            "members.value" => match op {
                CompareOp::Ne => group.member_user_ids.iter().all(|m| compare_opt_str(Some(m.as_str()), *op, value)),
                _ => group.member_user_ids.iter().any(|m| compare_opt_str(Some(m.as_str()), *op, value)),
            },
            _ => false,
        },
    }
}

fn compare_opt_str(actual: Option<&str>, op: CompareOp, target: &FilterValue) -> bool {
    match target {
        FilterValue::Null => match op {
            CompareOp::Eq => actual.is_none(),
            CompareOp::Ne => actual.is_some(),
            _ => false,
        },
        FilterValue::Str(needle) | FilterValue::Number(needle) => {
            let Some(val) = actual else {
                return matches!(op, CompareOp::Ne);
            };
            let v_low = val.to_lowercase();
            let n_low = needle.to_lowercase();
            match op {
                CompareOp::Eq => v_low == n_low,
                CompareOp::Ne => v_low != n_low,
                CompareOp::Co => v_low.contains(&n_low),
                CompareOp::Sw => v_low.starts_with(&n_low),
                CompareOp::Ew => v_low.ends_with(&n_low),
            }
        }
        FilterValue::Bool(b) => compare_opt_str(actual, op, &FilterValue::Str(b.to_string())),
    }
}

fn compare_bool(actual: bool, op: CompareOp, target: &FilterValue) -> bool {
    let expected = match target {
        FilterValue::Bool(b) => *b,
        FilterValue::Str(s) if s.eq_ignore_ascii_case("true") => true,
        FilterValue::Str(s) if s.eq_ignore_ascii_case("false") => false,
        _ => return false,
    };
    match op {
        CompareOp::Eq => actual == expected,
        CompareOp::Ne => actual != expected,
        _ => false,
    }
}

fn format_rfc3339_utc(unix_secs: i64) -> String {
    let clamped = unix_secs.clamp(0, 253_402_300_799);
    let days = clamped.div_euclid(86_400);
    let sod = clamped.rem_euclid(86_400);
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097).cast_unsigned();
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe.cast_signed() + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

// ============================================================================
// Optional Axum 0.8 SCIM 2.0 Router (`feature = "axum"`)
// ============================================================================

#[cfg(feature = "axum")]
pub(crate) mod axum_transport {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, Request, State};
    use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, USER_AGENT};
    use axum::http::{HeaderMap, HeaderValue, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::get;
    use serde::Deserialize;
    use serde_json::Value;

    use super::{SCIM_MAX_BODY_BYTES, ScimError, ScimPatchRequest, ScimService};
    use crate::principal::RequestContext;

    const SCIM_CONTENT_TYPE: &str = "application/scim+json";

    #[derive(Debug, Deserialize)]
    struct RawListQuery {
        filter: Option<String>,
        #[serde(rename = "startIndex", alias = "start_index")]
        start_index: Option<String>,
        count: Option<String>,
    }

    struct ParsedListQuery {
        filter: Option<String>,
        start_index: Option<usize>,
        count: Option<usize>,
    }

    fn parse_list_query(uri: &axum::http::Uri) -> Result<ParsedListQuery, Response> {
        let Query(raw) = Query::<RawListQuery>::try_from_uri(uri).map_err(|_| {
            scim_error_response(&ScimError::bad_request("invalidValue", "malformed SCIM query parameters"))
        })?;
        // RFC 7644 §3.4.2.4: startIndex < 1 is interpreted as 1; count < 0 is interpreted as 0.
        let start_index = match raw.start_index {
            Some(s) => {
                let parsed: i64 = s.trim().parse().map_err(|_| {
                    scim_error_response(&ScimError::bad_request("invalidValue", "startIndex must be an integer"))
                })?;
                let clamped = parsed.max(1);
                Some(usize::try_from(clamped).unwrap_or(usize::MAX))
            }
            None => None,
        };
        let count = match raw.count {
            Some(s) => {
                let parsed: i64 = s.trim().parse().map_err(|_| {
                    scim_error_response(&ScimError::bad_request("invalidValue", "count must be an integer"))
                })?;
                let clamped = parsed.max(0);
                Some(usize::try_from(clamped).unwrap_or(usize::MAX))
            }
            None => None,
        };
        Ok(ParsedListQuery { filter: raw.filter, start_index, count })
    }

    pub(crate) fn scim_json_response(status: StatusCode, body: &Value) -> Response {
        let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
        let mut resp = (status, bytes).into_response();
        resp.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static(SCIM_CONTENT_TYPE));
        resp.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        resp
    }

    pub(crate) fn scim_error_response(err: &ScimError) -> Response {
        let status = StatusCode::from_u16(err.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        scim_json_response(status, &err.to_scim_json())
    }

    fn scim_no_content_response() -> Response {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        resp.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        resp
    }

    async fn require_scim_auth(svc: &ScimService, headers: &HeaderMap, require_write: bool) -> Result<(), Response> {
        let Some(auth_val) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
            return Err(scim_error_response(&ScimError::Unauthorized("missing Authorization header".to_owned())));
        };
        let mut parts = auth_val.trim().splitn(2, char::is_whitespace);
        let scheme = parts.next().unwrap_or("");
        let token = parts.next().map_or("", str::trim);
        if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
            return Err(scim_error_response(&ScimError::Unauthorized(
                "Authorization header must use Bearer scheme".to_owned(),
            )));
        }
        svc.authenticate_bearer(token, require_write).await.map(|_| ()).map_err(|e| scim_error_response(&e))
    }

    fn extract_request_context(headers: &HeaderMap, peer: Option<SocketAddr>) -> RequestContext {
        let ip_addr = peer.map(|a| a.ip().to_string());
        let user_agent = headers
            .get(USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.chars().filter(|c| !c.is_control()).take(512).collect());
        RequestContext::new(ip_addr, user_agent)
    }

    fn check_scim_json_content_type(headers: &HeaderMap) -> Result<(), Response> {
        if let Some(ct) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
            let media = ct.split(';').next().map_or("", str::trim);
            if !media.eq_ignore_ascii_case("application/scim+json") && !media.eq_ignore_ascii_case("application/json") {
                return Err(scim_error_response(&ScimError::bad_request(
                    "invalidSyntax",
                    "Content-Type must be application/scim+json or application/json",
                )));
            }
        }
        Ok(())
    }

    async fn authenticate_and_read_json_with_ctx(
        svc: &ScimService,
        req: Request,
        ctx_override: Option<RequestContext>,
    ) -> Result<(RequestContext, Value), Response> {
        // Authenticate BEFORE inspecting Content-Type or buffering/parsing request body.
        require_scim_auth(svc, req.headers(), true).await?;
        let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0);
        let (parts, body) = req.into_parts();
        let headers = parts.headers;
        check_scim_json_content_type(&headers)?;
        let ctx = ctx_override.unwrap_or_else(|| extract_request_context(&headers, peer));
        let bytes: Bytes = axum::body::to_bytes(body, SCIM_MAX_BODY_BYTES).await.map_err(|_| {
            scim_error_response(&ScimError::PayloadTooLarge(format!(
                "SCIM request body exceeds {SCIM_MAX_BODY_BYTES} bytes"
            )))
        })?;
        let val: Value = serde_json::from_slice(&bytes)
            .map_err(|_| scim_error_response(&ScimError::bad_request("invalidSyntax", "invalid JSON request body")))?;
        Ok((ctx, val))
    }

    pub(crate) async fn dispatch_service_provider_config(svc: &ScimService, headers: &HeaderMap) -> Response {
        if let Err(resp) = require_scim_auth(svc, headers, false).await {
            return resp;
        }
        scim_json_response(StatusCode::OK, &svc.service_provider_config())
    }

    pub(crate) async fn dispatch_resource_types(svc: &ScimService, headers: &HeaderMap) -> Response {
        if let Err(resp) = require_scim_auth(svc, headers, false).await {
            return resp;
        }
        scim_json_response(StatusCode::OK, &svc.resource_types())
    }

    pub(crate) async fn dispatch_schemas(svc: &ScimService, headers: &HeaderMap) -> Response {
        if let Err(resp) = require_scim_auth(svc, headers, false).await {
            return resp;
        }
        scim_json_response(StatusCode::OK, &svc.schemas())
    }

    pub(crate) async fn dispatch_list_users(svc: &ScimService, req: Request) -> Response {
        if let Err(resp) = require_scim_auth(svc, req.headers(), false).await {
            return resp;
        }
        let q = match parse_list_query(req.uri()) {
            Ok(q) => q,
            Err(resp) => return resp,
        };
        match svc.list_users(q.filter.as_deref(), q.start_index, q.count).await {
            Ok(val) => scim_json_response(StatusCode::OK, &val),
            Err(err) => scim_error_response(&err),
        }
    }

    pub(crate) async fn dispatch_create_user(
        svc: &ScimService,
        req: Request,
        ctx_override: Option<RequestContext>,
    ) -> Response {
        let (ctx, payload) = match authenticate_and_read_json_with_ctx(svc, req, ctx_override).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        match svc.create_user(&payload, &ctx).await {
            Ok(val) => scim_json_response(StatusCode::CREATED, &val),
            Err(err) => scim_error_response(&err),
        }
    }

    pub(crate) async fn dispatch_get_user(svc: &ScimService, headers: &HeaderMap, id: &str) -> Response {
        if let Err(resp) = require_scim_auth(svc, headers, false).await {
            return resp;
        }
        match svc.get_user(id).await {
            Ok(val) => scim_json_response(StatusCode::OK, &val),
            Err(err) => scim_error_response(&err),
        }
    }

    pub(crate) async fn dispatch_replace_user(
        svc: &ScimService,
        id: &str,
        req: Request,
        ctx_override: Option<RequestContext>,
    ) -> Response {
        let (ctx, payload) = match authenticate_and_read_json_with_ctx(svc, req, ctx_override).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        match svc.replace_user(id, &payload, &ctx).await {
            Ok(val) => scim_json_response(StatusCode::OK, &val),
            Err(err) => scim_error_response(&err),
        }
    }

    pub(crate) async fn dispatch_patch_user(
        svc: &ScimService,
        id: &str,
        req: Request,
        ctx_override: Option<RequestContext>,
    ) -> Response {
        let (ctx, payload) = match authenticate_and_read_json_with_ctx(svc, req, ctx_override).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        let patch: ScimPatchRequest = match serde_json::from_value(payload) {
            Ok(p) => p,
            Err(_) => {
                return scim_error_response(&ScimError::bad_request("invalidSyntax", "invalid SCIM PatchOp payload"));
            }
        };
        match svc.patch_user(id, &patch, &ctx).await {
            Ok(val) => scim_json_response(StatusCode::OK, &val),
            Err(err) => scim_error_response(&err),
        }
    }

    pub(crate) async fn dispatch_delete_user(
        svc: &ScimService,
        id: &str,
        req: Request,
        ctx_override: Option<RequestContext>,
    ) -> Response {
        let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0);
        let headers = req.headers();
        if let Err(resp) = require_scim_auth(svc, headers, true).await {
            return resp;
        }
        let ctx = ctx_override.unwrap_or_else(|| extract_request_context(headers, peer));
        match svc.delete_user(id, &ctx).await {
            Ok(()) => scim_no_content_response(),
            Err(err) => scim_error_response(&err),
        }
    }

    pub(crate) async fn dispatch_list_groups(svc: &ScimService, req: Request) -> Response {
        if let Err(resp) = require_scim_auth(svc, req.headers(), false).await {
            return resp;
        }
        let q = match parse_list_query(req.uri()) {
            Ok(q) => q,
            Err(resp) => return resp,
        };
        match svc.list_groups(q.filter.as_deref(), q.start_index, q.count).await {
            Ok(val) => scim_json_response(StatusCode::OK, &val),
            Err(err) => scim_error_response(&err),
        }
    }

    pub(crate) async fn dispatch_create_group(
        svc: &ScimService,
        req: Request,
        ctx_override: Option<RequestContext>,
    ) -> Response {
        let (ctx, payload) = match authenticate_and_read_json_with_ctx(svc, req, ctx_override).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        match svc.create_group(&payload, &ctx).await {
            Ok(val) => scim_json_response(StatusCode::CREATED, &val),
            Err(err) => scim_error_response(&err),
        }
    }

    pub(crate) async fn dispatch_get_group(svc: &ScimService, headers: &HeaderMap, id: &str) -> Response {
        if let Err(resp) = require_scim_auth(svc, headers, false).await {
            return resp;
        }
        match svc.get_group(id).await {
            Ok(val) => scim_json_response(StatusCode::OK, &val),
            Err(err) => scim_error_response(&err),
        }
    }

    pub(crate) async fn dispatch_replace_group(
        svc: &ScimService,
        id: &str,
        req: Request,
        ctx_override: Option<RequestContext>,
    ) -> Response {
        let (ctx, payload) = match authenticate_and_read_json_with_ctx(svc, req, ctx_override).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        match svc.replace_group(id, &payload, &ctx).await {
            Ok(val) => scim_json_response(StatusCode::OK, &val),
            Err(err) => scim_error_response(&err),
        }
    }

    pub(crate) async fn dispatch_patch_group(
        svc: &ScimService,
        id: &str,
        req: Request,
        ctx_override: Option<RequestContext>,
    ) -> Response {
        let (ctx, payload) = match authenticate_and_read_json_with_ctx(svc, req, ctx_override).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        let patch: ScimPatchRequest = match serde_json::from_value(payload) {
            Ok(p) => p,
            Err(_) => {
                return scim_error_response(&ScimError::bad_request("invalidSyntax", "invalid SCIM PatchOp payload"));
            }
        };
        match svc.patch_group(id, &patch, &ctx).await {
            Ok(val) => scim_json_response(StatusCode::OK, &val),
            Err(err) => scim_error_response(&err),
        }
    }

    pub(crate) async fn dispatch_delete_group(
        svc: &ScimService,
        id: &str,
        req: Request,
        ctx_override: Option<RequestContext>,
    ) -> Response {
        let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0);
        let headers = req.headers();
        if let Err(resp) = require_scim_auth(svc, headers, true).await {
            return resp;
        }
        let ctx = ctx_override.unwrap_or_else(|| extract_request_context(headers, peer));
        match svc.delete_group(id, &ctx).await {
            Ok(()) => scim_no_content_response(),
            Err(err) => scim_error_response(&err),
        }
    }

    async fn get_service_provider_config(State(svc): State<Arc<ScimService>>, headers: HeaderMap) -> Response {
        dispatch_service_provider_config(&svc, &headers).await
    }

    async fn get_resource_types(State(svc): State<Arc<ScimService>>, headers: HeaderMap) -> Response {
        dispatch_resource_types(&svc, &headers).await
    }

    async fn get_schemas(State(svc): State<Arc<ScimService>>, headers: HeaderMap) -> Response {
        dispatch_schemas(&svc, &headers).await
    }

    async fn list_users(State(svc): State<Arc<ScimService>>, req: Request) -> Response {
        dispatch_list_users(&svc, req).await
    }

    async fn create_user(State(svc): State<Arc<ScimService>>, req: Request) -> Response {
        dispatch_create_user(&svc, req, None).await
    }

    async fn get_user(State(svc): State<Arc<ScimService>>, headers: HeaderMap, Path(id): Path<String>) -> Response {
        dispatch_get_user(&svc, &headers, &id).await
    }

    async fn replace_user(State(svc): State<Arc<ScimService>>, Path(id): Path<String>, req: Request) -> Response {
        dispatch_replace_user(&svc, &id, req, None).await
    }

    async fn patch_user(State(svc): State<Arc<ScimService>>, Path(id): Path<String>, req: Request) -> Response {
        dispatch_patch_user(&svc, &id, req, None).await
    }

    async fn delete_user(State(svc): State<Arc<ScimService>>, Path(id): Path<String>, req: Request) -> Response {
        dispatch_delete_user(&svc, &id, req, None).await
    }

    async fn list_groups(State(svc): State<Arc<ScimService>>, req: Request) -> Response {
        dispatch_list_groups(&svc, req).await
    }

    async fn create_group(State(svc): State<Arc<ScimService>>, req: Request) -> Response {
        dispatch_create_group(&svc, req, None).await
    }

    async fn get_group(State(svc): State<Arc<ScimService>>, headers: HeaderMap, Path(id): Path<String>) -> Response {
        dispatch_get_group(&svc, &headers, &id).await
    }

    async fn replace_group(State(svc): State<Arc<ScimService>>, Path(id): Path<String>, req: Request) -> Response {
        dispatch_replace_group(&svc, &id, req, None).await
    }

    async fn patch_group(State(svc): State<Arc<ScimService>>, Path(id): Path<String>, req: Request) -> Response {
        dispatch_patch_group(&svc, &id, req, None).await
    }

    async fn delete_group(State(svc): State<Arc<ScimService>>, Path(id): Path<String>, req: Request) -> Response {
        dispatch_delete_group(&svc, &id, req, None).await
    }

    /// Builds an Axum 0.8 SCIM 2.0 router mounting `/ServiceProviderConfig`, `/ResourceTypes`,
    /// `/Schemas`, `/Users`, `/Users/{id}`, `/Groups`, and `/Groups/{id}`.
    ///
    /// Enforces constant-time Bearer authentication, `Content-Type: application/scim+json`,
    /// `Cache-Control: no-store`, strict 256 KiB request body limits, and RFC 7644 error JSON.
    pub fn scim_router(service: Arc<ScimService>) -> Router {
        Router::new()
            .route("/ServiceProviderConfig", get(get_service_provider_config))
            .route("/ResourceTypes", get(get_resource_types))
            .route("/Schemas", get(get_schemas))
            .route("/Users", get(list_users).post(create_user))
            .route("/Users/{id}", get(get_user).put(replace_user).patch(patch_user).delete(delete_user))
            .route("/Groups", get(list_groups).post(create_group))
            .route("/Groups/{id}", get(get_group).put(replace_group).patch(patch_group).delete(delete_group))
            .layer(DefaultBodyLimit::max(SCIM_MAX_BODY_BYTES))
            .with_state(service)
    }
}

#[cfg(feature = "axum")]
pub use axum_transport::scim_router;

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use super::*;

    #[test]
    fn scim_filter_parser_handles_operators_logic_and_depth_limit() {
        let expr = parse_scim_filter(
            r#"(userName eq "alice" or emails[type eq "work"].value ew "@example.com") and active eq true"#,
            8,
        )
        .unwrap();
        let mut user = UserRecord::new("u-1", "bob", 1_700_000_000);
        user.email = Some("bob@example.com".to_owned());
        assert!(eval_user_filter(&expr, &user, "scim"));
        user.disabled = true;
        assert!(!eval_user_filter(&expr, &user, "scim"));

        // Deep nesting DoS must be rejected.
        let deep = format!("{}userName eq \"a\"{}", "(".repeat(10), ")".repeat(10));
        let err = parse_scim_filter(&deep, 8).unwrap_err();
        assert_eq!(err.status_code(), 400);
        assert_eq!(err.to_scim_json()["scimType"], "invalidFilter");
    }

    #[test]
    fn scim_bool_accepts_entra_id_string_booleans() {
        assert!(parse_scim_bool(&json!(true)).unwrap());
        assert!(!parse_scim_bool(&json!(false)).unwrap());
        assert!(parse_scim_bool(&json!("True")).unwrap());
        assert!(!parse_scim_bool(&json!("False")).unwrap());
        assert!(parse_scim_bool(&json!("yes")).is_err());
    }
}
