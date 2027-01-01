use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::RwLock;

use async_trait::async_trait;
use serde_json::Value;

use crate::crypto::now_unix_secs;
use crate::error::AuthError;
use crate::principal::{SessionRecord, UserRecord};

#[cfg(feature = "api-tokens")]
use crate::api_tokens::{ApiTokenRecord, ApiTokenStore};
#[cfg(feature = "webauthn")]
use crate::providers::webauthn::{
    CreateCredentialOutcome, DeleteCredentialOutcome, MAX_WEBAUTHN_CREDENTIALS_PER_USER_HARD, WebAuthnCredentialRecord,
    WebAuthnCredentialStore, validate_webauthn_credential_record,
};
#[cfg(feature = "scim")]
use crate::scim::{MAX_SCIM_GROUPS, ScimGroupRecord, ScimGroupStore, validate_scim_group_record};

/// Default hard cardinality cap on active sessions and challenges retained by [`MemoryAuthStore`].
pub const MAX_MEMORY_ENTRIES: usize = 10_000;
const MEMORY_EVICT_THROTTLE_SECS: i64 = 1;

/// Typed active challenge record stored in [`ChallengeStore`].
///
/// Promotes `status` and `attempts` to first-class typed fields/columns instead of
/// relying on undocumented JSON keys inside `payload`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeRecord {
    pub payload: Value,
    pub status: String,
    pub attempts: u32,
    pub expires_at: i64,
}

/// Persistent user directory abstraction.
///
/// Deliberately country- and product-agnostic: optional product-defined attributes
/// (e.g. regional identifiers, tenant keys, employee numbers) are queried via
/// [`UserStore::find_by_attribute`] or [`UserStore::find_by_external_sub`].
#[async_trait]
pub trait UserStore: Send + Sync {
    async fn find_by_id(&self, user_id: &str) -> Result<Option<UserRecord>, AuthError>;

    /// Looks up a user by username.
    ///
    /// **Security invariant:** Implementations MUST perform a **case-insensitive** lookup
    /// (e.g. `WHERE LOWER(username) = LOWER($1)` in SQL) and enforce case-insensitive username
    /// uniqueness so callers cannot bypass account lockout or create colliding accounts via
    /// mixed-case variants such as `"Alice"` vs `"alice"`.
    async fn find_by_username(&self, username: &str) -> Result<Option<UserRecord>, AuthError>;

    async fn find_by_external_sub(&self, provider: &str, sub: &str) -> Result<Option<UserRecord>, AuthError>;

    /// Looks up a unique user by an arbitrary product-defined attribute stored in `UserRecord::attributes`.
    /// Fails closed (`Err`) if more than one user matches `(key, value)`.
    async fn find_by_attribute(&self, key: &str, value: &str) -> Result<Option<UserRecord>, AuthError>;

    async fn create_user(&self, user: UserRecord) -> Result<(), AuthError>;

    /// Full-row administrative replacement. Prefer narrow mutation methods
    /// ([`Self::set_user_disabled`], [`Self::update_user_roles_groups_attrs`],
    /// [`Self::sync_external_profile`], [`Self::commit_totp_enrollment`]) in live flows
    /// so concurrent updates never clobber MFA replay state or lockout counters.
    async fn update_user(&self, user: UserRecord) -> Result<(), AuthError>;

    /// Narrow admin mutation: toggles `disabled` without touching credentials, MFA, or lockout fields.
    async fn set_user_disabled(&self, user_id: &str, disabled: bool) -> Result<(), AuthError>;

    /// Narrow admin mutation: replaces `roles`, `groups`, and `attributes` without touching
    /// credentials, MFA replay state, `disabled`, or lockout counters.
    async fn update_user_roles_groups_attrs(
        &self,
        user_id: &str,
        roles: BTreeSet<String>,
        groups: BTreeSet<String>,
        attributes: BTreeMap<String, String>,
    ) -> Result<(), AuthError>;

    /// Narrow profile sync for external `IdP` logins (OIDC / LDAP): updates ONLY `display_name`,
    /// `email`, `groups`, and `IdP`-managed `attributes` (pruning keys in `managed_attr_keys` that
    /// were removed upstream) ONLY when `disabled = FALSE`.
    ///
    /// Security invariant: NEVER touches `disabled`, `roles`, `totp_secret_enc`, `totp_enabled`,
    /// `totp_last_step`, `recovery_hashes`, `failed_attempts`, or `locked_until` — preventing
    /// concurrent login races from clobbering admin disables or TOTP replay state.
    ///
    /// Returns `Ok(None)` if the user does not exist or has been disabled concurrently.
    async fn sync_external_profile(
        &self,
        user_id: &str,
        display_name: Option<String>,
        email: Option<String>,
        groups: BTreeSet<String>,
        managed_attr_keys: &[String],
        attributes: BTreeMap<String, String>,
    ) -> Result<Option<UserRecord>, AuthError>;

    async fn update_password_hash(&self, user_id: &str, password_hash: String) -> Result<(), AuthError>;

    /// Atomically updates `password_hash`, clears `must_change_password`, and resets login failure
    /// counters (`failed_attempts = 0`, `locked_until = None`).
    async fn update_password_and_clear_must_change(
        &self,
        user_id: &str,
        password_hash: String,
    ) -> Result<(), AuthError> {
        let _ = (user_id, password_hash);
        Err(AuthError::storage("UserStore::update_password_and_clear_must_change is not implemented by this store"))
    }

    /// Returns `true` if at least one user exists holding `role` (including disabled accounts;
    /// case-insensitive check recommended). Used by idempotent admin bootstrap
    /// (`AuthService::ensure_bootstrap_admin`).
    async fn has_user_with_role(&self, role: &str) -> Result<bool, AuthError> {
        let _ = role;
        Err(AuthError::storage("UserStore::has_user_with_role is not implemented by this store"))
    }

    /// Atomically disables TOTP and wipes `totp_secret_enc`, `totp_last_step`, and `recovery_hashes`.
    async fn clear_totp(&self, user_id: &str) -> Result<(), AuthError> {
        let _ = user_id;
        Err(AuthError::storage("UserStore::clear_totp is not implemented by this store"))
    }

    /// Increments `failed_attempts` and optionally sets `locked_until`. Returns the updated failure count.
    async fn record_login_failure(
        &self,
        user_id: &str,
        now_unix: i64,
        max_attempts: u32,
        lockout_secs: i64,
    ) -> Result<(u32, Option<i64>), AuthError>;
    async fn reset_login_failures(&self, user_id: &str) -> Result<(), AuthError>;

    async fn set_totp_secret(&self, user_id: &str, encrypted_blob: String) -> Result<(), AuthError>;
    async fn enable_totp(&self, user_id: &str, enabled: bool) -> Result<(), AuthError>;

    /// Atomically commits a confirmed TOTP enrollment (`totp_secret_enc`, `recovery_hashes`,
    /// monotonic `totp_last_step`, and `totp_enabled = true`) in a single operation.
    async fn commit_totp_enrollment(
        &self,
        user_id: &str,
        encrypted_secret: String,
        recovery_hashes: Vec<String>,
        verified_step: i64,
    ) -> Result<(), AuthError>;

    /// Atomically updates `totp_last_step` ONLY IF `step > current_last_step`.
    /// Returns `Ok(true)` if updated, or `Ok(false)` if this time-step was already consumed (replay).
    async fn update_totp_last_step(&self, user_id: &str, step: i64) -> Result<bool, AuthError>;
    async fn replace_recovery_hashes(&self, user_id: &str, hashes: Vec<String>) -> Result<(), AuthError>;
    /// Atomically consumes a matching recovery hash entry, returning `true` if removed.
    async fn consume_recovery_hash(&self, user_id: &str, hash_entry: &str) -> Result<bool, AuthError>;

    /// Lists users ordered deterministically by `(created_at, id)` for directory pagination (e.g. SCIM 2.0).
    /// Returns `(page_items, total_count)`.
    async fn list_users(&self, offset: usize, limit: usize) -> Result<(Vec<UserRecord>, usize), AuthError> {
        let _ = (offset, limit);
        Err(AuthError::storage("UserStore::list_users is not implemented by this store"))
    }

    /// Permanently deletes a user record by `user_id`, returning `true` if the user existed.
    async fn delete_user(&self, user_id: &str) -> Result<bool, AuthError> {
        let _ = user_id;
        Err(AuthError::storage("UserStore::delete_user is not implemented by this store"))
    }
}

/// Persistent session store storing only `SHA-256(token)` hashes.
#[async_trait]
pub trait SessionStore: Send + Sync {
    async fn create_session(&self, session: SessionRecord) -> Result<(), AuthError>;
    async fn find_by_token_hash(&self, token_hash: &str) -> Result<Option<SessionRecord>, AuthError>;
    /// Slides `last_seen_at` and `idle_expires_at` ONLY IF the session is currently active
    /// (`revoked_at IS NULL AND idle_expires_at > last_seen_at AND absolute_expires_at > last_seen_at`).
    /// Returns `Ok(true)` if updated, `Ok(false)` if concurrently revoked or expired.
    async fn touch_session(&self, session_id: &str, last_seen_at: i64, idle_expires_at: i64)
    -> Result<bool, AuthError>;
    /// Revokes an active session. Returns `Ok(true)` if the session transitioned from unrevoked to revoked.
    async fn revoke_session(&self, session_id: &str, revoked_at: i64) -> Result<bool, AuthError>;
    /// Atomically revokes an **active, unexpired** session owned by `user_id` (`revoked_at IS NULL
    /// AND user_id = $2 AND idle_expires_at > now_unix AND absolute_expires_at > now_unix`).
    ///
    /// Used by session rotation and step-up authentication so expired, revoked, or cross-user
    /// sessions can never be resurrected or rotated.
    async fn revoke_active_user_session(
        &self,
        session_id: &str,
        user_id: &str,
        now_unix: i64,
    ) -> Result<bool, AuthError>;
    async fn revoke_all_user_sessions(&self, user_id: &str, revoked_at: i64) -> Result<u64, AuthError>;
    /// Revokes all active sessions belonging to `user_id` EXCEPT `keep_session_id`.
    async fn revoke_other_user_sessions(
        &self,
        user_id: &str,
        keep_session_id: &str,
        revoked_at: i64,
    ) -> Result<u64, AuthError> {
        let _ = (user_id, keep_session_id, revoked_at);
        Err(AuthError::storage("SessionStore::revoke_other_user_sessions is not implemented by this store"))
    }
    async fn purge_expired(&self, now_unix: i64) -> Result<u64, AuthError>;
}

/// Short-lived challenge store (MFA challenges, OIDC `state`/PKCE, EDS nonces, QR sessions).
#[async_trait]
pub trait ChallengeStore: Send + Sync {
    /// Stores a new challenge with typed `status` (use `""` when unused) and `attempts = 0`.
    async fn put_challenge(
        &self,
        id: &str,
        kind: &str,
        status: &str,
        payload: Value,
        expires_at: i64,
    ) -> Result<(), AuthError>;

    /// Atomically stores a challenge ONLY IF no active (unexpired) entry already exists.
    /// Returns `Ok(true)` if inserted, or `Ok(false)` if an active entry already exists (used for
    /// race-free replay caches such as SAML `Assertion/@ID`).
    ///
    /// **Key namespacing contract:** Some backends (`PgAuthStore`, `MemoryAuthStore`) enforce
    /// uniqueness on `id` alone while others (`RedbAuthStore`, `RedisAuthStore`) key by
    /// `(kind, id)`. Callers MUST namespace `id` with a `kind`-specific prefix/hash (for example
    /// `saml_replay:<sha256(provider:assertion_id)>`) so distinct kinds never collide.
    ///
    /// **Fail-closed default:** Returns [`AuthError::Storage`] unless overridden atomically by the
    /// backing store, preventing silent check-then-put TOCTOU replay races on custom stores.
    async fn put_challenge_if_absent(
        &self,
        _id: &str,
        _kind: &str,
        _status: &str,
        _payload: Value,
        _expires_at: i64,
    ) -> Result<bool, AuthError> {
        Err(AuthError::storage("ChallengeStore::put_challenge_if_absent is not implemented atomically by this store"))
    }

    /// Reads an active (unexpired) challenge without consuming it.
    async fn get_challenge(&self, id: &str, kind: &str) -> Result<Option<ChallengeRecord>, AuthError>;

    /// Atomically removes and returns an active (unexpired) challenge.
    ///
    /// Security invariant: MUST be strictly single-use even under concurrent requests
    /// (e.g. `DELETE ... RETURNING` in SQL, or write-locked removal in memory).
    async fn consume_challenge_once(&self, id: &str, kind: &str) -> Result<Option<Value>, AuthError>;

    /// Atomically updates the typed `status` and `payload` of an existing unexpired challenge
    /// ONLY IF its current `status` equals `expected_status` (Compare-And-Swap).
    async fn transition_challenge_status(
        &self,
        id: &str,
        kind: &str,
        expected_status: &str,
        new_status: &str,
        payload: Value,
    ) -> Result<bool, AuthError>;

    /// Atomically increments the typed `attempts` counter on an active challenge BEFORE verifying
    /// a secret (OTP / recovery code / TOTP confirmation) to prevent parallel brute-force races.
    ///
    /// Returns `Ok(Some((payload, attempt_number)))` where `attempt_number` is `1..=max_attempts`,
    /// and atomically burns (deletes) the challenge as soon as `attempt_number >= max_attempts`
    /// so attempt `#max_attempts` is the final permitted check and concurrent attempt
    /// `#(max_attempts + 1)` observes `Ok(None)`.
    async fn increment_challenge_attempts(
        &self,
        id: &str,
        kind: &str,
        max_attempts: u32,
    ) -> Result<Option<(Value, u32)>, AuthError>;

    async fn purge_expired(&self, now_unix: i64) -> Result<u64, AuthError>;
}

#[derive(Debug, Clone)]
struct ChallengeEntry {
    kind: String,
    status: String,
    attempts: u32,
    payload: Value,
    expires_at: i64,
}

#[derive(Debug)]
struct BoundedMap<V> {
    entries: HashMap<String, V>,
    last_evict_unix: i64,
}

impl<V> Default for BoundedMap<V> {
    fn default() -> Self {
        Self { entries: HashMap::new(), last_evict_unix: i64::MIN }
    }
}

/// Always-available thread-safe in-memory implementation of [`UserStore`], [`SessionStore`],
/// and [`ChallengeStore`]. Ideal for unit/integration tests and single-node demo modes.
///
/// Active sessions and challenges are bounded by a hard fail-closed cardinality cap
/// (default [`MAX_MEMORY_ENTRIES`]) so memory usage stays bounded under flood traffic.
pub struct MemoryAuthStore {
    max_entries: usize,
    users: RwLock<HashMap<String, UserRecord>>,
    sessions: RwLock<BoundedMap<SessionRecord>>,
    challenges: RwLock<BoundedMap<ChallengeEntry>>,
    #[cfg(feature = "api-tokens")]
    api_tokens: RwLock<HashMap<String, ApiTokenRecord>>,
    #[cfg(feature = "scim")]
    scim_groups: RwLock<HashMap<String, ScimGroupRecord>>,
    #[cfg(feature = "webauthn")]
    webauthn_credentials: RwLock<HashMap<String, WebAuthnCredentialRecord>>,
}

impl Default for MemoryAuthStore {
    fn default() -> Self {
        Self::with_max_entries(MAX_MEMORY_ENTRIES)
    }
}

impl fmt::Debug for MemoryAuthStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryAuthStore")
            .field("max_entries", &self.max_entries)
            .field("users_count", &self.users.read().map_or(0, |g| g.len()))
            .field("sessions_count", &self.sessions.read().map_or(0, |g| g.entries.len()))
            .field("challenges_count", &self.challenges.read().map_or(0, |g| g.entries.len()))
            .finish_non_exhaustive()
    }
}

impl MemoryAuthStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an in-memory store enforcing a custom hard cardinality cap (clamped to at least
    /// `1`) on retained sessions and challenges.
    #[must_use]
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            users: RwLock::new(HashMap::new()),
            sessions: RwLock::new(BoundedMap::default()),
            challenges: RwLock::new(BoundedMap::default()),
            #[cfg(feature = "api-tokens")]
            api_tokens: RwLock::new(HashMap::new()),
            #[cfg(feature = "scim")]
            scim_groups: RwLock::new(HashMap::new()),
            #[cfg(feature = "webauthn")]
            webauthn_credentials: RwLock::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl UserStore for MemoryAuthStore {
    async fn find_by_id(&self, user_id: &str) -> Result<Option<UserRecord>, AuthError> {
        let guard = self.users.read().map_err(|_| AuthError::storage("lock poisoned"))?;
        Ok(guard.get(user_id).cloned())
    }

    async fn find_by_username(&self, username: &str) -> Result<Option<UserRecord>, AuthError> {
        let guard = self.users.read().map_err(|_| AuthError::storage("lock poisoned"))?;
        let needle = username.to_lowercase();
        Ok(guard.values().find(|u| u.username.to_lowercase() == needle).cloned())
    }

    async fn find_by_external_sub(&self, provider: &str, sub: &str) -> Result<Option<UserRecord>, AuthError> {
        let guard = self.users.read().map_err(|_| AuthError::storage("lock poisoned"))?;
        Ok(guard
            .values()
            .find(|u| u.external_provider.as_deref() == Some(provider) && u.external_sub.as_deref() == Some(sub))
            .cloned())
    }

    async fn find_by_attribute(&self, key: &str, value: &str) -> Result<Option<UserRecord>, AuthError> {
        let guard = self.users.read().map_err(|_| AuthError::storage("lock poisoned"))?;
        let mut matches = guard.values().filter(|u| u.attributes.get(key).map(String::as_str) == Some(value));
        let Some(first) = matches.next() else {
            return Ok(None);
        };
        if matches.next().is_some() {
            return Err(AuthError::storage(format!("ambiguous user lookup: multiple users match attribute '{key}'")));
        }
        Ok(Some(first.clone()))
    }

    async fn create_user(&self, user: UserRecord) -> Result<(), AuthError> {
        let mut guard = self.users.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        if guard.contains_key(&user.id) {
            return Err(AuthError::storage(format!("user id already exists: {}", user.id)));
        }
        let lower_username = user.username.to_lowercase();
        if guard.values().any(|u| u.username.to_lowercase() == lower_username) {
            return Err(AuthError::storage(format!("username already exists: {}", user.username)));
        }
        if let (Some(prov), Some(sub)) = (&user.external_provider, &user.external_sub)
            && guard
                .values()
                .any(|u| u.external_provider.as_deref() == Some(prov) && u.external_sub.as_deref() == Some(sub))
        {
            return Err(AuthError::storage("external_sub already exists"));
        }
        guard.insert(user.id.clone(), user);
        Ok(())
    }

    async fn update_user(&self, mut user: UserRecord) -> Result<(), AuthError> {
        let mut guard = self.users.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        if !guard.contains_key(&user.id) {
            return Err(AuthError::storage(format!("user not found: {}", user.id)));
        }
        let lower_username = user.username.to_lowercase();
        if guard.values().any(|u| u.id != user.id && u.username.to_lowercase() == lower_username) {
            return Err(AuthError::storage(format!("username already exists: {}", user.username)));
        }
        user.updated_at = now_unix_secs();
        guard.insert(user.id.clone(), user);
        Ok(())
    }

    async fn set_user_disabled(&self, user_id: &str, disabled: bool) -> Result<(), AuthError> {
        let mut guard = self.users.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let user = guard.get_mut(user_id).ok_or_else(|| AuthError::storage(format!("user not found: {user_id}")))?;
        user.disabled = disabled;
        user.updated_at = now_unix_secs();
        Ok(())
    }

    async fn update_user_roles_groups_attrs(
        &self,
        user_id: &str,
        roles: BTreeSet<String>,
        groups: BTreeSet<String>,
        attributes: BTreeMap<String, String>,
    ) -> Result<(), AuthError> {
        let mut guard = self.users.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let user = guard.get_mut(user_id).ok_or_else(|| AuthError::storage(format!("user not found: {user_id}")))?;
        user.roles = roles;
        user.groups = groups;
        user.attributes = attributes;
        user.updated_at = now_unix_secs();
        Ok(())
    }

    async fn sync_external_profile(
        &self,
        user_id: &str,
        display_name: Option<String>,
        email: Option<String>,
        groups: BTreeSet<String>,
        managed_attr_keys: &[String],
        attributes: BTreeMap<String, String>,
    ) -> Result<Option<UserRecord>, AuthError> {
        let mut guard = self.users.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let Some(user) = guard.get_mut(user_id) else {
            return Ok(None);
        };
        if user.disabled {
            return Ok(None);
        }
        if let Some(dn) = display_name {
            user.display_name = Some(dn);
        }
        if let Some(em) = email {
            user.email = Some(em);
        }
        user.groups = groups;
        for key in managed_attr_keys {
            user.attributes.remove(key);
        }
        user.attributes.extend(attributes);
        user.updated_at = now_unix_secs();
        Ok(Some(user.clone()))
    }

    async fn update_password_hash(&self, user_id: &str, password_hash: String) -> Result<(), AuthError> {
        let mut guard = self.users.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let user = guard.get_mut(user_id).ok_or_else(|| AuthError::storage(format!("user not found: {user_id}")))?;
        user.password_hash = Some(password_hash);
        user.updated_at = now_unix_secs();
        Ok(())
    }

    async fn update_password_and_clear_must_change(
        &self,
        user_id: &str,
        password_hash: String,
    ) -> Result<(), AuthError> {
        let mut guard = self.users.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let user = guard.get_mut(user_id).ok_or_else(|| AuthError::storage(format!("user not found: {user_id}")))?;
        user.password_hash = Some(password_hash);
        user.must_change_password = false;
        user.failed_attempts = 0;
        user.locked_until = None;
        user.updated_at = now_unix_secs();
        Ok(())
    }

    async fn has_user_with_role(&self, role: &str) -> Result<bool, AuthError> {
        let guard = self.users.read().map_err(|_| AuthError::storage("lock poisoned"))?;
        Ok(guard.values().any(|u| u.roles.iter().any(|r| r.eq_ignore_ascii_case(role))))
    }

    async fn clear_totp(&self, user_id: &str) -> Result<(), AuthError> {
        let mut guard = self.users.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let user = guard.get_mut(user_id).ok_or_else(|| AuthError::storage(format!("user not found: {user_id}")))?;
        user.totp_enabled = false;
        user.totp_secret_enc = None;
        user.totp_last_step = None;
        user.recovery_hashes.clear();
        user.updated_at = now_unix_secs();
        Ok(())
    }

    async fn record_login_failure(
        &self,
        user_id: &str,
        now_unix: i64,
        max_attempts: u32,
        lockout_secs: i64,
    ) -> Result<(u32, Option<i64>), AuthError> {
        let mut guard = self.users.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let user = guard.get_mut(user_id).ok_or_else(|| AuthError::storage(format!("user not found: {user_id}")))?;
        if let Some(until) = user.locked_until
            && now_unix >= until
        {
            user.failed_attempts = 0;
            user.locked_until = None;
        }
        user.failed_attempts = user.failed_attempts.saturating_add(1);
        if max_attempts > 0 && user.failed_attempts >= max_attempts {
            user.locked_until = Some(now_unix.saturating_add(lockout_secs));
        }
        user.updated_at = now_unix;
        Ok((user.failed_attempts, user.locked_until))
    }

    async fn reset_login_failures(&self, user_id: &str) -> Result<(), AuthError> {
        let mut guard = self.users.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        if let Some(user) = guard.get_mut(user_id) {
            user.failed_attempts = 0;
            user.locked_until = None;
            user.updated_at = now_unix_secs();
        }
        Ok(())
    }

    async fn set_totp_secret(&self, user_id: &str, encrypted_blob: String) -> Result<(), AuthError> {
        let mut guard = self.users.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let user = guard.get_mut(user_id).ok_or_else(|| AuthError::storage(format!("user not found: {user_id}")))?;
        user.totp_secret_enc = Some(encrypted_blob);
        user.updated_at = now_unix_secs();
        Ok(())
    }

    async fn enable_totp(&self, user_id: &str, enabled: bool) -> Result<(), AuthError> {
        let mut guard = self.users.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let user = guard.get_mut(user_id).ok_or_else(|| AuthError::storage(format!("user not found: {user_id}")))?;
        user.totp_enabled = enabled;
        user.updated_at = now_unix_secs();
        Ok(())
    }

    async fn commit_totp_enrollment(
        &self,
        user_id: &str,
        encrypted_secret: String,
        recovery_hashes: Vec<String>,
        verified_step: i64,
    ) -> Result<(), AuthError> {
        let mut guard = self.users.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let user = guard.get_mut(user_id).ok_or_else(|| AuthError::storage(format!("user not found: {user_id}")))?;
        user.totp_secret_enc = Some(encrypted_secret);
        user.recovery_hashes = recovery_hashes;
        user.totp_last_step = Some(user.totp_last_step.map_or(verified_step, |prev| prev.max(verified_step)));
        user.totp_enabled = true;
        user.updated_at = now_unix_secs();
        Ok(())
    }

    async fn update_totp_last_step(&self, user_id: &str, step: i64) -> Result<bool, AuthError> {
        let mut guard = self.users.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let user = guard.get_mut(user_id).ok_or_else(|| AuthError::storage(format!("user not found: {user_id}")))?;
        if let Some(prev) = user.totp_last_step
            && step <= prev
        {
            return Ok(false);
        }
        user.totp_last_step = Some(step);
        user.updated_at = now_unix_secs();
        Ok(true)
    }

    async fn replace_recovery_hashes(&self, user_id: &str, hashes: Vec<String>) -> Result<(), AuthError> {
        let mut guard = self.users.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let user = guard.get_mut(user_id).ok_or_else(|| AuthError::storage(format!("user not found: {user_id}")))?;
        user.recovery_hashes = hashes;
        user.updated_at = now_unix_secs();
        Ok(())
    }

    async fn consume_recovery_hash(&self, user_id: &str, hash_entry: &str) -> Result<bool, AuthError> {
        let mut guard = self.users.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let user = guard.get_mut(user_id).ok_or_else(|| AuthError::storage(format!("user not found: {user_id}")))?;
        if let Some(pos) = user.recovery_hashes.iter().position(|h| h == hash_entry) {
            user.recovery_hashes.remove(pos);
            user.updated_at = now_unix_secs();
            return Ok(true);
        }
        Ok(false)
    }

    async fn list_users(&self, offset: usize, limit: usize) -> Result<(Vec<UserRecord>, usize), AuthError> {
        let guard = self.users.read().map_err(|_| AuthError::storage("lock poisoned"))?;
        let mut all: Vec<UserRecord> = guard.values().cloned().collect();
        all.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.id.cmp(&b.id)));
        let total = all.len();
        let page = all.into_iter().skip(offset).take(limit).collect();
        Ok((page, total))
    }

    async fn delete_user(&self, user_id: &str) -> Result<bool, AuthError> {
        let existed = {
            let mut guard = self.users.write().map_err(|_| AuthError::storage("lock poisoned"))?;
            guard.remove(user_id).is_some()
        };
        if existed {
            #[cfg(feature = "webauthn")]
            if let Ok(mut creds) = self.webauthn_credentials.write() {
                creds.retain(|_, c| c.user_id != user_id);
            }
            #[cfg(feature = "scim")]
            if let Ok(mut groups) = self.scim_groups.write() {
                for g in groups.values_mut() {
                    g.member_user_ids.remove(user_id);
                }
            }
        }
        Ok(existed)
    }
}

#[async_trait]
impl SessionStore for MemoryAuthStore {
    async fn create_session(&self, session: SessionRecord) -> Result<(), AuthError> {
        let mut guard = self.sessions.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        if !guard.entries.contains_key(&session.session_id) && guard.entries.len() >= self.max_entries {
            let now = now_unix_secs();
            if now.saturating_sub(guard.last_evict_unix) >= MEMORY_EVICT_THROTTLE_SECS {
                guard.entries.retain(|_, s| s.is_active_at(now));
                guard.last_evict_unix = now;
            }
            if guard.entries.len() >= self.max_entries {
                return Err(AuthError::storage("in-memory store capacity exceeded"));
            }
        }
        guard.entries.insert(session.session_id.clone(), session);
        Ok(())
    }

    async fn find_by_token_hash(&self, token_hash: &str) -> Result<Option<SessionRecord>, AuthError> {
        let guard = self.sessions.read().map_err(|_| AuthError::storage("lock poisoned"))?;
        Ok(guard.entries.values().find(|s| s.token_hash == token_hash).cloned())
    }

    async fn touch_session(
        &self,
        session_id: &str,
        last_seen_at: i64,
        idle_expires_at: i64,
    ) -> Result<bool, AuthError> {
        let mut guard = self.sessions.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        if let Some(s) = guard.entries.get_mut(session_id)
            && s.is_active_at(last_seen_at)
        {
            s.last_seen_at = last_seen_at;
            s.idle_expires_at = idle_expires_at;
            s.principal_snapshot.expires_at = s.effective_expires_at();
            return Ok(true);
        }
        Ok(false)
    }

    async fn revoke_session(&self, session_id: &str, revoked_at: i64) -> Result<bool, AuthError> {
        let mut guard = self.sessions.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        if let Some(s) = guard.entries.get_mut(session_id)
            && s.revoked_at.is_none()
        {
            s.revoked_at = Some(revoked_at);
            guard.last_evict_unix = i64::MIN;
            return Ok(true);
        }
        Ok(false)
    }

    async fn revoke_active_user_session(
        &self,
        session_id: &str,
        user_id: &str,
        now_unix: i64,
    ) -> Result<bool, AuthError> {
        let mut guard = self.sessions.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        if let Some(s) = guard.entries.get_mut(session_id)
            && s.user_id == user_id
            && s.is_active_at(now_unix)
        {
            s.revoked_at = Some(now_unix);
            guard.last_evict_unix = i64::MIN;
            return Ok(true);
        }
        Ok(false)
    }

    async fn revoke_all_user_sessions(&self, user_id: &str, revoked_at: i64) -> Result<u64, AuthError> {
        let mut guard = self.sessions.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let mut count = 0u64;
        for s in guard.entries.values_mut() {
            if s.user_id == user_id && s.revoked_at.is_none() {
                s.revoked_at = Some(revoked_at);
                count += 1;
            }
        }
        if count > 0 {
            guard.last_evict_unix = i64::MIN;
        }
        Ok(count)
    }

    async fn revoke_other_user_sessions(
        &self,
        user_id: &str,
        keep_session_id: &str,
        revoked_at: i64,
    ) -> Result<u64, AuthError> {
        let mut guard = self.sessions.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let mut count = 0u64;
        for s in guard.entries.values_mut() {
            if s.user_id == user_id && s.session_id != keep_session_id && s.revoked_at.is_none() {
                s.revoked_at = Some(revoked_at);
                count += 1;
            }
        }
        if count > 0 {
            guard.last_evict_unix = i64::MIN;
        }
        Ok(count)
    }

    async fn purge_expired(&self, now_unix: i64) -> Result<u64, AuthError> {
        let mut guard = self.sessions.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let before = guard.entries.len();
        guard.entries.retain(|_, s| s.is_active_at(now_unix));
        guard.last_evict_unix = i64::MIN;
        Ok(u64::try_from(before.saturating_sub(guard.entries.len())).unwrap_or(u64::MAX))
    }
}

#[async_trait]
impl ChallengeStore for MemoryAuthStore {
    async fn put_challenge(
        &self,
        id: &str,
        kind: &str,
        status: &str,
        payload: Value,
        expires_at: i64,
    ) -> Result<(), AuthError> {
        let mut guard = self.challenges.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        if !guard.entries.contains_key(id) && guard.entries.len() >= self.max_entries {
            let now = now_unix_secs();
            if now.saturating_sub(guard.last_evict_unix) >= MEMORY_EVICT_THROTTLE_SECS {
                guard.entries.retain(|_, e| e.expires_at > now);
                guard.last_evict_unix = now;
            }
            if guard.entries.len() >= self.max_entries {
                return Err(AuthError::storage("in-memory store capacity exceeded"));
            }
        }
        guard.entries.insert(
            id.to_owned(),
            ChallengeEntry { kind: kind.to_owned(), status: status.to_owned(), attempts: 0, payload, expires_at },
        );
        Ok(())
    }

    async fn put_challenge_if_absent(
        &self,
        id: &str,
        kind: &str,
        status: &str,
        payload: Value,
        expires_at: i64,
    ) -> Result<bool, AuthError> {
        let mut guard = self.challenges.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let now = now_unix_secs();
        if let Some(existing) = guard.entries.get(id)
            && existing.expires_at > now
        {
            return Ok(false);
        }
        if !guard.entries.contains_key(id) && guard.entries.len() >= self.max_entries {
            if now.saturating_sub(guard.last_evict_unix) >= MEMORY_EVICT_THROTTLE_SECS {
                guard.entries.retain(|_, e| e.expires_at > now);
                guard.last_evict_unix = now;
            }
            if guard.entries.len() >= self.max_entries {
                return Err(AuthError::storage("in-memory store capacity exceeded"));
            }
        }
        guard.entries.insert(
            id.to_owned(),
            ChallengeEntry { kind: kind.to_owned(), status: status.to_owned(), attempts: 0, payload, expires_at },
        );
        Ok(true)
    }

    async fn get_challenge(&self, id: &str, kind: &str) -> Result<Option<ChallengeRecord>, AuthError> {
        let guard = self.challenges.read().map_err(|_| AuthError::storage("lock poisoned"))?;
        let now = now_unix_secs();
        match guard.entries.get(id) {
            Some(entry) if entry.kind == kind && entry.expires_at > now => Ok(Some(ChallengeRecord {
                payload: entry.payload.clone(),
                status: entry.status.clone(),
                attempts: entry.attempts,
                expires_at: entry.expires_at,
            })),
            _ => Ok(None),
        }
    }

    async fn consume_challenge_once(&self, id: &str, kind: &str) -> Result<Option<Value>, AuthError> {
        let mut guard = self.challenges.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let now = now_unix_secs();
        if guard.entries.get(id).is_none_or(|entry| entry.kind != kind) {
            return Ok(None);
        }
        let Some(entry) = guard.entries.remove(id) else {
            return Ok(None);
        };
        if entry.expires_at > now { Ok(Some(entry.payload)) } else { Ok(None) }
    }

    async fn transition_challenge_status(
        &self,
        id: &str,
        kind: &str,
        expected_status: &str,
        new_status: &str,
        payload: Value,
    ) -> Result<bool, AuthError> {
        let mut guard = self.challenges.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let now = now_unix_secs();
        if let Some(entry) = guard.entries.get_mut(id)
            && entry.kind == kind
            && entry.expires_at > now
            && entry.status == expected_status
        {
            new_status.clone_into(&mut entry.status);
            entry.payload = payload;
            return Ok(true);
        }
        Ok(false)
    }

    async fn increment_challenge_attempts(
        &self,
        id: &str,
        kind: &str,
        max_attempts: u32,
    ) -> Result<Option<(Value, u32)>, AuthError> {
        let mut guard = self.challenges.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let now = now_unix_secs();
        let Some(entry) = guard.entries.get_mut(id) else {
            return Ok(None);
        };
        if entry.kind != kind || entry.expires_at <= now {
            return Ok(None);
        }
        if max_attempts > 0 && entry.attempts >= max_attempts {
            guard.entries.remove(id);
            return Ok(None);
        }
        let next = entry.attempts.saturating_add(1);
        entry.attempts = next;
        let snapshot = entry.payload.clone();
        if max_attempts > 0 && next >= max_attempts {
            guard.entries.remove(id);
        }
        Ok(Some((snapshot, next)))
    }

    async fn purge_expired(&self, now_unix: i64) -> Result<u64, AuthError> {
        let mut guard = self.challenges.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let before = guard.entries.len();
        guard.entries.retain(|_, e| e.expires_at > now_unix);
        guard.last_evict_unix = i64::MIN;
        Ok(u64::try_from(before.saturating_sub(guard.entries.len())).unwrap_or(u64::MAX))
    }
}

#[cfg(feature = "api-tokens")]
#[async_trait]
impl ApiTokenStore for MemoryAuthStore {
    async fn create_api_token(&self, record: ApiTokenRecord) -> Result<(), AuthError> {
        let mut guard = self.api_tokens.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        if guard.contains_key(&record.id) || guard.values().any(|t| t.token_hash == record.token_hash) {
            return Err(AuthError::storage("API token already exists"));
        }
        guard.insert(record.id.clone(), record);
        Ok(())
    }

    async fn find_api_token_by_hash(&self, token_hash: &str) -> Result<Option<ApiTokenRecord>, AuthError> {
        let guard = self.api_tokens.read().map_err(|_| AuthError::storage("lock poisoned"))?;
        Ok(guard.values().find(|t| t.token_hash == token_hash).cloned())
    }

    async fn list_api_tokens_for_user(&self, user_id: &str) -> Result<Vec<ApiTokenRecord>, AuthError> {
        let guard = self.api_tokens.read().map_err(|_| AuthError::storage("lock poisoned"))?;
        let mut items: Vec<ApiTokenRecord> = guard.values().filter(|t| t.user_id == user_id).cloned().collect();
        items.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(items)
    }

    async fn list_all_api_tokens(&self) -> Result<Vec<ApiTokenRecord>, AuthError> {
        let guard = self.api_tokens.read().map_err(|_| AuthError::storage("lock poisoned"))?;
        let mut items: Vec<ApiTokenRecord> = guard.values().cloned().collect();
        items.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(items)
    }

    async fn touch_api_token(&self, token_id: &str, last_used_at: i64) -> Result<(), AuthError> {
        let mut guard = self.api_tokens.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        if let Some(tok) = guard.get_mut(token_id) {
            tok.last_used_at = Some(last_used_at);
        }
        Ok(())
    }

    async fn revoke_api_token(
        &self,
        token_id: &str,
        owner_user_id: Option<&str>,
        revoked_at: i64,
    ) -> Result<Option<ApiTokenRecord>, AuthError> {
        let mut guard = self.api_tokens.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let Some(tok) = guard.get_mut(token_id) else {
            return Ok(None);
        };
        if let Some(owner) = owner_user_id
            && tok.user_id != owner
        {
            return Ok(None);
        }
        if tok.revoked_at.is_some() {
            return Ok(None);
        }
        tok.revoked_at = Some(revoked_at);
        Ok(Some(tok.clone()))
    }

    async fn revoke_all_user_api_tokens(&self, user_id: &str, revoked_at: i64) -> Result<u64, AuthError> {
        let mut guard = self.api_tokens.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let mut count = 0u64;
        for tok in guard.values_mut() {
            if tok.user_id == user_id && tok.revoked_at.is_none() {
                tok.revoked_at = Some(revoked_at);
                count += 1;
            }
        }
        Ok(count)
    }
}

#[cfg(feature = "scim")]
#[async_trait]
impl ScimGroupStore for MemoryAuthStore {
    async fn create_group(&self, group: ScimGroupRecord) -> Result<(), AuthError> {
        validate_scim_group_record(&group)?;
        let mut guard = self.scim_groups.write().map_err(|_| AuthError::storage("lock poisoned"))?;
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
        let guard = self.scim_groups.read().map_err(|_| AuthError::storage("lock poisoned"))?;
        Ok(guard.get(id).cloned())
    }

    async fn find_group_by_name(&self, display_name: &str) -> Result<Option<ScimGroupRecord>, AuthError> {
        let guard = self.scim_groups.read().map_err(|_| AuthError::storage("lock poisoned"))?;
        let needle = display_name.to_lowercase();
        Ok(guard.values().find(|g| g.display_name.to_lowercase() == needle).cloned())
    }

    async fn list_groups(&self, offset: usize, limit: usize) -> Result<(Vec<ScimGroupRecord>, usize), AuthError> {
        let guard = self.scim_groups.read().map_err(|_| AuthError::storage("lock poisoned"))?;
        let mut all: Vec<ScimGroupRecord> = guard.values().cloned().collect();
        all.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.id.cmp(&b.id)));
        let total = all.len();
        let page = all.into_iter().skip(offset).take(limit).collect();
        Ok((page, total))
    }

    async fn update_group(&self, group: ScimGroupRecord) -> Result<(), AuthError> {
        validate_scim_group_record(&group)?;
        let mut guard = self.scim_groups.write().map_err(|_| AuthError::storage("lock poisoned"))?;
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
        let mut guard = self.scim_groups.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        Ok(guard.remove(id).is_some())
    }
}

#[cfg(feature = "webauthn")]
#[async_trait]
impl WebAuthnCredentialStore for MemoryAuthStore {
    async fn create_credential(&self, cred: WebAuthnCredentialRecord) -> Result<(), AuthError> {
        match self.create_credential_bounded(cred, MAX_WEBAUTHN_CREDENTIALS_PER_USER_HARD).await? {
            CreateCredentialOutcome::Created => Ok(()),
            CreateCredentialOutcome::AlreadyExists => {
                Err(AuthError::storage("webauthn credential_id already registered"))
            }
            CreateCredentialOutcome::QuotaExceeded => {
                Err(AuthError::storage("maximum WebAuthn credentials per user exceeded"))
            }
        }
    }

    async fn create_credential_bounded(
        &self,
        cred: WebAuthnCredentialRecord,
        max_per_user: usize,
    ) -> Result<CreateCredentialOutcome, AuthError> {
        validate_webauthn_credential_record(&cred)?;
        let cap = max_per_user.min(MAX_WEBAUTHN_CREDENTIALS_PER_USER_HARD);
        let mut guard = self.webauthn_credentials.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        if guard.contains_key(&cred.credential_id_b64) {
            return Ok(CreateCredentialOutcome::AlreadyExists);
        }
        let user_count = guard.values().filter(|c| c.user_id == cred.user_id).count();
        if user_count >= cap {
            return Ok(CreateCredentialOutcome::QuotaExceeded);
        }
        guard.insert(cred.credential_id_b64.clone(), cred);
        Ok(CreateCredentialOutcome::Created)
    }

    async fn find_by_credential_id(
        &self,
        credential_id_b64: &str,
    ) -> Result<Option<WebAuthnCredentialRecord>, AuthError> {
        let guard = self.webauthn_credentials.read().map_err(|_| AuthError::storage("lock poisoned"))?;
        Ok(guard.get(credential_id_b64).cloned())
    }

    async fn list_for_user(&self, user_id: &str) -> Result<Vec<WebAuthnCredentialRecord>, AuthError> {
        let guard = self.webauthn_credentials.read().map_err(|_| AuthError::storage("lock poisoned"))?;
        let mut out: Vec<WebAuthnCredentialRecord> = guard.values().filter(|c| c.user_id == user_id).cloned().collect();
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.credential_id_b64.cmp(&b.credential_id_b64)));
        Ok(out)
    }

    async fn update_sign_count(
        &self,
        credential_id_b64: &str,
        new_sign_count: u32,
        backup_state: bool,
        last_used_at: i64,
    ) -> Result<bool, AuthError> {
        let mut guard = self.webauthn_credentials.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        let Some(cred) = guard.get_mut(credential_id_b64) else {
            return Ok(false);
        };
        let monotonic_ok = (new_sign_count == 0 && cred.sign_count == 0) || new_sign_count > cred.sign_count;
        if !monotonic_ok {
            return Ok(false);
        }
        cred.sign_count = new_sign_count;
        cred.backup_state = backup_state;
        cred.last_used_at = Some(last_used_at);
        Ok(true)
    }

    async fn delete_credential(&self, user_id: &str, credential_id_b64: &str) -> Result<bool, AuthError> {
        Ok(matches!(
            self.delete_credential_if_above_min(user_id, credential_id_b64, 0).await?,
            DeleteCredentialOutcome::Deleted
        ))
    }

    async fn delete_credential_if_above_min(
        &self,
        user_id: &str,
        credential_id_b64: &str,
        min_remaining: usize,
    ) -> Result<DeleteCredentialOutcome, AuthError> {
        let mut guard = self.webauthn_credentials.write().map_err(|_| AuthError::storage("lock poisoned"))?;
        if guard.get(credential_id_b64).is_none_or(|c| c.user_id != user_id) {
            return Ok(DeleteCredentialOutcome::NotFound);
        }
        if min_remaining > 0 {
            let owned_count = guard.values().filter(|c| c.user_id == user_id).count();
            if owned_count <= min_remaining {
                return Ok(DeleteCredentialOutcome::BelowMinimum);
            }
        }
        guard.remove(credential_id_b64);
        Ok(DeleteCredentialOutcome::Deleted)
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::principal::{Amr, AuthMethod, Principal};

    #[tokio::test]
    async fn touch_and_rotate_active_user_session_fail_closed_on_revoked_or_expired() {
        let store = MemoryAuthStore::new();
        let principal = Principal {
            user_id: "u1".into(),
            subject: "u1".into(),
            username: "alice".into(),
            display_name: None,
            email: None,
            groups: BTreeSet::new(),
            roles: BTreeSet::new(),
            attributes: BTreeMap::new(),
            must_change_password: false,
            token_scopes: None,
            auth_method: AuthMethod::Local,
            amr: vec![Amr::Pwd],
            amr_verified_at: BTreeMap::from([(Amr::Pwd, 1_000)]),
            session_id: "s1".into(),
            authenticated_at: 1_000,
            expires_at: 2_000,
        };
        let session = SessionRecord {
            session_id: "s1".into(),
            token_hash: "hash1".into(),
            user_id: "u1".into(),
            principal_snapshot: principal,
            session_attributes: BTreeMap::new(),
            provider_name: None,
            session_secret_enc: None,
            created_at: 1_000,
            last_seen_at: 1_000,
            idle_expires_at: 2_000,
            absolute_expires_at: 5_000,
            revoked_at: None,
            ip_addr: None,
            user_agent: None,
        };
        store.create_session(session).await.unwrap();
        // Wrong user_id or expired timestamp must fail closed.
        assert!(!store.revoke_active_user_session("s1", "u2", 1_500).await.unwrap());
        assert!(!store.revoke_active_user_session("s1", "u1", 2_000).await.unwrap());
        // Active session owned by u1 revokes cleanly once.
        assert!(store.revoke_active_user_session("s1", "u1", 1_500).await.unwrap());
        assert!(!store.revoke_active_user_session("s1", "u1", 1_500).await.unwrap());
        assert!(!store.revoke_session("s1", 1_500).await.unwrap());

        assert!(!store.touch_session("s1", 1_800, 3_600).await.unwrap());
        let loaded = store.find_by_token_hash("hash1").await.unwrap().unwrap();
        assert_eq!(loaded.revoked_at, Some(1_500));
        assert_eq!(loaded.last_seen_at, 1_000);
        assert_eq!(loaded.idle_expires_at, 2_000);
    }

    #[tokio::test]
    async fn find_by_attribute_fails_closed_on_ambiguous_matches() {
        let store = MemoryAuthStore::new();
        let mut u1 = UserRecord::new("u1", "alice", 100);
        u1.attributes.insert("badge".into(), "42".into());
        let mut u2 = UserRecord::new("u2", "bob", 100);
        u2.attributes.insert("badge".into(), "42".into());
        store.create_user(u1).await.unwrap();
        assert!(store.find_by_attribute("badge", "42").await.unwrap().is_some());
        store.create_user(u2).await.unwrap();
        assert!(store.find_by_attribute("badge", "42").await.is_err());
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "minimal stub trait implementation for verifying default fail-closed methods"
    )]
    async fn trait_defaults_fail_closed_with_storage_error() {
        struct MinimalStore;

        #[async_trait]
        impl UserStore for MinimalStore {
            async fn find_by_id(&self, _: &str) -> Result<Option<UserRecord>, AuthError> {
                Ok(None)
            }
            async fn find_by_username(&self, _: &str) -> Result<Option<UserRecord>, AuthError> {
                Ok(None)
            }
            async fn find_by_external_sub(&self, _: &str, _: &str) -> Result<Option<UserRecord>, AuthError> {
                Ok(None)
            }
            async fn find_by_attribute(&self, _: &str, _: &str) -> Result<Option<UserRecord>, AuthError> {
                Ok(None)
            }
            async fn create_user(&self, _: UserRecord) -> Result<(), AuthError> {
                Ok(())
            }
            async fn update_user(&self, _: UserRecord) -> Result<(), AuthError> {
                Ok(())
            }
            async fn set_user_disabled(&self, _: &str, _: bool) -> Result<(), AuthError> {
                Ok(())
            }
            async fn update_user_roles_groups_attrs(
                &self,
                _: &str,
                _: BTreeSet<String>,
                _: BTreeSet<String>,
                _: BTreeMap<String, String>,
            ) -> Result<(), AuthError> {
                Ok(())
            }
            async fn sync_external_profile(
                &self,
                _: &str,
                _: Option<String>,
                _: Option<String>,
                _: BTreeSet<String>,
                _: &[String],
                _: BTreeMap<String, String>,
            ) -> Result<Option<UserRecord>, AuthError> {
                Ok(None)
            }
            async fn update_password_hash(&self, _: &str, _: String) -> Result<(), AuthError> {
                Ok(())
            }
            async fn record_login_failure(
                &self,
                _: &str,
                _: i64,
                _: u32,
                _: i64,
            ) -> Result<(u32, Option<i64>), AuthError> {
                Ok((0, None))
            }
            async fn reset_login_failures(&self, _: &str) -> Result<(), AuthError> {
                Ok(())
            }
            async fn set_totp_secret(&self, _: &str, _: String) -> Result<(), AuthError> {
                Ok(())
            }
            async fn enable_totp(&self, _: &str, _: bool) -> Result<(), AuthError> {
                Ok(())
            }
            async fn commit_totp_enrollment(
                &self,
                _: &str,
                _: String,
                _: Vec<String>,
                _: i64,
            ) -> Result<(), AuthError> {
                Ok(())
            }
            async fn update_totp_last_step(&self, _: &str, _: i64) -> Result<bool, AuthError> {
                Ok(false)
            }
            async fn replace_recovery_hashes(&self, _: &str, _: Vec<String>) -> Result<(), AuthError> {
                Ok(())
            }
            async fn consume_recovery_hash(&self, _: &str, _: &str) -> Result<bool, AuthError> {
                Ok(false)
            }
        }

        #[async_trait]
        impl SessionStore for MinimalStore {
            async fn create_session(&self, _: SessionRecord) -> Result<(), AuthError> {
                Ok(())
            }
            async fn find_by_token_hash(&self, _: &str) -> Result<Option<SessionRecord>, AuthError> {
                Ok(None)
            }
            async fn touch_session(&self, _: &str, _: i64, _: i64) -> Result<bool, AuthError> {
                Ok(false)
            }
            async fn revoke_session(&self, _: &str, _: i64) -> Result<bool, AuthError> {
                Ok(false)
            }
            async fn revoke_active_user_session(&self, _: &str, _: &str, _: i64) -> Result<bool, AuthError> {
                Ok(false)
            }
            async fn revoke_all_user_sessions(&self, _: &str, _: i64) -> Result<u64, AuthError> {
                Ok(0)
            }
            async fn purge_expired(&self, _: i64) -> Result<u64, AuthError> {
                Ok(0)
            }
        }

        #[async_trait]
        impl ChallengeStore for MinimalStore {
            async fn put_challenge(&self, _: &str, _: &str, _: &str, _: Value, _: i64) -> Result<(), AuthError> {
                Ok(())
            }
            async fn get_challenge(&self, _: &str, _: &str) -> Result<Option<ChallengeRecord>, AuthError> {
                Ok(None)
            }
            async fn consume_challenge_once(&self, _: &str, _: &str) -> Result<Option<Value>, AuthError> {
                Ok(None)
            }
            async fn transition_challenge_status(
                &self,
                _: &str,
                _: &str,
                _: &str,
                _: &str,
                _: Value,
            ) -> Result<bool, AuthError> {
                Ok(false)
            }
            async fn increment_challenge_attempts(
                &self,
                _: &str,
                _: &str,
                _: u32,
            ) -> Result<Option<(Value, u32)>, AuthError> {
                Ok(None)
            }
            async fn purge_expired(&self, _: i64) -> Result<u64, AuthError> {
                Ok(0)
            }
        }

        #[cfg(feature = "webauthn")]
        #[async_trait]
        impl WebAuthnCredentialStore for MinimalStore {
            async fn create_credential(&self, _: WebAuthnCredentialRecord) -> Result<(), AuthError> {
                Ok(())
            }
            async fn find_by_credential_id(&self, _: &str) -> Result<Option<WebAuthnCredentialRecord>, AuthError> {
                Ok(None)
            }
            async fn list_for_user(&self, _: &str) -> Result<Vec<WebAuthnCredentialRecord>, AuthError> {
                Ok(Vec::new())
            }
            async fn update_sign_count(&self, _: &str, _: u32, _: bool, _: i64) -> Result<bool, AuthError> {
                Ok(false)
            }
            async fn delete_credential(&self, _: &str, _: &str) -> Result<bool, AuthError> {
                Ok(false)
            }
        }

        let s = MinimalStore;
        assert!(matches!(
            s.update_password_and_clear_must_change("u1", "h".into()).await,
            Err(AuthError::Storage { .. })
        ));
        assert!(matches!(s.has_user_with_role("admin").await, Err(AuthError::Storage { .. })));
        assert!(matches!(s.clear_totp("u1").await, Err(AuthError::Storage { .. })));
        assert!(matches!(s.revoke_other_user_sessions("u1", "s1", 100).await, Err(AuthError::Storage { .. })));
        assert!(matches!(
            s.put_challenge_if_absent("k1", "saml_replay", "", serde_json::json!({}), 100).await,
            Err(AuthError::Storage { .. })
        ));
        #[cfg(feature = "webauthn")]
        {
            let dummy_rec = WebAuthnCredentialRecord::new(
                "cid",
                "u1",
                None,
                vec![1, 2, 3],
                crate::providers::webauthn::CoseAlgorithm::Es256,
                0,
                false,
                false,
                vec![],
                100,
                None,
            );
            assert!(matches!(s.create_credential_bounded(dummy_rec, 10).await, Err(AuthError::Storage { .. })));
            assert!(matches!(s.delete_credential_if_above_min("u1", "cid", 1).await, Err(AuthError::Storage { .. })));
        }
    }

    #[tokio::test]
    async fn memory_store_enforces_hard_capacity_cap_and_recovers_after_expiry() {
        let store = MemoryAuthStore::with_max_entries(2);
        let now = now_unix_secs();

        let mk_session = |sid: &str, exp: i64| {
            let principal = Principal::new("u1", "u1", "alice", AuthMethod::Local, vec![Amr::Pwd], sid, now, exp);
            SessionRecord::new(sid, format!("hash-{sid}"), "u1", principal, now, exp, exp)
        };

        // Fill sessions to capacity with one short-lived (2s, avoids 1s boundary flake) and one long-lived session.
        let short_exp = now + 2;
        store.create_session(mk_session("s1", short_exp)).await.unwrap();
        store.create_session(mk_session("s2", now + 600)).await.unwrap();

        // New distinct session at capacity must fail closed with Storage error.
        let err = store.create_session(mk_session("s3", now + 600)).await.unwrap_err();
        assert!(
            matches!(&err, AuthError::Storage { message, .. } if message.contains("capacity exceeded")),
            "expected capacity exceeded Storage error, got: {err:?}"
        );
        assert!(store.find_by_token_hash("hash-s3").await.unwrap().is_none());

        // Fill challenges to capacity with one short-lived (1s) and one long-lived challenge.
        store.put_challenge("c1", "mfa", "pending", serde_json::json!({}), short_exp).await.unwrap();
        store.put_challenge("c2", "mfa", "pending", serde_json::json!({}), now + 600).await.unwrap();

        // New distinct challenge at capacity must fail closed with Storage error.
        let ch_err = store.put_challenge("c3", "mfa", "pending", serde_json::json!({}), now + 600).await.unwrap_err();
        assert!(
            matches!(&ch_err, AuthError::Storage { message, .. } if message.contains("capacity exceeded")),
            "expected capacity exceeded Storage error, got: {ch_err:?}"
        );
        assert!(store.get_challenge("c3", "mfa").await.unwrap().is_none());

        // Wait until `short_exp` has elapsed (`now_unix_secs() >= short_exp`) so expiry sweeps
        // reclaim `s1` and `c1` and new inserts succeed again.
        while now_unix_secs() < short_exp {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        store.create_session(mk_session("s3", now + 600)).await.unwrap();
        assert!(store.find_by_token_hash("hash-s1").await.unwrap().is_none());
        assert!(store.find_by_token_hash("hash-s2").await.unwrap().is_some());
        assert!(store.find_by_token_hash("hash-s3").await.unwrap().is_some());

        store.put_challenge("c3", "mfa", "pending", serde_json::json!({}), now + 600).await.unwrap();
        assert!(store.get_challenge("c1", "mfa").await.unwrap().is_none());
        assert!(store.get_challenge("c2", "mfa").await.unwrap().is_some());
        assert!(store.get_challenge("c3", "mfa").await.unwrap().is_some());

        // Revoking an active session immediately permits reclamation even within the same second.
        assert!(store.revoke_session("s2", now_unix_secs()).await.unwrap());
        store.create_session(mk_session("s4", now + 600)).await.unwrap();
        assert!(store.find_by_token_hash("hash-s4").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn memory_store_put_challenge_if_absent_and_scim_webauthn_cascade() {
        let store = std::sync::Arc::new(MemoryAuthStore::new());
        let now = now_unix_secs();

        // Concurrent put_challenge_if_absent race: 10 tasks race -> EXACTLY 1 wins.
        let mut handles = Vec::new();
        for i in 0..10 {
            let s = std::sync::Arc::clone(&store);
            handles.push(tokio::spawn(async move {
                s.put_challenge_if_absent("replay-1", "saml_replay", "", serde_json::json!({"i": i}), now + 300)
                    .await
                    .unwrap()
            }));
        }
        let mut wins = 0usize;
        for h in handles {
            if h.await.unwrap() {
                wins += 1;
            }
        }
        assert_eq!(wins, 1, "put_challenge_if_absent must permit exactly 1 concurrent winner");

        // Expired entry can be overwritten by put_challenge_if_absent.
        store.put_challenge("replay-exp", "saml_replay", "", serde_json::json!({}), now - 5).await.unwrap();
        assert!(
            store
                .put_challenge_if_absent("replay-exp", "saml_replay", "", serde_json::json!({"fresh": true}), now + 60)
                .await
                .unwrap()
        );
        assert!(
            !store
                .put_challenge_if_absent("replay-exp", "saml_replay", "", serde_json::json!({"dup": true}), now + 60)
                .await
                .unwrap()
        );

        let u1 = UserRecord::new("u-casc", "cascade_user", now);
        store.create_user(u1).await.unwrap();

        #[cfg(feature = "scim")]
        {
            use crate::scim::{ScimGroupRecord, ScimGroupStore};
            let mut g = ScimGroupRecord::new("g-casc", "Analysts", now);
            g.member_user_ids.insert("u-casc".to_owned());
            store.create_group(g).await.unwrap();
            assert_eq!(store.find_group_by_name("ANALYSTS").await.unwrap().unwrap().id, "g-casc");
        }

        #[cfg(feature = "webauthn")]
        {
            use crate::providers::webauthn::{CoseAlgorithm, WebAuthnCredentialRecord, WebAuthnCredentialStore};
            let cred = WebAuthnCredentialRecord::new(
                "cred-casc",
                "u-casc",
                Some("Key".to_owned()),
                vec![0xA1, 0x01, 0x02],
                CoseAlgorithm::Es256,
                1,
                false,
                false,
                vec!["usb".to_owned()],
                now,
                None,
            );
            store.create_credential(cred).await.unwrap();
            assert!(!store.update_sign_count("cred-casc", 1, false, now + 1).await.unwrap());
            assert!(store.update_sign_count("cred-casc", 2, false, now + 2).await.unwrap());
        }

        assert!(store.delete_user("u-casc").await.unwrap());

        #[cfg(feature = "scim")]
        {
            use crate::scim::ScimGroupStore;
            let g_after = store.find_group_by_id("g-casc").await.unwrap().unwrap();
            assert!(g_after.member_user_ids.is_empty(), "delete_user must cascade SCIM group membership");
        }

        #[cfg(feature = "webauthn")]
        {
            use crate::providers::webauthn::WebAuthnCredentialStore;
            assert!(
                store.find_by_credential_id("cred-casc").await.unwrap().is_none(),
                "delete_user must cascade WebAuthn credentials"
            );
        }
    }
}
