//! Pure-Rust embedded ACID auth store backed by `redb` (`feature = "redb"`).
//!
//! Ideal for single-node services (such as embedded graph or matching daemons) that need
//! crash-safe persistence of users, sessions, challenges, API tokens, and append-only audit
//! events without operating an external PostgreSQL cluster.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
#[cfg(feature = "scim")]
use redb::ReadableTableMetadata;
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[cfg(feature = "api-tokens")]
use crate::api_tokens::{ApiTokenRecord, ApiTokenStore};
use crate::audit::{AuditEvent, AuditSink};
use crate::crypto::now_unix_secs;
use crate::error::AuthError;
use crate::principal::{SessionRecord, UserRecord};
#[cfg(feature = "webauthn")]
use crate::providers::webauthn::{
    CreateCredentialOutcome, DeleteCredentialOutcome, MAX_WEBAUTHN_CREDENTIALS_PER_USER_HARD, WebAuthnCredentialRecord,
    WebAuthnCredentialStore, validate_webauthn_credential_record,
};
#[cfg(feature = "scim")]
use crate::scim::{MAX_SCIM_GROUPS, ScimGroupRecord, ScimGroupStore, validate_scim_group_record};
use crate::store::{ChallengeRecord, ChallengeStore, SessionStore, UserStore};

const USERS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("users");
const USERS_BY_USERNAME_TABLE: TableDefinition<&str, &str> = TableDefinition::new("users_by_username");
const USERS_BY_EXT_TABLE: TableDefinition<(&str, &str), &str> = TableDefinition::new("users_by_ext");

const SESSIONS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("sessions");
const SESSIONS_BY_TOKEN_HASH_TABLE: TableDefinition<&str, &str> = TableDefinition::new("sessions_by_token_hash");

const CHALLENGES_TABLE: TableDefinition<(&str, &str), &[u8]> = TableDefinition::new("challenges");

#[cfg(feature = "api-tokens")]
const API_TOKENS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("api_tokens");
#[cfg(feature = "api-tokens")]
const API_TOKENS_BY_HASH_TABLE: TableDefinition<&str, &str> = TableDefinition::new("api_tokens_by_hash");

#[cfg(feature = "scim")]
const SCIM_GROUPS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("scim_groups");
#[cfg(feature = "scim")]
const SCIM_GROUPS_BY_NAME_TABLE: TableDefinition<&str, &str> = TableDefinition::new("scim_groups_by_name");

#[cfg(feature = "webauthn")]
const WEBAUTHN_CREDENTIALS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("webauthn_credentials");
#[cfg(feature = "webauthn")]
const WEBAUTHN_CREDENTIALS_BY_USER_TABLE: TableDefinition<(&str, &str), ()> =
    TableDefinition::new("webauthn_credentials_by_user");

const AUDIT_LOG_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("audit_log");

#[derive(Serialize, Deserialize)]
struct StoredChallenge {
    status: String,
    attempts: u32,
    payload: Value,
    expires_at: i64,
}

/// Pure-Rust, zero-C, ACID embedded single-file implementation of [`UserStore`],
/// [`SessionStore`], [`ChallengeStore`], [`AuditSink`], and (when `feature = "api-tokens"`
/// is enabled) [`ApiTokenStore`].
///
/// All blocking `redb` I/O is dispatched onto Tokio's blocking thread pool via
/// [`tokio::task::spawn_blocking`] so the async executor is never stalled.
#[derive(Clone)]
pub struct RedbAuthStore {
    db: Arc<Database>,
}

impl fmt::Debug for RedbAuthStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedbAuthStore").finish_non_exhaustive()
    }
}

impl RedbAuthStore {
    /// Opens or creates an on-disk `redb` authentication database at `path` and initializes
    /// all tables in a single atomic write transaction.
    ///
    /// On Unix systems, newly created database files are created atomically with `0o600`
    /// permissions, and existing files with group/world permission bits (`mode & 0o077 != 0`)
    /// are tightened to `0o600` with a warning so password hashes, encrypted TOTP secrets,
    /// and token hashes are never world-readable.
    ///
    /// # Errors
    /// Returns [`AuthError::Storage`] if opening/creating the database file, tightening
    /// permissions, or initializing tables fails.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuthError> {
        let path = path.as_ref();
        #[cfg(unix)]
        let db = {
            use std::fs::{OpenOptions, Permissions};
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(path)
                .map_err(|e| AuthError::storage_with_source("failed to open redb database file", e))?;

            let mode = file
                .metadata()
                .map_err(|e| AuthError::storage_with_source("failed to inspect redb database file metadata", e))?
                .permissions()
                .mode()
                & 0o777;
            if mode & 0o077 != 0 {
                tracing::warn!(
                    path = %path.display(),
                    mode = format_args!("{mode:03o}"),
                    "redb database file had overly permissive mode; tightening to 0600"
                );
                file.set_permissions(Permissions::from_mode(0o600)).map_err(|e| {
                    AuthError::storage_with_source("failed to tighten redb database file permissions to 0600", e)
                })?;
            }

            Database::builder()
                .create_file(file)
                .map_err(|e| AuthError::storage_with_source("failed to initialize redb database", e))?
        };
        #[cfg(not(unix))]
        let db =
            Database::create(path).map_err(|e| AuthError::storage_with_source("failed to open redb database", e))?;

        let db = Arc::new(db);
        init_tables(&db)?;
        Ok(Self { db })
    }

    /// Creates an ephemeral in-memory `redb` database backed by [`redb::backends::InMemoryBackend`].
    ///
    /// Useful for unit/integration tests and ephemeral single-node deployments.
    ///
    /// # Errors
    /// Returns [`AuthError::Storage`] if creating the in-memory database or initializing tables fails.
    pub fn in_memory() -> Result<Self, AuthError> {
        let db = Database::builder()
            .create_with_backend(redb::backends::InMemoryBackend::new())
            .map_err(|e| AuthError::storage_with_source("failed to create in-memory redb database", e))?;
        let db = Arc::new(db);
        init_tables(&db)?;
        Ok(Self { db })
    }

    /// Wraps an existing `redb::Database`, ensuring all required auth tables exist.
    ///
    /// # Errors
    /// Returns [`AuthError::Storage`] if initializing tables fails.
    pub fn from_database(db: Arc<Database>) -> Result<Self, AuthError> {
        init_tables(&db)?;
        Ok(Self { db })
    }

    /// Reads up to `limit` most recent persisted [`AuditEvent`] records in ascending
    /// sequence (chronological) order.
    ///
    /// # Errors
    /// Returns [`AuthError::Storage`] if reading or deserializing audit log entries fails.
    pub async fn read_audit_events(&self, limit: usize) -> Result<Vec<AuditEvent>, AuthError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        self.run_blocking(move |db| {
            let read_tx = db.begin_read().map_err(map_tx_err)?;
            let table = read_tx.open_table(AUDIT_LOG_TABLE).map_err(map_table_err)?;
            let mut events = Vec::new();
            for entry in table.iter().map_err(map_storage_err)?.rev().take(limit) {
                let (_, val) = entry.map_err(map_storage_err)?;
                let ev: AuditEvent = deserialize_json("corrupt audit event", val.value())?;
                events.push(ev);
            }
            events.reverse();
            Ok(events)
        })
        .await
    }

    async fn run_blocking<T, F>(&self, op: F) -> Result<T, AuthError>
    where
        T: Send + 'static,
        F: FnOnce(Arc<Database>) -> Result<T, AuthError> + Send + 'static,
    {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || op(db))
            .await
            .map_err(|e| AuthError::storage_with_source("redb blocking task failed", e))?
    }
}

fn init_tables(db: &Database) -> Result<(), AuthError> {
    let write_tx = db.begin_write().map_err(map_tx_err)?;
    {
        let _ = write_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
        let _ = write_tx.open_table(USERS_BY_USERNAME_TABLE).map_err(map_table_err)?;
        let _ = write_tx.open_table(USERS_BY_EXT_TABLE).map_err(map_table_err)?;
        let _ = write_tx.open_table(SESSIONS_TABLE).map_err(map_table_err)?;
        let _ = write_tx.open_table(SESSIONS_BY_TOKEN_HASH_TABLE).map_err(map_table_err)?;
        let _ = write_tx.open_table(CHALLENGES_TABLE).map_err(map_table_err)?;
        #[cfg(feature = "api-tokens")]
        {
            let _ = write_tx.open_table(API_TOKENS_TABLE).map_err(map_table_err)?;
            let _ = write_tx.open_table(API_TOKENS_BY_HASH_TABLE).map_err(map_table_err)?;
        }
        #[cfg(feature = "scim")]
        {
            let _ = write_tx.open_table(SCIM_GROUPS_TABLE).map_err(map_table_err)?;
            let _ = write_tx.open_table(SCIM_GROUPS_BY_NAME_TABLE).map_err(map_table_err)?;
        }
        #[cfg(feature = "webauthn")]
        {
            let _ = write_tx.open_table(WEBAUTHN_CREDENTIALS_TABLE).map_err(map_table_err)?;
            let _ = write_tx.open_table(WEBAUTHN_CREDENTIALS_BY_USER_TABLE).map_err(map_table_err)?;
        }
        let _ = write_tx.open_table(AUDIT_LOG_TABLE).map_err(map_table_err)?;
    }
    write_tx.commit().map_err(map_commit_err)?;
    Ok(())
}

fn serialize_json<T: Serialize>(label: &str, val: &T) -> Result<Vec<u8>, AuthError> {
    serde_json::to_vec(val).map_err(|e| AuthError::storage_with_source(format!("failed to serialize {label}"), e))
}

fn deserialize_json<T: for<'de> Deserialize<'de>>(label: &str, bytes: &[u8]) -> Result<T, AuthError> {
    serde_json::from_slice(bytes).map_err(|e| AuthError::storage_with_source(format!("{label}: {e}"), e))
}

fn map_tx_err(e: redb::TransactionError) -> AuthError {
    AuthError::storage_with_source(format!("redb transaction error: {e}"), e)
}

fn map_table_err(e: redb::TableError) -> AuthError {
    AuthError::storage_with_source(format!("redb table error: {e}"), e)
}

fn map_storage_err(e: redb::StorageError) -> AuthError {
    AuthError::storage_with_source(format!("redb storage error: {e}"), e)
}

fn map_commit_err(e: redb::CommitError) -> AuthError {
    AuthError::storage_with_source(format!("redb commit error: {e}"), e)
}

fn load_user_in_tx(table: &redb::Table<'_, &str, &[u8]>, user_id: &str) -> Result<Option<UserRecord>, AuthError> {
    let Some(guard) = table.get(user_id).map_err(map_storage_err)? else {
        return Ok(None);
    };
    let user: UserRecord = deserialize_json("corrupt user record", guard.value())?;
    Ok(Some(user))
}

fn load_user_required(table: &redb::Table<'_, &str, &[u8]>, user_id: &str) -> Result<UserRecord, AuthError> {
    load_user_in_tx(table, user_id)?.ok_or_else(|| AuthError::storage(format!("user not found: {user_id}")))
}

fn save_user_in_tx(table: &mut redb::Table<'_, &str, &[u8]>, user: &UserRecord) -> Result<(), AuthError> {
    let bytes = serialize_json("user record", user)?;
    table.insert(user.id.as_str(), bytes.as_slice()).map_err(map_storage_err)?;
    Ok(())
}

#[async_trait]
impl UserStore for RedbAuthStore {
    async fn find_by_id(&self, user_id: &str) -> Result<Option<UserRecord>, AuthError> {
        let user_id = user_id.to_owned();
        self.run_blocking(move |db| {
            let read_tx = db.begin_read().map_err(map_tx_err)?;
            let users = read_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
            let Some(guard) = users.get(user_id.as_str()).map_err(map_storage_err)? else {
                return Ok(None);
            };
            deserialize_json("corrupt user record", guard.value()).map(Some)
        })
        .await
    }

    async fn find_by_username(&self, username: &str) -> Result<Option<UserRecord>, AuthError> {
        let lower = username.to_lowercase();
        self.run_blocking(move |db| {
            let read_tx = db.begin_read().map_err(map_tx_err)?;
            let by_username = read_tx.open_table(USERS_BY_USERNAME_TABLE).map_err(map_table_err)?;
            let Some(uid_guard) = by_username.get(lower.as_str()).map_err(map_storage_err)? else {
                return Ok(None);
            };
            let users = read_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
            let Some(user_guard) = users.get(uid_guard.value()).map_err(map_storage_err)? else {
                return Ok(None);
            };
            deserialize_json("corrupt user record", user_guard.value()).map(Some)
        })
        .await
    }

    async fn find_by_external_sub(&self, provider: &str, sub: &str) -> Result<Option<UserRecord>, AuthError> {
        let provider = provider.to_owned();
        let sub = sub.to_owned();
        self.run_blocking(move |db| {
            let read_tx = db.begin_read().map_err(map_tx_err)?;
            let by_ext = read_tx.open_table(USERS_BY_EXT_TABLE).map_err(map_table_err)?;
            let Some(uid_guard) = by_ext.get((provider.as_str(), sub.as_str())).map_err(map_storage_err)? else {
                return Ok(None);
            };
            let users = read_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
            let Some(user_guard) = users.get(uid_guard.value()).map_err(map_storage_err)? else {
                return Ok(None);
            };
            let user: UserRecord = deserialize_json("corrupt user record", user_guard.value())?;
            if user.external_provider.as_deref() == Some(provider.as_str())
                && user.external_sub.as_deref() == Some(sub.as_str())
            {
                Ok(Some(user))
            } else {
                Ok(None)
            }
        })
        .await
    }

    async fn find_by_attribute(&self, key: &str, value: &str) -> Result<Option<UserRecord>, AuthError> {
        let key = key.to_owned();
        let value = value.to_owned();
        self.run_blocking(move |db| {
            let read_tx = db.begin_read().map_err(map_tx_err)?;
            let users = read_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
            let mut matched: Option<UserRecord> = None;
            for entry in users.iter().map_err(map_storage_err)? {
                let (_, val) = entry.map_err(map_storage_err)?;
                let user: UserRecord = deserialize_json("corrupt user record", val.value())?;
                if user.attributes.get(&key).map(String::as_str) == Some(value.as_str()) {
                    if matched.is_some() {
                        return Err(AuthError::storage(format!(
                            "ambiguous user lookup: multiple users match attribute '{key}'"
                        )));
                    }
                    matched = Some(user);
                }
            }
            Ok(matched)
        })
        .await
    }

    async fn create_user(&self, user: UserRecord) -> Result<(), AuthError> {
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            {
                let mut users = write_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
                let mut by_username = write_tx.open_table(USERS_BY_USERNAME_TABLE).map_err(map_table_err)?;
                let mut by_ext = write_tx.open_table(USERS_BY_EXT_TABLE).map_err(map_table_err)?;

                if users.get(user.id.as_str()).map_err(map_storage_err)?.is_some() {
                    return Err(AuthError::storage(format!("user id already exists: {}", user.id)));
                }
                let lower_username = user.username.to_lowercase();
                if by_username.get(lower_username.as_str()).map_err(map_storage_err)?.is_some() {
                    return Err(AuthError::storage(format!("username already exists: {}", user.username)));
                }
                let ext_pair = match (&user.external_provider, &user.external_sub) {
                    (Some(prov), Some(sub)) => {
                        if by_ext.get((prov.as_str(), sub.as_str())).map_err(map_storage_err)?.is_some() {
                            return Err(AuthError::storage("external_sub already exists"));
                        }
                        Some((prov.as_str(), sub.as_str()))
                    }
                    _ => None,
                };

                save_user_in_tx(&mut users, &user)?;
                by_username.insert(lower_username.as_str(), user.id.as_str()).map_err(map_storage_err)?;
                if let Some((prov, sub)) = ext_pair {
                    by_ext.insert((prov, sub), user.id.as_str()).map_err(map_storage_err)?;
                }
            }
            write_tx.commit().map_err(map_commit_err)?;
            Ok(())
        })
        .await
    }

    async fn update_user(&self, mut user: UserRecord) -> Result<(), AuthError> {
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            {
                let mut users = write_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
                let mut by_username = write_tx.open_table(USERS_BY_USERNAME_TABLE).map_err(map_table_err)?;
                let mut by_ext = write_tx.open_table(USERS_BY_EXT_TABLE).map_err(map_table_err)?;

                let old = load_user_required(&users, &user.id)?;

                let old_lower = old.username.to_lowercase();
                let new_lower = user.username.to_lowercase();
                if let Some(existing_id) = by_username.get(new_lower.as_str()).map_err(map_storage_err)?
                    && existing_id.value() != user.id
                {
                    return Err(AuthError::storage(format!("username already exists: {}", user.username)));
                }

                let old_ext = match (&old.external_provider, &old.external_sub) {
                    (Some(p), Some(s)) => Some((p.as_str(), s.as_str())),
                    _ => None,
                };
                let new_ext = match (&user.external_provider, &user.external_sub) {
                    (Some(p), Some(s)) => {
                        if let Some(existing_id) = by_ext.get((p.as_str(), s.as_str())).map_err(map_storage_err)?
                            && existing_id.value() != user.id
                        {
                            return Err(AuthError::storage("external_sub already exists"));
                        }
                        Some((p.as_str(), s.as_str()))
                    }
                    _ => None,
                };

                if old_lower != new_lower {
                    let remove_old = by_username
                        .get(old_lower.as_str())
                        .map_err(map_storage_err)?
                        .is_some_and(|v| v.value() == user.id);
                    if remove_old {
                        by_username.remove(old_lower.as_str()).map_err(map_storage_err)?;
                    }
                    by_username.insert(new_lower.as_str(), user.id.as_str()).map_err(map_storage_err)?;
                }

                if old_ext != new_ext {
                    if let Some(old_pair) = old_ext {
                        let remove_old =
                            by_ext.get(old_pair).map_err(map_storage_err)?.is_some_and(|v| v.value() == user.id);
                        if remove_old {
                            by_ext.remove(old_pair).map_err(map_storage_err)?;
                        }
                    }
                    if let Some(new_pair) = new_ext {
                        by_ext.insert(new_pair, user.id.as_str()).map_err(map_storage_err)?;
                    }
                }

                user.updated_at = now_unix_secs();
                save_user_in_tx(&mut users, &user)?;
            }
            write_tx.commit().map_err(map_commit_err)?;
            Ok(())
        })
        .await
    }

    async fn set_user_disabled(&self, user_id: &str, disabled: bool) -> Result<(), AuthError> {
        let user_id = user_id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            {
                let mut users = write_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
                let mut user = load_user_required(&users, &user_id)?;
                user.disabled = disabled;
                user.updated_at = now_unix_secs();
                save_user_in_tx(&mut users, &user)?;
            }
            write_tx.commit().map_err(map_commit_err)?;
            Ok(())
        })
        .await
    }

    async fn update_user_roles_groups_attrs(
        &self,
        user_id: &str,
        roles: BTreeSet<String>,
        groups: BTreeSet<String>,
        attributes: BTreeMap<String, String>,
    ) -> Result<(), AuthError> {
        let user_id = user_id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            {
                let mut users = write_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
                let mut user = load_user_required(&users, &user_id)?;
                user.roles = roles;
                user.groups = groups;
                user.attributes = attributes;
                user.updated_at = now_unix_secs();
                save_user_in_tx(&mut users, &user)?;
            }
            write_tx.commit().map_err(map_commit_err)?;
            Ok(())
        })
        .await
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
        let user_id = user_id.to_owned();
        let managed_attr_keys = managed_attr_keys.to_vec();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let updated = {
                let mut users = write_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
                let Some(mut user) = load_user_in_tx(&users, &user_id)? else {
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
                for key in &managed_attr_keys {
                    user.attributes.remove(key);
                }
                user.attributes.extend(attributes);
                user.updated_at = now_unix_secs();
                save_user_in_tx(&mut users, &user)?;
                user
            };
            write_tx.commit().map_err(map_commit_err)?;
            Ok(Some(updated))
        })
        .await
    }

    async fn update_password_hash(&self, user_id: &str, password_hash: String) -> Result<(), AuthError> {
        let user_id = user_id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            {
                let mut users = write_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
                let mut user = load_user_required(&users, &user_id)?;
                user.password_hash = Some(password_hash);
                user.updated_at = now_unix_secs();
                save_user_in_tx(&mut users, &user)?;
            }
            write_tx.commit().map_err(map_commit_err)?;
            Ok(())
        })
        .await
    }

    async fn update_password_and_clear_must_change(
        &self,
        user_id: &str,
        password_hash: String,
    ) -> Result<(), AuthError> {
        let user_id = user_id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            {
                let mut users = write_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
                let mut user = load_user_required(&users, &user_id)?;
                user.password_hash = Some(password_hash);
                user.must_change_password = false;
                user.failed_attempts = 0;
                user.locked_until = None;
                user.updated_at = now_unix_secs();
                save_user_in_tx(&mut users, &user)?;
            }
            write_tx.commit().map_err(map_commit_err)?;
            Ok(())
        })
        .await
    }

    async fn has_user_with_role(&self, role: &str) -> Result<bool, AuthError> {
        let role = role.to_owned();
        self.run_blocking(move |db| {
            let read_tx = db.begin_read().map_err(map_tx_err)?;
            let users = read_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
            for entry in users.iter().map_err(map_storage_err)? {
                let (_, val) = entry.map_err(map_storage_err)?;
                let user: UserRecord = deserialize_json("corrupt user record", val.value())?;
                if user.roles.iter().any(|r| r.eq_ignore_ascii_case(&role)) {
                    return Ok(true);
                }
            }
            Ok(false)
        })
        .await
    }

    async fn clear_totp(&self, user_id: &str) -> Result<(), AuthError> {
        let user_id = user_id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            {
                let mut users = write_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
                let mut user = load_user_required(&users, &user_id)?;
                user.totp_enabled = false;
                user.totp_secret_enc = None;
                user.totp_last_step = None;
                user.recovery_hashes.clear();
                user.updated_at = now_unix_secs();
                save_user_in_tx(&mut users, &user)?;
            }
            write_tx.commit().map_err(map_commit_err)?;
            Ok(())
        })
        .await
    }

    async fn record_login_failure(
        &self,
        user_id: &str,
        now_unix: i64,
        max_attempts: u32,
        lockout_secs: i64,
    ) -> Result<(u32, Option<i64>), AuthError> {
        let user_id = user_id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let out = {
                let mut users = write_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
                let mut user = load_user_required(&users, &user_id)?;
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
                save_user_in_tx(&mut users, &user)?;
                (user.failed_attempts, user.locked_until)
            };
            write_tx.commit().map_err(map_commit_err)?;
            Ok(out)
        })
        .await
    }

    async fn reset_login_failures(&self, user_id: &str) -> Result<(), AuthError> {
        let user_id = user_id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let mut modified = false;
            {
                let mut users = write_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
                if let Some(mut user) = load_user_in_tx(&users, &user_id)? {
                    user.failed_attempts = 0;
                    user.locked_until = None;
                    user.updated_at = now_unix_secs();
                    save_user_in_tx(&mut users, &user)?;
                    modified = true;
                }
            }
            if modified {
                write_tx.commit().map_err(map_commit_err)?;
            }
            Ok(())
        })
        .await
    }

    async fn set_totp_secret(&self, user_id: &str, encrypted_blob: String) -> Result<(), AuthError> {
        let user_id = user_id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            {
                let mut users = write_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
                let mut user = load_user_required(&users, &user_id)?;
                user.totp_secret_enc = Some(encrypted_blob);
                user.updated_at = now_unix_secs();
                save_user_in_tx(&mut users, &user)?;
            }
            write_tx.commit().map_err(map_commit_err)?;
            Ok(())
        })
        .await
    }

    async fn enable_totp(&self, user_id: &str, enabled: bool) -> Result<(), AuthError> {
        let user_id = user_id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            {
                let mut users = write_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
                let mut user = load_user_required(&users, &user_id)?;
                user.totp_enabled = enabled;
                user.updated_at = now_unix_secs();
                save_user_in_tx(&mut users, &user)?;
            }
            write_tx.commit().map_err(map_commit_err)?;
            Ok(())
        })
        .await
    }

    async fn commit_totp_enrollment(
        &self,
        user_id: &str,
        encrypted_secret: String,
        recovery_hashes: Vec<String>,
        verified_step: i64,
    ) -> Result<(), AuthError> {
        let user_id = user_id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            {
                let mut users = write_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
                let mut user = load_user_required(&users, &user_id)?;
                user.totp_secret_enc = Some(encrypted_secret);
                user.recovery_hashes = recovery_hashes;
                user.totp_last_step = Some(user.totp_last_step.map_or(verified_step, |prev| prev.max(verified_step)));
                user.totp_enabled = true;
                user.updated_at = now_unix_secs();
                save_user_in_tx(&mut users, &user)?;
            }
            write_tx.commit().map_err(map_commit_err)?;
            Ok(())
        })
        .await
    }

    async fn update_totp_last_step(&self, user_id: &str, step: i64) -> Result<bool, AuthError> {
        let user_id = user_id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let updated = {
                let mut users = write_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
                let mut user = load_user_required(&users, &user_id)?;
                if let Some(prev) = user.totp_last_step
                    && step <= prev
                {
                    false
                } else {
                    user.totp_last_step = Some(step);
                    user.updated_at = now_unix_secs();
                    save_user_in_tx(&mut users, &user)?;
                    true
                }
            };
            if updated {
                write_tx.commit().map_err(map_commit_err)?;
            }
            Ok(updated)
        })
        .await
    }

    async fn replace_recovery_hashes(&self, user_id: &str, hashes: Vec<String>) -> Result<(), AuthError> {
        let user_id = user_id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            {
                let mut users = write_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
                let mut user = load_user_required(&users, &user_id)?;
                user.recovery_hashes = hashes;
                user.updated_at = now_unix_secs();
                save_user_in_tx(&mut users, &user)?;
            }
            write_tx.commit().map_err(map_commit_err)?;
            Ok(())
        })
        .await
    }

    async fn consume_recovery_hash(&self, user_id: &str, hash_entry: &str) -> Result<bool, AuthError> {
        let user_id = user_id.to_owned();
        let hash_entry = hash_entry.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let consumed = {
                let mut users = write_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
                let mut user = load_user_required(&users, &user_id)?;
                if let Some(pos) = user.recovery_hashes.iter().position(|h| h == &hash_entry) {
                    user.recovery_hashes.remove(pos);
                    user.updated_at = now_unix_secs();
                    save_user_in_tx(&mut users, &user)?;
                    true
                } else {
                    false
                }
            };
            if consumed {
                write_tx.commit().map_err(map_commit_err)?;
            }
            Ok(consumed)
        })
        .await
    }

    async fn list_users(&self, offset: usize, limit: usize) -> Result<(Vec<UserRecord>, usize), AuthError> {
        self.run_blocking(move |db| {
            let read_tx = db.begin_read().map_err(map_tx_err)?;
            let users = read_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
            let mut all = Vec::new();
            for entry in users.iter().map_err(map_storage_err)? {
                let (_, val) = entry.map_err(map_storage_err)?;
                let user: UserRecord = deserialize_json("corrupt user record", val.value())?;
                all.push(user);
            }
            all.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.id.cmp(&b.id)));
            let total = all.len();
            let page = all.into_iter().skip(offset).take(limit).collect();
            Ok((page, total))
        })
        .await
    }

    async fn delete_user(&self, user_id: &str) -> Result<bool, AuthError> {
        let user_id = user_id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let deleted = {
                let mut users = write_tx.open_table(USERS_TABLE).map_err(map_table_err)?;
                let mut by_username = write_tx.open_table(USERS_BY_USERNAME_TABLE).map_err(map_table_err)?;
                let mut by_ext = write_tx.open_table(USERS_BY_EXT_TABLE).map_err(map_table_err)?;

                let removed_bytes =
                    users.remove(user_id.as_str()).map_err(map_storage_err)?.map(|g| g.value().to_vec());
                let Some(bytes) = removed_bytes else {
                    return Ok(false);
                };
                let old: UserRecord = deserialize_json("corrupt user record", &bytes)?;

                let lower = old.username.to_lowercase();
                let remove_username =
                    by_username.get(lower.as_str()).map_err(map_storage_err)?.is_some_and(|v| v.value() == user_id);
                if remove_username {
                    by_username.remove(lower.as_str()).map_err(map_storage_err)?;
                }

                if let (Some(prov), Some(sub)) = (&old.external_provider, &old.external_sub) {
                    let pair = (prov.as_str(), sub.as_str());
                    let remove_ext = by_ext.get(pair).map_err(map_storage_err)?.is_some_and(|v| v.value() == user_id);
                    if remove_ext {
                        by_ext.remove(pair).map_err(map_storage_err)?;
                    }
                }

                #[cfg(feature = "webauthn")]
                {
                    let mut creds = write_tx.open_table(WEBAUTHN_CREDENTIALS_TABLE).map_err(map_table_err)?;
                    let mut by_user = write_tx.open_table(WEBAUTHN_CREDENTIALS_BY_USER_TABLE).map_err(map_table_err)?;
                    let mut owned_ids = Vec::new();
                    for entry in by_user.range((user_id.as_str(), "")..).map_err(map_storage_err)? {
                        let (k, _) = entry.map_err(map_storage_err)?;
                        let (uid, cid) = k.value();
                        if uid != user_id {
                            break;
                        }
                        owned_ids.push(cid.to_owned());
                    }
                    for cid in owned_ids {
                        by_user.remove((user_id.as_str(), cid.as_str())).map_err(map_storage_err)?;
                        creds.remove(cid.as_str()).map_err(map_storage_err)?;
                    }
                }

                #[cfg(feature = "scim")]
                {
                    let mut groups = write_tx.open_table(SCIM_GROUPS_TABLE).map_err(map_table_err)?;
                    let mut updated_groups = Vec::new();
                    for entry in groups.iter().map_err(map_storage_err)? {
                        let (_, val) = entry.map_err(map_storage_err)?;
                        let mut grp: ScimGroupRecord = deserialize_json("corrupt scim group record", val.value())?;
                        if grp.member_user_ids.remove(&user_id) {
                            grp.updated_at = now_unix_secs();
                            let serialized = serialize_json("scim group record", &grp)?;
                            updated_groups.push((grp.id, serialized));
                        }
                    }
                    for (gid, serialized) in updated_groups {
                        groups.insert(gid.as_str(), serialized.as_slice()).map_err(map_storage_err)?;
                    }
                }
                true
            };
            if deleted {
                write_tx.commit().map_err(map_commit_err)?;
            }
            Ok(deleted)
        })
        .await
    }
}

#[async_trait]
impl SessionStore for RedbAuthStore {
    async fn create_session(&self, session: SessionRecord) -> Result<(), AuthError> {
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            {
                let mut sessions = write_tx.open_table(SESSIONS_TABLE).map_err(map_table_err)?;
                let mut by_token = write_tx.open_table(SESSIONS_BY_TOKEN_HASH_TABLE).map_err(map_table_err)?;

                if sessions.get(session.session_id.as_str()).map_err(map_storage_err)?.is_some()
                    || by_token.get(session.token_hash.as_str()).map_err(map_storage_err)?.is_some()
                {
                    return Err(AuthError::storage("session already exists"));
                }
                let bytes = serialize_json("session record", &session)?;
                sessions.insert(session.session_id.as_str(), bytes.as_slice()).map_err(map_storage_err)?;
                by_token.insert(session.token_hash.as_str(), session.session_id.as_str()).map_err(map_storage_err)?;
            }
            write_tx.commit().map_err(map_commit_err)?;
            Ok(())
        })
        .await
    }

    async fn find_by_token_hash(&self, token_hash: &str) -> Result<Option<SessionRecord>, AuthError> {
        let token_hash = token_hash.to_owned();
        self.run_blocking(move |db| {
            let read_tx = db.begin_read().map_err(map_tx_err)?;
            let by_token = read_tx.open_table(SESSIONS_BY_TOKEN_HASH_TABLE).map_err(map_table_err)?;
            let Some(sid_guard) = by_token.get(token_hash.as_str()).map_err(map_storage_err)? else {
                return Ok(None);
            };
            let sessions = read_tx.open_table(SESSIONS_TABLE).map_err(map_table_err)?;
            let Some(sess_guard) = sessions.get(sid_guard.value()).map_err(map_storage_err)? else {
                return Ok(None);
            };
            deserialize_json("corrupt session record", sess_guard.value()).map(Some)
        })
        .await
    }

    async fn touch_session(
        &self,
        session_id: &str,
        last_seen_at: i64,
        idle_expires_at: i64,
    ) -> Result<bool, AuthError> {
        let session_id = session_id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let updated = {
                let mut sessions = write_tx.open_table(SESSIONS_TABLE).map_err(map_table_err)?;
                let existing = sessions.get(session_id.as_str()).map_err(map_storage_err)?.map(|g| g.value().to_vec());
                let Some(raw) = existing else {
                    return Ok(false);
                };
                let mut s: SessionRecord = deserialize_json("corrupt session record", &raw)?;
                if !s.is_active_at(last_seen_at) {
                    return Ok(false);
                }
                s.last_seen_at = last_seen_at;
                s.idle_expires_at = idle_expires_at;
                s.principal_snapshot.expires_at = s.effective_expires_at();
                let bytes = serialize_json("session record", &s)?;
                sessions.insert(session_id.as_str(), bytes.as_slice()).map_err(map_storage_err)?;
                true
            };
            if updated {
                write_tx.commit().map_err(map_commit_err)?;
            }
            Ok(updated)
        })
        .await
    }

    async fn revoke_session(&self, session_id: &str, revoked_at: i64) -> Result<bool, AuthError> {
        let session_id = session_id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let revoked = {
                let mut sessions = write_tx.open_table(SESSIONS_TABLE).map_err(map_table_err)?;
                let existing = sessions.get(session_id.as_str()).map_err(map_storage_err)?.map(|g| g.value().to_vec());
                let Some(raw) = existing else {
                    return Ok(false);
                };
                let mut s: SessionRecord = deserialize_json("corrupt session record", &raw)?;
                if s.revoked_at.is_some() {
                    return Ok(false);
                }
                s.revoked_at = Some(revoked_at);
                let bytes = serialize_json("session record", &s)?;
                sessions.insert(session_id.as_str(), bytes.as_slice()).map_err(map_storage_err)?;
                true
            };
            if revoked {
                write_tx.commit().map_err(map_commit_err)?;
            }
            Ok(revoked)
        })
        .await
    }

    async fn revoke_active_user_session(
        &self,
        session_id: &str,
        user_id: &str,
        now_unix: i64,
    ) -> Result<bool, AuthError> {
        let session_id = session_id.to_owned();
        let user_id = user_id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let revoked = {
                let mut sessions = write_tx.open_table(SESSIONS_TABLE).map_err(map_table_err)?;
                let existing = sessions.get(session_id.as_str()).map_err(map_storage_err)?.map(|g| g.value().to_vec());
                let Some(raw) = existing else {
                    return Ok(false);
                };
                let mut s: SessionRecord = deserialize_json("corrupt session record", &raw)?;
                if s.user_id != user_id || !s.is_active_at(now_unix) {
                    return Ok(false);
                }
                s.revoked_at = Some(now_unix);
                let bytes = serialize_json("session record", &s)?;
                sessions.insert(session_id.as_str(), bytes.as_slice()).map_err(map_storage_err)?;
                true
            };
            if revoked {
                write_tx.commit().map_err(map_commit_err)?;
            }
            Ok(revoked)
        })
        .await
    }

    async fn revoke_all_user_sessions(&self, user_id: &str, revoked_at: i64) -> Result<u64, AuthError> {
        let user_id = user_id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let count = {
                let mut sessions = write_tx.open_table(SESSIONS_TABLE).map_err(map_table_err)?;
                let mut to_update = Vec::new();
                for entry in sessions.iter().map_err(map_storage_err)? {
                    let (_, val) = entry.map_err(map_storage_err)?;
                    let mut s: SessionRecord = deserialize_json("corrupt session record", val.value())?;
                    if s.user_id == user_id && s.revoked_at.is_none() {
                        s.revoked_at = Some(revoked_at);
                        let bytes = serialize_json("session record", &s)?;
                        to_update.push((s.session_id, bytes));
                    }
                }
                let count = u64::try_from(to_update.len()).unwrap_or(u64::MAX);
                for (sid, bytes) in to_update {
                    sessions.insert(sid.as_str(), bytes.as_slice()).map_err(map_storage_err)?;
                }
                count
            };
            if count > 0 {
                write_tx.commit().map_err(map_commit_err)?;
            }
            Ok(count)
        })
        .await
    }

    async fn revoke_other_user_sessions(
        &self,
        user_id: &str,
        keep_session_id: &str,
        revoked_at: i64,
    ) -> Result<u64, AuthError> {
        let user_id = user_id.to_owned();
        let keep_session_id = keep_session_id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let count = {
                let mut sessions = write_tx.open_table(SESSIONS_TABLE).map_err(map_table_err)?;
                let mut to_update = Vec::new();
                for entry in sessions.iter().map_err(map_storage_err)? {
                    let (_, val) = entry.map_err(map_storage_err)?;
                    let mut s: SessionRecord = deserialize_json("corrupt session record", val.value())?;
                    if s.user_id == user_id && s.session_id != keep_session_id && s.revoked_at.is_none() {
                        s.revoked_at = Some(revoked_at);
                        let bytes = serialize_json("session record", &s)?;
                        to_update.push((s.session_id, bytes));
                    }
                }
                let count = u64::try_from(to_update.len()).unwrap_or(u64::MAX);
                for (sid, bytes) in to_update {
                    sessions.insert(sid.as_str(), bytes.as_slice()).map_err(map_storage_err)?;
                }
                count
            };
            if count > 0 {
                write_tx.commit().map_err(map_commit_err)?;
            }
            Ok(count)
        })
        .await
    }

    async fn purge_expired(&self, now_unix: i64) -> Result<u64, AuthError> {
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let count = {
                let mut sessions = write_tx.open_table(SESSIONS_TABLE).map_err(map_table_err)?;
                let mut by_token = write_tx.open_table(SESSIONS_BY_TOKEN_HASH_TABLE).map_err(map_table_err)?;
                let mut to_remove = Vec::new();
                for entry in sessions.iter().map_err(map_storage_err)? {
                    let (_, val) = entry.map_err(map_storage_err)?;
                    let s: SessionRecord = deserialize_json("corrupt session record", val.value())?;
                    if !s.is_active_at(now_unix) {
                        to_remove.push((s.session_id, s.token_hash));
                    }
                }
                let count = u64::try_from(to_remove.len()).unwrap_or(u64::MAX);
                for (sid, tok_hash) in to_remove {
                    sessions.remove(sid.as_str()).map_err(map_storage_err)?;
                    let remove_idx =
                        by_token.get(tok_hash.as_str()).map_err(map_storage_err)?.is_some_and(|v| v.value() == sid);
                    if remove_idx {
                        by_token.remove(tok_hash.as_str()).map_err(map_storage_err)?;
                    }
                }
                count
            };
            if count > 0 {
                write_tx.commit().map_err(map_commit_err)?;
            }
            Ok(count)
        })
        .await
    }
}

#[async_trait]
impl ChallengeStore for RedbAuthStore {
    async fn put_challenge(
        &self,
        id: &str,
        kind: &str,
        status: &str,
        payload: Value,
        expires_at: i64,
    ) -> Result<(), AuthError> {
        let kind = kind.to_owned();
        let id = id.to_owned();
        let entry = StoredChallenge { status: status.to_owned(), attempts: 0, payload, expires_at };
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            {
                let mut table = write_tx.open_table(CHALLENGES_TABLE).map_err(map_table_err)?;
                let bytes = serialize_json("challenge record", &entry)?;
                table.insert((kind.as_str(), id.as_str()), bytes.as_slice()).map_err(map_storage_err)?;
            }
            write_tx.commit().map_err(map_commit_err)?;
            Ok(())
        })
        .await
    }

    async fn put_challenge_if_absent(
        &self,
        id: &str,
        kind: &str,
        status: &str,
        payload: Value,
        expires_at: i64,
    ) -> Result<bool, AuthError> {
        let kind = kind.to_owned();
        let id = id.to_owned();
        let entry = StoredChallenge { status: status.to_owned(), attempts: 0, payload, expires_at };
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let inserted = {
                let mut table = write_tx.open_table(CHALLENGES_TABLE).map_err(map_table_err)?;
                let existing =
                    table.get((kind.as_str(), id.as_str())).map_err(map_storage_err)?.map(|g| g.value().to_vec());
                if let Some(raw) = existing {
                    let cur: StoredChallenge = deserialize_json("corrupt challenge record", &raw)?;
                    if cur.expires_at > now_unix_secs() {
                        false
                    } else {
                        let bytes = serialize_json("challenge record", &entry)?;
                        table.insert((kind.as_str(), id.as_str()), bytes.as_slice()).map_err(map_storage_err)?;
                        true
                    }
                } else {
                    let bytes = serialize_json("challenge record", &entry)?;
                    table.insert((kind.as_str(), id.as_str()), bytes.as_slice()).map_err(map_storage_err)?;
                    true
                }
            };
            if inserted {
                write_tx.commit().map_err(map_commit_err)?;
            }
            Ok(inserted)
        })
        .await
    }

    async fn get_challenge(&self, id: &str, kind: &str) -> Result<Option<ChallengeRecord>, AuthError> {
        let kind = kind.to_owned();
        let id = id.to_owned();
        self.run_blocking(move |db| {
            let read_tx = db.begin_read().map_err(map_tx_err)?;
            let table = read_tx.open_table(CHALLENGES_TABLE).map_err(map_table_err)?;
            let Some(guard) = table.get((kind.as_str(), id.as_str())).map_err(map_storage_err)? else {
                return Ok(None);
            };
            let entry: StoredChallenge = deserialize_json("corrupt challenge record", guard.value())?;
            if entry.expires_at <= now_unix_secs() {
                return Ok(None);
            }
            Ok(Some(ChallengeRecord {
                payload: entry.payload,
                status: entry.status,
                attempts: entry.attempts,
                expires_at: entry.expires_at,
            }))
        })
        .await
    }

    async fn consume_challenge_once(&self, id: &str, kind: &str) -> Result<Option<Value>, AuthError> {
        let kind = kind.to_owned();
        let id = id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let removed = {
                let mut table = write_tx.open_table(CHALLENGES_TABLE).map_err(map_table_err)?;
                table.remove((kind.as_str(), id.as_str())).map_err(map_storage_err)?.map(|g| g.value().to_vec())
            };
            let Some(raw) = removed else {
                return Ok(None);
            };
            write_tx.commit().map_err(map_commit_err)?;
            let entry: StoredChallenge = deserialize_json("corrupt challenge record", &raw)?;
            if entry.expires_at > now_unix_secs() { Ok(Some(entry.payload)) } else { Ok(None) }
        })
        .await
    }

    async fn transition_challenge_status(
        &self,
        id: &str,
        kind: &str,
        expected_status: &str,
        new_status: &str,
        payload: Value,
    ) -> Result<bool, AuthError> {
        let kind = kind.to_owned();
        let id = id.to_owned();
        let expected_status = expected_status.to_owned();
        let new_status = new_status.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let transitioned = {
                let mut table = write_tx.open_table(CHALLENGES_TABLE).map_err(map_table_err)?;
                let existing =
                    table.get((kind.as_str(), id.as_str())).map_err(map_storage_err)?.map(|g| g.value().to_vec());
                let Some(raw) = existing else {
                    return Ok(false);
                };
                let mut entry: StoredChallenge = deserialize_json("corrupt challenge record", &raw)?;
                if entry.expires_at <= now_unix_secs() || entry.status != expected_status {
                    return Ok(false);
                }
                entry.status = new_status;
                entry.payload = payload;
                let bytes = serialize_json("challenge record", &entry)?;
                table.insert((kind.as_str(), id.as_str()), bytes.as_slice()).map_err(map_storage_err)?;
                true
            };
            if transitioned {
                write_tx.commit().map_err(map_commit_err)?;
            }
            Ok(transitioned)
        })
        .await
    }

    async fn increment_challenge_attempts(
        &self,
        id: &str,
        kind: &str,
        max_attempts: u32,
    ) -> Result<Option<(Value, u32)>, AuthError> {
        let kind = kind.to_owned();
        let id = id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let (result, dirty) = {
                let mut table = write_tx.open_table(CHALLENGES_TABLE).map_err(map_table_err)?;
                let existing =
                    table.get((kind.as_str(), id.as_str())).map_err(map_storage_err)?.map(|g| g.value().to_vec());
                let Some(raw) = existing else {
                    return Ok(None);
                };
                let mut entry: StoredChallenge = deserialize_json("corrupt challenge record", &raw)?;
                if entry.expires_at <= now_unix_secs() {
                    return Ok(None);
                }
                if max_attempts > 0 && entry.attempts >= max_attempts {
                    table.remove((kind.as_str(), id.as_str())).map_err(map_storage_err)?;
                    (None, true)
                } else {
                    let next = entry.attempts.saturating_add(1);
                    let snapshot = entry.payload.clone();
                    if max_attempts > 0 && next >= max_attempts {
                        table.remove((kind.as_str(), id.as_str())).map_err(map_storage_err)?;
                    } else {
                        entry.attempts = next;
                        let bytes = serialize_json("challenge record", &entry)?;
                        table.insert((kind.as_str(), id.as_str()), bytes.as_slice()).map_err(map_storage_err)?;
                    }
                    (Some((snapshot, next)), true)
                }
            };
            if dirty {
                write_tx.commit().map_err(map_commit_err)?;
            }
            Ok(result)
        })
        .await
    }

    async fn purge_expired(&self, now_unix: i64) -> Result<u64, AuthError> {
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let count = {
                let mut table = write_tx.open_table(CHALLENGES_TABLE).map_err(map_table_err)?;
                let mut expired_keys: Vec<(String, String)> = Vec::new();
                for entry in table.iter().map_err(map_storage_err)? {
                    let (k, v) = entry.map_err(map_storage_err)?;
                    let ch: StoredChallenge = deserialize_json("corrupt challenge record", v.value())?;
                    if ch.expires_at <= now_unix {
                        let (kind, id) = k.value();
                        expired_keys.push((kind.to_owned(), id.to_owned()));
                    }
                }
                let count = u64::try_from(expired_keys.len()).unwrap_or(u64::MAX);
                for (kind, id) in expired_keys {
                    table.remove((kind.as_str(), id.as_str())).map_err(map_storage_err)?;
                }
                count
            };
            if count > 0 {
                write_tx.commit().map_err(map_commit_err)?;
            }
            Ok(count)
        })
        .await
    }
}

#[cfg(feature = "api-tokens")]
#[async_trait]
impl ApiTokenStore for RedbAuthStore {
    async fn create_api_token(&self, record: ApiTokenRecord) -> Result<(), AuthError> {
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            {
                let mut tokens = write_tx.open_table(API_TOKENS_TABLE).map_err(map_table_err)?;
                let mut by_hash = write_tx.open_table(API_TOKENS_BY_HASH_TABLE).map_err(map_table_err)?;
                if tokens.get(record.id.as_str()).map_err(map_storage_err)?.is_some()
                    || by_hash.get(record.token_hash.as_str()).map_err(map_storage_err)?.is_some()
                {
                    return Err(AuthError::storage("API token already exists"));
                }
                let bytes = serialize_json("api token record", &record)?;
                tokens.insert(record.id.as_str(), bytes.as_slice()).map_err(map_storage_err)?;
                by_hash.insert(record.token_hash.as_str(), record.id.as_str()).map_err(map_storage_err)?;
            }
            write_tx.commit().map_err(map_commit_err)?;
            Ok(())
        })
        .await
    }

    async fn find_api_token_by_hash(&self, token_hash: &str) -> Result<Option<ApiTokenRecord>, AuthError> {
        let token_hash = token_hash.to_owned();
        self.run_blocking(move |db| {
            let read_tx = db.begin_read().map_err(map_tx_err)?;
            let by_hash = read_tx.open_table(API_TOKENS_BY_HASH_TABLE).map_err(map_table_err)?;
            let Some(id_guard) = by_hash.get(token_hash.as_str()).map_err(map_storage_err)? else {
                return Ok(None);
            };
            let tokens = read_tx.open_table(API_TOKENS_TABLE).map_err(map_table_err)?;
            let Some(tok_guard) = tokens.get(id_guard.value()).map_err(map_storage_err)? else {
                return Ok(None);
            };
            deserialize_json("corrupt api token record", tok_guard.value()).map(Some)
        })
        .await
    }

    async fn list_api_tokens_for_user(&self, user_id: &str) -> Result<Vec<ApiTokenRecord>, AuthError> {
        let user_id = user_id.to_owned();
        self.run_blocking(move |db| {
            let read_tx = db.begin_read().map_err(map_tx_err)?;
            let tokens = read_tx.open_table(API_TOKENS_TABLE).map_err(map_table_err)?;
            let mut items = Vec::new();
            for entry in tokens.iter().map_err(map_storage_err)? {
                let (_, val) = entry.map_err(map_storage_err)?;
                let tok: ApiTokenRecord = deserialize_json("corrupt api token record", val.value())?;
                if tok.user_id == user_id {
                    items.push(tok);
                }
            }
            items.sort_by_key(|a| std::cmp::Reverse(a.created_at));
            Ok(items)
        })
        .await
    }

    async fn list_all_api_tokens(&self) -> Result<Vec<ApiTokenRecord>, AuthError> {
        self.run_blocking(move |db| {
            let read_tx = db.begin_read().map_err(map_tx_err)?;
            let tokens = read_tx.open_table(API_TOKENS_TABLE).map_err(map_table_err)?;
            let mut items = Vec::new();
            for entry in tokens.iter().map_err(map_storage_err)? {
                let (_, val) = entry.map_err(map_storage_err)?;
                let tok: ApiTokenRecord = deserialize_json("corrupt api token record", val.value())?;
                items.push(tok);
            }
            items.sort_by_key(|a| std::cmp::Reverse(a.created_at));
            Ok(items)
        })
        .await
    }

    async fn touch_api_token(&self, token_id: &str, last_used_at: i64) -> Result<(), AuthError> {
        let token_id = token_id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let mut updated = false;
            {
                let mut tokens = write_tx.open_table(API_TOKENS_TABLE).map_err(map_table_err)?;
                let existing = tokens.get(token_id.as_str()).map_err(map_storage_err)?.map(|g| g.value().to_vec());
                if let Some(raw) = existing {
                    let mut tok: ApiTokenRecord = deserialize_json("corrupt api token record", &raw)?;
                    tok.last_used_at = Some(last_used_at);
                    let bytes = serialize_json("api token record", &tok)?;
                    tokens.insert(token_id.as_str(), bytes.as_slice()).map_err(map_storage_err)?;
                    updated = true;
                }
            }
            if updated {
                write_tx.commit().map_err(map_commit_err)?;
            }
            Ok(())
        })
        .await
    }

    async fn revoke_api_token(
        &self,
        token_id: &str,
        owner_user_id: Option<&str>,
        revoked_at: i64,
    ) -> Result<Option<ApiTokenRecord>, AuthError> {
        let token_id = token_id.to_owned();
        let owner_user_id = owner_user_id.map(str::to_owned);
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let revoked = {
                let mut tokens = write_tx.open_table(API_TOKENS_TABLE).map_err(map_table_err)?;
                let existing = tokens.get(token_id.as_str()).map_err(map_storage_err)?.map(|g| g.value().to_vec());
                let Some(raw) = existing else {
                    return Ok(None);
                };
                let mut tok: ApiTokenRecord = deserialize_json("corrupt api token record", &raw)?;
                if let Some(owner) = owner_user_id.as_deref()
                    && tok.user_id != owner
                {
                    return Ok(None);
                }
                if tok.revoked_at.is_some() {
                    return Ok(None);
                }
                tok.revoked_at = Some(revoked_at);
                let bytes = serialize_json("api token record", &tok)?;
                tokens.insert(token_id.as_str(), bytes.as_slice()).map_err(map_storage_err)?;
                tok
            };
            write_tx.commit().map_err(map_commit_err)?;
            Ok(Some(revoked))
        })
        .await
    }

    async fn revoke_all_user_api_tokens(&self, user_id: &str, revoked_at: i64) -> Result<u64, AuthError> {
        let user_id = user_id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let count = {
                let mut tokens = write_tx.open_table(API_TOKENS_TABLE).map_err(map_table_err)?;
                let mut to_update = Vec::new();
                for entry in tokens.iter().map_err(map_storage_err)? {
                    let (_, val) = entry.map_err(map_storage_err)?;
                    let mut tok: ApiTokenRecord = deserialize_json("corrupt api token record", val.value())?;
                    if tok.user_id == user_id && tok.revoked_at.is_none() {
                        tok.revoked_at = Some(revoked_at);
                        let bytes = serialize_json("api token record", &tok)?;
                        to_update.push((tok.id, bytes));
                    }
                }
                let count = u64::try_from(to_update.len()).unwrap_or(u64::MAX);
                for (id, bytes) in to_update {
                    tokens.insert(id.as_str(), bytes.as_slice()).map_err(map_storage_err)?;
                }
                count
            };
            if count > 0 {
                write_tx.commit().map_err(map_commit_err)?;
            }
            Ok(count)
        })
        .await
    }
}

#[cfg(feature = "scim")]
#[async_trait]
impl ScimGroupStore for RedbAuthStore {
    async fn create_group(&self, group: ScimGroupRecord) -> Result<(), AuthError> {
        validate_scim_group_record(&group)?;
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            {
                let mut groups = write_tx.open_table(SCIM_GROUPS_TABLE).map_err(map_table_err)?;
                let mut by_name = write_tx.open_table(SCIM_GROUPS_BY_NAME_TABLE).map_err(map_table_err)?;

                let max_groups = u64::try_from(MAX_SCIM_GROUPS).unwrap_or(u64::MAX);
                if groups.len().map_err(map_storage_err)? >= max_groups {
                    return Err(AuthError::storage("scim group store capacity exceeded"));
                }
                if groups.get(group.id.as_str()).map_err(map_storage_err)?.is_some() {
                    return Err(AuthError::storage(format!("scim group id already exists: {}", group.id)));
                }
                let lower = group.display_name.to_lowercase();
                if by_name.get(lower.as_str()).map_err(map_storage_err)?.is_some() {
                    return Err(AuthError::storage(format!(
                        "scim group displayName already exists: {}",
                        group.display_name
                    )));
                }
                let bytes = serialize_json("scim group record", &group)?;
                groups.insert(group.id.as_str(), bytes.as_slice()).map_err(map_storage_err)?;
                by_name.insert(lower.as_str(), group.id.as_str()).map_err(map_storage_err)?;
            }
            write_tx.commit().map_err(map_commit_err)?;
            Ok(())
        })
        .await
    }

    async fn find_group_by_id(&self, id: &str) -> Result<Option<ScimGroupRecord>, AuthError> {
        let id = id.to_owned();
        self.run_blocking(move |db| {
            let read_tx = db.begin_read().map_err(map_tx_err)?;
            let groups = read_tx.open_table(SCIM_GROUPS_TABLE).map_err(map_table_err)?;
            let Some(guard) = groups.get(id.as_str()).map_err(map_storage_err)? else {
                return Ok(None);
            };
            deserialize_json("corrupt scim group record", guard.value()).map(Some)
        })
        .await
    }

    async fn find_group_by_name(&self, display_name: &str) -> Result<Option<ScimGroupRecord>, AuthError> {
        let lower = display_name.to_lowercase();
        self.run_blocking(move |db| {
            let read_tx = db.begin_read().map_err(map_tx_err)?;
            let by_name = read_tx.open_table(SCIM_GROUPS_BY_NAME_TABLE).map_err(map_table_err)?;
            let Some(gid_guard) = by_name.get(lower.as_str()).map_err(map_storage_err)? else {
                return Ok(None);
            };
            let groups = read_tx.open_table(SCIM_GROUPS_TABLE).map_err(map_table_err)?;
            let Some(grp_guard) = groups.get(gid_guard.value()).map_err(map_storage_err)? else {
                return Ok(None);
            };
            deserialize_json("corrupt scim group record", grp_guard.value()).map(Some)
        })
        .await
    }

    async fn list_groups(&self, offset: usize, limit: usize) -> Result<(Vec<ScimGroupRecord>, usize), AuthError> {
        self.run_blocking(move |db| {
            let read_tx = db.begin_read().map_err(map_tx_err)?;
            let groups = read_tx.open_table(SCIM_GROUPS_TABLE).map_err(map_table_err)?;
            let mut all = Vec::new();
            for entry in groups.iter().map_err(map_storage_err)? {
                let (_, val) = entry.map_err(map_storage_err)?;
                let grp: ScimGroupRecord = deserialize_json("corrupt scim group record", val.value())?;
                all.push(grp);
            }
            all.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.id.cmp(&b.id)));
            let total = all.len();
            let page = all.into_iter().skip(offset).take(limit).collect();
            Ok((page, total))
        })
        .await
    }

    async fn update_group(&self, group: ScimGroupRecord) -> Result<(), AuthError> {
        validate_scim_group_record(&group)?;
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            {
                let mut groups = write_tx.open_table(SCIM_GROUPS_TABLE).map_err(map_table_err)?;
                let mut by_name = write_tx.open_table(SCIM_GROUPS_BY_NAME_TABLE).map_err(map_table_err)?;

                let existing_bytes =
                    groups.get(group.id.as_str()).map_err(map_storage_err)?.map(|g| g.value().to_vec());
                let Some(raw) = existing_bytes else {
                    return Err(AuthError::storage(format!("scim group not found: {}", group.id)));
                };
                let old: ScimGroupRecord = deserialize_json("corrupt scim group record", &raw)?;

                let old_lower = old.display_name.to_lowercase();
                let new_lower = group.display_name.to_lowercase();
                if let Some(existing_id) = by_name.get(new_lower.as_str()).map_err(map_storage_err)?
                    && existing_id.value() != group.id
                {
                    return Err(AuthError::storage(format!(
                        "scim group displayName already exists: {}",
                        group.display_name
                    )));
                }
                if old_lower != new_lower {
                    let remove_old = by_name
                        .get(old_lower.as_str())
                        .map_err(map_storage_err)?
                        .is_some_and(|v| v.value() == group.id);
                    if remove_old {
                        by_name.remove(old_lower.as_str()).map_err(map_storage_err)?;
                    }
                    by_name.insert(new_lower.as_str(), group.id.as_str()).map_err(map_storage_err)?;
                }

                let bytes = serialize_json("scim group record", &group)?;
                groups.insert(group.id.as_str(), bytes.as_slice()).map_err(map_storage_err)?;
            }
            write_tx.commit().map_err(map_commit_err)?;
            Ok(())
        })
        .await
    }

    async fn delete_group(&self, id: &str) -> Result<bool, AuthError> {
        let id = id.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let deleted = {
                let mut groups = write_tx.open_table(SCIM_GROUPS_TABLE).map_err(map_table_err)?;
                let mut by_name = write_tx.open_table(SCIM_GROUPS_BY_NAME_TABLE).map_err(map_table_err)?;

                let removed = groups.remove(id.as_str()).map_err(map_storage_err)?.map(|g| g.value().to_vec());
                let Some(bytes) = removed else {
                    return Ok(false);
                };
                let old: ScimGroupRecord = deserialize_json("corrupt scim group record", &bytes)?;
                let lower = old.display_name.to_lowercase();
                let remove_idx = by_name.get(lower.as_str()).map_err(map_storage_err)?.is_some_and(|v| v.value() == id);
                if remove_idx {
                    by_name.remove(lower.as_str()).map_err(map_storage_err)?;
                }
                true
            };
            if deleted {
                write_tx.commit().map_err(map_commit_err)?;
            }
            Ok(deleted)
        })
        .await
    }
}

#[cfg(feature = "webauthn")]
#[async_trait]
impl WebAuthnCredentialStore for RedbAuthStore {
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
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let outcome = {
                let mut creds = write_tx.open_table(WEBAUTHN_CREDENTIALS_TABLE).map_err(map_table_err)?;
                let mut by_user = write_tx.open_table(WEBAUTHN_CREDENTIALS_BY_USER_TABLE).map_err(map_table_err)?;

                if creds.get(cred.credential_id_b64.as_str()).map_err(map_storage_err)?.is_some() {
                    CreateCredentialOutcome::AlreadyExists
                } else {
                    let mut user_count = 0usize;
                    let mut exceeded = cap == 0;
                    if !exceeded {
                        for entry in by_user.range((cred.user_id.as_str(), "")..).map_err(map_storage_err)? {
                            let (k, _) = entry.map_err(map_storage_err)?;
                            if k.value().0 != cred.user_id {
                                break;
                            }
                            user_count += 1;
                            if user_count >= cap {
                                exceeded = true;
                                break;
                            }
                        }
                    }
                    if exceeded {
                        CreateCredentialOutcome::QuotaExceeded
                    } else {
                        let bytes = serialize_json("webauthn credential record", &cred)?;
                        creds.insert(cred.credential_id_b64.as_str(), bytes.as_slice()).map_err(map_storage_err)?;
                        by_user
                            .insert((cred.user_id.as_str(), cred.credential_id_b64.as_str()), ())
                            .map_err(map_storage_err)?;
                        CreateCredentialOutcome::Created
                    }
                }
            };
            if outcome == CreateCredentialOutcome::Created {
                write_tx.commit().map_err(map_commit_err)?;
            }
            Ok(outcome)
        })
        .await
    }

    async fn find_by_credential_id(
        &self,
        credential_id_b64: &str,
    ) -> Result<Option<WebAuthnCredentialRecord>, AuthError> {
        let cid = credential_id_b64.to_owned();
        self.run_blocking(move |db| {
            let read_tx = db.begin_read().map_err(map_tx_err)?;
            let creds = read_tx.open_table(WEBAUTHN_CREDENTIALS_TABLE).map_err(map_table_err)?;
            let Some(guard) = creds.get(cid.as_str()).map_err(map_storage_err)? else {
                return Ok(None);
            };
            deserialize_json("corrupt webauthn credential record", guard.value()).map(Some)
        })
        .await
    }

    async fn list_for_user(&self, user_id: &str) -> Result<Vec<WebAuthnCredentialRecord>, AuthError> {
        let user_id = user_id.to_owned();
        self.run_blocking(move |db| {
            let read_tx = db.begin_read().map_err(map_tx_err)?;
            let by_user = read_tx.open_table(WEBAUTHN_CREDENTIALS_BY_USER_TABLE).map_err(map_table_err)?;
            let creds = read_tx.open_table(WEBAUTHN_CREDENTIALS_TABLE).map_err(map_table_err)?;

            let mut out = Vec::new();
            for entry in by_user.range((user_id.as_str(), "")..).map_err(map_storage_err)? {
                let (k, _) = entry.map_err(map_storage_err)?;
                let (uid, cid) = k.value();
                if uid != user_id {
                    break;
                }
                if let Some(guard) = creds.get(cid).map_err(map_storage_err)? {
                    let rec: WebAuthnCredentialRecord =
                        deserialize_json("corrupt webauthn credential record", guard.value())?;
                    if rec.user_id == user_id {
                        out.push(rec);
                    }
                }
            }
            out.sort_by(|a, b| {
                a.created_at.cmp(&b.created_at).then_with(|| a.credential_id_b64.cmp(&b.credential_id_b64))
            });
            Ok(out)
        })
        .await
    }

    async fn update_sign_count(
        &self,
        credential_id_b64: &str,
        new_sign_count: u32,
        backup_state: bool,
        last_used_at: i64,
    ) -> Result<bool, AuthError> {
        let cid = credential_id_b64.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let updated = {
                let mut creds = write_tx.open_table(WEBAUTHN_CREDENTIALS_TABLE).map_err(map_table_err)?;
                let existing = creds.get(cid.as_str()).map_err(map_storage_err)?.map(|g| g.value().to_vec());
                let Some(raw) = existing else {
                    return Ok(false);
                };
                let mut cred: WebAuthnCredentialRecord = deserialize_json("corrupt webauthn credential record", &raw)?;
                let monotonic_ok = (new_sign_count == 0 && cred.sign_count == 0) || new_sign_count > cred.sign_count;
                if !monotonic_ok {
                    return Ok(false);
                }
                cred.sign_count = new_sign_count;
                cred.backup_state = backup_state;
                cred.last_used_at = Some(last_used_at);
                let bytes = serialize_json("webauthn credential record", &cred)?;
                creds.insert(cid.as_str(), bytes.as_slice()).map_err(map_storage_err)?;
                true
            };
            if updated {
                write_tx.commit().map_err(map_commit_err)?;
            }
            Ok(updated)
        })
        .await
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
        let user_id = user_id.to_owned();
        let cid = credential_id_b64.to_owned();
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            let outcome = {
                let mut creds = write_tx.open_table(WEBAUTHN_CREDENTIALS_TABLE).map_err(map_table_err)?;
                let mut by_user = write_tx.open_table(WEBAUTHN_CREDENTIALS_BY_USER_TABLE).map_err(map_table_err)?;
                let existing = creds.get(cid.as_str()).map_err(map_storage_err)?.map(|g| g.value().to_vec());
                let Some(raw) = existing else {
                    return Ok(DeleteCredentialOutcome::NotFound);
                };
                let cred: WebAuthnCredentialRecord = deserialize_json("corrupt webauthn credential record", &raw)?;
                if cred.user_id != user_id {
                    return Ok(DeleteCredentialOutcome::NotFound);
                }
                if min_remaining > 0 {
                    let mut owned_count = 0usize;
                    for entry in by_user.range((user_id.as_str(), "")..).map_err(map_storage_err)? {
                        let (k, _) = entry.map_err(map_storage_err)?;
                        if k.value().0 != user_id {
                            break;
                        }
                        owned_count += 1;
                    }
                    if owned_count <= min_remaining {
                        return Ok(DeleteCredentialOutcome::BelowMinimum);
                    }
                }
                creds.remove(cid.as_str()).map_err(map_storage_err)?;
                by_user.remove((user_id.as_str(), cid.as_str())).map_err(map_storage_err)?;
                DeleteCredentialOutcome::Deleted
            };
            if outcome == DeleteCredentialOutcome::Deleted {
                write_tx.commit().map_err(map_commit_err)?;
            }
            Ok(outcome)
        })
        .await
    }
}

#[async_trait]
impl AuditSink for RedbAuthStore {
    async fn emit(&self, event: AuditEvent) -> Result<(), AuthError> {
        self.run_blocking(move |db| {
            let write_tx = db.begin_write().map_err(map_tx_err)?;
            {
                let mut table = write_tx.open_table(AUDIT_LOG_TABLE).map_err(map_table_err)?;
                let next_seq = match table.last().map_err(map_storage_err)? {
                    Some((k, _)) => {
                        k.value().checked_add(1).ok_or_else(|| AuthError::storage("audit log sequence overflow"))?
                    }
                    None => 1,
                };
                let bytes = serialize_json("audit event", &event)?;
                table.insert(next_seq, bytes.as_slice()).map_err(map_storage_err)?;
            }
            write_tx.commit().map_err(map_commit_err)?;
            Ok(())
        })
        .await
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_internal_state() {
        let store = RedbAuthStore::in_memory().unwrap();
        let dbg = format!("{store:?}");
        assert!(dbg.contains("RedbAuthStore"));
    }
}
