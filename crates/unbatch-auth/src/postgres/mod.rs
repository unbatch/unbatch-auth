use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod, Runtime, Timeouts};
use serde_json::Value;
use tokio::task::JoinHandle;
use tokio_postgres::config::SslMode;
use tokio_postgres::{AsyncMessage, Config as PgConfig, NoTls, Row};
use tokio_postgres_rustls::MakeRustlsConnect;

#[cfg(feature = "api-tokens")]
use crate::api_tokens::{ApiTokenRecord, ApiTokenStore};
use crate::audit::{AuditEvent, AuditSink};
use crate::cache::SessionCache;
use crate::crypto::now_unix_secs;
use crate::error::AuthError;
use crate::principal::{Principal, SessionRecord, UserRecord};
#[cfg(feature = "webauthn")]
use crate::providers::webauthn::{
    CoseAlgorithm, CreateCredentialOutcome, DeleteCredentialOutcome, MAX_WEBAUTHN_CREDENTIALS_PER_USER_HARD,
    WebAuthnCredentialRecord, WebAuthnCredentialStore, validate_webauthn_credential_record,
};
#[cfg(feature = "scim")]
use crate::scim::{MAX_SCIM_GROUPS, ScimGroupRecord, ScimGroupStore, validate_scim_group_record};
use crate::store::{ChallengeRecord, ChallengeStore, SessionStore, UserStore};
use crate::tls::build_rustls_client_config;

/// Reference SQL migration (`migrations/0001_init_auth.sql`) embedded at compile time.
pub const INIT_MIGRATION_SQL: &str = include_str!("../../migrations/0001_init_auth.sql");

/// Hardening SQL migration (`migrations/0002_audit_append_only_and_indexes.sql`) embedded at
/// compile time: enforces append-only `auth_audit_log` immutability via trigger and adds the
/// partial `idx_auth_sessions_revoked` index.
pub const AUDIT_APPEND_ONLY_MIGRATION_SQL: &str =
    include_str!("../../migrations/0002_audit_append_only_and_indexes.sql");

/// Additive SQL migration (`migrations/0003_scim_and_webauthn.sql`) embedded at compile time:
/// creates `auth_scim_groups`, `auth_scim_group_members`, and `auth_webauthn_credentials`
/// with case-insensitive group uniqueness, FK cascades, and `u32`-range `sign_count` constraints.
pub const SCIM_AND_WEBAUTHN_MIGRATION_SQL: &str = include_str!("../../migrations/0003_scim_and_webauthn.sql");

/// Advisory transaction lock key serializing concurrent replica `run_migrations()` calls.
const MIGRATION_ADVISORY_LOCK_KEY: i64 = 78_945_612_301;
/// Advisory transaction lock key serializing `MAX_SCIM_GROUPS` capacity checks in `PgAuthStore::create_group`.
#[cfg(feature = "scim")]
const SCIM_GROUPS_CAP_LOCK_KEY: i64 = 78_945_612_302;

/// PostgreSQL implementation of [`UserStore`], [`SessionStore`], [`ChallengeStore`],
/// and durable append-only [`AuditSink`].
#[derive(Clone)]
pub struct PgAuthStore {
    pool: Pool,
}

impl std::fmt::Debug for PgAuthStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgAuthStore").finish_non_exhaustive()
    }
}

/// Maps standard libpq `sslmode=verify-full` and `sslmode=verify-ca` to `sslmode=require`
/// so `tokio-postgres 0.7` accepts standard enterprise/Kubernetes PostgreSQL URLs while
/// delegating full certificate chain and hostname verification to `rustls`.
#[must_use]
pub fn normalize_pg_sslmode(url: &str) -> String {
    if url.contains("://") {
        let Some(q) = url.find('?') else {
            return url.to_owned();
        };
        let (prefix, after_q) = url.split_at(q + 1);
        let (query, frag) = match after_q.find('#') {
            Some(h) => after_q.split_at(h),
            None => (after_q, ""),
        };
        let mut out = String::with_capacity(url.len());
        out.push_str(prefix);
        for (i, part) in query.split('&').enumerate() {
            if i > 0 {
                out.push('&');
            }
            if let Some((k, v)) = part.split_once('=')
                && k.eq_ignore_ascii_case("sslmode")
                && (v.eq_ignore_ascii_case("verify-full") || v.eq_ignore_ascii_case("verify-ca"))
            {
                out.push_str(k);
                out.push_str("=require");
            } else {
                out.push_str(part);
            }
        }
        out.push_str(frag);
        out
    } else {
        url.split_whitespace()
            .map(|tok| {
                if let Some((k, v)) = tok.split_once('=')
                    && k.eq_ignore_ascii_case("sslmode")
                    && (v.eq_ignore_ascii_case("verify-full") || v.eq_ignore_ascii_case("verify-ca"))
                {
                    format!("{k}=require")
                } else {
                    tok.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
}

impl PgAuthStore {
    /// Connects to PostgreSQL using a connection URL (`postgres://...`).
    ///
    /// Security invariants:
    /// - Accepts standard libpq `sslmode=verify-full` and `sslmode=verify-ca` (normalizing to
    ///   `SslMode::Require` over `rustls` which validates chain + hostname).
    /// - When `use_tls == true`: rejects `sslmode=disable` in the URL and forces `SslMode::Require`
    ///   (eliminating MITM plaintext downgrade under `tokio-postgres`'s default `SslMode::Prefer`).
    /// - When `use_tls == false`: rejects `sslmode=require`/`verify-ca`/`verify-full` in the URL.
    /// - Configures pool `wait`/`create`/`recycle` timeouts with `Runtime::Tokio1` and a default
    ///   10s TCP `connect_timeout`.
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if the URL or TLS settings are invalid, or [`AuthError::Storage`]
    /// if constructing the connection pool fails.
    pub fn connect(
        database_url: &str,
        use_tls: bool,
        extra_ca_pem: Option<&str>,
        max_pool_size: usize,
    ) -> Result<Self, AuthError> {
        let normalized_url = normalize_pg_sslmode(database_url);
        let mut pg_cfg: PgConfig = normalized_url
            .parse()
            .map_err(|e| AuthError::config_with_source("invalid PostgreSQL connection URL", e))?;

        if pg_cfg.get_connect_timeout().is_none() {
            pg_cfg.connect_timeout(Duration::from_secs(10));
        }

        let timeouts = Timeouts {
            wait: Some(Duration::from_secs(5)),
            create: Some(Duration::from_secs(10)),
            recycle: Some(Duration::from_secs(5)),
        };
        let mgr_cfg = ManagerConfig { recycling_method: RecyclingMethod::Fast };

        let pool = if use_tls {
            if pg_cfg.get_ssl_mode() == SslMode::Disable {
                return Err(AuthError::config(
                    "PostgreSQL URL sets sslmode=disable while use_tls=true; refusing plaintext downgrade",
                ));
            }
            // Upgrade default `SslMode::Prefer` to strict `SslMode::Require` so MITM cannot force plaintext.
            pg_cfg.ssl_mode(SslMode::Require);
            let rustls_cfg = build_rustls_client_config(extra_ca_pem)?;
            let tls = MakeRustlsConnect::new(rustls_cfg);
            let mgr = Manager::from_config(pg_cfg, tls, mgr_cfg);
            Pool::builder(mgr)
                .runtime(Runtime::Tokio1)
                .timeouts(timeouts)
                .max_size(max_pool_size.max(1))
                .build()
                .map_err(|e| AuthError::storage_with_source("failed to build PG TLS pool", e))?
        } else {
            if pg_cfg.get_ssl_mode() == SslMode::Require {
                return Err(AuthError::config("PostgreSQL URL requires TLS (sslmode=require) while use_tls=false"));
            }
            let mgr = Manager::from_config(pg_cfg, NoTls, mgr_cfg);
            Pool::builder(mgr)
                .runtime(Runtime::Tokio1)
                .timeouts(timeouts)
                .max_size(max_pool_size.max(1))
                .build()
                .map_err(|e| AuthError::storage_with_source("failed to build PG pool", e))?
        };
        Ok(Self { pool })
    }

    /// Creates a `PgAuthStore` from an existing `deadpool_postgres::Pool`.
    #[must_use]
    pub fn from_pool(pool: Pool) -> Self {
        Self { pool }
    }

    /// Applies the embedded schema migrations (`0001_init_auth.sql`,
    /// `0002_audit_append_only_and_indexes.sql`, and `0003_scim_and_webauthn.sql`) idempotently
    /// inside a transaction serialized with `pg_advisory_xact_lock` (safe for concurrent replica startups).
    ///
    /// # Errors
    /// Returns [`AuthError::Storage`] if acquiring a connection or executing a migration fails.
    pub async fn run_migrations(&self) -> Result<(), AuthError> {
        let mut client = self.pool.get().await.map_err(|e| AuthError::storage_with_source("pg pool error", e))?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_ADVISORY_LOCK_KEY]).await.map_err(map_pg_err)?;
        for sql in [INIT_MIGRATION_SQL, AUDIT_APPEND_ONLY_MIGRATION_SQL, SCIM_AND_WEBAUTHN_MIGRATION_SQL] {
            tx.batch_execute(sql).await.map_err(|e| AuthError::storage_with_source("pg migration failed", e))?;
        }
        tx.commit().await.map_err(map_pg_err)?;
        Ok(())
    }

    /// Broadcasts a single session-token cache invalidation (`t:<token_hash>`) via `pg_notify`
    /// so sibling HA replicas listening on `channel` evict the entry immediately.
    ///
    /// # Errors
    /// Returns [`AuthError::Storage`] if acquiring a connection or executing `pg_notify` fails.
    pub async fn notify_invalidate_token(&self, channel: &str, token_hash: &str) -> Result<(), AuthError> {
        let client = self.client().await?;
        let payload = format!("t:{token_hash}");
        client.execute("SELECT pg_notify($1, $2)", &[&channel, &payload]).await.map_err(map_pg_err)?;
        Ok(())
    }

    /// Broadcasts a per-user cache invalidation (`u:<user_id>`) via `pg_notify`
    /// so sibling HA replicas listening on `channel` evict all sessions for `user_id`.
    ///
    /// # Errors
    /// Returns [`AuthError::Storage`] if acquiring a connection or executing `pg_notify` fails.
    pub async fn notify_invalidate_user(&self, channel: &str, user_id: &str) -> Result<(), AuthError> {
        let client = self.client().await?;
        let payload = format!("u:{user_id}");
        client.execute("SELECT pg_notify($1, $2)", &[&channel, &payload]).await.map_err(map_pg_err)?;
        Ok(())
    }

    /// Broadcasts a single session-ID cache invalidation (`s:<session_id>`) via `pg_notify`
    /// so sibling HA replicas listening on `channel` evict the session entry immediately.
    ///
    /// # Errors
    /// Returns [`AuthError::Storage`] if acquiring a connection or executing `pg_notify` fails.
    pub async fn notify_invalidate_session(&self, channel: &str, session_id: &str) -> Result<(), AuthError> {
        let client = self.client().await?;
        let payload = format!("s:{session_id}");
        client.execute("SELECT pg_notify($1, $2)", &[&channel, &payload]).await.map_err(map_pg_err)?;
        Ok(())
    }

    async fn client(&self) -> Result<deadpool_postgres::Object, AuthError> {
        self.pool.get().await.map_err(|e| AuthError::storage_with_source("pg pool error", e))
    }
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

const PG_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const PG_LISTEN_TIMEOUT: Duration = Duration::from_secs(10);
const PG_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
const PG_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(5);

/// Spawns a resilient background PostgreSQL `LISTEN` subscriber that automatically reconnects
/// with exponential backoff, enforces TCP keepalives + periodic `SELECT 1` heartbeats, clears
/// `cache` across disconnect/reconnect boundaries so revoked sessions never linger across DB
/// blips, and evicts entries from `cache` on every `u:<user_id>`, `t:<token_hash>`, or
/// `s:<session_id>` notification delivered to `channel`.
///
/// Aborting the returned [`JoinHandle`] terminates the inner connection driver task immediately.
///
/// # Errors
/// Returns [`AuthError::Config`] if `channel` is not a valid ASCII identifier (`[A-Za-z0-9_]+`)
/// or if `database_url` / TLS configuration is invalid.
#[expect(clippy::too_many_lines, reason = "resilient PG LISTEN reconnect, heartbeat, and invalidation loop")]
pub fn spawn_pg_cache_invalidation_listener(
    database_url: &str,
    use_tls: bool,
    extra_ca_pem: Option<&str>,
    channel: &str,
    cache: Arc<SessionCache>,
) -> Result<JoinHandle<()>, AuthError> {
    if channel.is_empty() || channel.len() > 63 || !channel.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(AuthError::config("PostgreSQL LISTEN channel must be 1..=63 ASCII alphanumeric/'_' characters"));
    }
    let normalized = normalize_pg_sslmode(database_url);
    let mut pg_cfg: PgConfig =
        normalized.parse().map_err(|e| AuthError::config_with_source("invalid PostgreSQL connection URL", e))?;
    if pg_cfg.get_application_name().is_none() {
        pg_cfg.application_name("unbatch-auth-listen");
    }
    if pg_cfg.get_connect_timeout().is_none() {
        pg_cfg.connect_timeout(Duration::from_secs(10));
    }
    pg_cfg.keepalives(true);
    pg_cfg.keepalives_idle(Duration::from_secs(30));
    let tls_cfg = if use_tls {
        if pg_cfg.get_ssl_mode() == SslMode::Disable {
            return Err(AuthError::config(
                "PostgreSQL URL sets sslmode=disable while use_tls=true; refusing plaintext downgrade",
            ));
        }
        pg_cfg.ssl_mode(SslMode::Require);
        Some(build_rustls_client_config(extra_ca_pem)?)
    } else {
        if pg_cfg.get_ssl_mode() == SslMode::Require {
            return Err(AuthError::config("PostgreSQL URL requires TLS while use_tls=false"));
        }
        None
    };

    let channel_owned = channel.to_owned();
    let listen_sql = format!(r#"LISTEN "{channel}""#);
    Ok(tokio::spawn(async move {
        let mut backoff = Duration::from_millis(250);
        loop {
            let connected = if let Some(rustls_cfg) = &tls_cfg {
                let tls = MakeRustlsConnect::new(rustls_cfg.clone());
                match tokio::time::timeout(PG_CONNECT_TIMEOUT, pg_cfg.connect(tls)).await {
                    Ok(Ok((client, mut conn))) => {
                        let c = Arc::clone(&cache);
                        let ch = channel_owned.clone();
                        let driver = AbortOnDrop(tokio::spawn(async move {
                            while let Some(msg) = std::future::poll_fn(|cx| conn.poll_message(cx)).await {
                                match msg {
                                    Ok(AsyncMessage::Notification(n)) => apply_cache_invalidation(&c, n.payload()),
                                    Ok(_) => {}
                                    Err(err) => {
                                        tracing::warn!(
                                            channel = %ch,
                                            error = %err,
                                            "PostgreSQL LISTEN TLS connection stream error"
                                        );
                                        break;
                                    }
                                }
                            }
                        }));
                        Some((client, driver))
                    }
                    Ok(Err(err)) => {
                        tracing::warn!(
                            channel = %channel_owned,
                            error = %err,
                            "PostgreSQL LISTEN TLS connect failed; retrying"
                        );
                        None
                    }
                    Err(_) => {
                        tracing::warn!(
                            channel = %channel_owned,
                            "PostgreSQL LISTEN TLS connect/handshake timed out; retrying"
                        );
                        None
                    }
                }
            } else {
                match tokio::time::timeout(PG_CONNECT_TIMEOUT, pg_cfg.connect(NoTls)).await {
                    Ok(Ok((client, mut conn))) => {
                        let c = Arc::clone(&cache);
                        let ch = channel_owned.clone();
                        let driver = AbortOnDrop(tokio::spawn(async move {
                            while let Some(msg) = std::future::poll_fn(|cx| conn.poll_message(cx)).await {
                                match msg {
                                    Ok(AsyncMessage::Notification(n)) => apply_cache_invalidation(&c, n.payload()),
                                    Ok(_) => {}
                                    Err(err) => {
                                        tracing::warn!(
                                            channel = %ch,
                                            error = %err,
                                            "PostgreSQL LISTEN connection stream error"
                                        );
                                        break;
                                    }
                                }
                            }
                        }));
                        Some((client, driver))
                    }
                    Ok(Err(err)) => {
                        tracing::warn!(
                            channel = %channel_owned,
                            error = %err,
                            "PostgreSQL LISTEN connect failed; retrying"
                        );
                        None
                    }
                    Err(_) => {
                        tracing::warn!(
                            channel = %channel_owned,
                            "PostgreSQL LISTEN connect/handshake timed out; retrying"
                        );
                        None
                    }
                }
            };

            if let Some((client, mut driver)) = connected {
                match tokio::time::timeout(PG_LISTEN_TIMEOUT, client.batch_execute(&listen_sql)).await {
                    Ok(Ok(())) => {
                        // Clear cache once LISTEN is active so no invalidations missed during
                        // initial connect or reconnect downtime can leave stale entries behind.
                        cache.clear();
                        backoff = Duration::from_millis(250);
                        loop {
                            match tokio::time::timeout(PG_HEARTBEAT_INTERVAL, &mut driver.0).await {
                                Ok(_) => {
                                    tracing::warn!(
                                        channel = %channel_owned,
                                        "PostgreSQL LISTEN connection closed; clearing cache and reconnecting"
                                    );
                                    break;
                                }
                                Err(_) => {
                                    match tokio::time::timeout(PG_HEARTBEAT_TIMEOUT, client.simple_query("SELECT 1"))
                                        .await
                                    {
                                        Ok(Ok(_)) => {}
                                        Ok(Err(err)) => {
                                            tracing::warn!(
                                                channel = %channel_owned,
                                                error = %err,
                                                "PostgreSQL LISTEN heartbeat failed; clearing cache and reconnecting"
                                            );
                                            break;
                                        }
                                        Err(_) => {
                                            tracing::warn!(
                                                channel = %channel_owned,
                                                "PostgreSQL LISTEN heartbeat timed out; clearing cache and reconnecting"
                                            );
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        cache.clear();
                    }
                    Ok(Err(err)) => {
                        tracing::warn!(
                            channel = %channel_owned,
                            error = %err,
                            "PostgreSQL LISTEN command failed; clearing cache and reconnecting"
                        );
                        cache.clear();
                    }
                    Err(_) => {
                        tracing::warn!(
                            channel = %channel_owned,
                            "PostgreSQL LISTEN command timed out; clearing cache and reconnecting"
                        );
                        cache.clear();
                    }
                }
            } else {
                cache.clear();
            }
            tokio::time::sleep(backoff).await;
            backoff = backoff.saturating_mul(2).min(Duration::from_secs(5));
        }
    }))
}

fn apply_cache_invalidation(cache: &SessionCache, payload: &str) {
    if let Some(user_id) = payload.strip_prefix("u:")
        && !user_id.is_empty()
    {
        cache.invalidate_user(user_id);
    } else if let Some(token_hash) = payload.strip_prefix("t:")
        && !token_hash.is_empty()
    {
        cache.invalidate_token(token_hash);
    } else if let Some(session_id) = payload.strip_prefix("s:")
        && !session_id.is_empty()
    {
        cache.invalidate_session_id(session_id);
    }
}

fn map_pg_err(e: tokio_postgres::Error) -> AuthError {
    AuthError::storage_with_source(format!("postgres error: {e}"), e)
}

fn map_json_err(label: &str, e: serde_json::Error) -> AuthError {
    AuthError::storage_with_source(format!("{label}: {e}"), e)
}

fn row_to_user(row: &Row) -> Result<UserRecord, AuthError> {
    let groups_val: Value = row.try_get("groups_json").map_err(map_pg_err)?;
    let roles_val: Value = row.try_get("roles_json").map_err(map_pg_err)?;
    let attrs_val: Value = row.try_get("attrs_json").map_err(map_pg_err)?;
    let rec_val: Value = row.try_get("recovery_hashes_json").map_err(map_pg_err)?;

    let groups: BTreeSet<String> =
        serde_json::from_value(groups_val).map_err(|e| map_json_err("corrupt groups_json", e))?;
    let roles: BTreeSet<String> =
        serde_json::from_value(roles_val).map_err(|e| map_json_err("corrupt roles_json", e))?;
    let attributes: BTreeMap<String, String> =
        serde_json::from_value(attrs_val).map_err(|e| map_json_err("corrupt attrs_json", e))?;
    let recovery_hashes: Vec<String> =
        serde_json::from_value(rec_val).map_err(|e| map_json_err("corrupt recovery_hashes_json", e))?;

    let failed: i32 = row.try_get("failed_attempts").map_err(map_pg_err)?;
    Ok(UserRecord {
        id: row.try_get("id").map_err(map_pg_err)?,
        username: row.try_get("username").map_err(map_pg_err)?,
        email: row.try_get("email").map_err(map_pg_err)?,
        display_name: row.try_get("display_name").map_err(map_pg_err)?,
        password_hash: row.try_get("password_hash").map_err(map_pg_err)?,
        external_provider: row.try_get("external_provider").map_err(map_pg_err)?,
        external_sub: row.try_get("external_sub").map_err(map_pg_err)?,
        groups,
        roles,
        attributes,
        totp_secret_enc: row.try_get("totp_secret_enc").map_err(map_pg_err)?,
        totp_enabled: row.try_get("totp_enabled").map_err(map_pg_err)?,
        totp_last_step: row.try_get("totp_last_step").map_err(map_pg_err)?,
        recovery_hashes,
        must_change_password: row.try_get("must_change_password").map_err(map_pg_err)?,
        disabled: row.try_get("disabled").map_err(map_pg_err)?,
        failed_attempts: u32::try_from(failed).unwrap_or(0),
        locked_until: row.try_get("locked_until").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_session(row: &Row) -> Result<SessionRecord, AuthError> {
    let principal_val: Value = row.try_get("principal_json").map_err(map_pg_err)?;
    let principal_snapshot: Principal =
        serde_json::from_value(principal_val).map_err(|e| map_json_err("corrupt principal_json", e))?;
    let session_attrs_val: Value = row.try_get("session_attrs_json").map_err(map_pg_err)?;
    let session_attributes: BTreeMap<String, String> =
        serde_json::from_value(session_attrs_val).map_err(|e| map_json_err("corrupt session_attrs_json", e))?;
    Ok(SessionRecord {
        session_id: row.try_get("id").map_err(map_pg_err)?,
        token_hash: row.try_get("token_hash").map_err(map_pg_err)?,
        user_id: row.try_get("user_id").map_err(map_pg_err)?,
        principal_snapshot,
        session_attributes,
        provider_name: row.try_get("provider_name").map_err(map_pg_err)?,
        session_secret_enc: row.try_get("session_secret_enc").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        last_seen_at: row.try_get("last_seen_at").map_err(map_pg_err)?,
        idle_expires_at: row.try_get("idle_expires_at").map_err(map_pg_err)?,
        absolute_expires_at: row.try_get("absolute_expires_at").map_err(map_pg_err)?,
        revoked_at: row.try_get("revoked_at").map_err(map_pg_err)?,
        ip_addr: row.try_get("ip_addr").map_err(map_pg_err)?,
        user_agent: row.try_get("user_agent").map_err(map_pg_err)?,
    })
}

macro_rules! user_select_cols {
    () => {
        "id, username, email, display_name, password_hash, external_provider, external_sub, \
         groups_json, roles_json, attrs_json, totp_secret_enc, totp_enabled, totp_last_step, \
         recovery_hashes_json, must_change_password, disabled, failed_attempts, locked_until, \
         created_at, updated_at"
    };
}

#[async_trait]
impl UserStore for PgAuthStore {
    async fn find_by_id(&self, user_id: &str) -> Result<Option<UserRecord>, AuthError> {
        let client = self.client().await?;
        let row = client
            .query_opt(concat!("SELECT ", user_select_cols!(), " FROM auth_users WHERE id = $1"), &[&user_id])
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_user).transpose()
    }

    async fn find_by_username(&self, username: &str) -> Result<Option<UserRecord>, AuthError> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                concat!("SELECT ", user_select_cols!(), " FROM auth_users WHERE LOWER(username) = LOWER($1)"),
                &[&username],
            )
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_user).transpose()
    }

    async fn find_by_external_sub(&self, provider: &str, sub: &str) -> Result<Option<UserRecord>, AuthError> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                concat!(
                    "SELECT ",
                    user_select_cols!(),
                    " FROM auth_users WHERE external_provider = $1 AND external_sub = $2"
                ),
                &[&provider, &sub],
            )
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_user).transpose()
    }

    async fn find_by_attribute(&self, key: &str, value: &str) -> Result<Option<UserRecord>, AuthError> {
        let client = self.client().await?;
        // Uses GIN-indexable JSONB containment `@>`; LIMIT 2 enforces fail-closed uniqueness.
        let mut needle = serde_json::Map::new();
        needle.insert(key.to_owned(), Value::String(value.to_owned()));
        let needle_val = Value::Object(needle);
        let rows = client
            .query(
                concat!("SELECT ", user_select_cols!(), " FROM auth_users WHERE attrs_json @> $1 LIMIT 2"),
                &[&needle_val],
            )
            .await
            .map_err(map_pg_err)?;
        if rows.len() > 1 {
            return Err(AuthError::storage(format!("ambiguous user lookup: multiple users match attribute '{key}'")));
        }
        rows.first().map(row_to_user).transpose()
    }

    async fn create_user(&self, user: UserRecord) -> Result<(), AuthError> {
        let client = self.client().await?;
        let groups = serde_json::to_value(&user.groups).map_err(|e| map_json_err("serialize groups", e))?;
        let roles = serde_json::to_value(&user.roles).map_err(|e| map_json_err("serialize roles", e))?;
        let attrs = serde_json::to_value(&user.attributes).map_err(|e| map_json_err("serialize attrs", e))?;
        let rec = serde_json::to_value(&user.recovery_hashes).map_err(|e| map_json_err("serialize recovery", e))?;
        let failed = i32::try_from(user.failed_attempts).unwrap_or(i32::MAX);

        client
            .execute(
                "INSERT INTO auth_users (
                    id, username, email, display_name, password_hash, external_provider, external_sub,
                    groups_json, roles_json, attrs_json, totp_secret_enc, totp_enabled, totp_last_step,
                    recovery_hashes_json, must_change_password, disabled, failed_attempts, locked_until,
                    created_at, updated_at
                ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)",
                &[
                    &user.id,
                    &user.username,
                    &user.email,
                    &user.display_name,
                    &user.password_hash,
                    &user.external_provider,
                    &user.external_sub,
                    &groups,
                    &roles,
                    &attrs,
                    &user.totp_secret_enc,
                    &user.totp_enabled,
                    &user.totp_last_step,
                    &rec,
                    &user.must_change_password,
                    &user.disabled,
                    &failed,
                    &user.locked_until,
                    &user.created_at,
                    &user.updated_at,
                ],
            )
            .await
            .map_err(map_pg_err)?;
        Ok(())
    }

    async fn update_user(&self, user: UserRecord) -> Result<(), AuthError> {
        let client = self.client().await?;
        let groups = serde_json::to_value(&user.groups).map_err(|e| map_json_err("serialize groups", e))?;
        let roles = serde_json::to_value(&user.roles).map_err(|e| map_json_err("serialize roles", e))?;
        let attrs = serde_json::to_value(&user.attributes).map_err(|e| map_json_err("serialize attrs", e))?;
        let rec = serde_json::to_value(&user.recovery_hashes).map_err(|e| map_json_err("serialize recovery", e))?;
        let failed = i32::try_from(user.failed_attempts).unwrap_or(i32::MAX);
        let now = now_unix_secs();

        let rows = client
            .execute(
                "UPDATE auth_users SET
                    username=$2, email=$3, display_name=$4, password_hash=$5,
                    external_provider=$6, external_sub=$7, groups_json=$8, roles_json=$9,
                    attrs_json=$10, totp_secret_enc=$11, totp_enabled=$12, totp_last_step=$13,
                    recovery_hashes_json=$14, must_change_password=$15, disabled=$16,
                    failed_attempts=$17, locked_until=$18, updated_at=$19
                 WHERE id = $1",
                &[
                    &user.id,
                    &user.username,
                    &user.email,
                    &user.display_name,
                    &user.password_hash,
                    &user.external_provider,
                    &user.external_sub,
                    &groups,
                    &roles,
                    &attrs,
                    &user.totp_secret_enc,
                    &user.totp_enabled,
                    &user.totp_last_step,
                    &rec,
                    &user.must_change_password,
                    &user.disabled,
                    &failed,
                    &user.locked_until,
                    &now,
                ],
            )
            .await
            .map_err(map_pg_err)?;
        if rows == 0 {
            return Err(AuthError::storage(format!("user not found: {}", user.id)));
        }
        Ok(())
    }

    async fn set_user_disabled(&self, user_id: &str, disabled: bool) -> Result<(), AuthError> {
        let client = self.client().await?;
        let now = now_unix_secs();
        let rows = client
            .execute("UPDATE auth_users SET disabled = $2, updated_at = $3 WHERE id = $1", &[&user_id, &disabled, &now])
            .await
            .map_err(map_pg_err)?;
        if rows == 0 {
            return Err(AuthError::storage(format!("user not found: {user_id}")));
        }
        Ok(())
    }

    async fn update_user_roles_groups_attrs(
        &self,
        user_id: &str,
        roles: BTreeSet<String>,
        groups: BTreeSet<String>,
        attributes: BTreeMap<String, String>,
    ) -> Result<(), AuthError> {
        let client = self.client().await?;
        let roles_val = serde_json::to_value(&roles).map_err(|e| map_json_err("serialize roles", e))?;
        let groups_val = serde_json::to_value(&groups).map_err(|e| map_json_err("serialize groups", e))?;
        let attrs_val = serde_json::to_value(&attributes).map_err(|e| map_json_err("serialize attrs", e))?;
        let now = now_unix_secs();
        let rows = client
            .execute(
                "UPDATE auth_users SET roles_json = $2, groups_json = $3, attrs_json = $4, updated_at = $5 WHERE id = $1",
                &[&user_id, &roles_val, &groups_val, &attrs_val, &now],
            )
            .await
            .map_err(map_pg_err)?;
        if rows == 0 {
            return Err(AuthError::storage(format!("user not found: {user_id}")));
        }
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
        let client = self.client().await?;
        let groups_val = serde_json::to_value(&groups).map_err(|e| map_json_err("serialize groups", e))?;
        let attrs_val = serde_json::to_value(&attributes).map_err(|e| map_json_err("serialize attrs", e))?;
        let now = now_unix_secs();

        let row = client
            .query_opt(
                concat!(
                    "UPDATE auth_users
                     SET display_name = COALESCE($2, display_name),
                         email = COALESCE($3, email),
                         groups_json = $4,
                         attrs_json = (attrs_json - $5::text[]) || $6,
                         updated_at = $7
                     WHERE id = $1 AND disabled = FALSE
                     RETURNING ",
                    user_select_cols!()
                ),
                &[&user_id, &display_name, &email, &groups_val, &managed_attr_keys, &attrs_val, &now],
            )
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_user).transpose()
    }

    async fn update_password_hash(&self, user_id: &str, password_hash: String) -> Result<(), AuthError> {
        let client = self.client().await?;
        let now = now_unix_secs();
        let rows = client
            .execute(
                "UPDATE auth_users SET password_hash = $2, updated_at = $3 WHERE id = $1",
                &[&user_id, &password_hash, &now],
            )
            .await
            .map_err(map_pg_err)?;
        if rows == 0 {
            return Err(AuthError::storage(format!("user not found: {user_id}")));
        }
        Ok(())
    }

    async fn update_password_and_clear_must_change(
        &self,
        user_id: &str,
        password_hash: String,
    ) -> Result<(), AuthError> {
        let client = self.client().await?;
        let now = now_unix_secs();
        let rows = client
            .execute(
                "UPDATE auth_users
                 SET password_hash = $2,
                     must_change_password = FALSE,
                     failed_attempts = 0,
                     locked_until = NULL,
                     updated_at = $3
                 WHERE id = $1",
                &[&user_id, &password_hash, &now],
            )
            .await
            .map_err(map_pg_err)?;
        if rows == 0 {
            return Err(AuthError::storage(format!("user not found: {user_id}")));
        }
        Ok(())
    }

    async fn has_user_with_role(&self, role: &str) -> Result<bool, AuthError> {
        let client = self.client().await?;
        let row = client
            .query_one(
                "SELECT EXISTS(
                    SELECT 1 FROM auth_users
                    WHERE EXISTS (
                        SELECT 1 FROM jsonb_array_elements_text(roles_json) AS r
                        WHERE LOWER(r) = LOWER($1)
                    )
                 )",
                &[&role],
            )
            .await
            .map_err(map_pg_err)?;
        row.try_get(0).map_err(map_pg_err)
    }

    async fn clear_totp(&self, user_id: &str) -> Result<(), AuthError> {
        let client = self.client().await?;
        let now = now_unix_secs();
        let rows = client
            .execute(
                "UPDATE auth_users
                 SET totp_enabled = FALSE,
                     totp_secret_enc = NULL,
                     totp_last_step = NULL,
                     recovery_hashes_json = '[]'::jsonb,
                     updated_at = $2
                 WHERE id = $1",
                &[&user_id, &now],
            )
            .await
            .map_err(map_pg_err)?;
        if rows == 0 {
            return Err(AuthError::storage(format!("user not found: {user_id}")));
        }
        Ok(())
    }

    async fn record_login_failure(
        &self,
        user_id: &str,
        now_unix: i64,
        max_attempts: u32,
        lockout_secs: i64,
    ) -> Result<(u32, Option<i64>), AuthError> {
        let client = self.client().await?;
        let max_i32 = i32::try_from(max_attempts).unwrap_or(i32::MAX);
        let lock_until = now_unix.saturating_add(lockout_secs);
        let row = client
            .query_one(
                "UPDATE auth_users
                 SET failed_attempts = CASE
                         WHEN locked_until IS NOT NULL AND locked_until <= $2 THEN 1
                         ELSE LEAST(failed_attempts, 2147483646) + 1
                     END,
                     locked_until = CASE
                         WHEN $3 > 0 AND (
                             CASE WHEN locked_until IS NOT NULL AND locked_until <= $2 THEN 1 ELSE LEAST(failed_attempts, 2147483646) + 1 END
                         ) >= $3 THEN $4
                         WHEN locked_until IS NOT NULL AND locked_until <= $2 THEN NULL
                         ELSE locked_until
                     END,
                     updated_at = $2
                 WHERE id = $1
                 RETURNING failed_attempts, locked_until",
                &[&user_id, &now_unix, &max_i32, &lock_until],
            )
            .await
            .map_err(map_pg_err)?;
        let count: i32 = row.try_get(0).map_err(map_pg_err)?;
        let locked: Option<i64> = row.try_get(1).map_err(map_pg_err)?;
        Ok((u32::try_from(count).unwrap_or(0), locked))
    }

    async fn reset_login_failures(&self, user_id: &str) -> Result<(), AuthError> {
        let client = self.client().await?;
        let now = now_unix_secs();
        client
            .execute(
                "UPDATE auth_users SET failed_attempts = 0, locked_until = NULL, updated_at = $2 WHERE id = $1",
                &[&user_id, &now],
            )
            .await
            .map_err(map_pg_err)?;
        Ok(())
    }

    async fn set_totp_secret(&self, user_id: &str, encrypted_blob: String) -> Result<(), AuthError> {
        let client = self.client().await?;
        let now = now_unix_secs();
        let rows = client
            .execute(
                "UPDATE auth_users SET totp_secret_enc = $2, updated_at = $3 WHERE id = $1",
                &[&user_id, &encrypted_blob, &now],
            )
            .await
            .map_err(map_pg_err)?;
        if rows == 0 {
            return Err(AuthError::storage(format!("user not found: {user_id}")));
        }
        Ok(())
    }

    async fn enable_totp(&self, user_id: &str, enabled: bool) -> Result<(), AuthError> {
        let client = self.client().await?;
        let now = now_unix_secs();
        let rows = client
            .execute(
                "UPDATE auth_users SET totp_enabled = $2, updated_at = $3 WHERE id = $1",
                &[&user_id, &enabled, &now],
            )
            .await
            .map_err(map_pg_err)?;
        if rows == 0 {
            return Err(AuthError::storage(format!("user not found: {user_id}")));
        }
        Ok(())
    }

    async fn commit_totp_enrollment(
        &self,
        user_id: &str,
        encrypted_secret: String,
        recovery_hashes: Vec<String>,
        verified_step: i64,
    ) -> Result<(), AuthError> {
        let client = self.client().await?;
        let now = now_unix_secs();
        let rec_val = serde_json::to_value(&recovery_hashes).map_err(|e| map_json_err("serialize recovery", e))?;
        let rows = client
            .execute(
                "UPDATE auth_users
                 SET totp_secret_enc = $2,
                     recovery_hashes_json = $3,
                     totp_last_step = GREATEST(COALESCE(totp_last_step, $4), $4),
                     totp_enabled = TRUE,
                     updated_at = $5
                 WHERE id = $1",
                &[&user_id, &encrypted_secret, &rec_val, &verified_step, &now],
            )
            .await
            .map_err(map_pg_err)?;
        if rows == 0 {
            return Err(AuthError::storage(format!("user not found: {user_id}")));
        }
        Ok(())
    }

    async fn update_totp_last_step(&self, user_id: &str, step: i64) -> Result<bool, AuthError> {
        let client = self.client().await?;
        let now = now_unix_secs();
        let rows = client
            .execute(
                "UPDATE auth_users
                 SET totp_last_step = $2, updated_at = $3
                 WHERE id = $1 AND (totp_last_step IS NULL OR totp_last_step < $2)",
                &[&user_id, &step, &now],
            )
            .await
            .map_err(map_pg_err)?;
        Ok(rows == 1)
    }

    async fn replace_recovery_hashes(&self, user_id: &str, hashes: Vec<String>) -> Result<(), AuthError> {
        let client = self.client().await?;
        let now = now_unix_secs();
        let val = serde_json::to_value(&hashes).map_err(|e| map_json_err("serialize recovery", e))?;
        let rows = client
            .execute(
                "UPDATE auth_users SET recovery_hashes_json = $2, updated_at = $3 WHERE id = $1",
                &[&user_id, &val, &now],
            )
            .await
            .map_err(map_pg_err)?;
        if rows == 0 {
            return Err(AuthError::storage(format!("user not found: {user_id}")));
        }
        Ok(())
    }

    async fn consume_recovery_hash(&self, user_id: &str, hash_entry: &str) -> Result<bool, AuthError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        let row = tx
            .query_opt("SELECT recovery_hashes_json FROM auth_users WHERE id = $1 FOR UPDATE", &[&user_id])
            .await
            .map_err(map_pg_err)?;
        let Some(row) = row else {
            tx.rollback().await.map_err(map_pg_err)?;
            return Err(AuthError::storage(format!("user not found: {user_id}")));
        };
        let raw_hashes: Value = row.try_get(0).map_err(map_pg_err)?;
        let mut hashes: Vec<String> =
            serde_json::from_value(raw_hashes).map_err(|e| map_json_err("corrupt recovery_hashes_json", e))?;
        let Some(pos) = hashes.iter().position(|h| h == hash_entry) else {
            tx.rollback().await.map_err(map_pg_err)?;
            return Ok(false);
        };
        hashes.remove(pos);
        let new_val = serde_json::to_value(&hashes).map_err(|e| map_json_err("serialize recovery", e))?;
        let now = now_unix_secs();
        tx.execute(
            "UPDATE auth_users SET recovery_hashes_json = $2, updated_at = $3 WHERE id = $1",
            &[&user_id, &new_val, &now],
        )
        .await
        .map_err(map_pg_err)?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(true)
    }

    async fn list_users(&self, offset: usize, limit: usize) -> Result<(Vec<UserRecord>, usize), AuthError> {
        let client = self.client().await?;
        let total_row = client.query_one("SELECT COUNT(*) FROM auth_users", &[]).await.map_err(map_pg_err)?;
        let total_i64: i64 = total_row.try_get(0).map_err(map_pg_err)?;
        let total = usize::try_from(total_i64.max(0)).unwrap_or(usize::MAX);
        if limit == 0 {
            return Ok((Vec::new(), total));
        }
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);
        let rows = client
            .query(
                concat!(
                    "SELECT ",
                    user_select_cols!(),
                    " FROM auth_users ORDER BY created_at ASC, id ASC LIMIT $1 OFFSET $2"
                ),
                &[&limit_i64, &offset_i64],
            )
            .await
            .map_err(map_pg_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push(row_to_user(row)?);
        }
        Ok((out, total))
    }

    async fn delete_user(&self, user_id: &str) -> Result<bool, AuthError> {
        let client = self.client().await?;
        let deleted = client.execute("DELETE FROM auth_users WHERE id = $1", &[&user_id]).await.map_err(map_pg_err)?;
        Ok(deleted > 0)
    }
}

#[async_trait]
impl SessionStore for PgAuthStore {
    async fn create_session(&self, session: SessionRecord) -> Result<(), AuthError> {
        let client = self.client().await?;
        let principal_json =
            serde_json::to_value(&session.principal_snapshot).map_err(|e| map_json_err("serialize principal", e))?;
        let session_attrs_json = serde_json::to_value(&session.session_attributes)
            .map_err(|e| map_json_err("serialize session_attrs", e))?;
        client
            .execute(
                "INSERT INTO auth_sessions (
                    id, token_hash, user_id, principal_json, session_attrs_json, provider_name,
                    session_secret_enc, ip_addr, user_agent, created_at, last_seen_at,
                    idle_expires_at, absolute_expires_at, revoked_at
                ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
                &[
                    &session.session_id,
                    &session.token_hash,
                    &session.user_id,
                    &principal_json,
                    &session_attrs_json,
                    &session.provider_name,
                    &session.session_secret_enc,
                    &session.ip_addr,
                    &session.user_agent,
                    &session.created_at,
                    &session.last_seen_at,
                    &session.idle_expires_at,
                    &session.absolute_expires_at,
                    &session.revoked_at,
                ],
            )
            .await
            .map_err(map_pg_err)?;
        Ok(())
    }

    async fn find_by_token_hash(&self, token_hash: &str) -> Result<Option<SessionRecord>, AuthError> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                "SELECT id, token_hash, user_id, principal_json, session_attrs_json, provider_name,
                        session_secret_enc, ip_addr, user_agent, created_at, last_seen_at,
                        idle_expires_at, absolute_expires_at, revoked_at
                 FROM auth_sessions WHERE token_hash = $1",
                &[&token_hash],
            )
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_session).transpose()
    }

    async fn touch_session(
        &self,
        session_id: &str,
        last_seen_at: i64,
        idle_expires_at: i64,
    ) -> Result<bool, AuthError> {
        let client = self.client().await?;
        let rows = client
            .execute(
                "UPDATE auth_sessions
                 SET last_seen_at = $2,
                     idle_expires_at = $3,
                     principal_json = jsonb_set(principal_json, '{expires_at}', to_jsonb(LEAST($3::bigint, absolute_expires_at)))
                 WHERE id = $1
                   AND revoked_at IS NULL
                   AND idle_expires_at > $2
                   AND absolute_expires_at > $2",
                &[&session_id, &last_seen_at, &idle_expires_at],
            )
            .await
            .map_err(map_pg_err)?;
        Ok(rows == 1)
    }

    async fn revoke_session(&self, session_id: &str, revoked_at: i64) -> Result<bool, AuthError> {
        let client = self.client().await?;
        let rows = client
            .execute(
                "UPDATE auth_sessions SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL",
                &[&session_id, &revoked_at],
            )
            .await
            .map_err(map_pg_err)?;
        Ok(rows == 1)
    }

    async fn revoke_active_user_session(
        &self,
        session_id: &str,
        user_id: &str,
        now_unix: i64,
    ) -> Result<bool, AuthError> {
        let client = self.client().await?;
        let rows = client
            .execute(
                "UPDATE auth_sessions
                 SET revoked_at = $3
                 WHERE id = $1
                   AND user_id = $2
                   AND revoked_at IS NULL
                   AND idle_expires_at > $3
                   AND absolute_expires_at > $3",
                &[&session_id, &user_id, &now_unix],
            )
            .await
            .map_err(map_pg_err)?;
        Ok(rows == 1)
    }

    async fn revoke_all_user_sessions(&self, user_id: &str, revoked_at: i64) -> Result<u64, AuthError> {
        let client = self.client().await?;
        client
            .execute(
                "UPDATE auth_sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL",
                &[&user_id, &revoked_at],
            )
            .await
            .map_err(map_pg_err)
    }

    async fn revoke_other_user_sessions(
        &self,
        user_id: &str,
        keep_session_id: &str,
        revoked_at: i64,
    ) -> Result<u64, AuthError> {
        let client = self.client().await?;
        client
            .execute(
                "UPDATE auth_sessions
                 SET revoked_at = $3
                 WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL",
                &[&user_id, &keep_session_id, &revoked_at],
            )
            .await
            .map_err(map_pg_err)
    }

    async fn purge_expired(&self, now_unix: i64) -> Result<u64, AuthError> {
        let client = self.client().await?;
        client
            .execute(
                "DELETE FROM auth_sessions
                 WHERE revoked_at IS NOT NULL OR idle_expires_at <= $1 OR absolute_expires_at <= $1",
                &[&now_unix],
            )
            .await
            .map_err(map_pg_err)
    }
}

#[async_trait]
impl ChallengeStore for PgAuthStore {
    async fn put_challenge(
        &self,
        id: &str,
        kind: &str,
        status: &str,
        payload: Value,
        expires_at: i64,
    ) -> Result<(), AuthError> {
        let client = self.client().await?;
        client
            .execute(
                "INSERT INTO auth_challenges (id, kind, status, attempts, payload_json, expires_at)
                 VALUES ($1, $2, $3, 0, $4, $5)
                 ON CONFLICT (id) DO UPDATE
                     SET kind = EXCLUDED.kind,
                         status = EXCLUDED.status,
                         attempts = 0,
                         payload_json = EXCLUDED.payload_json,
                         expires_at = EXCLUDED.expires_at",
                &[&id, &kind, &status, &payload, &expires_at],
            )
            .await
            .map_err(map_pg_err)?;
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
        let client = self.client().await?;
        let now = now_unix_secs();
        let row = client
            .query_opt(
                "INSERT INTO auth_challenges (id, kind, status, attempts, payload_json, expires_at)
                 VALUES ($1, $2, $3, 0, $4, $5)
                 ON CONFLICT (id) DO UPDATE
                     SET kind = EXCLUDED.kind,
                         status = EXCLUDED.status,
                         attempts = 0,
                         payload_json = EXCLUDED.payload_json,
                         expires_at = EXCLUDED.expires_at
                     WHERE auth_challenges.expires_at <= $6
                 RETURNING id",
                &[&id, &kind, &status, &payload, &expires_at, &now],
            )
            .await
            .map_err(map_pg_err)?;
        Ok(row.is_some())
    }

    async fn get_challenge(&self, id: &str, kind: &str) -> Result<Option<ChallengeRecord>, AuthError> {
        let client = self.client().await?;
        let now = now_unix_secs();
        let row = client
            .query_opt(
                "SELECT payload_json, status, attempts, expires_at
                 FROM auth_challenges
                 WHERE id = $1 AND kind = $2 AND expires_at > $3",
                &[&id, &kind, &now],
            )
            .await
            .map_err(map_pg_err)?;
        row.map(|r| {
            let attempts_i32: i32 = r.try_get(2).map_err(map_pg_err)?;
            Ok(ChallengeRecord {
                payload: r.try_get(0).map_err(map_pg_err)?,
                status: r.try_get(1).map_err(map_pg_err)?,
                attempts: u32::try_from(attempts_i32).unwrap_or(0),
                expires_at: r.try_get(3).map_err(map_pg_err)?,
            })
        })
        .transpose()
    }

    async fn consume_challenge_once(&self, id: &str, kind: &str) -> Result<Option<Value>, AuthError> {
        let client = self.client().await?;
        let now = now_unix_secs();
        let row = client
            .query_opt(
                "DELETE FROM auth_challenges
                 WHERE id = $1 AND kind = $2 AND expires_at > $3
                 RETURNING payload_json",
                &[&id, &kind, &now],
            )
            .await
            .map_err(map_pg_err)?;
        row.map(|r| r.try_get(0).map_err(map_pg_err)).transpose()
    }

    async fn transition_challenge_status(
        &self,
        id: &str,
        kind: &str,
        expected_status: &str,
        new_status: &str,
        payload: Value,
    ) -> Result<bool, AuthError> {
        let client = self.client().await?;
        let now = now_unix_secs();
        let n = client
            .execute(
                "UPDATE auth_challenges
                 SET status = $4, payload_json = $5
                 WHERE id = $1 AND kind = $2 AND status = $3 AND expires_at > $6",
                &[&id, &kind, &expected_status, &new_status, &payload, &now],
            )
            .await
            .map_err(map_pg_err)?;
        Ok(n == 1)
    }

    async fn increment_challenge_attempts(
        &self,
        id: &str,
        kind: &str,
        max_attempts: u32,
    ) -> Result<Option<(Value, u32)>, AuthError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        let now = now_unix_secs();
        let row = tx
            .query_opt(
                "SELECT payload_json, attempts
                 FROM auth_challenges
                 WHERE id = $1 AND kind = $2 AND expires_at > $3
                 FOR UPDATE",
                &[&id, &kind, &now],
            )
            .await
            .map_err(map_pg_err)?;
        let Some(row) = row else {
            tx.rollback().await.map_err(map_pg_err)?;
            return Ok(None);
        };
        let payload: Value = row.try_get(0).map_err(map_pg_err)?;
        let current_i32: i32 = row.try_get(1).map_err(map_pg_err)?;
        let current = u32::try_from(current_i32).unwrap_or(0);
        if max_attempts > 0 && current >= max_attempts {
            tx.execute("DELETE FROM auth_challenges WHERE id = $1", &[&id]).await.map_err(map_pg_err)?;
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(None);
        }
        let next = current.saturating_add(1);
        let next_i32 = i32::try_from(next).unwrap_or(i32::MAX);
        if max_attempts > 0 && next >= max_attempts {
            tx.execute("DELETE FROM auth_challenges WHERE id = $1", &[&id]).await.map_err(map_pg_err)?;
        } else {
            tx.execute("UPDATE auth_challenges SET attempts = $2 WHERE id = $1", &[&id, &next_i32])
                .await
                .map_err(map_pg_err)?;
        }
        tx.commit().await.map_err(map_pg_err)?;
        Ok(Some((payload, next)))
    }

    async fn purge_expired(&self, now_unix: i64) -> Result<u64, AuthError> {
        let client = self.client().await?;
        client.execute("DELETE FROM auth_challenges WHERE expires_at <= $1", &[&now_unix]).await.map_err(map_pg_err)
    }
}

#[cfg(feature = "api-tokens")]
fn row_to_api_token(row: &Row) -> Result<ApiTokenRecord, AuthError> {
    let scopes_val: Value = row.try_get("scopes_json").map_err(map_pg_err)?;
    let scopes: BTreeSet<String> =
        serde_json::from_value(scopes_val).map_err(|e| map_json_err("corrupt scopes_json", e))?;
    Ok(ApiTokenRecord {
        id: row.try_get("id").map_err(map_pg_err)?,
        user_id: row.try_get("user_id").map_err(map_pg_err)?,
        name: row.try_get("name").map_err(map_pg_err)?,
        token_prefix: row.try_get("token_prefix").map_err(map_pg_err)?,
        token_hash: row.try_get("token_hash").map_err(map_pg_err)?,
        scopes,
        last_used_at: row.try_get("last_used_at").map_err(map_pg_err)?,
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
        revoked_at: row.try_get("revoked_at").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
    })
}

#[cfg(feature = "api-tokens")]
#[async_trait]
impl ApiTokenStore for PgAuthStore {
    async fn create_api_token(&self, record: ApiTokenRecord) -> Result<(), AuthError> {
        let client = self.client().await?;
        let scopes_json = serde_json::to_value(&record.scopes).map_err(|e| map_json_err("serialize scopes", e))?;
        client
            .execute(
                "INSERT INTO auth_api_tokens (
                    id, user_id, name, token_prefix, token_hash, scopes_json,
                    last_used_at, expires_at, revoked_at, created_at
                ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
                &[
                    &record.id,
                    &record.user_id,
                    &record.name,
                    &record.token_prefix,
                    &record.token_hash,
                    &scopes_json,
                    &record.last_used_at,
                    &record.expires_at,
                    &record.revoked_at,
                    &record.created_at,
                ],
            )
            .await
            .map_err(map_pg_err)?;
        Ok(())
    }

    async fn find_api_token_by_hash(&self, token_hash: &str) -> Result<Option<ApiTokenRecord>, AuthError> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                "SELECT id, user_id, name, token_prefix, token_hash, scopes_json,
                        last_used_at, expires_at, revoked_at, created_at
                 FROM auth_api_tokens WHERE token_hash = $1",
                &[&token_hash],
            )
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_api_token).transpose()
    }

    async fn list_api_tokens_for_user(&self, user_id: &str) -> Result<Vec<ApiTokenRecord>, AuthError> {
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT id, user_id, name, token_prefix, token_hash, scopes_json,
                        last_used_at, expires_at, revoked_at, created_at
                 FROM auth_api_tokens WHERE user_id = $1 ORDER BY created_at DESC",
                &[&user_id],
            )
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_api_token).collect()
    }

    async fn list_all_api_tokens(&self) -> Result<Vec<ApiTokenRecord>, AuthError> {
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT id, user_id, name, token_prefix, token_hash, scopes_json,
                        last_used_at, expires_at, revoked_at, created_at
                 FROM auth_api_tokens ORDER BY created_at DESC",
                &[],
            )
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_api_token).collect()
    }

    async fn touch_api_token(&self, token_id: &str, last_used_at: i64) -> Result<(), AuthError> {
        let client = self.client().await?;
        client
            .execute("UPDATE auth_api_tokens SET last_used_at = $2 WHERE id = $1", &[&token_id, &last_used_at])
            .await
            .map_err(map_pg_err)?;
        Ok(())
    }

    async fn revoke_api_token(
        &self,
        token_id: &str,
        owner_user_id: Option<&str>,
        revoked_at: i64,
    ) -> Result<Option<ApiTokenRecord>, AuthError> {
        let client = self.client().await?;
        let row = match owner_user_id {
            Some(uid) => client
                .query_opt(
                    "UPDATE auth_api_tokens
                         SET revoked_at = $3
                         WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL
                         RETURNING id, user_id, name, token_prefix, token_hash, scopes_json,
                                   last_used_at, expires_at, revoked_at, created_at",
                    &[&token_id, &uid, &revoked_at],
                )
                .await
                .map_err(map_pg_err)?,
            None => client
                .query_opt(
                    "UPDATE auth_api_tokens
                         SET revoked_at = $2
                         WHERE id = $1 AND revoked_at IS NULL
                         RETURNING id, user_id, name, token_prefix, token_hash, scopes_json,
                                   last_used_at, expires_at, revoked_at, created_at",
                    &[&token_id, &revoked_at],
                )
                .await
                .map_err(map_pg_err)?,
        };
        row.as_ref().map(row_to_api_token).transpose()
    }

    async fn revoke_all_user_api_tokens(&self, user_id: &str, revoked_at: i64) -> Result<u64, AuthError> {
        let client = self.client().await?;
        client
            .execute(
                "UPDATE auth_api_tokens SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL",
                &[&user_id, &revoked_at],
            )
            .await
            .map_err(map_pg_err)
    }
}

#[cfg(feature = "scim")]
const SCIM_GROUP_SELECT_SQL: &str = "SELECT g.id, g.display_name, g.external_id, g.created_at, g.updated_at, \
    COALESCE(\
        (SELECT array_agg(m.user_id ORDER BY m.user_id) \
         FROM auth_scim_group_members m \
         WHERE m.group_id = g.id), \
        ARRAY[]::text[]\
    ) AS member_user_ids \
    FROM auth_scim_groups g";

#[cfg(feature = "scim")]
fn row_to_scim_group(row: &Row) -> Result<ScimGroupRecord, AuthError> {
    let members_vec: Vec<String> = row.try_get("member_user_ids").map_err(map_pg_err)?;
    let mut rec = ScimGroupRecord::new(
        row.try_get::<_, String>("id").map_err(map_pg_err)?,
        row.try_get::<_, String>("display_name").map_err(map_pg_err)?,
        row.try_get::<_, i64>("created_at").map_err(map_pg_err)?,
    );
    rec.external_id = row.try_get("external_id").map_err(map_pg_err)?;
    rec.member_user_ids = members_vec.into_iter().collect();
    rec.updated_at = row.try_get("updated_at").map_err(map_pg_err)?;
    Ok(rec)
}

#[cfg(feature = "scim")]
fn map_pg_scim_group_err(err: tokio_postgres::Error, display_name: &str) -> AuthError {
    if err.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION)
        && err
            .as_db_error()
            .and_then(tokio_postgres::error::DbError::constraint)
            .is_some_and(|c| c == "idx_auth_scim_groups_display_name_lower")
    {
        return AuthError::storage(format!("scim group displayName already exists: {display_name}"));
    }
    map_pg_err(err)
}

#[cfg(feature = "scim")]
#[async_trait]
impl ScimGroupStore for PgAuthStore {
    async fn create_group(&self, group: ScimGroupRecord) -> Result<(), AuthError> {
        validate_scim_group_record(&group)?;
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        // Serialize concurrent group creations so MAX_SCIM_GROUPS cannot be bypassed by racing txs.
        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&SCIM_GROUPS_CAP_LOCK_KEY]).await.map_err(map_pg_err)?;
        let count_row = tx.query_one("SELECT COUNT(*) FROM auth_scim_groups", &[]).await.map_err(map_pg_err)?;
        let existing_count: i64 = count_row.try_get(0).map_err(map_pg_err)?;
        let cap_i64 = i64::try_from(MAX_SCIM_GROUPS).unwrap_or(50_000);
        if existing_count >= cap_i64 {
            tx.rollback().await.map_err(map_pg_err)?;
            return Err(AuthError::storage("maximum SCIM groups limit exceeded"));
        }
        tx.execute(
            "INSERT INTO auth_scim_groups (id, display_name, external_id, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5)",
            &[&group.id, &group.display_name, &group.external_id, &group.created_at, &group.updated_at],
        )
        .await
        .map_err(|e| map_pg_scim_group_err(e, &group.display_name))?;
        if !group.member_user_ids.is_empty() {
            let member_ids: Vec<String> = group.member_user_ids.into_iter().collect();
            tx.execute(
                "INSERT INTO auth_scim_group_members (group_id, user_id)
                 SELECT $1, u FROM unnest($2::text[]) AS u
                 ON CONFLICT DO NOTHING",
                &[&group.id, &member_ids],
            )
            .await
            .map_err(map_pg_err)?;
        }
        tx.commit().await.map_err(map_pg_err)?;
        Ok(())
    }

    async fn find_group_by_id(&self, id: &str) -> Result<Option<ScimGroupRecord>, AuthError> {
        let client = self.client().await?;
        let query = format!("{SCIM_GROUP_SELECT_SQL} WHERE g.id = $1");
        let row = client.query_opt(&query, &[&id]).await.map_err(map_pg_err)?;
        row.as_ref().map(row_to_scim_group).transpose()
    }

    async fn find_group_by_name(&self, display_name: &str) -> Result<Option<ScimGroupRecord>, AuthError> {
        let client = self.client().await?;
        let query = format!("{SCIM_GROUP_SELECT_SQL} WHERE LOWER(g.display_name) = LOWER($1)");
        let row = client.query_opt(&query, &[&display_name]).await.map_err(map_pg_err)?;
        row.as_ref().map(row_to_scim_group).transpose()
    }

    async fn list_groups(&self, offset: usize, limit: usize) -> Result<(Vec<ScimGroupRecord>, usize), AuthError> {
        let mut client = self.client().await?;
        let tx = client.build_transaction().read_only(true).start().await.map_err(map_pg_err)?;
        let total_row = tx.query_one("SELECT COUNT(*) FROM auth_scim_groups", &[]).await.map_err(map_pg_err)?;
        let total_i64: i64 = total_row.try_get(0).map_err(map_pg_err)?;
        let total = usize::try_from(total_i64.max(0)).unwrap_or(usize::MAX);
        if limit == 0 {
            tx.commit().await.map_err(map_pg_err)?;
            return Ok((Vec::new(), total));
        }
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);
        let query = format!("{SCIM_GROUP_SELECT_SQL} ORDER BY g.created_at ASC, g.id ASC LIMIT $1 OFFSET $2");
        let rows = tx.query(&query, &[&limit_i64, &offset_i64]).await.map_err(map_pg_err)?;
        tx.commit().await.map_err(map_pg_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push(row_to_scim_group(row)?);
        }
        Ok((out, total))
    }

    async fn update_group(&self, group: ScimGroupRecord) -> Result<(), AuthError> {
        validate_scim_group_record(&group)?;
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        let rows = tx
            .execute(
                "UPDATE auth_scim_groups
                 SET display_name = $2, external_id = $3, updated_at = $4
                 WHERE id = $1",
                &[&group.id, &group.display_name, &group.external_id, &group.updated_at],
            )
            .await
            .map_err(|e| map_pg_scim_group_err(e, &group.display_name))?;
        if rows == 0 {
            tx.rollback().await.map_err(map_pg_err)?;
            return Err(AuthError::storage(format!("scim group not found: {}", group.id)));
        }
        tx.execute("DELETE FROM auth_scim_group_members WHERE group_id = $1", &[&group.id])
            .await
            .map_err(map_pg_err)?;
        if !group.member_user_ids.is_empty() {
            let member_ids: Vec<String> = group.member_user_ids.into_iter().collect();
            tx.execute(
                "INSERT INTO auth_scim_group_members (group_id, user_id)
                 SELECT $1, u FROM unnest($2::text[]) AS u
                 ON CONFLICT DO NOTHING",
                &[&group.id, &member_ids],
            )
            .await
            .map_err(map_pg_err)?;
        }
        tx.commit().await.map_err(map_pg_err)?;
        Ok(())
    }

    async fn delete_group(&self, id: &str) -> Result<bool, AuthError> {
        let client = self.client().await?;
        let deleted = client.execute("DELETE FROM auth_scim_groups WHERE id = $1", &[&id]).await.map_err(map_pg_err)?;
        Ok(deleted > 0)
    }
}

#[cfg(feature = "webauthn")]
fn row_to_webauthn_credential(row: &Row) -> Result<WebAuthnCredentialRecord, AuthError> {
    let alg_i32: i32 = row.try_get("algorithm_cose_id").map_err(map_pg_err)?;
    let algorithm = CoseAlgorithm::from_cose_id(i64::from(alg_i32))
        .ok_or_else(|| AuthError::storage(format!("corrupt webauthn algorithm_cose_id: {alg_i32}")))?;
    let sign_count_i64: i64 = row.try_get("sign_count").map_err(map_pg_err)?;
    let sign_count = u32::try_from(sign_count_i64)
        .map_err(|_| AuthError::storage(format!("corrupt webauthn sign_count out of u32 range: {sign_count_i64}")))?;
    let transports_val: Value = row.try_get("transports_json").map_err(map_pg_err)?;
    let transports: Vec<String> =
        serde_json::from_value(transports_val).map_err(|e| map_json_err("corrupt transports_json", e))?;
    Ok(WebAuthnCredentialRecord::new(
        row.try_get::<_, String>("credential_id").map_err(map_pg_err)?,
        row.try_get::<_, String>("user_id").map_err(map_pg_err)?,
        row.try_get("label").map_err(map_pg_err)?,
        row.try_get("cose_public_key").map_err(map_pg_err)?,
        algorithm,
        sign_count,
        row.try_get("backup_eligible").map_err(map_pg_err)?,
        row.try_get("backup_state").map_err(map_pg_err)?,
        transports,
        row.try_get("created_at").map_err(map_pg_err)?,
        row.try_get("last_used_at").map_err(map_pg_err)?,
    ))
}

#[cfg(feature = "webauthn")]
#[async_trait]
impl WebAuthnCredentialStore for PgAuthStore {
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
        let alg_i32 = i32::try_from(cred.algorithm.cose_id())
            .map_err(|_| AuthError::storage("webauthn algorithm_cose_id overflow"))?;
        let sign_count_i64 = i64::from(cred.sign_count);
        let transports_json =
            serde_json::to_value(&cred.transports).map_err(|e| map_json_err("serialize transports", e))?;
        let effective_cap = max_per_user.min(MAX_WEBAUTHN_CREDENTIALS_PER_USER_HARD);
        let cap_i64 = i64::try_from(effective_cap).unwrap_or(1_000);

        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        // Serialize per-user registration quota checks on the owning user row.
        let user_exists = tx
            .query_opt("SELECT 1 FROM auth_users WHERE id = $1 FOR UPDATE", &[&cred.user_id])
            .await
            .map_err(map_pg_err)?;
        if user_exists.is_none() {
            tx.rollback().await.map_err(map_pg_err)?;
            return Err(AuthError::storage(format!("user not found: {}", cred.user_id)));
        }
        let dup_exists = tx
            .query_opt("SELECT 1 FROM auth_webauthn_credentials WHERE credential_id = $1", &[&cred.credential_id_b64])
            .await
            .map_err(map_pg_err)?;
        if dup_exists.is_some() {
            tx.rollback().await.map_err(map_pg_err)?;
            return Ok(CreateCredentialOutcome::AlreadyExists);
        }
        let count_row = tx
            .query_one("SELECT COUNT(*) FROM auth_webauthn_credentials WHERE user_id = $1", &[&cred.user_id])
            .await
            .map_err(map_pg_err)?;
        let existing_count: i64 = count_row.try_get(0).map_err(map_pg_err)?;
        if existing_count >= cap_i64 {
            tx.rollback().await.map_err(map_pg_err)?;
            return Ok(CreateCredentialOutcome::QuotaExceeded);
        }

        let inserted = tx
            .query_opt(
                "INSERT INTO auth_webauthn_credentials (
                    credential_id, user_id, label, cose_public_key, algorithm_cose_id,
                    sign_count, backup_eligible, backup_state, transports_json, created_at, last_used_at
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
                 ON CONFLICT (credential_id) DO NOTHING
                 RETURNING credential_id",
                &[
                    &cred.credential_id_b64,
                    &cred.user_id,
                    &cred.label,
                    &cred.cose_public_key_cbor,
                    &alg_i32,
                    &sign_count_i64,
                    &cred.backup_eligible,
                    &cred.backup_state,
                    &transports_json,
                    &cred.created_at,
                    &cred.last_used_at,
                ],
            )
            .await
            .map_err(map_pg_err)?;
        tx.commit().await.map_err(map_pg_err)?;
        if inserted.is_some() {
            Ok(CreateCredentialOutcome::Created)
        } else {
            Ok(CreateCredentialOutcome::AlreadyExists)
        }
    }

    async fn find_by_credential_id(
        &self,
        credential_id_b64: &str,
    ) -> Result<Option<WebAuthnCredentialRecord>, AuthError> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                "SELECT credential_id, user_id, label, cose_public_key, algorithm_cose_id,
                        sign_count, backup_eligible, backup_state, transports_json, created_at, last_used_at
                 FROM auth_webauthn_credentials
                 WHERE credential_id = $1",
                &[&credential_id_b64],
            )
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_webauthn_credential).transpose()
    }

    async fn list_for_user(&self, user_id: &str) -> Result<Vec<WebAuthnCredentialRecord>, AuthError> {
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT credential_id, user_id, label, cose_public_key, algorithm_cose_id,
                        sign_count, backup_eligible, backup_state, transports_json, created_at, last_used_at
                 FROM auth_webauthn_credentials
                 WHERE user_id = $1
                 ORDER BY created_at ASC, credential_id ASC",
                &[&user_id],
            )
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_webauthn_credential).collect()
    }

    async fn update_sign_count(
        &self,
        credential_id_b64: &str,
        new_sign_count: u32,
        backup_state: bool,
        last_used_at: i64,
    ) -> Result<bool, AuthError> {
        let client = self.client().await?;
        let new_count_i64 = i64::from(new_sign_count);
        let rows = client
            .execute(
                "UPDATE auth_webauthn_credentials
                 SET sign_count = $2::bigint,
                     backup_state = $3,
                     last_used_at = $4
                 WHERE credential_id = $1
                   AND (($2::bigint = 0 AND sign_count = 0) OR $2::bigint > sign_count)",
                &[&credential_id_b64, &new_count_i64, &backup_state, &last_used_at],
            )
            .await
            .map_err(map_pg_err)?;
        Ok(rows == 1)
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
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        // Serialize concurrent DELETEs for the same user to eliminate last-factor lockout races.
        let user_row =
            tx.query_opt("SELECT 1 FROM auth_users WHERE id = $1 FOR UPDATE", &[&user_id]).await.map_err(map_pg_err)?;
        if user_row.is_none() {
            tx.rollback().await.map_err(map_pg_err)?;
            return Ok(DeleteCredentialOutcome::NotFound);
        }
        let owned = tx
            .query_opt(
                "SELECT 1 FROM auth_webauthn_credentials WHERE credential_id = $1 AND user_id = $2",
                &[&credential_id_b64, &user_id],
            )
            .await
            .map_err(map_pg_err)?;
        if owned.is_none() {
            tx.rollback().await.map_err(map_pg_err)?;
            return Ok(DeleteCredentialOutcome::NotFound);
        }
        if min_remaining > 0 {
            let count_row = tx
                .query_one("SELECT COUNT(*) FROM auth_webauthn_credentials WHERE user_id = $1", &[&user_id])
                .await
                .map_err(map_pg_err)?;
            let count: i64 = count_row.try_get(0).map_err(map_pg_err)?;
            let min_i64 = i64::try_from(min_remaining).unwrap_or(i64::MAX);
            if count <= min_i64 {
                tx.rollback().await.map_err(map_pg_err)?;
                return Ok(DeleteCredentialOutcome::BelowMinimum);
            }
        }
        let rows = tx
            .execute(
                "DELETE FROM auth_webauthn_credentials WHERE credential_id = $1 AND user_id = $2",
                &[&credential_id_b64, &user_id],
            )
            .await
            .map_err(map_pg_err)?;
        tx.commit().await.map_err(map_pg_err)?;
        if rows == 1 { Ok(DeleteCredentialOutcome::Deleted) } else { Ok(DeleteCredentialOutcome::NotFound) }
    }
}

#[async_trait]
impl AuditSink for PgAuthStore {
    async fn emit(&self, event: AuditEvent) -> Result<(), AuthError> {
        let client = self.client().await?;
        let severity = i16::from(event.severity);
        let event_type = event.event_type.event_id();
        let outcome = event.outcome.as_str();
        let auth_method = event.auth_method.map(crate::principal::AuthMethod::as_str);
        let actor_attrs =
            serde_json::to_value(&event.actor_attributes).map_err(|e| map_json_err("serialize actor_attrs", e))?;
        let details = serde_json::to_value(&event.details).map_err(|e| map_json_err("serialize details", e))?;

        client
            .execute(
                "INSERT INTO auth_audit_log (
                    ts_ms, event_type, severity, outcome, actor_user_id, actor_username,
                    actor_attrs_json, auth_method, session_id, ip_addr, reason, details_json
                ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
                &[
                    &event.timestamp_ms,
                    &event_type,
                    &severity,
                    &outcome,
                    &event.actor_user_id,
                    &event.actor_username,
                    &actor_attrs,
                    &auth_method,
                    &event.session_id,
                    &event.ip_addr,
                    &event.reason,
                    &details,
                ],
            )
            .await
            .map_err(map_pg_err)?;
        Ok(())
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn connect_rejects_tls_downgrade_and_mismatched_sslmode() {
        let err = PgAuthStore::connect("postgres://user:pass@localhost/db?sslmode=disable", true, None, 4).unwrap_err();
        assert_matches!(err, AuthError::Config { .. });

        let err2 =
            PgAuthStore::connect("postgres://user:pass@localhost/db?sslmode=require", false, None, 4).unwrap_err();
        assert_matches!(err2, AuthError::Config { .. });

        // Default URL (no sslmode) with use_tls=true upgrades to SslMode::Require cleanly.
        assert!(PgAuthStore::connect("postgres://user:pass@localhost/db", true, None, 4).is_ok());
        assert!(PgAuthStore::connect("postgres://user:pass@localhost/db", false, None, 4).is_ok());

        // Standard libpq `sslmode=verify-full` and `verify-ca` normalize cleanly for rustls TLS,
        // while being rejected when `use_tls = false`.
        assert!(PgAuthStore::connect("postgres://user:pass@localhost/db?sslmode=verify-full", true, None, 4).is_ok());
        assert!(PgAuthStore::connect("postgres://user:pass@localhost/db?sslmode=verify-ca", true, None, 4).is_ok());
        assert_matches!(
            PgAuthStore::connect("postgres://user:pass@localhost/db?sslmode=verify-full", false, None, 4),
            Err(AuthError::Config { .. })
        );
        assert_eq!(
            normalize_pg_sslmode("host=pg user=u dbname=d sslmode=verify-full"),
            "host=pg user=u dbname=d sslmode=require"
        );
    }

    #[test]
    fn apply_cache_invalidation_handles_user_token_and_session_prefixes() {
        use crate::principal::{Amr, AuthMethod};

        let cache = SessionCache::new(16, Duration::from_secs(60));
        let now = now_unix_secs();
        let mk = |uid: &str, sid: &str, hash: &str| {
            let p = Principal::new(uid, uid, uid, AuthMethod::Local, vec![Amr::Pwd], sid, now, now + 600);
            let s = SessionRecord::new(sid, hash, uid, p.clone(), now, now + 600, now + 3600);
            (s, p)
        };
        let (s1, p1) = mk("u1", "sid-1", "hash-1");
        let (s2, p2) = mk("u1", "sid-2", "hash-2");
        let (s3, p3) = mk("u2", "sid-3", "hash-3");
        cache.insert(s1, p1);
        cache.insert(s2, p2);
        cache.insert(s3, p3);

        apply_cache_invalidation(&cache, "s:sid-1");
        assert!(cache.get("hash-1").is_none());
        assert!(cache.get("hash-2").is_some());

        apply_cache_invalidation(&cache, "t:hash-2");
        assert!(cache.get("hash-2").is_none());

        apply_cache_invalidation(&cache, "u:u2");
        assert!(cache.is_empty());
    }

    #[cfg(feature = "scim")]
    #[tokio::test]
    async fn pg_scim_group_store_rejects_invalid_and_oversized_records_before_network() {
        use crate::scim::MAX_SCIM_GROUP_MEMBERS;

        let store = PgAuthStore::connect("postgres://user:pass@127.0.0.1:1/db", false, None, 1).unwrap();

        let empty_id = ScimGroupRecord::new("", "Analysts", 1_700_000_000);
        assert!(matches!(store.create_group(empty_id).await, Err(AuthError::Storage { .. })));

        let empty_name = ScimGroupRecord::new("g-1", "   ", 1_700_000_000);
        assert!(matches!(store.create_group(empty_name).await, Err(AuthError::Storage { .. })));

        let mut too_many = ScimGroupRecord::new("g-big", "TooMany", 1_700_000_000);
        for i in 0..=MAX_SCIM_GROUP_MEMBERS {
            too_many.member_user_ids.insert(format!("u-{i}"));
        }
        assert!(matches!(store.create_group(too_many.clone()).await, Err(AuthError::Storage { .. })));
        assert!(matches!(store.update_group(too_many).await, Err(AuthError::Storage { .. })));
    }

    #[cfg(feature = "webauthn")]
    #[tokio::test]
    async fn pg_webauthn_store_rejects_invalid_and_oversized_records_before_network() {
        let store = PgAuthStore::connect("postgres://user:pass@127.0.0.1:1/db", false, None, 1).unwrap();

        let empty_cid = WebAuthnCredentialRecord::new(
            "",
            "u-1",
            None,
            vec![1, 2, 3],
            CoseAlgorithm::Es256,
            0,
            false,
            false,
            vec![],
            1_700_000_000,
            None,
        );
        assert!(matches!(store.create_credential(empty_cid).await, Err(AuthError::Storage { .. })));

        let empty_key = WebAuthnCredentialRecord::new(
            "cred-1",
            "u-1",
            None,
            vec![],
            CoseAlgorithm::Es256,
            0,
            false,
            false,
            vec![],
            1_700_000_000,
            None,
        );
        assert!(matches!(store.create_credential(empty_key).await, Err(AuthError::Storage { .. })));

        let oversized_key = WebAuthnCredentialRecord::new(
            "cred-2",
            "u-1",
            None,
            vec![0xAB; 70_000],
            CoseAlgorithm::Es256,
            0,
            false,
            false,
            vec![],
            1_700_000_000,
            None,
        );
        assert!(matches!(store.create_credential(oversized_key).await, Err(AuthError::Storage { .. })));
    }
}
