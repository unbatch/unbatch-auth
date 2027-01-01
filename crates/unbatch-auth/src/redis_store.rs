//! Valkey / Redis ephemeral session, challenge, and HA pub/sub cache-invalidation backend
//! (`feature = "redis"`).
//!
//! Designed strictly for **ephemeral** auth state ([`SessionStore`], [`ChallengeStore`], and
//! cross-replica [`SessionCache`] invalidation). Durable user accounts belong in a durable
//! ACID store such as [`crate::postgres::PgAuthStore`] or [`crate::redb_store::RedbAuthStore`].

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use redis::aio::{AsyncPushSender, ConnectionManager, ConnectionManagerConfig, SendError};
use redis::{
    AsyncConnectionConfig, Client, ConnectionAddr, IntoConnectionInfo, ProtocolVersion, PushInfo, PushKind, Value,
};
use serde_json::Value as JsonValue;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::cache::SessionCache;
use crate::crypto::now_unix_secs;
use crate::error::AuthError;
use crate::principal::{SecretString, SessionRecord};
use crate::store::{ChallengeRecord, ChallengeStore, SessionStore};

/// Default Redis key namespace prefix.
pub const DEFAULT_REDIS_KEY_PREFIX: &str = "unbatch_auth";
/// Default Redis pub/sub channel used to broadcast session cache invalidations across HA replicas.
pub const DEFAULT_REDIS_INVALIDATION_CHANNEL: &str = "unbatch_auth:session_invalidation";
/// Default TCP/TLS connection timeout in seconds.
pub const DEFAULT_REDIS_CONNECT_TIMEOUT_SECS: u64 = 5;
/// Default per-command response timeout in seconds.
pub const DEFAULT_REDIS_RESPONSE_TIMEOUT_SECS: u64 = 3;

/// Upper bound on Redis `EXPIRE`/`EX` TTLs (10 years) to avoid `ERR invalid expire time` on extreme timestamps.
const MAX_REDIS_TTL_SECS: i64 = 315_360_000;
const MAX_IDENTIFIER_LEN: usize = 128;
const PUBSUB_PUSH_CHANNEL_CAPACITY: usize = 1024;
const PUBSUB_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
const PUBSUB_INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const PUBSUB_MAX_BACKOFF: Duration = Duration::from_secs(5);

/// Atomic Lua script: create session hash + token index + optional active user set entry with TTL.
///
/// KEYS: `[sess_key, sess_tok_key, user_sess_key]`
/// ARGV: `[session_id, user_id, token_hash, last_seen_at, idle_expires_at, absolute_expires_at, payload_json, ttl_secs, revoked_at]`
/// Returns `1` on success, `0` if `sess_key` or `sess_tok_key` already exists.
pub(crate) const LUA_CREATE_SESSION: &str = r"
if redis.call('EXISTS', KEYS[1]) == 1 or redis.call('EXISTS', KEYS[2]) == 1 then
    return 0
end
local ttl = tonumber(ARGV[8])
if not ttl or ttl < 1 then
    ttl = 1
end
local revoked_at = ARGV[9] or ''
redis.call('HSET', KEYS[1],
    'session_id', ARGV[1],
    'user_id', ARGV[2],
    'token_hash', ARGV[3],
    'last_seen_at', ARGV[4],
    'idle_expires_at', ARGV[5],
    'absolute_expires_at', ARGV[6],
    'revoked_at', revoked_at,
    'payload', ARGV[7]
)
redis.call('EXPIRE', KEYS[1], ttl)
redis.call('SET', KEYS[2], ARGV[1], 'EX', ttl)
if revoked_at == '' then
    redis.call('SADD', KEYS[3], ARGV[1])
    local cur_ttl = redis.call('TTL', KEYS[3])
    if cur_ttl < ttl then
        redis.call('EXPIRE', KEYS[3], ttl)
    end
end
return 1
";

/// Atomic Lua script: lookup session by token hash in one round-trip.
///
/// KEYS: `[sess_tok_key]`
/// ARGV: `[sess_key_prefix]` (e.g. `"{prefix}:sess:"`)
/// Returns `{payload, last_seen_at, idle_expires_at, revoked_at}` or `nil`.
pub(crate) const LUA_FIND_SESSION_BY_TOKEN: &str = r"
local sid = redis.call('GET', KEYS[1])
if not sid then
    return nil
end
local skey = ARGV[1] .. sid
if redis.call('EXISTS', skey) == 0 then
    return nil
end
return redis.call('HMGET', skey, 'payload', 'last_seen_at', 'idle_expires_at', 'revoked_at')
";

/// Atomic Lua script: slide `last_seen_at` and `idle_expires_at` ONLY IF session is active.
///
/// KEYS: `[sess_key]`
/// ARGV: `[last_seen_at, idle_expires_at]`
/// Returns `1` if updated, `0` if missing, revoked, or expired.
pub(crate) const LUA_TOUCH_SESSION: &str = r"
if redis.call('EXISTS', KEYS[1]) == 0 then
    return 0
end
local rev = redis.call('HGET', KEYS[1], 'revoked_at')
if rev and rev ~= '' then
    return 0
end
local now = tonumber(ARGV[1])
local idle_exp = tonumber(redis.call('HGET', KEYS[1], 'idle_expires_at')) or 0
local abs_exp = tonumber(redis.call('HGET', KEYS[1], 'absolute_expires_at')) or 0
if now >= idle_exp or now >= abs_exp then
    return 0
end
redis.call('HSET', KEYS[1], 'last_seen_at', ARGV[1], 'idle_expires_at', ARGV[2])
return 1
";

/// Atomic Lua script: revoke an unrevoked session by `session_id`, remove from user set, and publish invalidation.
///
/// KEYS: `[sess_key]`
/// ARGV: `[revoked_at, user_sess_prefix, invalidation_channel, session_id]`
/// Returns `1` if transitioned from active to revoked, `0` otherwise.
pub(crate) const LUA_REVOKE_SESSION: &str = r"
if redis.call('EXISTS', KEYS[1]) == 0 then
    return 0
end
local rev = redis.call('HGET', KEYS[1], 'revoked_at')
if rev and rev ~= '' then
    return 0
end
local uid = redis.call('HGET', KEYS[1], 'user_id') or ''
local tok = redis.call('HGET', KEYS[1], 'token_hash') or ''
redis.call('HSET', KEYS[1], 'revoked_at', ARGV[1])
if uid ~= '' then
    redis.call('SREM', ARGV[2] .. uid, ARGV[4])
end
if tok ~= '' then
    redis.call('PUBLISH', ARGV[3], 'token:' .. tok)
elseif uid ~= '' then
    redis.call('PUBLISH', ARGV[3], 'user:' .. uid)
end
return 1
";

/// Atomic Lua script: revoke an active, unexpired session owned by `user_id` and publish invalidation.
///
/// KEYS: `[sess_key, user_sess_key]`
/// ARGV: `[user_id, now_unix, session_id, invalidation_channel]`
/// Returns `1` if revoked, `0` if not found, wrong owner, already revoked, or expired.
pub(crate) const LUA_REVOKE_ACTIVE_USER_SESSION: &str = r"
if redis.call('EXISTS', KEYS[1]) == 0 then
    return 0
end
local uid = redis.call('HGET', KEYS[1], 'user_id')
if uid ~= ARGV[1] then
    return 0
end
local rev = redis.call('HGET', KEYS[1], 'revoked_at')
if rev and rev ~= '' then
    return 0
end
local now = tonumber(ARGV[2])
local idle_exp = tonumber(redis.call('HGET', KEYS[1], 'idle_expires_at')) or 0
local abs_exp = tonumber(redis.call('HGET', KEYS[1], 'absolute_expires_at')) or 0
if now >= idle_exp or now >= abs_exp then
    return 0
end
local tok = redis.call('HGET', KEYS[1], 'token_hash') or ''
redis.call('HSET', KEYS[1], 'revoked_at', ARGV[2])
redis.call('SREM', KEYS[2], ARGV[3])
if tok ~= '' then
    redis.call('PUBLISH', ARGV[4], 'token:' .. tok)
else
    redis.call('PUBLISH', ARGV[4], 'user:' .. ARGV[1])
end
return 1
";

/// Atomic Lua script: revoke all active sessions for `user_id` and publish `user:{user_id}` invalidation.
///
/// KEYS: `[user_sess_key]`
/// ARGV: `[sess_key_prefix, revoked_at, invalidation_channel, user_id]`
/// Returns count of newly revoked sessions.
pub(crate) const LUA_REVOKE_ALL_USER_SESSIONS: &str = r"
local members = redis.call('SMEMBERS', KEYS[1])
local count = 0
for _, sid in ipairs(members) do
    local skey = ARGV[1] .. sid
    if redis.call('EXISTS', skey) == 1 then
        local rev = redis.call('HGET', skey, 'revoked_at')
        if not rev or rev == '' then
            redis.call('HSET', skey, 'revoked_at', ARGV[2])
            count = count + 1
        end
    end
end
redis.call('DEL', KEYS[1])
redis.call('PUBLISH', ARGV[3], 'user:' .. ARGV[4])
return count
";

/// Atomic Lua script: revoke all active sessions for `user_id` EXCEPT `keep_session_id`.
///
/// KEYS: `[user_sess_key]`
/// ARGV: `[sess_key_prefix, keep_session_id, revoked_at, invalidation_channel, user_id]`
/// Returns count of newly revoked sessions.
pub(crate) const LUA_REVOKE_OTHER_USER_SESSIONS: &str = r"
local members = redis.call('SMEMBERS', KEYS[1])
local count = 0
for _, sid in ipairs(members) do
    if sid ~= ARGV[2] then
        local skey = ARGV[1] .. sid
        if redis.call('EXISTS', skey) == 1 then
            local rev = redis.call('HGET', skey, 'revoked_at')
            if not rev or rev == '' then
                local tok = redis.call('HGET', skey, 'token_hash') or ''
                redis.call('HSET', skey, 'revoked_at', ARGV[3])
                count = count + 1
                if tok ~= '' then
                    redis.call('PUBLISH', ARGV[4], 'token:' .. tok)
                else
                    redis.call('PUBLISH', ARGV[4], 'user:' .. ARGV[5])
                end
            end
        end
        redis.call('SREM', KEYS[1], sid)
    end
end
return count
";

/// Atomic Lua script: delete an inactive (revoked or expired) session key, its token index,
/// and its membership in `user_sess:{user_id}`.
///
/// KEYS: `[sess_key]`
/// ARGV: `[sess_tok_prefix, user_sess_prefix, now_unix]`
/// Returns `1` if purged, `0` if missing or still active.
pub(crate) const LUA_PURGE_SESSION_IF_INACTIVE: &str = r"
if redis.call('EXISTS', KEYS[1]) == 0 then
    return 0
end
local rev = redis.call('HGET', KEYS[1], 'revoked_at')
local idle_exp = tonumber(redis.call('HGET', KEYS[1], 'idle_expires_at')) or 0
local abs_exp = tonumber(redis.call('HGET', KEYS[1], 'absolute_expires_at')) or 0
local now = tonumber(ARGV[3])
if (rev and rev ~= '') or now >= idle_exp or now >= abs_exp then
    local sid = redis.call('HGET', KEYS[1], 'session_id') or ''
    local uid = redis.call('HGET', KEYS[1], 'user_id') or ''
    local tok = redis.call('HGET', KEYS[1], 'token_hash') or ''
    redis.call('DEL', KEYS[1])
    if tok ~= '' then
        redis.call('DEL', ARGV[1] .. tok)
    end
    if uid ~= '' and sid ~= '' then
        redis.call('SREM', ARGV[2] .. uid, sid)
    end
    return 1
end
return 0
";

/// Atomic Lua script: prune dangling session IDs from a user session index set whose
/// session hash already expired via Redis native TTL.
///
/// KEYS: `[user_sess_key]`
/// ARGV: `[sess_key_prefix]`
/// Returns count of dangling IDs removed from the index set.
pub(crate) const LUA_PRUNE_DANGLING_USER_SESSIONS: &str = r"
local members = redis.call('SMEMBERS', KEYS[1])
local pruned = 0
for _, sid in ipairs(members) do
    if redis.call('EXISTS', ARGV[1] .. sid) == 0 then
        redis.call('SREM', KEYS[1], sid)
        pruned = pruned + 1
    end
end
return pruned
";

/// Atomic Lua script: store or overwrite a challenge with `attempts = 0`, explicit `kind`/`id`,
/// and native TTL.
///
/// KEYS: `[challenge_key]`
/// ARGV: `[kind, id, status, expires_at, payload_json, ttl_secs]`
pub(crate) const LUA_PUT_CHALLENGE: &str = r"
local ttl = tonumber(ARGV[6])
if not ttl or ttl < 1 then
    ttl = 1
end
redis.call('DEL', KEYS[1])
redis.call('HSET', KEYS[1],
    'kind', ARGV[1],
    'id', ARGV[2],
    'status', ARGV[3],
    'attempts', '0',
    'expires_at', ARGV[4],
    'payload', ARGV[5]
)
redis.call('EXPIRE', KEYS[1], ttl)
return 1
";

/// Atomic Lua script: store a challenge ONLY IF no active (unexpired) challenge currently exists at `KEYS[1]`.
///
/// KEYS: `[challenge_key]`
/// ARGV: `[kind, id, status, expires_at, payload_json, ttl_secs, now_unix]`
/// Returns `1` if inserted, `0` if an active entry already exists.
pub(crate) const LUA_PUT_CHALLENGE_IF_ABSENT: &str = r"
if redis.call('EXISTS', KEYS[1]) == 1 then
    local exp = tonumber(redis.call('HGET', KEYS[1], 'expires_at')) or 0
    if exp > tonumber(ARGV[7]) then
        return 0
    end
end
local ttl = tonumber(ARGV[6])
if not ttl or ttl < 1 then
    ttl = 1
end
redis.call('DEL', KEYS[1])
redis.call('HSET', KEYS[1],
    'kind', ARGV[1],
    'id', ARGV[2],
    'status', ARGV[3],
    'attempts', '0',
    'expires_at', ARGV[4],
    'payload', ARGV[5]
)
redis.call('EXPIRE', KEYS[1], ttl)
return 1
";

/// Atomic Lua script: read an active unexpired challenge verifying `kind` and `id`.
///
/// KEYS: `[challenge_key]`
/// ARGV: `[now_unix, expected_kind, expected_id]`
pub(crate) const LUA_GET_CHALLENGE: &str = r"
if redis.call('EXISTS', KEYS[1]) == 0 then
    return nil
end
if redis.call('HGET', KEYS[1], 'kind') ~= ARGV[2] or redis.call('HGET', KEYS[1], 'id') ~= ARGV[3] then
    return nil
end
local exp = tonumber(redis.call('HGET', KEYS[1], 'expires_at')) or 0
if exp <= tonumber(ARGV[1]) then
    return nil
end
return redis.call('HMGET', KEYS[1], 'payload', 'status', 'attempts', 'expires_at')
";

/// Atomic Lua script: strictly single-use challenge consumption verifying `kind`, `id`, and `expires_at > now`.
///
/// KEYS: `[challenge_key]`
/// ARGV: `[now_unix, expected_kind, expected_id]`
pub(crate) const LUA_CONSUME_CHALLENGE_ONCE: &str = r"
if redis.call('EXISTS', KEYS[1]) == 0 then
    return nil
end
if redis.call('HGET', KEYS[1], 'kind') ~= ARGV[2] or redis.call('HGET', KEYS[1], 'id') ~= ARGV[3] then
    return nil
end
local exp = tonumber(redis.call('HGET', KEYS[1], 'expires_at')) or 0
local payload = redis.call('HGET', KEYS[1], 'payload')
redis.call('DEL', KEYS[1])
if exp <= tonumber(ARGV[1]) then
    return nil
end
return payload
";

/// Atomic Lua script: CAS status transition on an active unexpired challenge verifying `kind` and `id`.
///
/// KEYS: `[challenge_key]`
/// ARGV: `[now_unix, expected_kind, expected_id, expected_status, new_status, payload_json]`
pub(crate) const LUA_TRANSITION_CHALLENGE_STATUS: &str = r"
if redis.call('EXISTS', KEYS[1]) == 0 then
    return 0
end
if redis.call('HGET', KEYS[1], 'kind') ~= ARGV[2] or redis.call('HGET', KEYS[1], 'id') ~= ARGV[3] then
    return 0
end
local exp = tonumber(redis.call('HGET', KEYS[1], 'expires_at')) or 0
if exp <= tonumber(ARGV[1]) then
    return 0
end
local cur = redis.call('HGET', KEYS[1], 'status')
if cur ~= ARGV[4] then
    return 0
end
redis.call('HSET', KEYS[1], 'status', ARGV[5], 'payload', ARGV[6])
return 1
";

/// Atomic Lua script: increment challenge attempts verifying `kind`/`id` and burn when `next >= max_attempts`.
///
/// KEYS: `[challenge_key]`
/// ARGV: `[now_unix, expected_kind, expected_id, max_attempts]`
pub(crate) const LUA_INCREMENT_CHALLENGE_ATTEMPTS: &str = r"
if redis.call('EXISTS', KEYS[1]) == 0 then
    return nil
end
if redis.call('HGET', KEYS[1], 'kind') ~= ARGV[2] or redis.call('HGET', KEYS[1], 'id') ~= ARGV[3] then
    return nil
end
local exp = tonumber(redis.call('HGET', KEYS[1], 'expires_at')) or 0
if exp <= tonumber(ARGV[1]) then
    redis.call('DEL', KEYS[1])
    return nil
end
local max_a = tonumber(ARGV[4]) or 0
local cur = tonumber(redis.call('HGET', KEYS[1], 'attempts')) or 0
if max_a > 0 and cur >= max_a then
    redis.call('DEL', KEYS[1])
    return nil
end
local nxt = cur + 1
local payload = redis.call('HGET', KEYS[1], 'payload')
if max_a > 0 and nxt >= max_a then
    redis.call('DEL', KEYS[1])
else
    redis.call('HSET', KEYS[1], 'attempts', tostring(nxt))
end
return {payload, tostring(nxt)}
";

/// Configuration for [`RedisAuthStore`].
///
/// Security invariants:
/// - `url` is wrapped in [`SecretString`] and ALWAYS redacted in [`fmt::Debug`].
/// - Plaintext `redis://` connections to non-loopback hosts are rejected by default unless
///   `allow_insecure_plaintext` is explicitly set to `true`. Use `rediss://` for remote servers.
#[non_exhaustive]
#[derive(Clone)]
pub struct RedisAuthConfig {
    /// Redis/Valkey connection URL (`rediss://...` or loopback `redis://127.0.0.1/...`).
    pub url: SecretString,
    /// ASCII key namespace prefix (`[A-Za-z0-9:_-]+`, default `"unbatch_auth"`).
    pub key_prefix: String,
    /// Pub/sub channel name for HA [`SessionCache`] invalidation broadcasts
    /// (default `"unbatch_auth:session_invalidation"`).
    pub invalidation_channel: String,
    /// Connection establishment timeout in seconds (default `5`).
    pub connect_timeout_secs: u64,
    /// Per-command response timeout in seconds (default `3`).
    pub response_timeout_secs: u64,
    /// Explicitly permit plaintext `redis://` connections to non-loopback hosts (default `false`).
    pub allow_insecure_plaintext: bool,
}

impl fmt::Debug for RedisAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisAuthConfig")
            .field("url", &"[REDACTED]")
            .field("key_prefix", &self.key_prefix)
            .field("invalidation_channel", &self.invalidation_channel)
            .field("connect_timeout_secs", &self.connect_timeout_secs)
            .field("response_timeout_secs", &self.response_timeout_secs)
            .field("allow_insecure_plaintext", &self.allow_insecure_plaintext)
            .finish_non_exhaustive()
    }
}

impl RedisAuthConfig {
    /// Creates a [`RedisAuthConfig`] for the given connection URL with hardened defaults.
    #[must_use]
    pub fn new(url: impl Into<SecretString>) -> Self {
        Self {
            url: url.into(),
            key_prefix: DEFAULT_REDIS_KEY_PREFIX.to_owned(),
            invalidation_channel: DEFAULT_REDIS_INVALIDATION_CHANNEL.to_owned(),
            connect_timeout_secs: DEFAULT_REDIS_CONNECT_TIMEOUT_SECS,
            response_timeout_secs: DEFAULT_REDIS_RESPONSE_TIMEOUT_SECS,
            allow_insecure_plaintext: false,
        }
    }

    #[must_use]
    pub fn with_key_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.key_prefix = prefix.into();
        self
    }

    #[must_use]
    pub fn with_invalidation_channel(mut self, channel: impl Into<String>) -> Self {
        self.invalidation_channel = channel.into();
        self
    }

    #[must_use]
    pub fn with_connect_timeout_secs(mut self, secs: u64) -> Self {
        self.connect_timeout_secs = secs;
        self
    }

    #[must_use]
    pub fn with_response_timeout_secs(mut self, secs: u64) -> Self {
        self.response_timeout_secs = secs;
        self
    }

    #[must_use]
    pub fn with_allow_insecure_plaintext(mut self, allow: bool) -> Self {
        self.allow_insecure_plaintext = allow;
        self
    }

    /// Validates URL transport security, key prefix, invalidation channel, and timeouts.
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if any field violates security or formatting invariants.
    pub fn validate(&self) -> Result<(), AuthError> {
        validate_key_prefix(&self.key_prefix)?;
        validate_invalidation_channel(&self.invalidation_channel)?;
        if self.connect_timeout_secs == 0 {
            return Err(AuthError::config("redis connect_timeout_secs must be >= 1"));
        }
        if self.response_timeout_secs == 0 {
            return Err(AuthError::config("redis response_timeout_secs must be >= 1"));
        }
        let raw_url = self.url.expose();
        if raw_url.is_empty() || raw_url.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(AuthError::config("redis URL cannot be empty or contain whitespace/control characters"));
        }
        let conn_info =
            raw_url.into_connection_info().map_err(|_| AuthError::config("invalid Redis connection URL"))?;

        match conn_info.addr() {
            ConnectionAddr::TcpTls { insecure, .. } => {
                if *insecure {
                    return Err(AuthError::config(
                        "refusing Redis TLS connection with disabled certificate/hostname verification (#insecure)",
                    ));
                }
            }
            ConnectionAddr::Tcp(host, _) => {
                if !is_loopback_host(host) && !self.allow_insecure_plaintext {
                    return Err(AuthError::config(
                        "plaintext redis:// to non-loopback host is forbidden; use rediss:// or explicitly opt in via allow_insecure_plaintext",
                    ));
                }
            }
            ConnectionAddr::Unix(_) => {}
            _ => {
                if !self.allow_insecure_plaintext {
                    return Err(AuthError::config("unsupported Redis transport address without TLS"));
                }
            }
        }
        Ok(())
    }
}

/// Validates a Redis key prefix (1..=128 bytes, ASCII alphanumeric, `:`, `_`, or `-`).
///
/// # Errors
/// Returns [`AuthError::Config`] if the prefix is empty, too long, or contains disallowed characters.
pub fn validate_key_prefix(prefix: &str) -> Result<(), AuthError> {
    if prefix.is_empty()
        || prefix.len() > MAX_IDENTIFIER_LEN
        || !prefix.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-'))
    {
        return Err(AuthError::config("redis key_prefix must be 1..=128 ASCII alphanumeric/':'/'_'/'-' characters"));
    }
    Ok(())
}

/// Validates a Redis pub/sub invalidation channel name (1..=128 bytes, ASCII alphanumeric, `:`, `_`, `-`, or `.`).
///
/// # Errors
/// Returns [`AuthError::Config`] if the channel name is empty, too long, or contains disallowed characters.
pub fn validate_invalidation_channel(channel: &str) -> Result<(), AuthError> {
    if channel.is_empty()
        || channel.len() > MAX_IDENTIFIER_LEN
        || !channel.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'.'))
    {
        return Err(AuthError::config(
            "redis invalidation_channel must be 1..=128 ASCII alphanumeric/':'/'_'/'-'/'.' characters",
        ));
    }
    Ok(())
}

/// Formats the Redis key for a session record (`{prefix}:sess:{session_id}`).
#[must_use]
pub fn format_session_key(prefix: &str, session_id: &str) -> String {
    format!("{prefix}:sess:{session_id}")
}

/// Formats the Redis key for a token-hash -> session-id mapping (`{prefix}:sess_tok:{token_hash}`).
#[must_use]
pub fn format_session_token_key(prefix: &str, token_hash: &str) -> String {
    format!("{prefix}:sess_tok:{token_hash}")
}

/// Formats the Redis key for a user's active session index set (`{prefix}:user_sess:{user_id}`).
#[must_use]
pub fn format_user_sessions_key(prefix: &str, user_id: &str) -> String {
    format!("{prefix}:user_sess:{user_id}")
}

fn encode_challenge_kind(kind: &str) -> String {
    let mut out = String::with_capacity(kind.len());
    for ch in kind.chars() {
        match ch {
            '%' => out.push_str("%25"),
            ':' => out.push_str("%3A"),
            _ => out.push(ch),
        }
    }
    out
}

/// Formats an injective Redis key for a short-lived challenge (`{prefix}:ch:{encoded_kind}:{id}`).
///
/// Percent-encodes `%` (`%25`) and `:` (`%3A`) inside `kind` so normal kinds like `"mfa_totp"`
/// remain human-readable while `(kind, id)` pairs like `("a:b", "c")` and `("a", "b:c")` can
/// never collide.
#[must_use]
pub fn format_challenge_key(prefix: &str, kind: &str, id: &str) -> String {
    let encoded_kind = encode_challenge_kind(kind);
    format!("{prefix}:ch:{encoded_kind}:{id}")
}

/// Parsed pub/sub cache invalidation directive received over Redis/Valkey pub/sub.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvalidationDirective {
    /// Evict a single cached session by SHA-256 `token_hash`.
    Token(String),
    /// Evict all cached sessions belonging to `user_id`.
    User(String),
    /// Evict a single cached session by `session_id`.
    Session(String),
    /// Clear the entire local [`SessionCache`].
    All,
}

/// Parses a pub/sub invalidation message (`token:<hash>`, `user:<user_id>`, `session:<session_id>`, or `all`).
#[must_use]
pub fn parse_invalidation_message(message: &str) -> Option<InvalidationDirective> {
    if message == "all" {
        return Some(InvalidationDirective::All);
    }
    if let Some(hash) = message.strip_prefix("token:")
        && !hash.is_empty()
    {
        return Some(InvalidationDirective::Token(hash.to_owned()));
    }
    if let Some(user_id) = message.strip_prefix("user:")
        && !user_id.is_empty()
    {
        return Some(InvalidationDirective::User(user_id.to_owned()));
    }
    if let Some(session_id) = message.strip_prefix("session:")
        && !session_id.is_empty()
    {
        return Some(InvalidationDirective::Session(session_id.to_owned()));
    }
    None
}

/// Applies a parsed invalidation message directly to `cache`.
/// Returns `true` if `message` matched a recognized invalidation directive.
pub fn apply_invalidation_message(cache: &SessionCache, message: &str) -> bool {
    match parse_invalidation_message(message) {
        Some(InvalidationDirective::Token(hash)) => {
            cache.invalidate_token(&hash);
            true
        }
        Some(InvalidationDirective::User(user_id)) => {
            cache.invalidate_user(&user_id);
            true
        }
        Some(InvalidationDirective::Session(session_id)) => {
            cache.invalidate_session_id(&session_id);
            true
        }
        Some(InvalidationDirective::All) => {
            cache.clear();
            true
        }
        None => false,
    }
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn clamp_redis_ttl(expires_at: i64, now: i64) -> i64 {
    expires_at.saturating_sub(now).clamp(1, MAX_REDIS_TTL_SECS)
}

/// Bounded `AsyncPushSender` wrapper that fails closed by clearing `SessionCache` whenever
/// pub/sub backpressure fills the bounded channel queue.
#[derive(Clone)]
struct BoundedInvalidationPushSender {
    tx: mpsc::Sender<PushInfo>,
    cache: Arc<SessionCache>,
}

impl AsyncPushSender for BoundedInvalidationPushSender {
    fn send(&self, info: PushInfo) -> Result<(), SendError> {
        match self.tx.try_send(info) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::warn!("Redis pub/sub invalidation queue full; clearing SessionCache fail-closed");
                self.cache.clear();
                Ok(())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(SendError),
        }
    }
}

/// Extracts the payload from a RESP3 `PushKind::Message` ONLY IF the message's channel
/// matches `expected_channel`.
fn extract_channel_message<'a>(push: &'a PushInfo, expected_channel: &str) -> Option<&'a str> {
    if push.kind != PushKind::Message {
        return None;
    }
    let ch = push.data.first().and_then(redis_value_to_str)?;
    if ch != expected_channel {
        return None;
    }
    push.data.get(1).and_then(redis_value_to_str)
}

/// Valkey / Redis compatible pure-Rust (`tokio-rustls`) ephemeral store implementing
/// [`SessionStore`], [`ChallengeStore`], and HA [`SessionCache`] pub/sub invalidation.
///
/// Explicitly does **not** implement [`crate::store::UserStore`]: user accounts are durable
/// state and should live in PostgreSQL or `redb`.
#[derive(Clone)]
pub struct RedisAuthStore {
    client: Client,
    manager: ConnectionManager,
    key_prefix: String,
    invalidation_channel: String,
    connect_timeout: Duration,
    response_timeout: Duration,
}

impl fmt::Debug for RedisAuthStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisAuthStore")
            .field("key_prefix", &self.key_prefix)
            .field("invalidation_channel", &self.invalidation_channel)
            .field("connect_timeout", &self.connect_timeout)
            .field("response_timeout", &self.response_timeout)
            .finish_non_exhaustive()
    }
}

impl RedisAuthStore {
    /// Validates `config`, installs a default `rustls` `CryptoProvider` if none is active yet,
    /// establishes a [`ConnectionManager`] with bounded connect/response timeouts and automatic
    /// reconnection, and returns a ready [`RedisAuthStore`].
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if `config.validate()` fails, or [`AuthError::Storage`]
    /// if connecting to Valkey/Redis fails.
    pub async fn connect(config: RedisAuthConfig) -> Result<Self, AuthError> {
        config.validate()?;
        let _ = crate::tls::install_default_rustls_provider(true);
        let connect_timeout = Duration::from_secs(config.connect_timeout_secs);
        let response_timeout = Duration::from_secs(config.response_timeout_secs);

        let client = Client::open(config.url.expose())
            .map_err(|_| AuthError::config("failed to construct Redis client from URL"))?;

        let mgr_cfg = ConnectionManagerConfig::new()
            .set_connection_timeout(Some(connect_timeout))
            .set_response_timeout(Some(response_timeout))
            .set_number_of_retries(2)
            .set_min_delay(Duration::from_millis(100))
            .set_max_delay(Duration::from_secs(5));

        let manager = client
            .get_connection_manager_with_config(mgr_cfg)
            .await
            .map_err(|e| AuthError::storage_with_source("failed to connect to Redis/Valkey", e))?;

        Ok(Self {
            client,
            manager,
            key_prefix: config.key_prefix,
            invalidation_channel: config.invalidation_channel,
            connect_timeout,
            response_timeout,
        })
    }

    /// Returns the configured Redis key prefix.
    #[must_use]
    pub fn key_prefix(&self) -> &str {
        &self.key_prefix
    }

    /// Returns the configured pub/sub invalidation channel name.
    #[must_use]
    pub fn invalidation_channel(&self) -> &str {
        &self.invalidation_channel
    }

    /// Publishes an explicit invalidation directive (such as `"all"`, `"user:<id>"`, or
    /// `"token:<hash>"`) to the configured `invalidation_channel`.
    ///
    /// # Errors
    /// Returns [`AuthError::Storage`] if the Redis `PUBLISH` command fails.
    pub async fn publish_invalidation(&self, message: &str) -> Result<(), AuthError> {
        let mut conn = self.manager.clone();
        redis::cmd("PUBLISH")
            .arg(&self.invalidation_channel)
            .arg(message)
            .query_async::<i64>(&mut conn)
            .await
            .map_err(map_redis_err)?;
        Ok(())
    }

    /// Spawns a resilient background Valkey/Redis pub/sub subscriber listening on
    /// `invalidation_channel` and evicting matching entries from `cache` on every
    /// `token:<hash>`, `user:<user_id>`, `session:<session_id>`, or `all` message.
    ///
    /// Mirrors [`crate::postgres::spawn_pg_cache_invalidation_listener`]:
    /// - Reconnects automatically with bounded exponential backoff (250ms..=5s).
    /// - Uses a bounded MPSC push queue (`1024`) that fails closed (`cache.clear()`) on overflow.
    /// - Clears `cache` across disconnect, unexpected unsubscribe, and reconnect boundaries so
    ///   revocations missed during network blips can never leave stale sessions cached.
    /// - Verifies the channel name on every received pub/sub message before dispatching.
    /// - Sends periodic `PING` heartbeats to detect half-open TCP connections.
    /// - Exits cleanly when `shutdown` transitions to `true` or its sender is dropped.
    #[must_use]
    pub fn spawn_session_cache_invalidation_listener(
        &self,
        cache: Arc<SessionCache>,
        shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let conn_info = self.client.get_connection_info().clone();
        let resp3_redis_settings = conn_info.redis_settings().clone().set_protocol(ProtocolVersion::RESP3);
        let resp3_info = conn_info.set_redis_settings(resp3_redis_settings);
        let channel = self.invalidation_channel.clone();
        let connect_timeout = self.connect_timeout;
        let response_timeout = self.response_timeout;

        tokio::spawn(async move {
            let _ = crate::tls::install_default_rustls_provider(true);
            let Ok(pubsub_client) = Client::open(resp3_info) else {
                tracing::warn!(channel = %channel, "failed to initialize Redis RESP3 pub/sub client");
                cache.clear();
                return;
            };
            run_pubsub_invalidation_loop(pubsub_client, channel, cache, shutdown, connect_timeout, response_timeout)
                .await;
        })
    }

    fn sess_key_prefix(&self) -> String {
        format!("{}:sess:", self.key_prefix)
    }

    fn sess_tok_prefix(&self) -> String {
        format!("{}:sess_tok:", self.key_prefix)
    }

    fn user_sess_prefix(&self) -> String {
        format!("{}:user_sess:", self.key_prefix)
    }
}

fn redis_value_to_str(val: &Value) -> Option<&str> {
    match val {
        Value::BulkString(bytes) => std::str::from_utf8(bytes).ok(),
        Value::SimpleString(s) => Some(s.as_str()),
        _ => None,
    }
}

async fn run_pubsub_invalidation_loop(
    pubsub_client: Client,
    channel: String,
    cache: Arc<SessionCache>,
    mut shutdown: watch::Receiver<bool>,
    connect_timeout: Duration,
    response_timeout: Duration,
) {
    let mut backoff = PUBSUB_INITIAL_BACKOFF;
    loop {
        if *shutdown.borrow() {
            return;
        }

        let (push_tx, push_rx) = mpsc::channel(PUBSUB_PUSH_CHANNEL_CAPACITY);
        let sender = BoundedInvalidationPushSender { tx: push_tx, cache: Arc::clone(&cache) };
        let async_cfg = AsyncConnectionConfig::new()
            .set_push_sender(sender)
            .set_connection_timeout(Some(connect_timeout))
            .set_response_timeout(Some(response_timeout));

        let conn_result = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return;
                }
                continue;
            }
            res = pubsub_client.get_multiplexed_async_connection_with_config(&async_cfg) => res,
        };

        match conn_result {
            Ok(mut conn) => match tokio::time::timeout(response_timeout, conn.subscribe(&channel)).await {
                Ok(Ok(())) => {
                    // Clear local cache immediately after subscribing so no invalidations
                    // missed during connect/reconnect downtime can leave stale entries.
                    cache.clear();
                    backoff = PUBSUB_INITIAL_BACKOFF;
                    if drive_pubsub_connection(&mut conn, push_rx, &channel, &cache, &mut shutdown, response_timeout)
                        .await
                    {
                        return;
                    }
                    cache.clear();
                }
                Ok(Err(err)) => {
                    tracing::warn!(
                        channel = %channel,
                        error = %err,
                        "Redis pub/sub SUBSCRIBE failed; clearing cache and reconnecting"
                    );
                    cache.clear();
                }
                Err(_) => {
                    tracing::warn!(
                        channel = %channel,
                        "Redis pub/sub SUBSCRIBE timed out; clearing cache and reconnecting"
                    );
                    cache.clear();
                }
            },
            Err(err) => {
                tracing::warn!(
                    channel = %channel,
                    error = %err,
                    "Redis pub/sub connect failed; clearing cache and retrying"
                );
                cache.clear();
            }
        }

        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return;
                }
            }
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = backoff.saturating_mul(2).min(PUBSUB_MAX_BACKOFF);
    }
}

/// Returns `true` when the caller requested shutdown, or `false` when the connection dropped
/// or subscription was lost and should be reconnected.
async fn drive_pubsub_connection(
    conn: &mut redis::aio::MultiplexedConnection,
    mut push_rx: mpsc::Receiver<PushInfo>,
    channel: &str,
    cache: &SessionCache,
    shutdown: &mut watch::Receiver<bool>,
    response_timeout: Duration,
) -> bool {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return true;
                }
            }
            maybe_push = push_rx.recv() => {
                match maybe_push {
                    Some(push) if push.kind == PushKind::Message => {
                        if let Some(payload) = extract_channel_message(&push, channel) {
                            let _ = apply_invalidation_message(cache, payload);
                        }
                    }
                    Some(push) if matches!(push.kind, PushKind::Disconnection | PushKind::Unsubscribe) => {
                        tracing::warn!(
                            channel = %channel,
                            push_kind = ?push.kind,
                            "Redis pub/sub subscription lost or disconnected; clearing cache and reconnecting"
                        );
                        return false;
                    }
                    Some(_) => {}
                    None => {
                        tracing::warn!(
                            channel = %channel,
                            "Redis pub/sub push stream closed; clearing cache and reconnecting"
                        );
                        return false;
                    }
                }
            }
            () = tokio::time::sleep(PUBSUB_HEARTBEAT_INTERVAL) => {
                let ping = tokio::time::timeout(
                    response_timeout,
                    redis::cmd("PING").query_async::<String>(conn),
                )
                .await;
                if !matches!(ping, Ok(Ok(_))) {
                    tracing::warn!(
                        channel = %channel,
                        "Redis pub/sub heartbeat failed; clearing cache and reconnecting"
                    );
                    return false;
                }
            }
        }
    }
}

fn map_redis_err(e: redis::RedisError) -> AuthError {
    AuthError::storage_with_source(format!("redis error: {e}"), e)
}

fn parse_i64_field(label: &str, raw: Option<&str>) -> Result<i64, AuthError> {
    raw.ok_or_else(|| AuthError::storage(format!("missing redis field '{label}'")))?
        .parse::<i64>()
        .map_err(|e| AuthError::storage_with_source(format!("corrupt redis integer field '{label}'"), e))
}

#[async_trait]
impl SessionStore for RedisAuthStore {
    async fn create_session(&self, session: SessionRecord) -> Result<(), AuthError> {
        let now = now_unix_secs();
        let ttl = clamp_redis_ttl(session.absolute_expires_at, now);
        let payload = serde_json::to_string(&session)
            .map_err(|e| AuthError::storage_with_source("failed to serialize session record", e))?;
        let revoked_at_str = session.revoked_at.map_or_default(|v| v.to_string());

        let sess_key = format_session_key(&self.key_prefix, &session.session_id);
        let tok_key = format_session_token_key(&self.key_prefix, &session.token_hash);
        let user_key = format_user_sessions_key(&self.key_prefix, &session.user_id);

        let mut conn = self.manager.clone();
        let created: i64 = redis::cmd("EVAL")
            .arg(LUA_CREATE_SESSION)
            .arg(3)
            .arg(&sess_key)
            .arg(&tok_key)
            .arg(&user_key)
            .arg(&session.session_id)
            .arg(&session.user_id)
            .arg(&session.token_hash)
            .arg(session.last_seen_at)
            .arg(session.idle_expires_at)
            .arg(session.absolute_expires_at)
            .arg(&payload)
            .arg(ttl)
            .arg(&revoked_at_str)
            .query_async(&mut conn)
            .await
            .map_err(map_redis_err)?;

        if created == 0 {
            return Err(AuthError::storage("session already exists"));
        }
        Ok(())
    }

    async fn find_by_token_hash(&self, token_hash: &str) -> Result<Option<SessionRecord>, AuthError> {
        let tok_key = format_session_token_key(&self.key_prefix, token_hash);
        let sess_prefix = self.sess_key_prefix();

        let mut conn = self.manager.clone();
        let fields: Option<Vec<Option<String>>> = redis::cmd("EVAL")
            .arg(LUA_FIND_SESSION_BY_TOKEN)
            .arg(1)
            .arg(&tok_key)
            .arg(&sess_prefix)
            .query_async(&mut conn)
            .await
            .map_err(map_redis_err)?;

        let Some(fields) = fields else {
            return Ok(None);
        };
        if fields.len() < 4 {
            return Err(AuthError::storage("corrupt redis session hash response"));
        }
        let Some(payload) = fields[0].as_deref() else {
            return Ok(None);
        };
        let mut record: SessionRecord = serde_json::from_str(payload)
            .map_err(|e| AuthError::storage_with_source("corrupt session record JSON in redis", e))?;
        record.last_seen_at = parse_i64_field("last_seen_at", fields[1].as_deref())?;
        record.idle_expires_at = parse_i64_field("idle_expires_at", fields[2].as_deref())?;
        record.revoked_at = match fields[3].as_deref() {
            Some("") | None => None,
            Some(s) => Some(
                s.parse::<i64>().map_err(|e| AuthError::storage_with_source("corrupt redis field 'revoked_at'", e))?,
            ),
        };
        record.principal_snapshot.expires_at = record.effective_expires_at();
        Ok(Some(record))
    }

    async fn touch_session(
        &self,
        session_id: &str,
        last_seen_at: i64,
        idle_expires_at: i64,
    ) -> Result<bool, AuthError> {
        let sess_key = format_session_key(&self.key_prefix, session_id);
        let mut conn = self.manager.clone();
        let updated: i64 = redis::cmd("EVAL")
            .arg(LUA_TOUCH_SESSION)
            .arg(1)
            .arg(&sess_key)
            .arg(last_seen_at)
            .arg(idle_expires_at)
            .query_async(&mut conn)
            .await
            .map_err(map_redis_err)?;
        Ok(updated == 1)
    }

    async fn revoke_session(&self, session_id: &str, revoked_at: i64) -> Result<bool, AuthError> {
        let sess_key = format_session_key(&self.key_prefix, session_id);
        let user_prefix = self.user_sess_prefix();
        let mut conn = self.manager.clone();
        let revoked: i64 = redis::cmd("EVAL")
            .arg(LUA_REVOKE_SESSION)
            .arg(1)
            .arg(&sess_key)
            .arg(revoked_at)
            .arg(&user_prefix)
            .arg(&self.invalidation_channel)
            .arg(session_id)
            .query_async(&mut conn)
            .await
            .map_err(map_redis_err)?;
        Ok(revoked == 1)
    }

    async fn revoke_active_user_session(
        &self,
        session_id: &str,
        user_id: &str,
        now_unix: i64,
    ) -> Result<bool, AuthError> {
        let sess_key = format_session_key(&self.key_prefix, session_id);
        let user_key = format_user_sessions_key(&self.key_prefix, user_id);
        let mut conn = self.manager.clone();
        let revoked: i64 = redis::cmd("EVAL")
            .arg(LUA_REVOKE_ACTIVE_USER_SESSION)
            .arg(2)
            .arg(&sess_key)
            .arg(&user_key)
            .arg(user_id)
            .arg(now_unix)
            .arg(session_id)
            .arg(&self.invalidation_channel)
            .query_async(&mut conn)
            .await
            .map_err(map_redis_err)?;
        Ok(revoked == 1)
    }

    async fn revoke_all_user_sessions(&self, user_id: &str, revoked_at: i64) -> Result<u64, AuthError> {
        let user_key = format_user_sessions_key(&self.key_prefix, user_id);
        let sess_prefix = self.sess_key_prefix();
        let mut conn = self.manager.clone();
        let count: i64 = redis::cmd("EVAL")
            .arg(LUA_REVOKE_ALL_USER_SESSIONS)
            .arg(1)
            .arg(&user_key)
            .arg(&sess_prefix)
            .arg(revoked_at)
            .arg(&self.invalidation_channel)
            .arg(user_id)
            .query_async(&mut conn)
            .await
            .map_err(map_redis_err)?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    async fn revoke_other_user_sessions(
        &self,
        user_id: &str,
        keep_session_id: &str,
        revoked_at: i64,
    ) -> Result<u64, AuthError> {
        let user_key = format_user_sessions_key(&self.key_prefix, user_id);
        let sess_prefix = self.sess_key_prefix();
        let mut conn = self.manager.clone();
        let count: i64 = redis::cmd("EVAL")
            .arg(LUA_REVOKE_OTHER_USER_SESSIONS)
            .arg(1)
            .arg(&user_key)
            .arg(&sess_prefix)
            .arg(keep_session_id)
            .arg(revoked_at)
            .arg(&self.invalidation_channel)
            .arg(user_id)
            .query_async(&mut conn)
            .await
            .map_err(map_redis_err)?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    async fn purge_expired(&self, now_unix: i64) -> Result<u64, AuthError> {
        let sess_pattern = format!("{}:sess:*", self.key_prefix);
        let user_set_pattern = format!("{}:user_sess:*", self.key_prefix);
        let sess_prefix = self.sess_key_prefix();
        let tok_prefix = self.sess_tok_prefix();
        let user_prefix = self.user_sess_prefix();
        let mut conn = self.manager.clone();

        // Pass 1: SCAN all session hashes (including revoked sessions already removed from user sets)
        // and atomically purge any session that is revoked or expired at `now_unix`.
        let mut cursor: u64 = 0;
        let mut total: u64 = 0;
        loop {
            let (next_cursor, keys): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&sess_pattern)
                .arg("COUNT")
                .arg(100)
                .query_async(&mut conn)
                .await
                .map_err(map_redis_err)?;

            for sess_key in keys {
                let purged: i64 = redis::cmd("EVAL")
                    .arg(LUA_PURGE_SESSION_IF_INACTIVE)
                    .arg(1)
                    .arg(&sess_key)
                    .arg(&tok_prefix)
                    .arg(&user_prefix)
                    .arg(now_unix)
                    .query_async(&mut conn)
                    .await
                    .map_err(map_redis_err)?;
                total = total.saturating_add(u64::try_from(purged).unwrap_or(0));
            }

            cursor = next_cursor;
            if cursor == 0 {
                break;
            }
        }

        // Pass 2: Prune any dangling session IDs from user index sets whose session hash
        // already expired via Redis native TTL (not added to `total` to avoid double-counting).
        cursor = 0;
        loop {
            let (next_cursor, keys): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&user_set_pattern)
                .arg("COUNT")
                .arg(100)
                .query_async(&mut conn)
                .await
                .map_err(map_redis_err)?;

            for user_set_key in keys {
                let _: i64 = redis::cmd("EVAL")
                    .arg(LUA_PRUNE_DANGLING_USER_SESSIONS)
                    .arg(1)
                    .arg(&user_set_key)
                    .arg(&sess_prefix)
                    .query_async(&mut conn)
                    .await
                    .map_err(map_redis_err)?;
            }

            cursor = next_cursor;
            if cursor == 0 {
                break;
            }
        }

        Ok(total)
    }
}

#[async_trait]
impl ChallengeStore for RedisAuthStore {
    async fn put_challenge(
        &self,
        id: &str,
        kind: &str,
        status: &str,
        payload: JsonValue,
        expires_at: i64,
    ) -> Result<(), AuthError> {
        let now = now_unix_secs();
        let ttl = clamp_redis_ttl(expires_at, now);
        let payload_json = serde_json::to_string(&payload)
            .map_err(|e| AuthError::storage_with_source("failed to serialize challenge payload", e))?;
        let key = format_challenge_key(&self.key_prefix, kind, id);

        let mut conn = self.manager.clone();
        let _: i64 = redis::cmd("EVAL")
            .arg(LUA_PUT_CHALLENGE)
            .arg(1)
            .arg(&key)
            .arg(kind)
            .arg(id)
            .arg(status)
            .arg(expires_at)
            .arg(&payload_json)
            .arg(ttl)
            .query_async(&mut conn)
            .await
            .map_err(map_redis_err)?;
        Ok(())
    }

    async fn put_challenge_if_absent(
        &self,
        id: &str,
        kind: &str,
        status: &str,
        payload: JsonValue,
        expires_at: i64,
    ) -> Result<bool, AuthError> {
        let now = now_unix_secs();
        let ttl = clamp_redis_ttl(expires_at, now);
        let payload_json = serde_json::to_string(&payload)
            .map_err(|e| AuthError::storage_with_source("failed to serialize challenge payload", e))?;
        let key = format_challenge_key(&self.key_prefix, kind, id);

        let mut conn = self.manager.clone();
        let inserted: i64 = redis::cmd("EVAL")
            .arg(LUA_PUT_CHALLENGE_IF_ABSENT)
            .arg(1)
            .arg(&key)
            .arg(kind)
            .arg(id)
            .arg(status)
            .arg(expires_at)
            .arg(&payload_json)
            .arg(ttl)
            .arg(now)
            .query_async(&mut conn)
            .await
            .map_err(map_redis_err)?;
        Ok(inserted == 1)
    }

    async fn get_challenge(&self, id: &str, kind: &str) -> Result<Option<ChallengeRecord>, AuthError> {
        let key = format_challenge_key(&self.key_prefix, kind, id);
        let now = now_unix_secs();
        let mut conn = self.manager.clone();
        let fields: Option<Vec<Option<String>>> = redis::cmd("EVAL")
            .arg(LUA_GET_CHALLENGE)
            .arg(1)
            .arg(&key)
            .arg(now)
            .arg(kind)
            .arg(id)
            .query_async(&mut conn)
            .await
            .map_err(map_redis_err)?;

        let Some(fields) = fields else {
            return Ok(None);
        };
        if fields.len() < 4 {
            return Err(AuthError::storage("corrupt redis challenge hash response"));
        }
        let Some(payload_str) = fields[0].as_deref() else {
            return Ok(None);
        };
        let payload: JsonValue = serde_json::from_str(payload_str)
            .map_err(|e| AuthError::storage_with_source("corrupt challenge payload JSON in redis", e))?;
        let status = fields[1].clone().unwrap_or_default();
        let attempts_i64 = parse_i64_field("attempts", fields[2].as_deref())?;
        let expires_at = parse_i64_field("expires_at", fields[3].as_deref())?;
        Ok(Some(ChallengeRecord { payload, status, attempts: u32::try_from(attempts_i64).unwrap_or(0), expires_at }))
    }

    async fn consume_challenge_once(&self, id: &str, kind: &str) -> Result<Option<JsonValue>, AuthError> {
        let key = format_challenge_key(&self.key_prefix, kind, id);
        let now = now_unix_secs();
        let mut conn = self.manager.clone();
        let payload_str: Option<String> = redis::cmd("EVAL")
            .arg(LUA_CONSUME_CHALLENGE_ONCE)
            .arg(1)
            .arg(&key)
            .arg(now)
            .arg(kind)
            .arg(id)
            .query_async(&mut conn)
            .await
            .map_err(map_redis_err)?;

        payload_str
            .map(|raw| {
                serde_json::from_str(&raw)
                    .map_err(|e| AuthError::storage_with_source("corrupt challenge payload JSON in redis", e))
            })
            .transpose()
    }

    async fn transition_challenge_status(
        &self,
        id: &str,
        kind: &str,
        expected_status: &str,
        new_status: &str,
        payload: JsonValue,
    ) -> Result<bool, AuthError> {
        let key = format_challenge_key(&self.key_prefix, kind, id);
        let now = now_unix_secs();
        let payload_json = serde_json::to_string(&payload)
            .map_err(|e| AuthError::storage_with_source("failed to serialize challenge payload", e))?;
        let mut conn = self.manager.clone();
        let updated: i64 = redis::cmd("EVAL")
            .arg(LUA_TRANSITION_CHALLENGE_STATUS)
            .arg(1)
            .arg(&key)
            .arg(now)
            .arg(kind)
            .arg(id)
            .arg(expected_status)
            .arg(new_status)
            .arg(&payload_json)
            .query_async(&mut conn)
            .await
            .map_err(map_redis_err)?;
        Ok(updated == 1)
    }

    async fn increment_challenge_attempts(
        &self,
        id: &str,
        kind: &str,
        max_attempts: u32,
    ) -> Result<Option<(JsonValue, u32)>, AuthError> {
        let key = format_challenge_key(&self.key_prefix, kind, id);
        let now = now_unix_secs();
        let mut conn = self.manager.clone();
        let res: Option<Vec<String>> = redis::cmd("EVAL")
            .arg(LUA_INCREMENT_CHALLENGE_ATTEMPTS)
            .arg(1)
            .arg(&key)
            .arg(now)
            .arg(kind)
            .arg(id)
            .arg(max_attempts)
            .query_async(&mut conn)
            .await
            .map_err(map_redis_err)?;

        let Some(items) = res else {
            return Ok(None);
        };
        if items.len() < 2 {
            return Err(AuthError::storage("corrupt redis increment_challenge_attempts response"));
        }
        let payload: JsonValue = serde_json::from_str(&items[0])
            .map_err(|e| AuthError::storage_with_source("corrupt challenge payload JSON in redis", e))?;
        let attempt_num: u32 =
            items[1].parse().map_err(|e| AuthError::storage_with_source("corrupt attempt count from redis", e))?;
        Ok(Some((payload, attempt_num)))
    }

    async fn purge_expired(&self, _now_unix: i64) -> Result<u64, AuthError> {
        // Challenge keys carry native Redis/Valkey EXPIRE TTLs and expire automatically.
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principal::{Amr, AuthMethod, Principal};

    #[test]
    fn lua_scripts_reference_expected_keys_and_argv_bounds() {
        assert!(LUA_CREATE_SESSION.contains("KEYS[1]") && LUA_CREATE_SESSION.contains("KEYS[3]"));
        assert!(LUA_CREATE_SESSION.contains("'session_id', ARGV[1]"));
        assert!(LUA_CREATE_SESSION.contains("ARGV[9]") && LUA_CREATE_SESSION.contains("if revoked_at == ''"));
        assert!(LUA_FIND_SESSION_BY_TOKEN.contains("KEYS[1]") && LUA_FIND_SESSION_BY_TOKEN.contains("ARGV[1]"));
        assert!(LUA_TOUCH_SESSION.contains("idle_expires_at") && LUA_TOUCH_SESSION.contains("absolute_expires_at"));
        assert!(LUA_REVOKE_SESSION.contains("PUBLISH") && LUA_REVOKE_SESSION.contains("SREM"));
        assert!(
            LUA_REVOKE_ACTIVE_USER_SESSION.contains("user_id") && LUA_REVOKE_ACTIVE_USER_SESSION.contains("PUBLISH")
        );
        assert!(LUA_REVOKE_ALL_USER_SESSIONS.contains("SMEMBERS") && LUA_REVOKE_ALL_USER_SESSIONS.contains("PUBLISH"));
        assert!(LUA_REVOKE_OTHER_USER_SESSIONS.contains("sid ~= ARGV[2]"));
        assert!(LUA_PURGE_SESSION_IF_INACTIVE.contains("revoked_at") && LUA_PURGE_SESSION_IF_INACTIVE.contains("SREM"));
        assert!(LUA_PRUNE_DANGLING_USER_SESSIONS.contains("SREM"));
        assert!(
            LUA_PUT_CHALLENGE.contains("'kind', ARGV[1]")
                && LUA_PUT_CHALLENGE.contains("'id', ARGV[2]")
                && LUA_PUT_CHALLENGE.contains("ARGV[6]")
        );
        assert!(
            LUA_PUT_CHALLENGE_IF_ABSENT.contains("expires_at")
                && LUA_PUT_CHALLENGE_IF_ABSENT.contains("ARGV[7]")
                && LUA_PUT_CHALLENGE_IF_ABSENT.contains("EXPIRE")
        );
        for script in [
            LUA_GET_CHALLENGE,
            LUA_CONSUME_CHALLENGE_ONCE,
            LUA_TRANSITION_CHALLENGE_STATUS,
            LUA_INCREMENT_CHALLENGE_ATTEMPTS,
        ] {
            assert!(
                script.contains("HGET', KEYS[1], 'kind') ~= ARGV[2]")
                    && script.contains("HGET', KEYS[1], 'id') ~= ARGV[3]"),
                "challenge Lua script must verify both kind and id before reading or mutating"
            );
        }
        assert!(LUA_CONSUME_CHALLENGE_ONCE.contains("DEL"));
        assert!(LUA_TRANSITION_CHALLENGE_STATUS.contains("cur ~= ARGV[4]"));
        assert!(LUA_INCREMENT_CHALLENGE_ATTEMPTS.contains("nxt >= max_a"));
    }

    #[test]
    fn loopback_host_helper_accepts_ipv4_ipv6_and_localhost() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("LOCALHOST"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("[::1]"));
        assert!(!is_loopback_host("redis.internal"));
        assert!(!is_loopback_host("10.0.0.5"));
    }

    #[test]
    fn clamp_redis_ttl_bounds_extreme_timestamps() {
        assert_eq!(clamp_redis_ttl(100, 200), 1);
        assert_eq!(clamp_redis_ttl(i64::MIN, 0), 1);
        assert_eq!(clamp_redis_ttl(i64::MAX, 0), MAX_REDIS_TTL_SECS);
        assert_eq!(clamp_redis_ttl(1_500, 1_000), 500);
    }

    #[test]
    fn redis_value_to_str_extracts_bulk_and_simple_strings() {
        assert_eq!(redis_value_to_str(&Value::BulkString(b"user:u-1".to_vec())), Some("user:u-1"));
        assert_eq!(redis_value_to_str(&Value::SimpleString("all".to_owned())), Some("all"));
        assert_eq!(redis_value_to_str(&Value::Int(42)), None);
        assert_eq!(redis_value_to_str(&Value::BulkString(vec![0xff, 0xfe])), None);
    }

    #[test]
    fn extract_channel_message_filters_by_channel_and_kind() {
        let matching = PushInfo {
            kind: PushKind::Message,
            data: vec![Value::BulkString(b"inv:chan".to_vec()), Value::BulkString(b"user:u-1".to_vec())],
        };
        assert_eq!(extract_channel_message(&matching, "inv:chan"), Some("user:u-1"));
        assert_eq!(extract_channel_message(&matching, "other:chan"), None);

        let wrong_kind = PushInfo {
            kind: PushKind::Unsubscribe,
            data: vec![Value::BulkString(b"inv:chan".to_vec()), Value::BulkString(b"user:u-1".to_vec())],
        };
        assert_eq!(extract_channel_message(&wrong_kind, "inv:chan"), None);
    }

    #[test]
    fn bounded_push_sender_clears_cache_fail_closed_on_overflow() {
        let cache = Arc::new(SessionCache::new(16, Duration::from_secs(60)));
        let now = now_unix_secs();
        let p = Principal::new("u-1", "u-1", "alice", AuthMethod::Local, vec![Amr::Pwd], "s-1", now, now + 600);
        let s = SessionRecord::new("s-1", "tok-1", "u-1", p.clone(), now, now + 600, now + 3_600);
        cache.insert(s, p);
        assert_eq!(cache.len(), 1);

        let (tx, rx) = mpsc::channel(1);
        let sender = BoundedInvalidationPushSender { tx, cache: Arc::clone(&cache) };
        let msg = PushInfo {
            kind: PushKind::Message,
            data: vec![Value::SimpleString("c".into()), Value::SimpleString("token:x".into())],
        };

        // First message fits in the bounded queue without clearing the cache.
        assert!(sender.send(msg.clone()).is_ok());
        assert_eq!(cache.len(), 1);

        // Second message overflows capacity=1 -> must fail closed by clearing SessionCache immediately.
        assert!(sender.send(msg.clone()).is_ok());
        assert_eq!(cache.len(), 0);

        // Dropping the receiver signals SendError cleanly.
        drop(rx);
        assert!(sender.send(msg).is_err());
    }
}
