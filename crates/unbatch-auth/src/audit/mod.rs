#[cfg(feature = "cef")]
pub mod cef;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::crypto::now_unix_millis;
use crate::error::AuthError;
use crate::principal::AuthMethod;

/// Standard security audit event types.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuditEventType {
    AuthLoginOk,
    AuthLoginFail,
    AuthLogout,
    AuthMfaOk,
    AuthMfaFail,
    AuthMfaEnabled,
    AuthMfaDisabled,
    AuthPasswordChanged,
    AuthTokenCreated,
    AuthTokenRevoked,
    AuthKzEdsOk,
    AuthKzEdsFail,
    AuthWebAuthnRegistered,
    AuthWebAuthnRemoved,
    AuthWebAuthnCloneSuspected,
    AuthScimProvisioned,
    AuthScimDeprovisioned,
    AuthLockout,
    AuthSessionRevoked,
    AuthAccessDenied,
}

impl AuditEventType {
    #[must_use]
    pub fn event_id(self) -> &'static str {
        match self {
            Self::AuthLoginOk => "AUTH_LOGIN_OK",
            Self::AuthLoginFail => "AUTH_LOGIN_FAIL",
            Self::AuthLogout => "AUTH_LOGOUT",
            Self::AuthMfaOk => "AUTH_MFA_OK",
            Self::AuthMfaFail => "AUTH_MFA_FAIL",
            Self::AuthMfaEnabled => "AUTH_MFA_ENABLED",
            Self::AuthMfaDisabled => "AUTH_MFA_DISABLED",
            Self::AuthPasswordChanged => "AUTH_PASSWORD_CHANGED",
            Self::AuthTokenCreated => "AUTH_TOKEN_CREATED",
            Self::AuthTokenRevoked => "AUTH_TOKEN_REVOKED",
            Self::AuthKzEdsOk => "AUTH_KZ_EDS_OK",
            Self::AuthKzEdsFail => "AUTH_KZ_EDS_FAIL",
            Self::AuthWebAuthnRegistered => "AUTH_WEBAUTHN_REGISTERED",
            Self::AuthWebAuthnRemoved => "AUTH_WEBAUTHN_REMOVED",
            Self::AuthWebAuthnCloneSuspected => "AUTH_WEBAUTHN_CLONE_SUSPECTED",
            Self::AuthScimProvisioned => "AUTH_SCIM_PROVISIONED",
            Self::AuthScimDeprovisioned => "AUTH_SCIM_DEPROVISIONED",
            Self::AuthLockout => "AUTH_LOCKOUT",
            Self::AuthSessionRevoked => "AUTH_SESSION_REVOKED",
            Self::AuthAccessDenied => "AUTH_ACCESS_DENIED",
        }
    }

    #[must_use]
    pub fn display_name(self) -> &'static str {
        match self {
            Self::AuthLoginOk => "Authentication Succeeded",
            Self::AuthLoginFail => "Authentication Failed",
            Self::AuthLogout => "Session Logged Out",
            Self::AuthMfaOk => "MFA Verification Succeeded",
            Self::AuthMfaFail => "MFA Verification Failed",
            Self::AuthMfaEnabled => "MFA Enabled",
            Self::AuthMfaDisabled => "MFA Disabled",
            Self::AuthPasswordChanged => "Password Changed",
            Self::AuthTokenCreated => "API Token Created",
            Self::AuthTokenRevoked => "API Token Revoked",
            Self::AuthKzEdsOk => "KZ EDS Authentication Succeeded",
            Self::AuthKzEdsFail => "KZ EDS Authentication Failed",
            Self::AuthWebAuthnRegistered => "WebAuthn Credential Registered",
            Self::AuthWebAuthnRemoved => "WebAuthn Credential Removed",
            Self::AuthWebAuthnCloneSuspected => "WebAuthn Cloned Authenticator Suspected",
            Self::AuthScimProvisioned => "SCIM Directory Provisioning Updated",
            Self::AuthScimDeprovisioned => "SCIM User Deprovisioned",
            Self::AuthLockout => "Account Lockout Triggered",
            Self::AuthSessionRevoked => "Session Revoked",
            Self::AuthAccessDenied => "Access Denied",
        }
    }

    #[must_use]
    pub fn default_severity(self) -> u8 {
        match self {
            Self::AuthLoginOk
            | Self::AuthLogout
            | Self::AuthMfaOk
            | Self::AuthMfaEnabled
            | Self::AuthKzEdsOk
            | Self::AuthWebAuthnRegistered
            | Self::AuthScimProvisioned => 3,
            Self::AuthSessionRevoked
            | Self::AuthPasswordChanged
            | Self::AuthMfaDisabled
            | Self::AuthTokenCreated
            | Self::AuthTokenRevoked
            | Self::AuthWebAuthnRemoved
            | Self::AuthScimDeprovisioned => 4,
            Self::AuthLoginFail | Self::AuthMfaFail | Self::AuthKzEdsFail | Self::AuthAccessDenied => 6,
            Self::AuthLockout | Self::AuthWebAuthnCloneSuspected => 8,
        }
    }
}

impl fmt::Display for AuditEventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.event_id())
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Failure,
}

impl AuditOutcome {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
        }
    }
}

impl fmt::Display for AuditOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured security audit event.
///
/// Security invariant: NEVER store raw passwords, session tokens, TOTP secrets,
/// Authorization headers, or raw CMS blobs inside `AuditEvent`.
/// Product-defined actor attributes (such as optional regional identifiers like `iin`)
/// belong in `actor_attributes` or `details`, NOT as hardcoded struct fields.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Event timestamp in Unix epoch milliseconds.
    pub timestamp_ms: i64,
    pub event_type: AuditEventType,
    /// CEF severity (0..=10).
    pub severity: u8,
    pub outcome: AuditOutcome,
    pub actor_user_id: Option<String>,
    pub actor_username: Option<String>,
    /// Optional product-specific actor attributes (e.g. `tenant_id`, optional `iin`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub actor_attributes: BTreeMap<String, String>,
    pub auth_method: Option<AuthMethod>,
    pub session_id: Option<String>,
    pub ip_addr: Option<String>,
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, String>,
}

impl AuditEvent {
    #[must_use]
    pub fn new(event_type: AuditEventType, outcome: AuditOutcome) -> Self {
        Self {
            timestamp_ms: now_unix_millis(),
            event_type,
            severity: event_type.default_severity(),
            outcome,
            actor_user_id: None,
            actor_username: None,
            actor_attributes: BTreeMap::new(),
            auth_method: None,
            session_id: None,
            ip_addr: None,
            reason: None,
            details: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn with_actor(mut self, user_id: Option<String>, username: Option<String>) -> Self {
        self.actor_user_id = user_id;
        self.actor_username = username;
        self
    }

    #[must_use]
    pub fn with_method(mut self, method: AuthMethod) -> Self {
        self.auth_method = Some(method);
        self
    }

    #[must_use]
    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = Some(session_id.into());
        self
    }

    #[must_use]
    pub fn with_ip(mut self, ip_addr: Option<String>) -> Self {
        self.ip_addr = ip_addr;
        self
    }

    #[must_use]
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    #[must_use]
    pub fn with_detail(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.details.insert(key.into(), value.into());
        self
    }

    #[must_use]
    pub fn with_actor_attribute(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.actor_attributes.insert(key.into(), value.into());
        self
    }

    /// Sanitizes `self.details`, `self.actor_attributes`, and `self.reason` in place,
    /// redacting values whose keys look like credentials and stripping embedded URL userinfo
    /// passwords as defense-in-depth before persistence or SIEM emission.
    pub fn sanitize_details(&mut self) {
        sanitize_audit_details(&mut self.details);
        sanitize_audit_details(&mut self.actor_attributes);
        if let Some(reason) = &mut self.reason {
            if reason.contains("://") {
                *reason = strip_url_password(reason);
            }
            if reason.len() > MAX_AUDIT_DETAIL_VAL_BYTES {
                let mut end = MAX_AUDIT_DETAIL_VAL_BYTES;
                while end > 0 && !reason.is_char_boundary(end) {
                    end -= 1;
                }
                reason.truncate(end);
                reason.push_str("...");
            }
        }
    }
}

const MAX_AUDIT_DETAIL_VAL_BYTES: usize = 512;

fn is_safe_audit_metadata_key(lower: &str) -> bool {
    matches!(
        lower,
        "password_changed"
            | "has_password"
            | "recovery_codes_issued"
            | "must_change_password"
            | "totp_enabled"
            | "token_prefix"
            | "token_id"
            | "token_name"
            | "tokens_revoked"
    )
}

fn is_sensitive_audit_key(key: &str) -> bool {
    const PATTERNS: &[&str] = &[
        "password",
        "passwd",
        "secret",
        "token",
        "master_key",
        "private_key",
        "cookie",
        "authorization",
        "totp_secret",
        "recovery_code",
        "credential",
        "api_key",
    ];
    let lower = key.to_ascii_lowercase();
    if is_safe_audit_metadata_key(&lower) {
        return false;
    }
    PATTERNS.iter().any(|p| lower.contains(p))
}

fn strip_url_password(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(scheme_pos) = rest.find("://") {
        let prefix_end = scheme_pos + 3;
        out.push_str(&rest[..prefix_end]);
        let after_scheme = &rest[prefix_end..];
        let authority_end = after_scheme
            .find(|c: char| matches!(c, '/' | '?' | '#' | '"' | '\'' | '<' | '>' | ')') || c.is_whitespace())
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            if let Some(colon_pos) = userinfo.find(':') {
                out.push_str(&userinfo[..colon_pos]);
                out.push('@');
                out.push_str(&authority[at_pos + 1..]);
            } else {
                out.push_str(authority);
            }
        } else {
            out.push_str(authority);
        }
        rest = &after_scheme[authority_end..];
    }
    out.push_str(rest);
    out
}

/// Redacts sensitive credential keys and strips embedded URL passwords from audit detail maps.
pub fn sanitize_audit_details(details: &mut BTreeMap<String, String>) {
    for (k, v) in details.iter_mut() {
        if is_sensitive_audit_key(k) {
            "[REDACTED]".clone_into(v);
            continue;
        }
        if v.contains("://") {
            *v = strip_url_password(v);
        }
        if v.len() > MAX_AUDIT_DETAIL_VAL_BYTES {
            let mut end = MAX_AUDIT_DETAIL_VAL_BYTES;
            while end > 0 && !v.is_char_boundary(end) {
                end -= 1;
            }
            v.truncate(end);
            v.push_str("...");
        }
    }
}

/// Sink for security audit events.
#[async_trait]
pub trait AuditSink: Send + Sync {
    async fn emit(&self, event: AuditEvent) -> Result<(), AuthError>;
}

/// No-op audit sink (useful when audit is disabled in benchmarks/tests).
#[derive(Debug, Default)]
pub struct NoopAuditSink;

#[async_trait]
impl AuditSink for NoopAuditSink {
    async fn emit(&self, _event: AuditEvent) -> Result<(), AuthError> {
        Ok(())
    }
}

/// In-memory audit sink capturing emitted events for inspection in tests.
#[derive(Debug, Default)]
pub struct MemoryAuditSink {
    events: Mutex<Vec<AuditEvent>>,
}

impl MemoryAuditSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn events(&self) -> Vec<AuditEvent> {
        self.events.lock().map_or_else(|_| Vec::new(), |g| g.clone())
    }

    pub fn clear(&self) {
        if let Ok(mut g) = self.events.lock() {
            g.clear();
        }
    }
}

#[async_trait]
impl AuditSink for MemoryAuditSink {
    async fn emit(&self, event: AuditEvent) -> Result<(), AuthError> {
        let mut guard = self.events.lock().map_err(|_| AuthError::storage("audit lock poisoned"))?;
        guard.push(event);
        Ok(())
    }
}

/// Fan-out sink combining an optional durable primary sink with isolated non-blocking
/// secondary SIEM sinks.
///
/// Errors from the primary `durable` sink are always propagated to the caller (such as
/// [`crate::AuthService`], which enforces `AuthConfig::require_durable_audit` in a single place
/// and rolls back newly issued sessions on failure), while secondary SIEM sinks always receive
/// best-effort fan-out on independent bounded `mpsc` channels so a stalled network SIEM target
/// cannot head-of-line block local file or other SIEM sinks.
pub struct AuditDispatcher {
    durable: Option<Arc<dyn AuditSink>>,
    senders: Mutex<Vec<Option<mpsc::Sender<AuditEvent>>>>,
    workers: tokio::sync::Mutex<JoinSet<()>>,
    dropped_count: Arc<AtomicU64>,
    last_drop_warn_ms: AtomicI64,
}

impl fmt::Debug for AuditDispatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secondary_count = self.senders.lock().map_or(0, |g| g.len());
        f.debug_struct("AuditDispatcher")
            .field("has_durable", &self.durable.is_some())
            .field("secondary_sinks", &secondary_count)
            .field("dropped_count", &self.dropped_count())
            .finish_non_exhaustive()
    }
}

impl AuditDispatcher {
    /// Creates a dispatcher with an optional synchronous durable sink and zero or more
    /// isolated asynchronous non-blocking SIEM sinks, each backed by its own bounded channel.
    ///
    /// Failure handling of the `durable` sink is controlled centrally by
    /// [`crate::AuthConfig::require_durable_audit`]: `AuditDispatcher::emit` always fans out to
    /// secondary sinks and returns any `durable` error to [`crate::AuthService`].
    ///
    /// # Panics
    /// Panics if `async_sinks` is non-empty and called outside of an active Tokio runtime context.
    #[must_use]
    pub fn new(
        durable: Option<Arc<dyn AuditSink>>,
        async_sinks: Vec<Arc<dyn AuditSink>>,
        channel_capacity: usize,
    ) -> Self {
        let dropped_count = Arc::new(AtomicU64::new(0));
        let cap = channel_capacity.max(1);
        let mut senders = Vec::with_capacity(async_sinks.len());
        let mut workers = JoinSet::new();

        for (idx, sink) in async_sinks.into_iter().enumerate() {
            let (tx, mut rx) = mpsc::channel::<AuditEvent>(cap);
            workers.spawn(async move {
                while let Some(event) = rx.recv().await {
                    if let Err(err) = sink.emit(event).await {
                        tracing::warn!(sink_index = idx, error = %err, "secondary audit sink delivery failed");
                    }
                }
            });
            senders.push(Some(tx));
        }

        Self {
            durable,
            senders: Mutex::new(senders),
            workers: tokio::sync::Mutex::new(workers),
            dropped_count,
            last_drop_warn_ms: AtomicI64::new(0),
        }
    }

    /// Number of secondary audit sink deliveries dropped due to full channels or shutdown.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.dropped_count.load(Ordering::Relaxed)
    }

    /// Gracefully closes all secondary sink channels and flushes queued events concurrently
    /// within a single shared 10-second deadline, aborting any stalled worker tasks on timeout.
    pub async fn shutdown(&self) {
        self.shutdown_with_timeout(Duration::from_secs(10)).await;
    }

    async fn shutdown_with_timeout(&self, deadline: Duration) {
        if let Ok(mut guard) = self.senders.lock() {
            for slot in guard.iter_mut() {
                slot.take();
            }
        }
        let mut workers = {
            let mut w = self.workers.lock().await;
            std::mem::take(&mut *w)
        };
        let drain = async { while workers.join_next().await.is_some() {} };
        if tokio::time::timeout(deadline, drain).await.is_err() {
            tracing::warn!(
                timeout_secs = deadline.as_secs(),
                "audit dispatcher shutdown timed out; aborting stalled secondary sinks"
            );
            workers.abort_all();
            while workers.join_next().await.is_some() {}
        }
    }

    fn record_drop(&self, sink_index: usize) {
        let total = self.dropped_count.fetch_add(1, Ordering::Relaxed) + 1;
        let now_ms = now_unix_millis();
        let last_ms = self.last_drop_warn_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(last_ms) >= 5_000
            && self.last_drop_warn_ms.compare_exchange(last_ms, now_ms, Ordering::Relaxed, Ordering::Relaxed).is_ok()
        {
            tracing::warn!(
                sink_index,
                total_dropped = total,
                "secondary audit sink channel full or closed; audit events dropped"
            );
        }
    }
}

#[async_trait]
impl AuditSink for AuditDispatcher {
    async fn emit(&self, event: AuditEvent) -> Result<(), AuthError> {
        let mut durable_err: Option<AuthError> = None;
        if let Some(durable) = &self.durable
            && let Err(err) = durable.emit(event.clone()).await
        {
            durable_err = Some(err);
        }

        // Always best-effort fan-out to secondary SIEM sinks even when the durable sink failed,
        // so security telemetry is not lost during primary database outages.
        // Note: `try_send` is strictly non-blocking and never awaits, so no lock is held across `.await`.
        if let Ok(guard) = self.senders.lock() {
            for (idx, slot) in guard.iter().enumerate() {
                match slot {
                    Some(tx) => {
                        if tx.try_send(event.clone()).is_err() {
                            self.record_drop(idx);
                        }
                    }
                    None => self.record_drop(idx),
                }
            }
        }

        if let Some(err) = durable_err {
            return Err(err);
        }
        Ok(())
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, clippy::expect_used, reason = "unit test assertions")]
mod tests {
    use std::assert_matches;

    use super::*;

    struct SlowAuditSink {
        delay: Duration,
    }

    #[async_trait]
    impl AuditSink for SlowAuditSink {
        async fn emit(&self, _event: AuditEvent) -> Result<(), AuthError> {
            tokio::time::sleep(self.delay).await;
            Ok(())
        }
    }

    struct FailingAuditSink;

    #[async_trait]
    impl AuditSink for FailingAuditSink {
        async fn emit(&self, _event: AuditEvent) -> Result<(), AuthError> {
            Err(AuthError::storage("primary db down"))
        }
    }

    #[tokio::test]
    async fn dispatcher_isolates_slow_secondary_sink_and_flushes_on_shutdown() {
        let slow = Arc::new(SlowAuditSink { delay: Duration::from_secs(5) });
        let fast = Arc::new(MemoryAuditSink::new());
        let dispatcher = AuditDispatcher::new(None, vec![slow, Arc::clone(&fast) as Arc<dyn AuditSink>], 4);

        for i in 0..3 {
            let ev = AuditEvent::new(AuditEventType::AuthLoginOk, AuditOutcome::Success)
                .with_actor(Some(format!("u-{i}")), Some(format!("user-{i}")));
            dispatcher.emit(ev).await.unwrap();
        }

        // Fast sink must receive all 3 events immediately without waiting 5s on the slow sink.
        tokio::time::timeout(Duration::from_millis(500), async {
            while fast.events().len() < 3 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("fast secondary sink must not be head-of-line blocked by slow sink");
        assert_eq!(fast.events().len(), 3);
    }

    #[tokio::test]
    async fn dispatcher_fans_out_to_secondary_even_when_durable_fails() {
        let primary = Arc::new(FailingAuditSink);
        let secondary = Arc::new(MemoryAuditSink::new());
        let dispatcher = AuditDispatcher::new(Some(primary), vec![Arc::clone(&secondary) as Arc<dyn AuditSink>], 4);

        let ev = AuditEvent::new(AuditEventType::AuthAccessDenied, AuditOutcome::Failure).with_reason("csrf_failed");
        let err = dispatcher.emit(ev).await.unwrap_err();
        assert_matches!(err, AuthError::Storage { .. });

        dispatcher.shutdown().await;
        assert_eq!(secondary.events().len(), 1);
        assert_eq!(secondary.events()[0].event_type, AuditEventType::AuthAccessDenied);
    }

    #[tokio::test]
    async fn dispatcher_shutdown_aborts_stalled_workers_and_counts_post_shutdown_drops() {
        let slow1 = Arc::new(SlowAuditSink { delay: Duration::from_secs(30) });
        let slow2 = Arc::new(SlowAuditSink { delay: Duration::from_secs(30) });
        let dispatcher = AuditDispatcher::new(None, vec![slow1, slow2], 2);

        let ev = AuditEvent::new(AuditEventType::AuthLoginOk, AuditOutcome::Success);
        dispatcher.emit(ev.clone()).await.unwrap();

        // Both stalled workers share a single deadline and are aborted promptly without blocking 2x.
        let started = std::time::Instant::now();
        dispatcher.shutdown_with_timeout(Duration::from_millis(80)).await;
        assert!(started.elapsed() < Duration::from_secs(1), "shutdown must abort stalled workers at shared deadline");

        // Post-shutdown emits must increment dropped_count for each closed secondary sink.
        let before = dispatcher.dropped_count();
        dispatcher.emit(ev).await.unwrap();
        assert_eq!(dispatcher.dropped_count(), before + 2);
    }

    #[test]
    fn sanitize_audit_details_redacts_secrets_and_strips_url_passwords() {
        let mut ev = AuditEvent::new(AuditEventType::AuthTokenCreated, AuditOutcome::Success)
            .with_detail("raw_token", "ubt_supersecret")
            .with_detail("token_prefix", "ubt_abcd1234")
            .with_detail("token_name", "ci-deploy")
            .with_detail("password", "hunter2")
            .with_detail("db_url", "postgres://app:secret_pw@pg.internal:5432/auth")
            .with_detail(
                "multi_urls",
                "primary postgres://u1:p1@h1/db fallback ldaps://u2:p@ss@h2:636/dc=x contact ops:team@example.com",
            )
            .with_actor_attribute("api_key", "raw-secret-key")
            .with_actor_attribute("iin", "900101300123")
            .with_reason("upstream failed https://svc:topsecret@idp.example.com/token and https://a:b@b.example.com");
        ev.sanitize_details();
        assert_eq!(ev.details.get("raw_token").map(String::as_str), Some("[REDACTED]"));
        assert_eq!(ev.details.get("password").map(String::as_str), Some("[REDACTED]"));
        assert_eq!(ev.details.get("token_prefix").map(String::as_str), Some("ubt_abcd1234"));
        assert_eq!(ev.details.get("token_name").map(String::as_str), Some("ci-deploy"));
        assert_eq!(ev.details.get("db_url").map(String::as_str), Some("postgres://app@pg.internal:5432/auth"));
        assert_eq!(
            ev.details.get("multi_urls").map(String::as_str),
            Some("primary postgres://u1@h1/db fallback ldaps://u2@h2:636/dc=x contact ops:team@example.com")
        );
        assert_eq!(ev.actor_attributes.get("api_key").map(String::as_str), Some("[REDACTED]"));
        assert_eq!(ev.actor_attributes.get("iin").map(String::as_str), Some("900101300123"));
        assert_eq!(
            ev.reason.as_deref(),
            Some("upstream failed https://svc@idp.example.com/token and https://a@b.example.com")
        );
    }
}
