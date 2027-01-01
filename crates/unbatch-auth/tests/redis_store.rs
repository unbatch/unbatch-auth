#![cfg(feature = "redis")]
#![expect(clippy::unwrap_used, clippy::expect_used, reason = "integration test assertions")]

use std::sync::Arc;
use std::time::Duration;

use unbatch_auth::cache::SessionCache;
use unbatch_auth::crypto::now_unix_secs;
use unbatch_auth::error::AuthError;
use unbatch_auth::principal::{Amr, AuthMethod, Principal, SecretString, SessionRecord};
use unbatch_auth::redis_store::{
    DEFAULT_REDIS_CONNECT_TIMEOUT_SECS, DEFAULT_REDIS_INVALIDATION_CHANNEL, DEFAULT_REDIS_KEY_PREFIX,
    DEFAULT_REDIS_RESPONSE_TIMEOUT_SECS, InvalidationDirective, RedisAuthConfig, RedisAuthStore,
    apply_invalidation_message, format_challenge_key, format_session_key, format_session_token_key,
    format_user_sessions_key, parse_invalidation_message, validate_invalidation_channel, validate_key_prefix,
};

fn sample_session_pair(uid: &str, sid: &str, token_hash: &str) -> (SessionRecord, Principal) {
    let now = now_unix_secs();
    let principal = Principal::new(uid, uid, uid, AuthMethod::Local, vec![Amr::Pwd], sid, now, now + 600);
    let session = SessionRecord::new(sid, token_hash, uid, principal.clone(), now, now + 600, now + 3_600);
    (session, principal)
}

#[test]
fn config_defaults_and_debug_redact_credentials() {
    let secret_pw = "UltraSecretValkeyPass99";
    let cfg = RedisAuthConfig::new(format!("rediss://default:{secret_pw}@valkey.internal:6379/0"));

    assert_eq!(cfg.key_prefix, DEFAULT_REDIS_KEY_PREFIX);
    assert_eq!(cfg.invalidation_channel, DEFAULT_REDIS_INVALIDATION_CHANNEL);
    assert_eq!(cfg.connect_timeout_secs, DEFAULT_REDIS_CONNECT_TIMEOUT_SECS);
    assert_eq!(cfg.response_timeout_secs, DEFAULT_REDIS_RESPONSE_TIMEOUT_SECS);
    assert!(!cfg.allow_insecure_plaintext);
    assert!(cfg.validate().is_ok());

    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains(secret_pw), "RedisAuthConfig Debug must never leak URL credentials");
    assert!(!dbg.contains("valkey.internal"), "RedisAuthConfig Debug must redact full URL");
}

#[test]
fn config_validation_enforces_tls_for_non_loopback_and_rejects_bad_identifiers() {
    // Plaintext non-loopback rejected by default.
    let remote_plain = RedisAuthConfig::new("redis://valkey.prod.internal:6379/0");
    assert!(matches!(remote_plain.validate(), Err(AuthError::Config { .. })));

    // Plaintext non-loopback permitted ONLY with explicit opt-in.
    assert!(remote_plain.with_allow_insecure_plaintext(true).validate().is_ok());

    // TLS (`rediss://`) allowed without opt-in.
    assert!(RedisAuthConfig::new("rediss://valkey.prod.internal:6379/0").validate().is_ok());

    // TLS with `#insecure` cert bypass is always rejected.
    let insecure_tls =
        RedisAuthConfig::new("rediss://valkey.prod.internal:6379/#insecure").with_allow_insecure_plaintext(true);
    assert!(matches!(insecure_tls.validate(), Err(AuthError::Config { .. })));

    // Loopback plaintext addresses are allowed without opt-in.
    for url in ["redis://127.0.0.1:6379/", "redis://localhost:6379/1", "redis://[::1]:6379/"] {
        assert!(RedisAuthConfig::new(url).validate().is_ok(), "loopback URL should be accepted: {url}");
    }

    // Reject control chars, spaces, or empty values in URL, prefix, channel, and zero timeouts.
    assert!(RedisAuthConfig::new("").validate().is_err());
    assert!(RedisAuthConfig::new("redis://127.0.0.1:6379/\r\nFLUSHALL").validate().is_err());
    assert!(RedisAuthConfig::new("rediss://valkey.internal:6379/").with_key_prefix("").validate().is_err());
    assert!(RedisAuthConfig::new("rediss://valkey.internal:6379/").with_key_prefix("bad prefix").validate().is_err());
    assert!(RedisAuthConfig::new("rediss://valkey.internal:6379/").with_key_prefix("bad\nprefix").validate().is_err());
    assert!(
        RedisAuthConfig::new("rediss://valkey.internal:6379/")
            .with_invalidation_channel("chan\r\nPING")
            .validate()
            .is_err()
    );
    assert!(RedisAuthConfig::new("rediss://valkey.internal:6379/").with_connect_timeout_secs(0).validate().is_err());
    assert!(RedisAuthConfig::new("rediss://valkey.internal:6379/").with_response_timeout_secs(0).validate().is_err());

    assert!(validate_key_prefix("app_v1:auth-prod").is_ok());
    assert!(validate_key_prefix("bad*glob").is_err());
    assert!(validate_invalidation_channel("unbatch.auth:inv-v1").is_ok());
    assert!(validate_invalidation_channel("").is_err());
}

#[test]
fn key_formatting_helpers_produce_expected_namespaces_and_injective_challenges() {
    assert_eq!(format_session_key("ua", "sid-1"), "ua:sess:sid-1");
    assert_eq!(format_session_token_key("ua", "abc123"), "ua:sess_tok:abc123");
    assert_eq!(format_user_sessions_key("ua", "user-7"), "ua:user_sess:user-7");
    assert_eq!(format_challenge_key("ua", "mfa_totp", "ch-9"), "ua:ch:mfa_totp:ch-9");

    // Injective escaping prevents cross-kind hijacking via `:` or `%` in kind/id.
    assert_ne!(format_challenge_key("ua", "a:b", "c"), format_challenge_key("ua", "a", "b:c"));
    assert_ne!(format_challenge_key("ua", "a%3Ab", "c"), format_challenge_key("ua", "a:b", "c"));
    assert_eq!(format_challenge_key("ua", "a:b", "c"), "ua:ch:a%3Ab:c");
    assert_eq!(format_challenge_key("ua", "a%3Ab", "c"), "ua:ch:a%253Ab:c");
}

#[test]
fn invalidation_parsing_and_session_cache_dispatch() {
    assert_eq!(parse_invalidation_message("token:h1"), Some(InvalidationDirective::Token("h1".into())));
    assert_eq!(parse_invalidation_message("user:u1"), Some(InvalidationDirective::User("u1".into())));
    assert_eq!(parse_invalidation_message("session:s1"), Some(InvalidationDirective::Session("s1".into())));
    assert_eq!(parse_invalidation_message("all"), Some(InvalidationDirective::All));
    for bad in ["", "token:", "user:", "session:", "unknown:x", "ALL"] {
        assert_eq!(parse_invalidation_message(bad), None, "unexpected parse for {bad:?}");
    }

    let cache = SessionCache::new(16, Duration::from_secs(60));
    let (s1, p1) = sample_session_pair("u1", "s1", "h1");
    let (s2, p2) = sample_session_pair("u1", "s2", "h2");
    let (s3, p3) = sample_session_pair("u2", "s3", "h3");
    let (s4, p4) = sample_session_pair("u3", "s4", "h4");
    cache.insert(s1, p1);
    cache.insert(s2, p2);
    cache.insert(s3, p3);
    cache.insert(s4, p4);

    assert!(apply_invalidation_message(&cache, "token:h1"));
    assert!(cache.get("h1").is_none());
    assert!(cache.get("h2").is_some());

    assert!(apply_invalidation_message(&cache, "user:u1"));
    assert!(cache.get("h2").is_none());
    assert!(cache.get("h3").is_some());

    assert!(apply_invalidation_message(&cache, "session:s3"));
    assert!(cache.get("h3").is_none());
    assert!(cache.get("h4").is_some());

    assert!(!apply_invalidation_message(&cache, "garbage"));
    assert!(cache.get("h4").is_some());

    assert!(apply_invalidation_message(&cache, "all"));
    assert!(cache.is_empty());
}

#[tokio::test]
async fn connect_fails_fast_with_config_error_on_plaintext_remote_url() {
    let cfg = RedisAuthConfig::new(SecretString::new("redis://non-loopback.invalid:6379/0"));
    let err = RedisAuthStore::connect(cfg).await.unwrap_err();
    assert!(matches!(err, AuthError::Config { .. }));
}

#[tokio::test]
async fn connect_rediss_returns_storage_error_without_panicking_when_no_provider_installed() {
    // Bind an ephemeral loopback listener that accepts and immediately closes TCP streams so
    // `redis-rs` reaches `rustls::ClientConfig::builder()` and TLS handshake without hanging.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accept_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });

    let cfg = RedisAuthConfig::new(format!("rediss://127.0.0.1:{port}/0"))
        .with_connect_timeout_secs(1)
        .with_response_timeout_secs(1);
    let err = RedisAuthStore::connect(cfg).await.unwrap_err();
    assert!(matches!(err, AuthError::Storage { .. }), "expected Storage error on TLS handshake failure, got {err:?}");
    accept_task.abort();
}

#[tokio::test]
#[ignore = "requires UNBATCH_AUTH_TEST_REDIS_URL"]
#[expect(clippy::too_many_lines, reason = "end-to-end live Redis/Valkey store roundtrip test")]
async fn live_redis_session_challenge_and_pubsub_invalidation() {
    use serde_json::json;
    use tokio::sync::watch;
    use unbatch_auth::store::{ChallengeStore, SessionStore};
    use uuid::Uuid;

    let url = std::env::var("UNBATCH_AUTH_TEST_REDIS_URL")
        .expect("set UNBATCH_AUTH_TEST_REDIS_URL to run live Valkey/Redis integration test");
    let run_id = Uuid::new_v4().simple().to_string();
    let cfg = RedisAuthConfig::new(url)
        .with_key_prefix(format!("ua_test_{run_id}"))
        .with_invalidation_channel(format!("ua_test_inv_{run_id}"))
        .with_allow_insecure_plaintext(true);

    let store = Arc::new(RedisAuthStore::connect(cfg).await.unwrap());
    let cache = Arc::new(SessionCache::new(32, Duration::from_secs(60)));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let listener = store.spawn_session_cache_invalidation_listener(Arc::clone(&cache), shutdown_rx);
    // Allow subscription handshake to complete.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let now = now_unix_secs();
    let (s1, p1) = sample_session_pair("u1", "s1", "tok1");
    let (s2, p2) = sample_session_pair("u1", "s2", "tok2");
    let (s3, p3) = sample_session_pair("u1", "s3", "tok3");
    store.create_session(s1.clone()).await.unwrap();
    store.create_session(s2.clone()).await.unwrap();
    store.create_session(s3.clone()).await.unwrap();
    cache.insert(s1, p1);
    cache.insert(s2, p2);
    cache.insert(s3, p3);

    // Touch active session & verify overlay.
    assert!(store.touch_session("s1", now + 10, now + 900).await.unwrap());
    let loaded = store.find_by_token_hash("tok1").await.unwrap().unwrap();
    assert_eq!(loaded.last_seen_at, now + 10);
    assert_eq!(loaded.idle_expires_at, now + 900);
    assert_eq!(loaded.principal_snapshot.expires_at, now + 900);

    // Wrong owner & expired timestamp fail closed.
    assert!(!store.revoke_active_user_session("s1", "u2", now + 20).await.unwrap());
    assert!(!store.revoke_active_user_session("s1", "u1", now + 10_000).await.unwrap());
    assert!(store.revoke_active_user_session("s1", "u1", now + 20).await.unwrap());

    // Pub/sub listener should evict tok1 from SessionCache promptly.
    tokio::time::timeout(Duration::from_secs(3), async {
        while cache.get("tok1").is_some() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("pub/sub invalidation must evict revoked session token");
    assert!(cache.get("tok2").is_some());

    // revoke_other_user_sessions revokes s3 and keeps s2.
    assert_eq!(store.revoke_other_user_sessions("u1", "s2", now + 25).await.unwrap(), 1);
    // revoke_all_user_sessions revokes remaining s2 and broadcasts user:u1.
    assert_eq!(store.revoke_all_user_sessions("u1", now + 30).await.unwrap(), 1);
    tokio::time::timeout(Duration::from_secs(3), async {
        while cache.get("tok2").is_some() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("pub/sub invalidation must evict user sessions");

    // ChallengeStore atomic single-use + CAS + attempt burn.
    store.put_challenge("c-race", "oidc", "", json!({"ok": true}), now + 120).await.unwrap();
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let s = Arc::clone(&store);
        tasks.push(tokio::spawn(async move { s.consume_challenge_once("c-race", "oidc").await.unwrap() }));
    }
    let mut wins = 0usize;
    for t in tasks {
        if t.await.unwrap().is_some() {
            wins += 1;
        }
    }
    assert_eq!(wins, 1);

    store.put_challenge("c-cas", "qr", "pending", json!({"v": 1}), now + 120).await.unwrap();
    assert!(!store.transition_challenge_status("c-cas", "qr", "wrong", "done", json!({})).await.unwrap());
    assert!(store.transition_challenge_status("c-cas", "qr", "pending", "done", json!({"v": 2})).await.unwrap());
    assert_eq!(store.get_challenge("c-cas", "qr").await.unwrap().unwrap().status, "done");

    store.put_challenge("c-att", "mfa", "pending", json!({"uid": "u1"}), now + 120).await.unwrap();
    assert_eq!(store.increment_challenge_attempts("c-att", "mfa", 2).await.unwrap().unwrap().1, 1);
    assert_eq!(store.increment_challenge_attempts("c-att", "mfa", 2).await.unwrap().unwrap().1, 2);
    assert!(store.increment_challenge_attempts("c-att", "mfa", 2).await.unwrap().is_none());

    // Creating an already-revoked session must preserve `revoked_at` (never resurrect it).
    let (mut pre_revoked, _) = sample_session_pair("u2", "s-rev", "tok-rev");
    pre_revoked.revoked_at = Some(now - 5);
    store.create_session(pre_revoked).await.unwrap();
    assert_eq!(store.find_by_token_hash("tok-rev").await.unwrap().unwrap().revoked_at, Some(now - 5));
    assert!(!store.touch_session("s-rev", now, now + 600).await.unwrap());

    // Cross-kind challenge isolation with `:` in kind/id.
    store.put_challenge("c", "a:b", "pending", json!({"which": 1}), now + 120).await.unwrap();
    store.put_challenge("b:c", "a", "pending", json!({"which": 2}), now + 120).await.unwrap();
    assert_eq!(store.consume_challenge_once("c", "a:b").await.unwrap(), Some(json!({"which": 1})));
    assert_eq!(store.consume_challenge_once("b:c", "a").await.unwrap(), Some(json!({"which": 2})));

    // Atomic put_challenge_if_absent (replay guard): 10 concurrent tasks -> EXACTLY 1 wins.
    let mut pia_tasks = Vec::new();
    for i in 0..10 {
        let s = Arc::clone(&store);
        pia_tasks.push(tokio::spawn(async move {
            s.put_challenge_if_absent("replay-race", "saml_replay", "", json!({"i": i}), now + 120).await.unwrap()
        }));
    }
    let mut pia_wins = 0usize;
    for t in pia_tasks {
        if t.await.unwrap() {
            pia_wins += 1;
        }
    }
    assert_eq!(pia_wins, 1);

    // purge_expired must purge revoked sessions even before their absolute TTL elapses.
    let purged = SessionStore::purge_expired(store.as_ref(), now + 35).await.unwrap();
    assert!(purged >= 4, "purge_expired must clean all revoked sessions, purged={purged}");
    for tok in ["tok1", "tok2", "tok3", "tok-rev"] {
        assert!(store.find_by_token_hash(tok).await.unwrap().is_none());
    }
    assert_eq!(ChallengeStore::purge_expired(store.as_ref(), now + 10_000).await.unwrap(), 0);
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(3), listener).await.unwrap().unwrap();
}
