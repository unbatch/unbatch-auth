#![cfg(feature = "postgres")]
#![expect(clippy::unwrap_used, clippy::expect_used, reason = "integration test assertions")]

use std::collections::{BTreeMap, BTreeSet};

use unbatch_auth::audit::{AuditEvent, AuditEventType, AuditOutcome, AuditSink};
use unbatch_auth::postgres::{
    AUDIT_APPEND_ONLY_MIGRATION_SQL, INIT_MIGRATION_SQL, PgAuthStore, SCIM_AND_WEBAUTHN_MIGRATION_SQL,
};
use unbatch_auth::{
    Amr, AuthError, AuthMethod, ChallengeStore, Principal, SessionRecord, SessionStore, UserRecord, UserStore,
};

#[test]
fn migration_sql_is_product_and_country_agnostic() {
    assert!(INIT_MIGRATION_SQL.contains("CREATE TABLE IF NOT EXISTS auth_users"));
    assert!(INIT_MIGRATION_SQL.contains("CREATE TABLE IF NOT EXISTS auth_sessions"));
    assert!(INIT_MIGRATION_SQL.contains("CREATE TABLE IF NOT EXISTS auth_challenges"));
    assert!(INIT_MIGRATION_SQL.contains("CREATE TABLE IF NOT EXISTS auth_audit_log"));
    assert!(INIT_MIGRATION_SQL.contains("attrs_json"));
    assert!(INIT_MIGRATION_SQL.contains("USING GIN (attrs_json)"));
    assert!(INIT_MIGRATION_SQL.contains("idx_auth_users_username_lower"));
    assert!(INIT_MIGRATION_SQL.contains("session_attrs_json"));
    assert!(!INIT_MIGRATION_SQL.contains("mfa_pending"));

    // Core schema MUST NOT hardcode Kazakhstan-specific columns (`iin`, `bin`, `actor_iin`).
    let sql_without_comments: String =
        [INIT_MIGRATION_SQL, AUDIT_APPEND_ONLY_MIGRATION_SQL, SCIM_AND_WEBAUTHN_MIGRATION_SQL]
            .into_iter()
            .flat_map(str::lines)
            .filter(|l| !l.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n");
    assert!(!sql_without_comments.contains("actor_iin"));
    assert!(!sql_without_comments.contains("iin "));
    assert!(!sql_without_comments.contains("bin "));
    assert!(!sql_without_comments.to_ascii_lowercase().contains("rcube"));

    // Append-only audit trigger and revoked-session partial index hardening migration.
    assert!(AUDIT_APPEND_ONLY_MIGRATION_SQL.contains("CREATE OR REPLACE FUNCTION auth_audit_log_prevent_mutation()"));
    assert!(
        AUDIT_APPEND_ONLY_MIGRATION_SQL
            .contains("DROP TRIGGER IF EXISTS trg_auth_audit_log_append_only ON auth_audit_log")
    );
    assert!(AUDIT_APPEND_ONLY_MIGRATION_SQL.contains("BEFORE UPDATE OR DELETE ON auth_audit_log"));
    assert!(AUDIT_APPEND_ONLY_MIGRATION_SQL.contains("CREATE INDEX IF NOT EXISTS idx_auth_sessions_revoked"));
    assert!(AUDIT_APPEND_ONLY_MIGRATION_SQL.contains("WHERE revoked_at IS NOT NULL"));

    // 0003 SCIM groups + WebAuthn credentials additive idempotent migration checks.
    assert!(SCIM_AND_WEBAUTHN_MIGRATION_SQL.contains("CREATE TABLE IF NOT EXISTS auth_scim_groups"));
    assert!(
        SCIM_AND_WEBAUTHN_MIGRATION_SQL
            .contains("CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_scim_groups_display_name_lower")
    );
    assert!(SCIM_AND_WEBAUTHN_MIGRATION_SQL.contains("ON auth_scim_groups (LOWER(display_name))"));
    assert!(SCIM_AND_WEBAUTHN_MIGRATION_SQL.contains("CREATE TABLE IF NOT EXISTS auth_scim_group_members"));
    assert!(SCIM_AND_WEBAUTHN_MIGRATION_SQL.contains("REFERENCES auth_scim_groups(id) ON DELETE CASCADE"));
    assert!(SCIM_AND_WEBAUTHN_MIGRATION_SQL.contains("REFERENCES auth_users(id) ON DELETE CASCADE"));
    assert!(SCIM_AND_WEBAUTHN_MIGRATION_SQL.contains("CREATE TABLE IF NOT EXISTS auth_webauthn_credentials"));
    assert!(SCIM_AND_WEBAUTHN_MIGRATION_SQL.contains("CHECK (sign_count >= 0 AND sign_count <= 4294967295)"));
    assert!(
        SCIM_AND_WEBAUTHN_MIGRATION_SQL.contains("CREATE INDEX IF NOT EXISTS idx_auth_webauthn_credentials_user_id")
    );
}

#[tokio::test]
#[ignore = "requires live PostgreSQL instance via TEST_DATABASE_URL"]
#[expect(clippy::too_many_lines, reason = "end-to-end live PostgreSQL store roundtrip test")]
async fn live_postgres_store_roundtrip_and_atomic_challenge_consume() {
    let url = std::env::var("TEST_DATABASE_URL").expect("set TEST_DATABASE_URL to run live PG tests");
    let store = PgAuthStore::connect(&url, false, None, 4).unwrap();
    // Idempotent migrations must succeed repeatedly.
    store.run_migrations().await.unwrap();
    store.run_migrations().await.unwrap();

    let uid = format!("test-{}", uuid::Uuid::new_v4());
    let unique_tenant = format!("acme-{}", uuid::Uuid::new_v4());
    let username = format!("User_{uid}");
    let mut user = UserRecord::new(uid.clone(), username.clone(), 1_700_000_000);
    user.attributes.insert("tenant_id".into(), unique_tenant.clone());
    user.attributes.insert("managed_k".into(), "old".into());
    store.create_user(user.clone()).await.unwrap();

    // Case-insensitive username lookup AND unique LOWER(username) index enforcement.
    let found_lower = store.find_by_username(&username.to_lowercase()).await.unwrap();
    assert_eq!(found_lower.as_ref().map(|u| u.id.as_str()), Some(uid.as_str()));
    let found_upper = store.find_by_username(&username.to_uppercase()).await.unwrap();
    assert_eq!(found_upper.as_ref().map(|u| u.id.as_str()), Some(uid.as_str()));

    let dup_case_user = UserRecord::new(format!("dup-{uid}"), username.to_uppercase(), 1_700_000_000);
    assert!(
        matches!(store.create_user(dup_case_user).await, Err(AuthError::Storage { .. })),
        "idx_auth_users_username_lower must reject duplicate-case username"
    );

    let by_attr = store.find_by_attribute("tenant_id", &unique_tenant).await.unwrap();
    assert!(by_attr.is_some());

    // Missing-user updates/mutations must fail closed with Storage error (matching MemoryAuthStore).
    let missing_id = format!("missing-{}", uuid::Uuid::new_v4());
    let missing_rec = UserRecord::new(missing_id.clone(), format!("m_{missing_id}"), 1_700_000_000);
    assert!(matches!(store.update_user(missing_rec).await, Err(AuthError::Storage { .. })));
    assert!(matches!(store.update_password_hash(&missing_id, "hash".into()).await, Err(AuthError::Storage { .. })));
    assert!(matches!(store.set_totp_secret(&missing_id, "enc".into()).await, Err(AuthError::Storage { .. })));
    assert!(matches!(store.enable_totp(&missing_id, true).await, Err(AuthError::Storage { .. })));
    assert!(matches!(
        store.replace_recovery_hashes(&missing_id, vec!["h1".into()]).await,
        Err(AuthError::Storage { .. })
    ));
    assert!(matches!(store.consume_recovery_hash(&missing_id, "h1").await, Err(AuthError::Storage { .. })));
    assert!(matches!(store.set_user_disabled(&missing_id, true).await, Err(AuthError::Storage { .. })));

    // Atomic commit_totp_enrollment + replay + recovery hash consume + narrow admin mutations.
    store.commit_totp_enrollment(&uid, "enc-blob".into(), vec!["rec-1".into(), "rec-2".into()], 100).await.unwrap();
    assert!(!store.update_totp_last_step(&uid, 100).await.unwrap());
    assert!(store.update_totp_last_step(&uid, 101).await.unwrap());
    assert!(!store.consume_recovery_hash(&uid, "wrong-hash").await.unwrap());
    assert!(store.consume_recovery_hash(&uid, "rec-1").await.unwrap());
    assert!(!store.consume_recovery_hash(&uid, "rec-1").await.unwrap());

    store.set_user_disabled(&uid, true).await.unwrap();
    assert!(store.find_by_id(&uid).await.unwrap().unwrap().disabled);
    store.set_user_disabled(&uid, false).await.unwrap();
    assert!(!store.find_by_id(&uid).await.unwrap().unwrap().disabled);

    // Lockout tracking & reset.
    let (c1, l1) = store.record_login_failure(&uid, 1_700_000_010, 2, 300).await.unwrap();
    assert_eq!((c1, l1), (1, None));
    let (c2, l2) = store.record_login_failure(&uid, 1_700_000_020, 2, 300).await.unwrap();
    assert_eq!((c2, l2), (2, Some(1_700_000_320)));
    store.reset_login_failures(&uid).await.unwrap();
    let after_reset = store.find_by_id(&uid).await.unwrap().unwrap();
    assert_eq!(after_reset.failed_attempts, 0);
    assert_eq!(after_reset.locked_until, None);

    // sync_external_profile prunes managed keys while preserving unmanaged attributes.
    let synced = store
        .sync_external_profile(
            &uid,
            Some("Updated Name".into()),
            Some("u@example.com".into()),
            BTreeSet::from(["analysts".into()]),
            &["managed_k".into()],
            BTreeMap::new(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(synced.attributes.get("tenant_id").map(String::as_str), Some(unique_tenant.as_str()));
    assert!(!synced.attributes.contains_key("managed_k"));

    // Atomic challenge consume + typed status CAS + increment_challenge_attempts (including missing-challenge rollback).
    let cid = format!("ch-{}", uuid::Uuid::new_v4());
    let exp = unbatch_auth::crypto::now_unix_secs() + 60;
    store.put_challenge(&cid, "test_kind", "pending", serde_json::json!({"ok": true}), exp).await.unwrap();
    assert!(
        store
            .transition_challenge_status(&cid, "test_kind", "pending", "verified", serde_json::json!({"ok": true}))
            .await
            .unwrap()
    );
    assert!(
        !store
            .transition_challenge_status(&cid, "test_kind", "pending", "verified", serde_json::json!({"ok": true}))
            .await
            .unwrap()
    );
    assert!(store.consume_challenge_once(&cid, "test_kind").await.unwrap().is_some());
    assert!(store.consume_challenge_once(&cid, "test_kind").await.unwrap().is_none());

    assert!(store.increment_challenge_attempts("nonexistent-ch", "mfa", 3).await.unwrap().is_none());
    let mfa_cid = format!("mfa-{}", uuid::Uuid::new_v4());
    store.put_challenge(&mfa_cid, "mfa", "pending", serde_json::json!({"user_id": uid}), exp).await.unwrap();
    let (_, n1) = store.increment_challenge_attempts(&mfa_cid, "mfa", 2).await.unwrap().unwrap();
    assert_eq!(n1, 1);
    let (_, n2) = store.increment_challenge_attempts(&mfa_cid, "mfa", 2).await.unwrap().unwrap();
    assert_eq!(n2, 2);
    // Exhausted challenge was deleted inside the transaction.
    assert!(store.get_challenge(&mfa_cid, "mfa").await.unwrap().is_none());

    // Active session touch_session MUST update principal_json.expires_at, persist session_attributes,
    // and revoke_active_user_session MUST atomically enforce user_id + active window.
    let sid = format!("sess-{}", uuid::Uuid::new_v4());
    let tok_hash = format!("hash-{}", uuid::Uuid::new_v4());
    let principal = Principal::new(
        uid.clone(),
        uid.clone(),
        username.clone(),
        AuthMethod::Local,
        vec![Amr::Pwd],
        sid.clone(),
        1_700_000_000,
        1_700_001_800,
    );
    let mut srec = SessionRecord::new(
        sid.clone(),
        tok_hash.clone(),
        uid.clone(),
        principal,
        1_700_000_000,
        1_700_001_800,
        1_700_005_000,
    );
    srec.session_attributes.insert("bin".into(), "240540001234".into());
    store.create_session(srec).await.unwrap();

    // Slide idle_expires_at within absolute cap -> principal_snapshot.expires_at tracks idle_expires_at.
    assert!(store.touch_session(&sid, 1_700_001_000, 1_700_002_800).await.unwrap());
    let touched1 = store.find_by_token_hash(&tok_hash).await.unwrap().unwrap();
    assert_eq!(touched1.last_seen_at, 1_700_001_000);
    assert_eq!(touched1.idle_expires_at, 1_700_002_800);
    assert_eq!(touched1.principal_snapshot.expires_at, 1_700_002_800);
    assert_eq!(touched1.session_attributes.get("bin").map(String::as_str), Some("240540001234"));

    // Slide idle_expires_at BEYOND absolute_expires_at -> principal_snapshot.expires_at MUST clamp to absolute_expires_at!
    assert!(store.touch_session(&sid, 1_700_002_500, 1_700_009_999).await.unwrap());
    let touched2 = store.find_by_token_hash(&tok_hash).await.unwrap().unwrap();
    assert_eq!(touched2.idle_expires_at, 1_700_009_999);
    assert_eq!(touched2.principal_snapshot.expires_at, 1_700_005_000);

    // Wrong user_id or expired timestamp must fail revoke_active_user_session; valid active owner succeeds once.
    assert!(!store.revoke_active_user_session(&sid, "wrong-user", 1_700_003_000).await.unwrap());
    assert!(!store.revoke_active_user_session(&sid, &uid, 1_700_006_000).await.unwrap());
    assert!(store.revoke_active_user_session(&sid, &uid, 1_700_003_000).await.unwrap());
    assert!(!store.revoke_active_user_session(&sid, &uid, 1_700_003_001).await.unwrap());

    // Revoked sessions must NOT be mutated by touch_session (`AND revoked_at IS NULL`).
    assert!(!store.touch_session(&sid, 1_700_003_500, 1_700_004_900).await.unwrap());
    let loaded = store.find_by_token_hash(&tok_hash).await.unwrap().unwrap();
    assert_eq!(loaded.revoked_at, Some(1_700_003_000));
    assert_eq!(loaded.last_seen_at, 1_700_002_500);
    assert_eq!(loaded.idle_expires_at, 1_700_009_999);

    // Durable audit sink insert roundtrip.
    let ev = AuditEvent::new(AuditEventType::AuthLoginOk, AuditOutcome::Success)
        .with_actor(Some(uid.clone()), Some(username.clone()))
        .with_method(AuthMethod::Local);
    store.emit(ev).await.unwrap();

    // has_user_with_role counts disabled users too (prevents unwanted re-bootstrap on restart).
    let role_name = format!("role_{}", uuid::Uuid::new_v4().simple());
    assert!(!store.has_user_with_role(&role_name).await.unwrap());
    store
        .update_user_roles_groups_attrs(&uid, BTreeSet::from([role_name.clone()]), BTreeSet::new(), BTreeMap::new())
        .await
        .unwrap();
    store.set_user_disabled(&uid, true).await.unwrap();
    assert!(store.has_user_with_role(&role_name).await.unwrap());
    store.set_user_disabled(&uid, false).await.unwrap();

    // Live LISTEN/NOTIFY cache invalidation (using SQL keyword channel name `"order"` to verify quoting)
    // including `s:<session_id>`, `t:<token_hash>`, `u:<user_id>`, AND live `pg_terminate_backend`
    // disconnect `cache.clear()` + automatic reconnect recovery.
    let cache = std::sync::Arc::new(unbatch_auth::SessionCache::new(32, std::time::Duration::from_secs(60)));
    let listen_app = format!("unbatch_listen_{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
    let listen_url = if url.contains('?') {
        format!("{url}&application_name={listen_app}")
    } else {
        format!("{url}?application_name={listen_app}")
    };
    let listener = unbatch_auth::postgres::spawn_pg_cache_invalidation_listener(
        &listen_url,
        false,
        None,
        "order",
        std::sync::Arc::clone(&cache),
    )
    .unwrap();

    // Wait briefly for LISTEN to become active, then insert cached sessions and broadcast invalidations.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let now = unbatch_auth::crypto::now_unix_secs();
    let mk_cached = |u: &str, s: &str, h: &str| {
        let p = Principal::new(u, u, u, AuthMethod::Local, vec![Amr::Pwd], s, now, now + 600);
        let rec = SessionRecord::new(s, h, u, p.clone(), now, now + 600, now + 3600);
        (rec, p)
    };
    let (cs1, cp1) = mk_cached(&uid, "live-sid-1", "live-hash-1");
    let (cs2, cp2) = mk_cached(&uid, "live-sid-2", "live-hash-2");
    let (cs3, cp3) = mk_cached(&uid, "live-sid-3", "live-hash-3");
    cache.insert(cs1, cp1);
    cache.insert(cs2, cp2);
    cache.insert(cs3, cp3);

    store.notify_invalidate_session("order", "live-sid-1").await.unwrap();
    store.notify_invalidate_token("order", "live-hash-2").await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while cache.get("live-hash-1").is_some() || cache.get("live-hash-2").is_some() {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("LISTEN/NOTIFY must evict session and token entries");
    assert!(cache.get("live-hash-3").is_some());

    store.notify_invalidate_user("order", &uid).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while !cache.is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("LISTEN/NOTIFY must evict all user sessions");

    // Kill the live LISTEN backend via `pg_terminate_backend` and verify:
    // (1) `cache.clear()` fires immediately on disconnect so no stale revoked session lingers;
    // (2) the listener reconnects automatically and resumes delivering notifications.
    let (cs4, cp4) = mk_cached(&uid, "live-sid-4", "live-hash-4");
    cache.insert(cs4, cp4);
    assert!(cache.get("live-hash-4").is_some());

    let (admin_client, admin_conn) = tokio_postgres::connect(&url, tokio_postgres::NoTls).await.unwrap();
    let admin_driver = tokio::spawn(async move {
        let _ = admin_conn.await;
    });
    let terminated: i64 = admin_client
        .query_one(
            "SELECT COUNT(*) FROM (
                SELECT pg_terminate_backend(pid)
                FROM pg_stat_activity
                WHERE application_name = $1 AND pid <> pg_backend_pid()
             ) t",
            &[&listen_app],
        )
        .await
        .unwrap()
        .get(0);
    assert!(terminated >= 1, "expected to terminate live LISTEN backend");

    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while !cache.is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("cache.clear() must fire immediately when PG LISTEN backend disconnects");

    // Wait for listener backend to reconnect and re-subscribe to `"order"`.
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let active: i64 = admin_client
                .query_one(
                    "SELECT COUNT(*) FROM pg_stat_activity WHERE application_name = $1 AND pid <> pg_backend_pid()",
                    &[&listen_app],
                )
                .await
                .unwrap()
                .get(0);
            if active >= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("LISTEN subscriber must reconnect after pg_terminate_backend");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let (cs5, cp5) = mk_cached(&uid, "live-sid-5", "live-hash-5");
    cache.insert(cs5, cp5);
    assert!(cache.get("live-hash-5").is_some());
    store.notify_invalidate_session("order", "live-sid-5").await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while cache.get("live-hash-5").is_some() {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("reconnected LISTEN subscriber must resume evicting sessions");

    // Append-only trigger on `auth_audit_log` must reject UPDATE and DELETE attempts.
    assert!(
        admin_client
            .execute("UPDATE auth_audit_log SET outcome = 'tampered' WHERE actor_user_id = $1", &[&uid])
            .await
            .is_err(),
        "append-only trigger must reject UPDATE on auth_audit_log"
    );
    assert!(
        admin_client.execute("DELETE FROM auth_audit_log WHERE actor_user_id = $1", &[&uid]).await.is_err(),
        "append-only trigger must reject DELETE on auth_audit_log"
    );

    admin_driver.abort();
    listener.abort();

    // API token single-transition revocation (second revoke returns Ok(None)).
    #[cfg(feature = "api-tokens")]
    {
        use unbatch_auth::{ApiTokenRecord, ApiTokenStore};

        let tid = format!("tok-{}", uuid::Uuid::new_v4());
        let rec = ApiTokenRecord::new(
            tid.clone(),
            uid.clone(),
            "pg-tok",
            "ubt_12345678",
            format!("hash-{}", uuid::Uuid::new_v4()),
            BTreeSet::from(["read".to_owned()]),
            now,
        );
        store.create_api_token(rec).await.unwrap();
        let first = store.revoke_api_token(&tid, Some(&uid), now + 1).await.unwrap();
        assert!(first.is_some());
        let second = store.revoke_api_token(&tid, Some(&uid), now + 2).await.unwrap();
        assert!(second.is_none(), "second revoke_api_token must return Ok(None)");
    }

    // Atomic put_challenge_if_absent (replay guard).
    let replay_id = format!("replay-{}", uuid::Uuid::new_v4());
    assert!(
        store.put_challenge_if_absent(&replay_id, "saml_replay", "", serde_json::json!({}), now + 60).await.unwrap()
    );
    assert!(
        !store.put_challenge_if_absent(&replay_id, "saml_replay", "", serde_json::json!({}), now + 60).await.unwrap()
    );

    // ScimGroupStore + WebAuthnCredentialStore roundtrips and FK cascade on delete_user.
    #[cfg(feature = "scim")]
    {
        use unbatch_auth::scim::{ScimGroupRecord, ScimGroupStore};
        let gid = format!("grp-{}", uuid::Uuid::new_v4());
        let gname = format!("Analysts_{gid}");
        let mut grp = ScimGroupRecord::new(gid.clone(), gname.clone(), now);
        grp.member_user_ids.insert(uid.clone());
        store.create_group(grp).await.unwrap();
        assert_eq!(store.find_group_by_name(&gname.to_lowercase()).await.unwrap().unwrap().id, gid);
        assert!(store.find_group_by_id(&gid).await.unwrap().unwrap().member_user_ids.contains(&uid));
        assert!(store.delete_group(&gid).await.unwrap());
    }

    #[cfg(feature = "webauthn")]
    {
        use unbatch_auth::providers::webauthn::{CoseAlgorithm, WebAuthnCredentialRecord, WebAuthnCredentialStore};
        let cid = format!("cred-{}", uuid::Uuid::new_v4());
        let rec = WebAuthnCredentialRecord::new(
            cid.clone(),
            uid.clone(),
            Some("PG Key".into()),
            vec![0xA1, 0x01, 0x02],
            CoseAlgorithm::Es256,
            0,
            false,
            false,
            vec!["usb".into()],
            now,
            None,
        );
        store.create_credential(rec).await.unwrap();
        assert!(store.update_sign_count(&cid, 5, false, now + 10).await.unwrap());
        assert!(!store.update_sign_count(&cid, 5, false, now + 11).await.unwrap());
        assert!(store.update_sign_count(&cid, u32::MAX, true, now + 12).await.unwrap());
        assert!(!store.delete_credential("other-user", &cid).await.unwrap());
        assert!(store.delete_credential(&uid, &cid).await.unwrap());
    }
}
