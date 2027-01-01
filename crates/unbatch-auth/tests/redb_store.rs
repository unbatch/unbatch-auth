#![cfg(feature = "redb")]
#![expect(clippy::unwrap_used, clippy::expect_used, reason = "integration test assertions")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::json;
use unbatch_auth::audit::{AuditEvent, AuditEventType, AuditOutcome, AuditSink};
use unbatch_auth::crypto::now_unix_secs;
use unbatch_auth::principal::{Amr, AuthMethod, Principal, SessionRecord, UserRecord};
use unbatch_auth::redb_store::RedbAuthStore;
use unbatch_auth::store::{ChallengeStore, SessionStore, UserStore};
use uuid::Uuid;

#[cfg(feature = "api-tokens")]
use unbatch_auth::api_tokens::{ApiTokenRecord, ApiTokenStore};
#[cfg(feature = "webauthn")]
use unbatch_auth::providers::webauthn::{
    CoseAlgorithm, CreateCredentialOutcome, DeleteCredentialOutcome, WebAuthnCredentialRecord, WebAuthnCredentialStore,
};
#[cfg(feature = "scim")]
use unbatch_auth::scim::{MAX_SCIM_GROUP_MEMBERS, ScimGroupRecord, ScimGroupStore};

struct TempDbFile {
    path: PathBuf,
}

impl TempDbFile {
    fn new(label: &str) -> Self {
        let filename = format!("unbatch-auth-redb-{label}-{}-{}.redb", std::process::id(), Uuid::new_v4());
        Self { path: std::env::temp_dir().join(filename) }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDbFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn make_session(sid: &str, token_hash: &str, uid: &str, now: i64, idle_exp: i64, abs_exp: i64) -> SessionRecord {
    let principal = Principal::new(
        uid,
        uid,
        format!("user-{uid}"),
        AuthMethod::Local,
        vec![Amr::Pwd],
        sid,
        now,
        idle_exp.min(abs_exp),
    );
    SessionRecord::new(sid, token_hash, uid, principal, now, idle_exp, abs_exp)
}

async fn run_user_store_suite(store: &RedbAuthStore) {
    let now = now_unix_secs();
    run_user_crud_and_lockout_suite(store, now).await;
    run_user_mfa_sync_and_pagination_suite(store, now).await;
}

async fn run_user_crud_and_lockout_suite(store: &RedbAuthStore, now: i64) {
    // 1. Create & case-insensitive username uniqueness + lookup.
    let mut alice = UserRecord::new("u-1", "Alice", now);
    alice.external_provider = Some("oidc-corp".into());
    alice.external_sub = Some("sub-alice".into());
    alice.roles.insert("Admin".into());
    alice.groups.insert("eng".into());
    alice.attributes.insert("badge".into(), "B-42".into());
    alice.attributes.insert("managed_dept".into(), "core".into());
    alice.attributes.insert("local_note".into(), "keep-me".into());
    alice.password_hash = Some("hash-initial".into());
    alice.must_change_password = true;
    store.create_user(alice.clone()).await.unwrap();

    // Duplicate ID rejected.
    assert!(store.create_user(UserRecord::new("u-1", "other", now)).await.is_err());
    // Case-insensitive username collision rejected.
    assert!(store.create_user(UserRecord::new("u-dup-name", "aLiCe", now)).await.is_err());
    // Duplicate (external_provider, external_sub) rejected.
    let mut dup_ext = UserRecord::new("u-dup-ext", "bob", now);
    dup_ext.external_provider = Some("oidc-corp".into());
    dup_ext.external_sub = Some("sub-alice".into());
    assert!(store.create_user(dup_ext).await.is_err());

    // Lookups succeed across case variants and external_sub.
    assert_eq!(store.find_by_id("u-1").await.unwrap().unwrap().username, "Alice");
    assert_eq!(store.find_by_username("ALICE").await.unwrap().unwrap().id, "u-1");
    assert_eq!(store.find_by_external_sub("oidc-corp", "sub-alice").await.unwrap().unwrap().id, "u-1");
    assert!(store.find_by_external_sub("oidc-corp", "sub-other").await.unwrap().is_none());

    // 2. Role check is case-insensitive.
    assert!(store.has_user_with_role("admin").await.unwrap());
    assert!(store.has_user_with_role("ADMIN").await.unwrap());
    assert!(!store.has_user_with_role("auditor").await.unwrap());

    // 3. find_by_attribute unique hit + ambiguity fail-closed.
    assert_eq!(store.find_by_attribute("badge", "B-42").await.unwrap().unwrap().id, "u-1");
    assert!(store.find_by_attribute("badge", "B-999").await.unwrap().is_none());

    let mut bob = UserRecord::new("u-2", "bob", now + 10);
    bob.attributes.insert("badge".into(), "B-42".into());
    store.create_user(bob).await.unwrap();
    assert!(store.find_by_attribute("badge", "B-42").await.is_err(), "ambiguous attribute lookup must fail closed");

    // 4. Narrow admin mutations & update_password_and_clear_must_change.
    let (count1, locked1) = store.record_login_failure("u-1", 1_000, 2, 300).await.unwrap();
    assert_eq!((count1, locked1), (1, None));
    let (count2, locked2) = store.record_login_failure("u-1", 1_005, 2, 300).await.unwrap();
    assert_eq!((count2, locked2), (2, Some(1_305)));
    // Once lockout window has passed, counter resets cleanly to 1.
    let (count3, locked3) = store.record_login_failure("u-1", 1_305, 2, 300).await.unwrap();
    assert_eq!((count3, locked3), (1, None));

    store.update_password_hash("u-1", "hash-v2".into()).await.unwrap();
    assert_eq!(store.find_by_id("u-1").await.unwrap().unwrap().password_hash.as_deref(), Some("hash-v2"));

    store.update_password_and_clear_must_change("u-1", "hash-v3".into()).await.unwrap();
    let u1 = store.find_by_id("u-1").await.unwrap().unwrap();
    assert_eq!(u1.password_hash.as_deref(), Some("hash-v3"));
    assert!(!u1.must_change_password);
    assert_eq!(u1.failed_attempts, 0);
    assert_eq!(u1.locked_until, None);

    store.record_login_failure("u-1", 2_000, 5, 60).await.unwrap();
    store.reset_login_failures("u-1").await.unwrap();
    assert_eq!(store.find_by_id("u-1").await.unwrap().unwrap().failed_attempts, 0);
}

async fn run_user_mfa_sync_and_pagination_suite(store: &RedbAuthStore, now: i64) {
    // 5. TOTP lifecycle & strictly monotonic step replay protection.
    store.set_totp_secret("u-1", "enc-draft".into()).await.unwrap();
    store.enable_totp("u-1", false).await.unwrap();
    store.commit_totp_enrollment("u-1", "enc-live".into(), vec!["r1".into(), "r2".into()], 100).await.unwrap();
    let u1_totp = store.find_by_id("u-1").await.unwrap().unwrap();
    assert!(u1_totp.totp_enabled);
    assert_eq!(u1_totp.totp_secret_enc.as_deref(), Some("enc-live"));
    assert_eq!(u1_totp.totp_last_step, Some(100));

    // Replaying same or older step MUST fail closed; strictly greater succeeds.
    assert!(!store.update_totp_last_step("u-1", 100).await.unwrap());
    assert!(!store.update_totp_last_step("u-1", 99).await.unwrap());
    assert!(store.update_totp_last_step("u-1", 101).await.unwrap());
    assert!(!store.update_totp_last_step("u-1", 101).await.unwrap());

    // Recovery code consumption is strictly single-use.
    assert!(store.consume_recovery_hash("u-1", "r1").await.unwrap());
    assert!(!store.consume_recovery_hash("u-1", "r1").await.unwrap());
    store.replace_recovery_hashes("u-1", vec!["r3".into()]).await.unwrap();
    assert!(store.consume_recovery_hash("u-1", "r3").await.unwrap());

    // 6. sync_external_profile updates only profile fields & preserves credentials/TOTP/roles;
    //    and fails closed (Ok(None)) when disabled.
    let synced = store
        .sync_external_profile(
            "u-1",
            Some("Alice Updated".into()),
            Some("alice@example.com".into()),
            BTreeSet::from(["sec".to_owned()]),
            &["managed_dept".to_owned()],
            BTreeMap::from([("managed_team".to_owned(), "platform".to_owned())]),
        )
        .await
        .unwrap()
        .expect("active user sync must succeed");
    assert_eq!(synced.display_name.as_deref(), Some("Alice Updated"));
    assert_eq!(synced.email.as_deref(), Some("alice@example.com"));
    assert_eq!(synced.groups, BTreeSet::from(["sec".to_owned()]));
    assert!(synced.roles.contains("Admin"));
    assert!(!synced.attributes.contains_key("managed_dept"));
    assert_eq!(synced.attributes.get("managed_team").map(String::as_str), Some("platform"));
    assert_eq!(synced.attributes.get("local_note").map(String::as_str), Some("keep-me"));
    assert!(synced.totp_enabled);
    assert_eq!(synced.totp_last_step, Some(101));

    store.set_user_disabled("u-1", true).await.unwrap();
    let disabled_sync = store
        .sync_external_profile("u-1", Some("Should Not Apply".into()), None, BTreeSet::new(), &[], BTreeMap::new())
        .await
        .unwrap();
    assert!(disabled_sync.is_none(), "sync_external_profile must fail closed for disabled user");
    assert_eq!(store.find_by_id("u-1").await.unwrap().unwrap().display_name.as_deref(), Some("Alice Updated"));

    // clear_totp wipes all MFA material.
    store.clear_totp("u-1").await.unwrap();
    let u1_cleared = store.find_by_id("u-1").await.unwrap().unwrap();
    assert!(!u1_cleared.totp_enabled);
    assert_eq!(u1_cleared.totp_secret_enc, None);
    assert_eq!(u1_cleared.totp_last_step, None);
    assert_eq!(u1_cleared.recovery_hashes, Vec::<String>::new());

    // update_user_roles_groups_attrs updates only those three collections.
    store
        .update_user_roles_groups_attrs(
            "u-1",
            BTreeSet::from(["operator".to_owned()]),
            BTreeSet::from(["ops".to_owned()]),
            BTreeMap::from([("tier".to_owned(), "1".to_owned())]),
        )
        .await
        .unwrap();
    let u1_roles = store.find_by_id("u-1").await.unwrap().unwrap();
    assert!(u1_roles.roles.contains("operator"));
    assert!(u1_roles.disabled, "narrow roles/groups/attrs mutation must not touch disabled flag");

    // 7. update_user maintains username and external indexes atomically.
    let mut u2 = store.find_by_id("u-2").await.unwrap().unwrap();
    u2.username = "BobRenamed".into();
    u2.external_provider = Some("ldap".into());
    u2.external_sub = Some("uid=bob".into());
    store.update_user(u2).await.unwrap();
    assert!(store.find_by_username("bob").await.unwrap().is_none());
    assert_eq!(store.find_by_username("bobrenamed").await.unwrap().unwrap().id, "u-2");
    assert_eq!(store.find_by_external_sub("ldap", "uid=bob").await.unwrap().unwrap().id, "u-2");

    // 8. Deterministic list_users pagination ordered by (created_at, id).
    let carol = UserRecord::new("u-0", "carol", now);
    store.create_user(carol).await.unwrap();
    let (page1, total1) = store.list_users(0, 2).await.unwrap();
    assert_eq!(total1, 3);
    let ids1: Vec<&str> = page1.iter().map(|u| u.id.as_str()).collect();
    assert_eq!(ids1, vec!["u-0", "u-1"]);
    let (page2, total2) = store.list_users(2, 2).await.unwrap();
    assert_eq!(total2, 3);
    let ids2: Vec<&str> = page2.iter().map(|u| u.id.as_str()).collect();
    assert_eq!(ids2, vec!["u-2"]);

    // 9. delete_user cleans up username & external indexes so identifiers can be reused.
    assert!(store.delete_user("u-2").await.unwrap());
    assert!(!store.delete_user("u-2").await.unwrap());
    assert!(store.find_by_id("u-2").await.unwrap().is_none());
    assert!(store.find_by_username("bobrenamed").await.unwrap().is_none());
    assert!(store.find_by_external_sub("ldap", "uid=bob").await.unwrap().is_none());

    let mut bob_reborn = UserRecord::new("u-2-new", "bobrenamed", now + 20);
    bob_reborn.external_provider = Some("ldap".into());
    bob_reborn.external_sub = Some("uid=bob".into());
    store.create_user(bob_reborn).await.unwrap();
}

async fn run_session_store_suite(store: &RedbAuthStore) {
    let s1 = make_session("s-1", "tok-1", "u-1", 1_000, 2_000, 5_000);
    let s2 = make_session("s-2", "tok-2", "u-1", 1_000, 2_000, 5_000);
    let s3 = make_session("s-3", "tok-3", "u-1", 1_000, 2_000, 5_000);
    let s4 = make_session("s-4", "tok-4", "u-2", 1_000, 1_200, 5_000);

    store.create_session(s1.clone()).await.unwrap();
    // Duplicate session_id or token_hash rejected.
    assert!(store.create_session(s1).await.is_err());
    store.create_session(s2).await.unwrap();
    store.create_session(s3).await.unwrap();
    store.create_session(s4).await.unwrap();

    // Active touch slides last_seen_at, idle_expires_at, and principal_snapshot.expires_at.
    assert!(store.touch_session("s-1", 1_500, 3_500).await.unwrap());
    let loaded = store.find_by_token_hash("tok-1").await.unwrap().unwrap();
    assert_eq!(loaded.last_seen_at, 1_500);
    assert_eq!(loaded.idle_expires_at, 3_500);
    assert_eq!(loaded.principal_snapshot.expires_at, 3_500);

    // revoke_active_user_session fails closed for wrong owner or expired timestamp.
    assert!(!store.revoke_active_user_session("s-1", "u-2", 1_600).await.unwrap());
    assert!(!store.revoke_active_user_session("s-1", "u-1", 3_500).await.unwrap());
    assert!(store.revoke_active_user_session("s-1", "u-1", 1_600).await.unwrap());
    // Already revoked fails closed on repeat revoke and touch.
    assert!(!store.revoke_active_user_session("s-1", "u-1", 1_600).await.unwrap());
    assert!(!store.revoke_session("s-1", 1_600).await.unwrap());
    assert!(!store.touch_session("s-1", 1_700, 3_700).await.unwrap());

    // revoke_other_user_sessions revokes s-3 while keeping s-2 active.
    assert_eq!(store.revoke_other_user_sessions("u-1", "s-2", 1_700).await.unwrap(), 1);
    assert_eq!(store.find_by_token_hash("tok-3").await.unwrap().unwrap().revoked_at, Some(1_700));
    assert_eq!(store.find_by_token_hash("tok-2").await.unwrap().unwrap().revoked_at, None);

    // revoke_all_user_sessions revokes remaining active session s-2.
    assert_eq!(store.revoke_all_user_sessions("u-1", 1_800).await.unwrap(), 1);
    assert_eq!(store.find_by_token_hash("tok-2").await.unwrap().unwrap().revoked_at, Some(1_800));

    // purge_expired at t=1_300 removes revoked s-1/s-2/s-3 AND idle-expired s-4 from BOTH tables.
    assert_eq!(SessionStore::purge_expired(store, 1_300).await.unwrap(), 4);
    for tok in ["tok-1", "tok-2", "tok-3", "tok-4"] {
        assert!(store.find_by_token_hash(tok).await.unwrap().is_none());
    }
}

async fn run_challenge_store_suite(store: &Arc<RedbAuthStore>) {
    let now = now_unix_secs();

    // 1. put/get & CAS status transition.
    store.put_challenge("ch-1", "qr", "pending", json!({"step": 1}), now + 300).await.unwrap();
    let rec = store.get_challenge("ch-1", "qr").await.unwrap().unwrap();
    assert_eq!(rec.status, "pending");
    assert_eq!(rec.attempts, 0);
    assert!(store.get_challenge("ch-1", "wrong_kind").await.unwrap().is_none());

    assert!(!store.transition_challenge_status("ch-1", "qr", "wrong", "signed", json!({})).await.unwrap());
    assert!(store.transition_challenge_status("ch-1", "qr", "pending", "signed", json!({"step": 2})).await.unwrap());
    assert!(!store.transition_challenge_status("ch-1", "qr", "pending", "signed", json!({})).await.unwrap());
    let updated = store.get_challenge("ch-1", "qr").await.unwrap().unwrap();
    assert_eq!(updated.status, "signed");
    assert_eq!(updated.payload, json!({"step": 2}));

    // 2. Concurrent single-use consume_challenge_once: 10 parallel tasks, EXACTLY 1 wins.
    store.put_challenge("ch-race", "oidc", "", json!({"nonce": "abc"}), now + 300).await.unwrap();
    let mut handles = Vec::new();
    for _ in 0..10 {
        let s = Arc::clone(store);
        handles.push(tokio::spawn(async move { s.consume_challenge_once("ch-race", "oidc").await.unwrap() }));
    }
    let mut wins = 0usize;
    for h in handles {
        if let Some(val) = h.await.unwrap() {
            assert_eq!(val, json!({"nonce": "abc"}));
            wins += 1;
        }
    }
    assert_eq!(wins, 1, "strictly single-use consume_challenge_once must allow exactly 1 winner");

    // 3. increment_challenge_attempts burns challenge on reaching max_attempts.
    store.put_challenge("ch-mfa", "mfa", "pending", json!({"uid": "u-1"}), now + 300).await.unwrap();
    assert_eq!(store.increment_challenge_attempts("ch-mfa", "mfa", 3).await.unwrap().unwrap().1, 1);
    assert_eq!(store.increment_challenge_attempts("ch-mfa", "mfa", 3).await.unwrap().unwrap().1, 2);
    assert_eq!(store.increment_challenge_attempts("ch-mfa", "mfa", 3).await.unwrap().unwrap().1, 3);
    assert!(store.increment_challenge_attempts("ch-mfa", "mfa", 3).await.unwrap().is_none());
    assert!(store.get_challenge("ch-mfa", "mfa").await.unwrap().is_none());

    // 4. Expired challenges are invisible and purged cleanly.
    store.put_challenge("ch-exp", "mfa", "", json!({}), now - 10).await.unwrap();
    assert!(store.get_challenge("ch-exp", "mfa").await.unwrap().is_none());
    assert!(store.consume_challenge_once("ch-exp", "mfa").await.unwrap().is_none());
    store.put_challenge("ch-exp-2", "mfa", "", json!({}), now - 5).await.unwrap();
    assert_eq!(ChallengeStore::purge_expired(store.as_ref(), now).await.unwrap(), 1);

    // 5. Atomic put_challenge_if_absent: 10 parallel tasks race -> EXACTLY 1 wins; expired entry can be replaced.
    let mut pia_handles = Vec::new();
    for i in 0..10 {
        let s = Arc::clone(store);
        pia_handles.push(tokio::spawn(async move {
            s.put_challenge_if_absent("replay-race", "saml_replay", "", json!({"winner": i}), now + 300).await.unwrap()
        }));
    }
    let mut pia_wins = 0usize;
    for h in pia_handles {
        if h.await.unwrap() {
            pia_wins += 1;
        }
    }
    assert_eq!(pia_wins, 1, "put_challenge_if_absent must allow exactly 1 concurrent winner");

    store.put_challenge("replay-expired", "saml_replay", "", json!({}), now - 5).await.unwrap();
    assert!(
        store.put_challenge_if_absent("replay-expired", "saml_replay", "", json!({"v": 2}), now + 120).await.unwrap()
    );
    assert!(
        !store.put_challenge_if_absent("replay-expired", "saml_replay", "", json!({"v": 3}), now + 120).await.unwrap()
    );
}

#[cfg(feature = "scim")]
async fn run_scim_group_store_suite(store: &RedbAuthStore) {
    let now = now_unix_secs();

    let mut g1 = ScimGroupRecord::new("grp-1", "Engineering", now);
    g1.external_id = Some("ext-eng".into());
    g1.member_user_ids.insert("u-1".into());
    store.create_group(g1.clone()).await.unwrap();

    // Duplicate ID and case-insensitive displayName collisions rejected.
    assert!(store.create_group(ScimGroupRecord::new("grp-1", "Other", now)).await.is_err());
    assert!(store.create_group(ScimGroupRecord::new("grp-dup", "eNgInEeRiNg", now)).await.is_err());

    assert_eq!(store.find_group_by_id("grp-1").await.unwrap().unwrap().display_name, "Engineering");
    assert_eq!(store.find_group_by_name("ENGINEERING").await.unwrap().unwrap().id, "grp-1");

    // Anti-DoS member cap & validation rejected cleanly.
    let mut oversized = ScimGroupRecord::new("grp-huge", "Huge", now);
    for i in 0..=MAX_SCIM_GROUP_MEMBERS {
        oversized.member_user_ids.insert(format!("member-{i}"));
    }
    assert!(store.create_group(oversized).await.is_err());
    assert!(store.create_group(ScimGroupRecord::new("", "NoId", now)).await.is_err());
    assert!(store.create_group(ScimGroupRecord::new("grp-blank", "   ", now)).await.is_err());

    // Deterministic (created_at, id) pagination.
    let g0 = ScimGroupRecord::new("grp-0", "Analysts", now);
    let g2 = ScimGroupRecord::new("grp-2", "Operations", now + 10);
    store.create_group(g0).await.unwrap();
    store.create_group(g2).await.unwrap();
    let (p1, tot1) = store.list_groups(0, 2).await.unwrap();
    assert_eq!(tot1, 3);
    let ids1: Vec<&str> = p1.iter().map(|g| g.id.as_str()).collect();
    assert_eq!(ids1, vec!["grp-0", "grp-1"]);
    let (p2, tot2) = store.list_groups(2, 2).await.unwrap();
    assert_eq!(tot2, 3);
    assert_eq!(p2[0].id, "grp-2");

    // Rename maintains case-insensitive index cleanly and prevents colliding with existing group.
    let mut renamed = store.find_group_by_id("grp-1").await.unwrap().unwrap();
    renamed.display_name = "Analysts".into();
    assert!(store.update_group(renamed.clone()).await.is_err());
    renamed.display_name = "Platform".into();
    renamed.member_user_ids.insert("u-0".into());
    store.update_group(renamed).await.unwrap();
    assert!(store.find_group_by_name("engineering").await.unwrap().is_none());
    assert_eq!(store.find_group_by_name("PLATFORM").await.unwrap().unwrap().id, "grp-1");

    // Delete cleans name index so displayName can be reused.
    assert!(store.delete_group("grp-2").await.unwrap());
    assert!(!store.delete_group("grp-2").await.unwrap());
    assert!(store.find_group_by_name("operations").await.unwrap().is_none());
    store.create_group(ScimGroupRecord::new("grp-2-reborn", "Operations", now + 20)).await.unwrap();

    // Deleting a user cascades membership removal across SCIM groups.
    let casc_user = UserRecord::new("u-scim-casc", "scim_casc", now);
    store.create_user(casc_user).await.unwrap();
    let mut g_casc = store.find_group_by_id("grp-1").await.unwrap().unwrap();
    g_casc.member_user_ids.insert("u-scim-casc".into());
    store.update_group(g_casc).await.unwrap();
    assert!(store.find_group_by_id("grp-1").await.unwrap().unwrap().member_user_ids.contains("u-scim-casc"));
    assert!(store.delete_user("u-scim-casc").await.unwrap());
    assert!(!store.find_group_by_id("grp-1").await.unwrap().unwrap().member_user_ids.contains("u-scim-casc"));
}

#[cfg(feature = "webauthn")]
async fn run_webauthn_store_suite(store: &Arc<RedbAuthStore>) {
    let now = now_unix_secs();
    let mk_cred = |cid: &str, uid: &str, count: u32, ts: i64| {
        WebAuthnCredentialRecord::new(
            cid,
            uid,
            Some(format!("Key {cid}")),
            vec![0xA1, 0x01, 0x02],
            CoseAlgorithm::Es256,
            count,
            false,
            false,
            vec!["usb".into()],
            ts,
            None,
        )
    };

    // Validation rejections (anti-DoS empty/oversized fields).
    assert!(store.create_credential(mk_cred("", "u-1", 0, now)).await.is_err());
    let mut bad_pk = mk_cred("cred-bad", "u-1", 0, now);
    bad_pk.cose_public_key_cbor = vec![0xAA; 70_000];
    assert!(store.create_credential(bad_pk).await.is_err());

    // Create + global credential_id uniqueness across different users.
    store.create_credential(mk_cred("cred-a", "u-1", 0, now)).await.unwrap();
    assert!(store.create_credential(mk_cred("cred-a", "u-2-new", 0, now)).await.is_err());
    store.create_credential(mk_cred("cred-b", "u-1", 5, now + 1)).await.unwrap();
    store.create_credential(mk_cred("cred-c", "u-0", 0, now)).await.unwrap();

    // User isolation & deterministic ordering in list_for_user.
    let u1_creds: Vec<String> =
        store.list_for_user("u-1").await.unwrap().into_iter().map(|c| c.credential_id_b64).collect();
    assert_eq!(u1_creds, vec!["cred-a", "cred-b"]);
    let u0_creds: Vec<String> =
        store.list_for_user("u-0").await.unwrap().into_iter().map(|c| c.credential_id_b64).collect();
    assert_eq!(u0_creds, vec!["cred-c"]);

    // Monotonic sign_count transitions (including 0->0, 0->5, regression rejection, and u32::MAX).
    assert!(store.update_sign_count("cred-a", 0, false, now + 10).await.unwrap());
    assert!(store.update_sign_count("cred-a", 5, false, now + 11).await.unwrap());
    assert!(!store.update_sign_count("cred-a", 5, false, now + 12).await.unwrap());
    assert!(!store.update_sign_count("cred-a", 4, false, now + 13).await.unwrap());
    assert!(!store.update_sign_count("cred-a", 0, false, now + 14).await.unwrap());
    assert!(store.update_sign_count("cred-a", u32::MAX, true, now + 15).await.unwrap());
    let updated_a = store.find_by_credential_id("cred-a").await.unwrap().unwrap();
    assert_eq!(updated_a.sign_count, u32::MAX);
    assert!(updated_a.backup_state);
    assert_eq!(updated_a.last_used_at, Some(now + 15));

    // Concurrent sign_count race: 10 parallel tasks race to advance cred-b from 5 -> 6 -> EXACTLY 1 wins!
    let mut handles = Vec::new();
    for _ in 0..10 {
        let s = Arc::clone(store);
        handles.push(tokio::spawn(async move { s.update_sign_count("cred-b", 6, false, now + 20).await.unwrap() }));
    }
    let mut wins = 0usize;
    for h in handles {
        if h.await.unwrap() {
            wins += 1;
        }
    }
    assert_eq!(wins, 1, "concurrent monotonic update_sign_count must allow exactly 1 winner");

    // Cross-user delete fails closed and preserves credential; owner delete succeeds once.
    assert!(!store.delete_credential("u-0", "cred-b").await.unwrap());
    assert!(store.find_by_credential_id("cred-b").await.unwrap().is_some());
    assert!(store.delete_credential("u-1", "cred-b").await.unwrap());
    assert!(!store.delete_credential("u-1", "cred-b").await.unwrap());
    assert!(store.find_by_credential_id("cred-b").await.unwrap().is_none());

    // delete_user cascades WebAuthn credentials.
    let wa_user = UserRecord::new("u-wa-casc", "wa_casc", now);
    store.create_user(wa_user).await.unwrap();
    store.create_credential(mk_cred("cred-casc-wa", "u-wa-casc", 1, now)).await.unwrap();
    assert!(store.delete_user("u-wa-casc").await.unwrap());
    assert!(store.find_by_credential_id("cred-casc-wa").await.unwrap().is_none());
    assert_eq!(store.list_for_user("u-wa-casc").await.unwrap().len(), 0);

    // Concurrent create_credential_bounded quota race (8 tasks race with max_per_user=2 -> EXACTLY 2 Created).
    let mut quota_handles = Vec::new();
    for i in 0..8 {
        let s = Arc::clone(store);
        let rec = mk_cred(&format!("cred-quota-{i}"), "u-quota-race", 0, now + i);
        quota_handles.push(tokio::spawn(async move { s.create_credential_bounded(rec, 2).await.unwrap() }));
    }
    let mut created_n = 0usize;
    let mut quota_n = 0usize;
    for h in quota_handles {
        match h.await.unwrap() {
            CreateCredentialOutcome::Created => created_n += 1,
            CreateCredentialOutcome::QuotaExceeded => quota_n += 1,
            CreateCredentialOutcome::AlreadyExists => {}
        }
    }
    assert_eq!(created_n, 2, "concurrent create_credential_bounded must strictly enforce max_per_user=2");
    assert_eq!(quota_n, 6);
    assert_eq!(store.list_for_user("u-quota-race").await.unwrap().len(), 2);

    // Concurrent delete_credential_if_above_min race (2 keys, min_remaining=1 -> EXACTLY 1 Deleted, 1 BelowMinimum).
    let surviving: Vec<String> =
        store.list_for_user("u-quota-race").await.unwrap().into_iter().map(|c| c.credential_id_b64).collect();
    let s1 = Arc::clone(store);
    let s2 = Arc::clone(store);
    let k1 = surviving[0].clone();
    let k2 = surviving[1].clone();
    let (r1, r2) = tokio::join!(
        tokio::spawn(async move { s1.delete_credential_if_above_min("u-quota-race", &k1, 1).await.unwrap() }),
        tokio::spawn(async move { s2.delete_credential_if_above_min("u-quota-race", &k2, 1).await.unwrap() }),
    );
    let outcomes = [r1.unwrap(), r2.unwrap()];
    assert_eq!(outcomes.iter().filter(|&&o| o == DeleteCredentialOutcome::Deleted).count(), 1);
    assert_eq!(outcomes.iter().filter(|&&o| o == DeleteCredentialOutcome::BelowMinimum).count(), 1);
    assert_eq!(store.list_for_user("u-quota-race").await.unwrap().len(), 1);
}

#[cfg(feature = "api-tokens")]
async fn run_api_token_store_suite(store: &RedbAuthStore) {
    let t1 = ApiTokenRecord::new("at-1", "u-1", "ci", "ubt_aaaa", "hash-at-1", BTreeSet::from(["read".into()]), 100);
    let t2 = ApiTokenRecord::new("at-2", "u-1", "cd", "ubt_bbbb", "hash-at-2", BTreeSet::from(["write".into()]), 200);
    let t3 = ApiTokenRecord::new("at-3", "u-2", "ops", "ubt_cccc", "hash-at-3", BTreeSet::from(["read".into()]), 150);

    store.create_api_token(t1.clone()).await.unwrap();
    assert!(store.create_api_token(t1).await.is_err());
    store.create_api_token(t2).await.unwrap();
    store.create_api_token(t3).await.unwrap();

    assert_eq!(store.find_api_token_by_hash("hash-at-2").await.unwrap().unwrap().id, "at-2");

    let u1_list: Vec<String> = store.list_api_tokens_for_user("u-1").await.unwrap().into_iter().map(|t| t.id).collect();
    assert_eq!(u1_list, vec!["at-2", "at-1"]);

    let all_list: Vec<String> = store.list_all_api_tokens().await.unwrap().into_iter().map(|t| t.id).collect();
    assert_eq!(all_list, vec!["at-2", "at-3", "at-1"]);

    store.touch_api_token("at-1", 999).await.unwrap();
    assert_eq!(store.find_api_token_by_hash("hash-at-1").await.unwrap().unwrap().last_used_at, Some(999));

    // Wrong owner fails closed.
    assert!(store.revoke_api_token("at-1", Some("u-2"), 1_000).await.unwrap().is_none());
    // Correct owner succeeds once, then idempotently returns None.
    let revoked = store.revoke_api_token("at-1", Some("u-1"), 1_000).await.unwrap().unwrap();
    assert_eq!(revoked.revoked_at, Some(1_000));
    assert!(store.revoke_api_token("at-1", Some("u-1"), 1_001).await.unwrap().is_none());

    // Admin revoke (owner = None) succeeds on u-2 token.
    assert!(store.revoke_api_token("at-3", None, 1_100).await.unwrap().is_some());

    // revoke_all_user_api_tokens revokes remaining active u-1 token (at-2).
    assert_eq!(store.revoke_all_user_api_tokens("u-1", 1_200).await.unwrap(), 1);
    assert_eq!(store.revoke_all_user_api_tokens("u-1", 1_201).await.unwrap(), 0);
}

#[tokio::test]
async fn redb_in_memory_full_contract_suite() {
    let store = Arc::new(RedbAuthStore::in_memory().unwrap());
    run_user_store_suite(&store).await;
    run_session_store_suite(&store).await;
    run_challenge_store_suite(&store).await;
    #[cfg(feature = "api-tokens")]
    run_api_token_store_suite(&store).await;
    #[cfg(feature = "scim")]
    run_scim_group_store_suite(&store).await;
    #[cfg(feature = "webauthn")]
    run_webauthn_store_suite(&store).await;

    // AuditSink + read_audit_events ordering & limit.
    for i in 0..4 {
        let ev = AuditEvent::new(AuditEventType::AuthLoginOk, AuditOutcome::Success)
            .with_actor(Some(format!("u-{i}")), Some(format!("user-{i}")));
        store.emit(ev).await.unwrap();
    }
    assert_eq!(store.read_audit_events(0).await.unwrap().len(), 0);
    let latest2 = store.read_audit_events(2).await.unwrap();
    assert_eq!(latest2.len(), 2);
    assert_eq!(latest2[0].actor_user_id.as_deref(), Some("u-2"));
    assert_eq!(latest2[1].actor_user_id.as_deref(), Some("u-3"));
}

#[tokio::test]
async fn redb_on_disk_persists_all_tables_across_close_and_reopen() {
    let tmp = TempDbFile::new("persist");
    let now = now_unix_secs();

    {
        let store = Arc::new(RedbAuthStore::open(tmp.path()).unwrap());
        run_user_store_suite(&store).await;
        run_challenge_store_suite(&store).await;
        #[cfg(feature = "api-tokens")]
        run_api_token_store_suite(&store).await;
        #[cfg(feature = "scim")]
        run_scim_group_store_suite(&store).await;
        #[cfg(feature = "webauthn")]
        run_webauthn_store_suite(&store).await;

        let active_sess = make_session("s-persist", "tok-persist", "u-1", now, now + 600, now + 3_600);
        store.create_session(active_sess).await.unwrap();
        store
            .emit(AuditEvent::new(AuditEventType::AuthLoginOk, AuditOutcome::Success).with_reason("persisted"))
            .await
            .unwrap();
    }

    // Reopen the exact same file and verify all durable records survived cleanly.
    let reopened = RedbAuthStore::open(tmp.path()).unwrap();
    assert_eq!(reopened.find_by_username("alice").await.unwrap().unwrap().id, "u-1");
    assert_eq!(reopened.find_by_external_sub("ldap", "uid=bob").await.unwrap().unwrap().id, "u-2-new");
    assert_eq!(reopened.find_by_token_hash("tok-persist").await.unwrap().unwrap().session_id, "s-persist");
    assert_eq!(reopened.get_challenge("ch-1", "qr").await.unwrap().unwrap().status, "signed");
    #[cfg(feature = "api-tokens")]
    assert_eq!(reopened.find_api_token_by_hash("hash-at-2").await.unwrap().unwrap().revoked_at, Some(1_200));
    #[cfg(feature = "scim")]
    assert_eq!(reopened.find_group_by_name("platform").await.unwrap().unwrap().id, "grp-1");
    #[cfg(feature = "webauthn")]
    {
        let persisted_cred = reopened.find_by_credential_id("cred-a").await.unwrap().unwrap();
        assert_eq!(persisted_cred.user_id, "u-1");
        assert_eq!(persisted_cred.sign_count, u32::MAX);
    }

    let events = reopened.read_audit_events(10).await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].reason.as_deref(), Some("persisted"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(tmp.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "redb database file must be created with 0o600 permissions on Unix");
    }
}

#[cfg(all(feature = "local", feature = "api-tokens"))]
#[tokio::test]
async fn redb_integrates_end_to_end_with_auth_service() {
    use unbatch_auth::providers::local::hash_password;
    use unbatch_auth::{AuthConfig, AuthService, RequestContext, SecretString};

    let tmp = TempDbFile::new("auth-svc");
    let store = Arc::new(RedbAuthStore::open(tmp.path()).unwrap());
    let svc = AuthService::try_new(
        AuthConfig::default(),
        Arc::clone(&store) as Arc<dyn UserStore>,
        Arc::clone(&store) as Arc<dyn SessionStore>,
        Arc::clone(&store) as Arc<dyn ChallengeStore>,
        Arc::clone(&store) as Arc<dyn AuditSink>,
    )
    .unwrap()
    .with_api_token_store(Arc::clone(&store) as Arc<dyn ApiTokenStore>);

    let mut user = UserRecord::new("u-e2e", "AdminUser", now_unix_secs());
    user.password_hash = Some(hash_password(SecretString::new("StrongPass!2026")).await.unwrap());
    user.roles.insert("admin".into());
    store.create_user(user).await.unwrap();

    let ctx = RequestContext::new(Some("127.0.0.1".into()), Some("test-agent".into()));
    let issued = svc.login_local("adminuser", SecretString::new("StrongPass!2026"), &ctx).await.unwrap();
    let principal = svc.authenticate_session_token(issued.token.expose()).await.unwrap();
    assert_eq!(principal.user_id, "u-e2e");

    let events = store.read_audit_events(10).await.unwrap();
    assert!(events.iter().any(|e| e.event_type == AuditEventType::AuthLoginOk));
}

#[tokio::test]
async fn redb_composite_tuple_keys_prevent_nul_byte_collisions() {
    let store = RedbAuthStore::in_memory().unwrap();
    let now = now_unix_secs();

    // External subject tuple keys: ("a", "b\0c") vs ("a\0b", "c") MUST NOT collide.
    let mut u1 = UserRecord::new("u-ext-1", "ext1", now);
    u1.external_provider = Some("a".into());
    u1.external_sub = Some("b\0c".into());
    let mut u2 = UserRecord::new("u-ext-2", "ext2", now);
    u2.external_provider = Some("a\0b".into());
    u2.external_sub = Some("c".into());

    store.create_user(u1).await.unwrap();
    store.create_user(u2).await.unwrap();
    assert_eq!(store.find_by_external_sub("a", "b\0c").await.unwrap().unwrap().id, "u-ext-1");
    assert_eq!(store.find_by_external_sub("a\0b", "c").await.unwrap().unwrap().id, "u-ext-2");

    // Deleting one must NOT remove the sibling index entry.
    assert!(store.delete_user("u-ext-1").await.unwrap());
    assert!(store.find_by_external_sub("a", "b\0c").await.unwrap().is_none());
    assert_eq!(store.find_by_external_sub("a\0b", "c").await.unwrap().unwrap().id, "u-ext-2");

    // Challenge tuple keys: (kind="a", id="b\0c") vs (kind="a\0b", id="c") MUST NOT collide.
    store.put_challenge("b\0c", "a", "pending", json!({"which": 1}), now + 300).await.unwrap();
    store.put_challenge("c", "a\0b", "pending", json!({"which": 2}), now + 300).await.unwrap();

    assert_eq!(store.get_challenge("b\0c", "a").await.unwrap().unwrap().payload, json!({"which": 1}));
    assert_eq!(store.get_challenge("c", "a\0b").await.unwrap().unwrap().payload, json!({"which": 2}));

    // Transitioning or consuming one must NOT mutate or consume the other.
    assert!(store.transition_challenge_status("b\0c", "a", "pending", "done", json!({"which": 10})).await.unwrap());
    assert_eq!(store.get_challenge("c", "a\0b").await.unwrap().unwrap().status, "pending");
    assert_eq!(store.consume_challenge_once("b\0c", "a").await.unwrap(), Some(json!({"which": 10})));
    assert_eq!(store.get_challenge("c", "a\0b").await.unwrap().unwrap().payload, json!({"which": 2}));
    assert_eq!(store.consume_challenge_once("c", "a\0b").await.unwrap(), Some(json!({"which": 2})));
}

#[cfg(unix)]
#[test]
fn redb_open_tightens_existing_permissive_file_mode_to_0600() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDbFile::new("perms");
    {
        let _store = RedbAuthStore::open(tmp.path()).unwrap();
    }
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(std::fs::metadata(tmp.path()).unwrap().permissions().mode() & 0o777, 0o644);

    let _reopened = RedbAuthStore::open(tmp.path()).unwrap();
    assert_eq!(
        std::fs::metadata(tmp.path()).unwrap().permissions().mode() & 0o777,
        0o600,
        "reopening an overly permissive redb file on Unix must tighten permissions to 0600"
    );
}
