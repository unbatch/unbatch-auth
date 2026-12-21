#![cfg(feature = "scim")]
#![expect(clippy::unwrap_used, reason = "integration test assertions")]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use unbatch_auth::audit::{AuditEventType, MemoryAuditSink};
use unbatch_auth::cache::SessionCache;
use unbatch_auth::crypto::{now_unix_secs, sha256_hex};
use unbatch_auth::principal::{Amr, AuthMethod, Principal, RequestContext, SecretString, SessionRecord};
use unbatch_auth::scim::{
    MemoryScimGroupStore, SCIM_SCHEMA_ERROR, SCIM_SCHEMA_PATCH_OP, ScimConfig, ScimError, ScimGroupStore,
    ScimPatchRequest, ScimService,
};
use unbatch_auth::store::{MemoryAuthStore, SessionStore, UserStore};

#[cfg(feature = "api-tokens")]
use unbatch_auth::api_tokens::{ApiTokenRecord, ApiTokenStore};

struct ScimTestEnv {
    svc: Arc<ScimService>,
    store: Arc<MemoryAuthStore>,
    audit: Arc<MemoryAuditSink>,
    cache: Arc<SessionCache>,
}

fn make_scim_env(bearer: &str, allow_scoped: bool) -> ScimTestEnv {
    let store = Arc::new(MemoryAuthStore::new());
    let groups = Arc::new(MemoryScimGroupStore::new());
    let audit = Arc::new(MemoryAuditSink::new());
    let cache = Arc::new(SessionCache::new(64, Duration::from_secs(60)));
    let cfg =
        ScimConfig::default().with_bearer_token(&SecretString::new(bearer)).with_allow_scoped_api_tokens(allow_scoped);

    #[cfg(feature = "api-tokens")]
    let svc = ScimService::try_new(
        Arc::clone(&store) as Arc<dyn UserStore>,
        Arc::clone(&store) as Arc<dyn SessionStore>,
        Arc::clone(&groups) as Arc<dyn ScimGroupStore>,
        Arc::clone(&audit) as Arc<dyn unbatch_auth::AuditSink>,
        cfg,
    )
    .unwrap()
    .with_session_cache(Arc::clone(&cache))
    .with_api_token_store(Arc::clone(&store) as Arc<dyn ApiTokenStore>);

    #[cfg(not(feature = "api-tokens"))]
    let svc = ScimService::try_new(
        Arc::clone(&store) as Arc<dyn UserStore>,
        Arc::clone(&store) as Arc<dyn SessionStore>,
        Arc::clone(&groups) as Arc<dyn ScimGroupStore>,
        Arc::clone(&audit) as Arc<dyn unbatch_auth::AuditSink>,
        cfg,
    )
    .unwrap()
    .with_session_cache(Arc::clone(&cache));

    ScimTestEnv { svc: Arc::new(svc), store, audit, cache }
}

async fn seed_session_and_cache(
    store: &MemoryAuthStore,
    cache: &SessionCache,
    user_id: &str,
    username: &str,
    sid: &str,
    raw_token: &str,
) -> String {
    let now = now_unix_secs();
    let hash = sha256_hex(raw_token.as_bytes());
    let principal = Principal::new(user_id, user_id, username, AuthMethod::Local, vec![Amr::Pwd], sid, now, now + 3600);
    let session = SessionRecord::new(sid, hash.clone(), user_id, principal.clone(), now, now + 1800, now + 3600);
    store.create_session(session.clone()).await.unwrap();
    cache.insert(session, principal);
    hash
}

#[tokio::test]
async fn scim_users_crud_filter_pagination_and_dos_rejection() {
    let ScimTestEnv { svc, store, audit, .. } = make_scim_env("scim-secret-token-1", false);
    let ctx = RequestContext::new(Some("10.0.0.5".into()), Some("EntraID-SCIM/1.0".into()));

    // Create Alice & Bob
    let alice = svc
        .create_user(
            &json!({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                "externalId": "ext-alice",
                "userName": "alice@example.com",
                "name": { "formatted": "Alice Smith" },
                "emails": [{ "value": "alice@example.com", "type": "work", "primary": true }],
                "active": true
            }),
            &ctx,
        )
        .await
        .unwrap();
    let alice_id = alice["id"].as_str().unwrap().to_owned();
    assert_eq!(alice["userName"], "alice@example.com");
    assert_eq!(alice["displayName"], "Alice Smith");
    assert_eq!(alice["active"], true);

    // Duplicate userName (case-insensitive) -> 409 Conflict (uniqueness)
    let dup_err = svc.create_user(&json!({ "userName": "ALICE@EXAMPLE.COM" }), &ctx).await.unwrap_err();
    assert_eq!(dup_err.status_code(), 409);
    assert_eq!(dup_err.to_scim_json()["scimType"], "uniqueness");

    let bob = svc
        .create_user(
            &json!({
                "externalId": "ext-bob",
                "userName": "bob@corp.org",
                "displayName": "Bob Jones",
                "emails": [{ "value": "bob@corp.org", "type": "work" }],
                "active": true
            }),
            &ctx,
        )
        .await
        .unwrap();
    let bob_id = bob["id"].as_str().unwrap().to_owned();

    // Filter queries: eq, sw, ew, co, pr, and, or, parentheses
    let res = svc.list_users(Some(r#"userName eq "alice@example.com""#), None, None).await.unwrap();
    assert_eq!(res["totalResults"], 1);
    assert_eq!(res["Resources"][0]["id"], alice_id);

    let res = svc
        .list_users(
            Some(r#"(emails[type eq "work"].value ew "@corp.org" or displayName sw "Alice") and externalId pr"#),
            Some(1),
            Some(1),
        )
        .await
        .unwrap();
    assert_eq!(res["totalResults"], 2);
    assert_eq!(res["itemsPerPage"], 1);

    let res = svc.list_users(Some(r#"displayName co "Jones""#), None, None).await.unwrap();
    assert_eq!(res["totalResults"], 1);
    assert_eq!(res["Resources"][0]["id"], bob_id);

    // Deep nested filter DoS -> 400 invalidFilter
    let deep_filter = format!("{}userName eq \"x\"{}", "(".repeat(12), ")".repeat(12));
    let err = svc.list_users(Some(&deep_filter), None, None).await.unwrap_err();
    assert_eq!(err.status_code(), 400);
    assert_eq!(err.to_scim_json()["scimType"], "invalidFilter");

    // PUT replace preserves non-SCIM fields (roles) and updates profile
    let mut rec = store.find_by_id(&alice_id).await.unwrap().unwrap();
    rec.roles.insert("analyst".to_owned());
    store.update_user(rec).await.unwrap();

    let replaced = svc
        .replace_user(
            &alice_id,
            &json!({
                "userName": "alice@example.com",
                "displayName": "Alice Updated",
                "emails": [{ "value": "alice.new@example.com", "primary": true }],
                "active": true
            }),
            &ctx,
        )
        .await
        .unwrap();
    assert_eq!(replaced["displayName"], "Alice Updated");
    assert_eq!(replaced["emails"][0]["value"], "alice.new@example.com");
    let rec_after = store.find_by_id(&alice_id).await.unwrap().unwrap();
    assert!(rec_after.roles.contains("analyst"), "SCIM PUT must preserve local roles");

    assert!(audit.events().iter().any(|e| e.event_type == AuditEventType::AuthScimProvisioned));
}

#[tokio::test]
async fn entra_id_string_bool_patch_deactivation_and_delete_trigger_instant_offboarding() {
    let ScimTestEnv { svc, store, audit, cache } = make_scim_env("scim-secret-token-2", false);
    let ctx = RequestContext::new(Some("10.0.0.9".into()), None);

    // 1. Create Alice + active session + cached session + API token
    let alice = svc.create_user(&json!({ "userName": "alice", "active": true }), &ctx).await.unwrap();
    let alice_id = alice["id"].as_str().unwrap().to_owned();
    let alice_hash = seed_session_and_cache(&store, &cache, &alice_id, "alice", "sid-a1", "raw-a1").await;
    assert!(cache.get(&alice_hash).is_some());

    #[cfg(feature = "api-tokens")]
    let alice_tok_hash = {
        let h = sha256_hex(b"ubt_alice_secret");
        let rec = ApiTokenRecord::new(
            "tok-a1",
            &alice_id,
            "cli",
            "ubt_alice_se",
            h.clone(),
            BTreeSet::from(["read".to_owned()]),
            now_unix_secs(),
        );
        store.create_api_token(rec).await.unwrap();
        h
    };

    // PATCH with Entra ID string boolean `"False"` -> instant offboarding!
    let patch: ScimPatchRequest = serde_json::from_value(json!({
        "schemas": [SCIM_SCHEMA_PATCH_OP],
        "Operations": [
            { "op": "Replace", "path": "active", "value": "False" },
            { "op": "replace", "path": "name.formatted", "value": "Alice Offboarded" },
            { "op": "replace", "path": "emails[type eq \"work\"].value", "value": "alice.off@example.com" }
        ]
    }))
    .unwrap();
    let patched = svc.patch_user(&alice_id, &patch, &ctx).await.unwrap();
    assert_eq!(patched["active"], false);
    assert_eq!(patched["displayName"], "Alice Offboarded");
    assert_eq!(patched["emails"][0]["value"], "alice.off@example.com");

    // Verify user disabled, session revoked in store, cache evicted, API token revoked, audit emitted!
    assert!(store.find_by_id(&alice_id).await.unwrap().unwrap().disabled);
    assert!(store.find_by_token_hash(&alice_hash).await.unwrap().unwrap().revoked_at.is_some());
    assert!(cache.get(&alice_hash).is_none(), "SessionCache MUST be evicted immediately on SCIM deactivate");
    #[cfg(feature = "api-tokens")]
    assert!(store.find_api_token_by_hash(&alice_tok_hash).await.unwrap().unwrap().revoked_at.is_some());
    assert!(audit.events().iter().any(
        |e| e.event_type == AuditEventType::AuthScimDeprovisioned && e.actor_user_id.as_deref() == Some(&alice_id)
    ));

    // 2. Create Bob + session + cache + group membership, then DELETE /Users/{id} -> instant offboarding!
    let bob = svc.create_user(&json!({ "userName": "bob", "active": true }), &ctx).await.unwrap();
    let bob_id = bob["id"].as_str().unwrap().to_owned();
    let bob_hash = seed_session_and_cache(&store, &cache, &bob_id, "bob", "sid-b1", "raw-b1").await;
    let grp = svc.create_group(&json!({ "displayName": "Ops", "members": [{ "value": bob_id }] }), &ctx).await.unwrap();
    let grp_id = grp["id"].as_str().unwrap().to_owned();

    audit.clear();
    svc.delete_user(&bob_id, &ctx).await.unwrap();

    assert!(store.find_by_id(&bob_id).await.unwrap().is_none());
    assert!(store.find_by_token_hash(&bob_hash).await.unwrap().unwrap().revoked_at.is_some());
    assert!(cache.get(&bob_hash).is_none(), "SessionCache MUST be evicted immediately on SCIM delete");
    let grp_after = svc.get_group(&grp_id).await.unwrap();
    assert_eq!(grp_after["members"].as_array().unwrap().len(), 0, "deleted user removed from SCIM groups");
    assert!(
        audit
            .events()
            .iter()
            .any(|e| e.event_type == AuditEventType::AuthScimDeprovisioned
                && e.actor_user_id.as_deref() == Some(&bob_id))
    );
}

#[tokio::test]
async fn scim_groups_sync_membership_rename_and_delete_into_user_record_groups() {
    let ScimTestEnv { svc, store, .. } = make_scim_env("scim-secret-token-3", false);
    let ctx = RequestContext::default();

    let u1 = svc.create_user(&json!({ "userName": "u1" }), &ctx).await.unwrap()["id"].as_str().unwrap().to_owned();
    let u2 = svc.create_user(&json!({ "userName": "u2" }), &ctx).await.unwrap()["id"].as_str().unwrap().to_owned();

    // Create group with u1 -> UserRecord::groups immediately includes "Analysts"
    let grp =
        svc.create_group(&json!({ "displayName": "Analysts", "members": [{ "value": u1 }] }), &ctx).await.unwrap();
    let grp_id = grp["id"].as_str().unwrap().to_owned();
    assert!(store.find_by_id(&u1).await.unwrap().unwrap().groups.contains("Analysts"));
    assert!(!store.find_by_id(&u2).await.unwrap().unwrap().groups.contains("Analysts"));

    // PATCH add u2 & rename group to "Senior Analysts"
    let patch_add: ScimPatchRequest = serde_json::from_value(json!({
        "schemas": [SCIM_SCHEMA_PATCH_OP],
        "Operations": [
            { "op": "add", "path": "members", "value": [{ "value": u2 }] },
            { "op": "replace", "path": "displayName", "value": "Senior Analysts" }
        ]
    }))
    .unwrap();
    let _ = svc.patch_group(&grp_id, &patch_add, &ctx).await.unwrap();
    let u1_groups = store.find_by_id(&u1).await.unwrap().unwrap().groups;
    let u2_groups = store.find_by_id(&u2).await.unwrap().unwrap().groups;
    assert!(!u1_groups.contains("Analysts") && u1_groups.contains("Senior Analysts"));
    assert!(u2_groups.contains("Senior Analysts"));

    // PATCH remove u1 via `members[value eq "..."]` selector
    let patch_rem: ScimPatchRequest = serde_json::from_value(json!({
        "schemas": [SCIM_SCHEMA_PATCH_OP],
        "Operations": [
            { "op": "remove", "path": format!("members[value eq \"{u1}\"]") }
        ]
    }))
    .unwrap();
    let _ = svc.patch_group(&grp_id, &patch_rem, &ctx).await.unwrap();
    assert!(!store.find_by_id(&u1).await.unwrap().unwrap().groups.contains("Senior Analysts"));
    assert!(store.find_by_id(&u2).await.unwrap().unwrap().groups.contains("Senior Analysts"));

    // DELETE group -> u2 loses "Senior Analysts"
    svc.delete_group(&grp_id, &ctx).await.unwrap();
    assert!(!store.find_by_id(&u2).await.unwrap().unwrap().groups.contains("Senior Analysts"));

    // Reject creating group with nonexistent member user_id
    let err = svc
        .create_group(&json!({ "displayName": "BadGroup", "members": [{ "value": "no-such-user" }] }), &ctx)
        .await
        .unwrap_err();
    assert!(matches!(err, ScimError::BadRequest { .. }));
}

#[cfg(feature = "axum")]
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end Axum SCIM router auth, headers, scoped token, and body limit test"
)]
async fn scim_axum_router_enforces_bearer_auth_scim_headers_and_body_limits() {
    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
    use axum::http::{Method, Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    use unbatch_auth::scim::scim_router;

    let ScimTestEnv { svc, store, .. } = make_scim_env("super-secret-scim-bearer", true);
    let app = scim_router(Arc::clone(&svc));

    // 1. Missing or wrong Bearer token -> 401 with application/scim+json & RFC 7644 Error JSON
    let resp = app
        .clone()
        .oneshot(Request::builder().method(Method::GET).uri("/Users").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(resp.headers().get(CONTENT_TYPE).unwrap(), "application/scim+json");
    assert_eq!(resp.headers().get(CACHE_CONTROL).unwrap(), "no-store");
    let body: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["schemas"][0], SCIM_SCHEMA_ERROR);
    assert_eq!(body["status"], "401");

    let bad_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/Users")
                .header(AUTHORIZATION, "Bearer wrong-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Discovery endpoints with valid Bearer token
    for path in ["/ServiceProviderConfig", "/ResourceTypes", "/Schemas"] {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .header(AUTHORIZATION, "Bearer super-secret-scim-bearer")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "path {path} must return 200");
        assert_eq!(r.headers().get(CONTENT_TYPE).unwrap(), "application/scim+json");
        assert_eq!(r.headers().get(CACHE_CONTROL).unwrap(), "no-store");
    }

    // 3. POST /Users with Content-Type: application/scim+json; charset=utf-8 -> 201 Created
    let create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/Users")
                .header(AUTHORIZATION, "Bearer super-secret-scim-bearer")
                .header(CONTENT_TYPE, "application/scim+json; charset=utf-8")
                .body(Body::from(serde_json::to_vec(&json!({ "userName": "http-alice", "active": true })).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    assert_eq!(create_resp.headers().get(CONTENT_TYPE).unwrap(), "application/scim+json");
    let created: Value = serde_json::from_slice(&create_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let uid = created["id"].as_str().unwrap().to_owned();

    // 4. Scoped API token (`scim:read` allowed on GET, 403 Forbidden on DELETE)
    #[cfg(feature = "api-tokens")]
    {
        let raw_read_tok = "ubt_scim_readonly_token";
        let rec = ApiTokenRecord::new(
            "tok-ro",
            &uid,
            "scim-ro",
            "ubt_scim_rea",
            sha256_hex(raw_read_tok.as_bytes()),
            BTreeSet::from(["scim:read".to_owned()]),
            now_unix_secs(),
        );
        store.create_api_token(rec).await.unwrap();

        let get_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/Users/{uid}"))
                    .header(AUTHORIZATION, format!("Bearer {raw_read_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_ok.status(), StatusCode::OK);

        let del_forbid = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/Users/{uid}"))
                    .header(AUTHORIZATION, format!("Bearer {raw_read_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_forbid.status(), StatusCode::FORBIDDEN);
        let _ = &store;
    }

    // 5. Oversized request body (> 256 KiB) rejected with 413 Payload Too Large
    let huge = vec![b' '; 300 * 1024];
    let big_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/Users")
                .header(AUTHORIZATION, "Bearer super-secret-scim-bearer")
                .header(CONTENT_TYPE, "application/scim+json")
                .body(Body::from(huge))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(big_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 6. DELETE /Users/{id} -> 204 No Content
    let del_resp = app
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/Users/{uid}"))
                .header(AUTHORIZATION, "Bearer super-secret-scim-bearer")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);
    assert_eq!(del_resp.headers().get(CACHE_CONTROL).unwrap(), "no-store");
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn medium4_scim_router_authenticates_before_body_and_query_and_clamps_negative_pagination() {
    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
    use axum::http::{Method, Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    use unbatch_auth::scim::scim_router;

    let ScimTestEnv { svc, .. } = make_scim_env("scim-preauth-secret", false);
    let ctx = RequestContext::default();
    let _ = svc.create_user(&json!({ "userName": "bob" }), &ctx).await.unwrap();
    let app = scim_router(Arc::clone(&svc));

    // 1. Unauthenticated POST with invalid JSON -> 401 (NEVER 400 pre-auth)
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/Users")
                .header(CONTENT_TYPE, "application/scim+json")
                .body(Body::from("{not-valid-json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // 2. Unauthenticated POST with oversized body & wrong Content-Type -> 401 (NEVER 400 or 413 pre-auth)
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/Users")
                .header(CONTENT_TYPE, "text/plain")
                .body(Body::from(vec![b'x'; 300 * 1024]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // 3. Unauthenticated GET with negative/invalid query params -> 401 (NEVER 400 pre-auth)
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/Users?startIndex=-1&count=notanint")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // 4. Authenticated GET with RFC 7644 §3.4.2.4 negative startIndex/count -> 200 clamped to startIndex=1, itemsPerPage=0
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/Users?startIndex=-1&count=-5")
                .header(AUTHORIZATION, "Bearer scim-preauth-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["startIndex"], 1);
    assert_eq!(body["itemsPerPage"], 0);
    assert_eq!(body["totalResults"], 1);

    // 5. Authenticated GET with non-integer startIndex -> 400 invalidValue in application/scim+json
    let r = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/Users?startIndex=abc")
                .header(AUTHORIZATION, "Bearer scim-preauth-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(r.headers().get(CONTENT_TYPE).unwrap(), "application/scim+json");
    let err_body: Value = serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(err_body["scimType"], "invalidValue");
}

#[tokio::test]
async fn medium5_pathless_patch_rejects_empty_whitespace_keys_and_enforces_op_budget() {
    let ScimTestEnv { svc, .. } = make_scim_env("scim-patch-secret", false);
    let ctx = RequestContext::default();
    let uid = svc.create_user(&json!({ "userName": "alice" }), &ctx).await.unwrap()["id"].as_str().unwrap().to_owned();
    let gid =
        svc.create_group(&json!({ "displayName": "Team" }), &ctx).await.unwrap()["id"].as_str().unwrap().to_owned();

    // 1. Empty and whitespace keys in pathless user PATCH rejected with 400 invalidPath (no recursive bypass)
    for bad_key in ["", "   "] {
        let patch: ScimPatchRequest = serde_json::from_value(json!({
            "schemas": [SCIM_SCHEMA_PATCH_OP],
            "Operations": [
                { "op": "replace", "value": { bad_key: { "active": false } } }
            ]
        }))
        .unwrap();
        let err = svc.patch_user(&uid, &patch, &ctx).await.unwrap_err();
        assert_eq!(err.status_code(), 400);
        assert_eq!(err.to_scim_json()["scimType"], "invalidPath");
    }

    // 2. Empty/whitespace key in pathless group PATCH rejected with 400 invalidPath
    let bad_grp_patch: ScimPatchRequest = serde_json::from_value(json!({
        "schemas": [SCIM_SCHEMA_PATCH_OP],
        "Operations": [
            { "op": "replace", "value": { " ": { "displayName": "Hacked" } } }
        ]
    }))
    .unwrap();
    let err = svc.patch_group(&gid, &bad_grp_patch, &ctx).await.unwrap_err();
    assert_eq!(err.status_code(), 400);
    assert_eq!(err.to_scim_json()["scimType"], "invalidPath");

    // 3. Expanded pathless object map exceeding MAX_PATCH_OPERATIONS (128) rejected with 400 tooMany
    let mut big_map = serde_json::Map::new();
    for i in 0..130 {
        big_map.insert(format!("displayName_{i}"), json!("v"));
    }
    let big_patch: ScimPatchRequest = serde_json::from_value(json!({
        "schemas": [SCIM_SCHEMA_PATCH_OP],
        "Operations": [
            { "op": "replace", "value": big_map }
        ]
    }))
    .unwrap();
    // Ensure a valid-key fan-out (129 top-level ops via 2 pathless ops) hits `tooMany`:
    let mut ops = Vec::new();
    for _ in 0..65 {
        ops.push(json!({
            "op": "replace",
            "value": { "displayName": "A", "externalId": "E" }
        }));
    }
    let fanout_patch: ScimPatchRequest = serde_json::from_value(json!({
        "schemas": [SCIM_SCHEMA_PATCH_OP],
        "Operations": ops
    }))
    .unwrap();
    let err = svc.patch_user(&uid, &fanout_patch, &ctx).await.unwrap_err();
    assert_eq!(err.status_code(), 400);
    assert_eq!(err.to_scim_json()["scimType"], "tooMany");
    assert!(svc.patch_user(&uid, &big_patch, &ctx).await.is_err());
}

#[tokio::test]
async fn low2_external_id_uniqueness_non_fallback_and_filter_depth_clamp() {
    use unbatch_auth::principal::UserRecord;

    let ScimTestEnv { svc, store, .. } = make_scim_env("scim-low2-secret", false);
    let ctx = RequestContext::default();

    // 1. Duplicate externalId on create / replace / patch returns 409 Conflict (uniqueness), NEVER 500
    let u1 = svc.create_user(&json!({ "userName": "u1", "externalId": "ext-shared" }), &ctx).await.unwrap();
    let u1_id = u1["id"].as_str().unwrap().to_owned();
    let dup_create = svc.create_user(&json!({ "userName": "u2", "externalId": "ext-shared" }), &ctx).await.unwrap_err();
    assert_eq!(dup_create.status_code(), 409);
    assert_eq!(dup_create.to_scim_json()["scimType"], "uniqueness");

    let u2 = svc.create_user(&json!({ "userName": "u2" }), &ctx).await.unwrap();
    let u2_id = u2["id"].as_str().unwrap().to_owned();
    let dup_put =
        svc.replace_user(&u2_id, &json!({ "userName": "u2", "externalId": "ext-shared" }), &ctx).await.unwrap_err();
    assert_eq!(dup_put.status_code(), 409);
    assert_eq!(dup_put.to_scim_json()["scimType"], "uniqueness");

    let dup_patch_req: ScimPatchRequest = serde_json::from_value(json!({
        "schemas": [SCIM_SCHEMA_PATCH_OP],
        "Operations": [{ "op": "replace", "path": "externalId", "value": "ext-shared" }]
    }))
    .unwrap();
    let dup_patch = svc.patch_user(&u2_id, &dup_patch_req, &ctx).await.unwrap_err();
    assert_eq!(dup_patch.status_code(), 409);
    assert_eq!(dup_patch.to_scim_json()["scimType"], "uniqueness");
    assert_ne!(u1_id, u2_id);

    // 2. OIDC-owned user whose SCIM externalId is set and then cleared does NOT fall back to OIDC external_sub
    let mut oidc_user = UserRecord::new("u-oidc-1", "oidc_alice", now_unix_secs());
    oidc_user.external_provider = Some("oidc".to_owned());
    oidc_user.external_sub = Some("oidc-sub-secret-123".to_owned());
    store.create_user(oidc_user).await.unwrap();

    let before = svc.get_user("u-oidc-1").await.unwrap();
    assert!(before.get("externalId").is_none(), "non-SCIM external_sub must not leak as SCIM externalId");

    let set_ext: ScimPatchRequest = serde_json::from_value(json!({
        "schemas": [SCIM_SCHEMA_PATCH_OP],
        "Operations": [{ "op": "replace", "path": "externalId", "value": "scim-ext-oidc" }]
    }))
    .unwrap();
    let with_ext = svc.patch_user("u-oidc-1", &set_ext, &ctx).await.unwrap();
    assert_eq!(with_ext["externalId"], "scim-ext-oidc");

    let clear_ext: ScimPatchRequest = serde_json::from_value(json!({
        "schemas": [SCIM_SCHEMA_PATCH_OP],
        "Operations": [{ "op": "remove", "path": "externalId" }]
    }))
    .unwrap();
    let after_clear = svc.patch_user("u-oidc-1", &clear_ext, &ctx).await.unwrap();
    assert!(after_clear.get("externalId").is_none());
    // OIDC external_sub must still be preserved intact on UserRecord!
    let rec = store.find_by_id("u-oidc-1").await.unwrap().unwrap();
    assert_eq!(rec.external_provider.as_deref(), Some("oidc"));
    assert_eq!(rec.external_sub.as_deref(), Some("oidc-sub-secret-123"));

    // 3. Direct ScimService::new with out-of-range max_filter_depth still clamps to 16
    let unclamped_cfg = ScimConfig::default().with_max_filter_depth(100);
    let unclamped_svc = ScimService::new(
        Arc::clone(&store) as Arc<dyn UserStore>,
        Arc::clone(&store) as Arc<dyn SessionStore>,
        Arc::new(MemoryScimGroupStore::new()),
        Arc::new(MemoryAuditSink::new()),
        unclamped_cfg,
    );
    let deep = format!("{}userName eq \"a\"{}", "(".repeat(20), ")".repeat(20));
    let err = unclamped_svc.list_users(Some(&deep), None, None).await.unwrap_err();
    assert_eq!(err.status_code(), 400);
    assert_eq!(err.to_scim_json()["scimType"], "invalidFilter");
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "inline UserStore+SessionStore wrapper verifies offboarding call order")]
async fn medium6_delete_user_disables_before_revocation_and_deletion() {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use async_trait::async_trait;
    use unbatch_auth::AuthError;
    use unbatch_auth::principal::UserRecord;

    struct OrderTrackingStore {
        inner: MemoryAuthStore,
        log: Mutex<Vec<&'static str>>,
    }

    #[async_trait]
    impl UserStore for OrderTrackingStore {
        async fn find_by_id(&self, id: &str) -> Result<Option<UserRecord>, AuthError> {
            self.inner.find_by_id(id).await
        }
        async fn find_by_username(&self, u: &str) -> Result<Option<UserRecord>, AuthError> {
            self.inner.find_by_username(u).await
        }
        async fn find_by_external_sub(&self, p: &str, s: &str) -> Result<Option<UserRecord>, AuthError> {
            self.inner.find_by_external_sub(p, s).await
        }
        async fn find_by_attribute(&self, k: &str, v: &str) -> Result<Option<UserRecord>, AuthError> {
            self.inner.find_by_attribute(k, v).await
        }
        async fn create_user(&self, user: UserRecord) -> Result<(), AuthError> {
            self.inner.create_user(user).await
        }
        async fn update_user(&self, user: UserRecord) -> Result<(), AuthError> {
            self.inner.update_user(user).await
        }
        async fn set_user_disabled(&self, user_id: &str, disabled: bool) -> Result<(), AuthError> {
            if disabled {
                self.log.lock().unwrap().push("disable_user");
            }
            self.inner.set_user_disabled(user_id, disabled).await
        }
        async fn update_user_roles_groups_attrs(
            &self,
            user_id: &str,
            roles: BTreeSet<String>,
            groups: BTreeSet<String>,
            attributes: BTreeMap<String, String>,
        ) -> Result<(), AuthError> {
            self.inner.update_user_roles_groups_attrs(user_id, roles, groups, attributes).await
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
            self.inner.sync_external_profile(user_id, display_name, email, groups, managed_attr_keys, attributes).await
        }
        async fn update_password_hash(&self, user_id: &str, hash: String) -> Result<(), AuthError> {
            self.inner.update_password_hash(user_id, hash).await
        }
        async fn record_login_failure(
            &self,
            user_id: &str,
            now: i64,
            max: u32,
            lock: i64,
        ) -> Result<(u32, Option<i64>), AuthError> {
            self.inner.record_login_failure(user_id, now, max, lock).await
        }
        async fn reset_login_failures(&self, user_id: &str) -> Result<(), AuthError> {
            self.inner.reset_login_failures(user_id).await
        }
        async fn set_totp_secret(&self, user_id: &str, blob: String) -> Result<(), AuthError> {
            self.inner.set_totp_secret(user_id, blob).await
        }
        async fn enable_totp(&self, user_id: &str, enabled: bool) -> Result<(), AuthError> {
            self.inner.enable_totp(user_id, enabled).await
        }
        async fn commit_totp_enrollment(
            &self,
            user_id: &str,
            enc: String,
            hashes: Vec<String>,
            step: i64,
        ) -> Result<(), AuthError> {
            self.inner.commit_totp_enrollment(user_id, enc, hashes, step).await
        }
        async fn update_totp_last_step(&self, user_id: &str, step: i64) -> Result<bool, AuthError> {
            self.inner.update_totp_last_step(user_id, step).await
        }
        async fn replace_recovery_hashes(&self, user_id: &str, hashes: Vec<String>) -> Result<(), AuthError> {
            self.inner.replace_recovery_hashes(user_id, hashes).await
        }
        async fn consume_recovery_hash(&self, user_id: &str, entry: &str) -> Result<bool, AuthError> {
            self.inner.consume_recovery_hash(user_id, entry).await
        }
        async fn list_users(&self, offset: usize, limit: usize) -> Result<(Vec<UserRecord>, usize), AuthError> {
            self.inner.list_users(offset, limit).await
        }
        async fn delete_user(&self, user_id: &str) -> Result<bool, AuthError> {
            self.log.lock().unwrap().push("delete_user");
            self.inner.delete_user(user_id).await
        }
    }

    #[async_trait]
    impl SessionStore for OrderTrackingStore {
        async fn create_session(&self, s: SessionRecord) -> Result<(), AuthError> {
            self.inner.create_session(s).await
        }
        async fn find_by_token_hash(&self, h: &str) -> Result<Option<SessionRecord>, AuthError> {
            self.inner.find_by_token_hash(h).await
        }
        async fn touch_session(&self, sid: &str, seen: i64, idle: i64) -> Result<bool, AuthError> {
            self.inner.touch_session(sid, seen, idle).await
        }
        async fn revoke_session(&self, sid: &str, at: i64) -> Result<bool, AuthError> {
            self.inner.revoke_session(sid, at).await
        }
        async fn revoke_active_user_session(&self, sid: &str, uid: &str, now: i64) -> Result<bool, AuthError> {
            self.inner.revoke_active_user_session(sid, uid, now).await
        }
        async fn revoke_all_user_sessions(&self, user_id: &str, at: i64) -> Result<u64, AuthError> {
            self.log.lock().unwrap().push("revoke_sessions");
            self.inner.revoke_all_user_sessions(user_id, at).await
        }
        async fn purge_expired(&self, now: i64) -> Result<u64, AuthError> {
            self.inner.purge_expired(now).await
        }
    }

    let tracked = Arc::new(OrderTrackingStore { inner: MemoryAuthStore::new(), log: Mutex::new(Vec::new()) });
    let cache = Arc::new(SessionCache::new(16, Duration::from_secs(60)));
    let svc = ScimService::try_new(
        Arc::clone(&tracked) as Arc<dyn UserStore>,
        Arc::clone(&tracked) as Arc<dyn SessionStore>,
        Arc::new(MemoryScimGroupStore::new()),
        Arc::new(MemoryAuditSink::new()),
        ScimConfig::default(),
    )
    .unwrap()
    .with_session_cache(Arc::clone(&cache));

    let ctx = RequestContext::default();
    let uid = svc.create_user(&json!({ "userName": "carol" }), &ctx).await.unwrap()["id"].as_str().unwrap().to_owned();
    let hash = seed_session_and_cache(&tracked.inner, &cache, &uid, "carol", "sid-c1", "raw-c1").await;

    svc.delete_user(&uid, &ctx).await.unwrap();

    assert_eq!(
        *tracked.log.lock().unwrap(),
        vec!["disable_user", "revoke_sessions", "delete_user"],
        "delete_user MUST disable user first, then revoke sessions, then delete record"
    );
    assert!(cache.get(&hash).is_none());
}
