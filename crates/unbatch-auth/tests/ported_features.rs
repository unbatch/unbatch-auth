#![cfg(all(
    feature = "local",
    feature = "totp",
    feature = "oidc",
    feature = "ldap",
    feature = "api-tokens",
    feature = "axum"
))]
#![expect(clippy::unwrap_used, clippy::expect_used, reason = "integration test assertions")]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use axum::http::{Method, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;
use unbatch_auth::crypto::{now_unix_secs, pkce_s256_challenge, sha256_hex};
use unbatch_auth::http_axum::{
    AuthHttpConfig, AuthHttpState, auth_router, build_csrf_cookie_header, is_safe_relative_redirect,
};
use unbatch_auth::providers::ldap::{LdapConfig, LdapProvider};
use unbatch_auth::providers::local::{BootstrapAdminConfig, PasswordPolicy};
use unbatch_auth::providers::oidc::{OidcProvider, OidcProviderConfig};
use unbatch_auth::providers::totp::{base32_decode, totp_at_time};
use unbatch_auth::{
    ActiveProvidersInfo, ApiTokenSummary, AuditEvent, AuditEventType, AuditOutcome, AuthConfig, AuthError, AuthMethod,
    AuthService, LdapProviderResolver, MasterKey, OidcProviderResolver, Principal, ProblemDetails, PublicErrorCode,
    RequestContext, SecretString, SessionCache, SessionStore, UserRecord, UserStore,
};

async fn body_str(resp: axum::response::Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn extract_cookie_pair(resp: &axum::response::Response, name: &str) -> Option<String> {
    for val in resp.headers().get_all(SET_COOKIE) {
        let s = val.to_str().ok()?;
        let first = s.split(';').next()?;
        if let Some((k, v)) = first.split_once('=')
            && k.trim() == name
        {
            return Some(v.to_owned());
        }
    }
    None
}

// ── 1. Bootstrap Admin, Password Policy & Password Change Flow ─────────────

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end bootstrap admin, password policy, and password change rotation test"
)]
async fn bootstrap_admin_password_policy_and_http_password_change_rotates_and_revokes_other_sessions() {
    let cfg = AuthConfig::default().with_password_policy(PasswordPolicy::default().with_min_len(12));
    let (svc, store, audit) = AuthService::in_memory(cfg);
    let cache = Arc::new(SessionCache::new(64, Duration::from_secs(60)));
    let svc = Arc::new(svc.with_session_cache(Arc::clone(&cache)));

    // Weak bootstrap password rejected with PasswordPolicyViolation.
    let weak_err =
        svc.ensure_bootstrap_admin(BootstrapAdminConfig::new("root", SecretString::new("short"))).await.unwrap_err();
    assert!(matches!(weak_err, AuthError::PasswordPolicyViolation(_)));

    // Valid bootstrap succeeds and sets must_change_password = true.
    let created = svc
        .ensure_bootstrap_admin(
            BootstrapAdminConfig::new("root", SecretString::new("InitialAdmin!2026"))
                .with_email(Some("root@example.com".into()))
                .with_display_name(Some("Root Admin".into())),
        )
        .await
        .unwrap()
        .expect("bootstrap admin should be created");
    assert!(created.must_change_password);
    assert!(created.roles.contains("admin"));

    // Second call is idempotent -> Ok(None).
    assert!(
        svc.ensure_bootstrap_admin(BootstrapAdminConfig::new("root2", SecretString::new("AnotherAdmin!2026")))
            .await
            .unwrap()
            .is_none()
    );

    let app = auth_router(AuthHttpState::new(
        Arc::clone(&svc),
        AuthHttpConfig::new().with_allow_any_origin_insecure(true).with_require_csrf_header(false),
    ));

    // Create two concurrent interactive sessions for `root`.
    let login1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"username":"root","password":"InitialAdmin!2026"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login1.status(), StatusCode::OK);
    let sid1 = extract_cookie_pair(&login1, "unbatch_sid").unwrap();
    let p1: Principal = serde_json::from_str(&body_str(login1).await).unwrap();
    assert!(p1.must_change_password);

    let login2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"username":"root","password":"InitialAdmin!2026"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login2.status(), StatusCode::OK);
    let sid2 = extract_cookie_pair(&login2, "unbatch_sid").unwrap();

    // Warm SessionCache for both sessions.
    let _ = svc.authenticate_session_token(&sid1).await.unwrap();
    let _ = svc.authenticate_session_token(&sid2).await.unwrap();
    assert_eq!(cache.len(), 2);

    // Weak new password -> 422 PasswordPolicyViolation.
    let weak_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/password")
                .header(CONTENT_TYPE, "application/json")
                .header(COOKIE, format!("unbatch_sid={sid1}"))
                .body(Body::from(r#"{"current_password":"InitialAdmin!2026","new_password":"weak"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(weak_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let prob: ProblemDetails = serde_json::from_str(&body_str(weak_resp).await).unwrap();
    assert_eq!(prob.code, Some(PublicErrorCode::PasswordPolicyViolation));

    // Same password -> 422 PasswordPolicyViolation.
    let same_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/password")
                .header(CONTENT_TYPE, "application/json")
                .header(COOKIE, format!("unbatch_sid={sid1}"))
                .body(Body::from(r#"{"current_password":"InitialAdmin!2026","new_password":"InitialAdmin!2026"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(same_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Wrong current password -> 401 Unauthorized.
    let wrong_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/password")
                .header(CONTENT_TYPE, "application/json")
                .header(COOKIE, format!("unbatch_sid={sid1}"))
                .body(Body::from(r#"{"current_password":"WrongPass!2026","new_password":"RotatedAdmin!2026"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_resp.status(), StatusCode::UNAUTHORIZED);

    // Valid password change -> 200 OK, rotated cookie, must_change_password cleared, old sessions & cache evicted.
    let ok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/password")
                .header(CONTENT_TYPE, "application/json")
                .header(COOKIE, format!("unbatch_sid={sid1}"))
                .body(Body::from(r#"{"current_password":"InitialAdmin!2026","new_password":"RotatedAdmin!2026"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let sid_rotated = extract_cookie_pair(&ok_resp, "unbatch_sid").unwrap();
    assert_ne!(sid_rotated, sid1);
    let p_new: Principal = serde_json::from_str(&body_str(ok_resp).await).unwrap();
    assert!(!p_new.must_change_password);
    assert!(cache.is_empty());

    // Old sessions are immediately dead (even with cache previously populated).
    assert!(svc.authenticate_session_token(&sid1).await.is_err());
    assert!(svc.authenticate_session_token(&sid2).await.is_err());
    // Rotated session works and reflects must_change_password == false.
    let authed = svc.authenticate_session_token(&sid_rotated).await.unwrap();
    assert!(!authed.must_change_password);
    assert!(!store.find_by_id(&created.id).await.unwrap().unwrap().must_change_password);
    assert!(audit.events().iter().any(|e| e.event_type == AuditEventType::AuthPasswordChanged));
}

// ── 2. Complete TOTP Lifecycle (HTTP setup/confirm/disable + admin reset) ──

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end TOTP HTTP setup, confirm, disable, and admin reset lifecycle test"
)]
async fn totp_http_setup_confirm_disable_and_admin_reset_lifecycle() {
    let cfg = AuthConfig::default()
        .with_totp_recovery_code_count(6)
        .with_allow_totp_reenroll(false)
        .with_revoke_other_sessions_on_totp_enroll(true);
    let (svc, store, audit) = AuthService::in_memory(cfg);
    let cache = Arc::new(SessionCache::new(64, Duration::from_secs(60)));
    let svc = Arc::new(svc.with_master_key(MasterKey::generate()).with_session_cache(Arc::clone(&cache)));

    svc.ensure_bootstrap_admin(
        BootstrapAdminConfig::new("alice", SecretString::new("AliceStrong!2026")).with_must_change_password(false),
    )
    .await
    .unwrap();
    let alice = store.find_by_username("alice").await.unwrap().unwrap();

    let app = auth_router(AuthHttpState::new(
        Arc::clone(&svc),
        AuthHttpConfig::new().with_allow_any_origin_insecure(true).with_require_csrf_header(false),
    ));

    let ctx = RequestContext::new(Some("127.0.0.1".into()), None);
    let s1 = svc.login_local("alice", SecretString::new("AliceStrong!2026"), &ctx).await.unwrap();
    let s2 = svc.login_local("alice", SecretString::new("AliceStrong!2026"), &ctx).await.unwrap();

    // POST /auth/mfa/setup returns secret + otpauth_uri (no recovery_codes yet).
    let setup_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/mfa/setup")
                .header(COOKIE, format!("unbatch_sid={}", s1.token.expose()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(setup_resp.status(), StatusCode::OK);
    let setup_json: Value = serde_json::from_str(&body_str(setup_resp).await).unwrap();
    let secret_b32 = setup_json["secret_base32"].as_str().unwrap().to_owned();
    assert!(setup_json["otpauth_uri"].as_str().unwrap().starts_with("otpauth://totp/"));
    assert!(setup_json.get("recovery_codes").is_none());

    // POST /auth/mfa/confirm commits TOTP, returns 6 recovery codes, and revokes s2 while keeping s1 active.
    let raw_secret = base32_decode(&secret_b32).unwrap();
    let code = totp_at_time(&raw_secret, now_unix_secs() - 30).unwrap();
    let confirm_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/mfa/confirm")
                .header(CONTENT_TYPE, "application/json")
                .header(COOKIE, format!("unbatch_sid={}", s1.token.expose()))
                .body(Body::from(format!(r#"{{"code":"{code}"}}"#)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(confirm_resp.status(), StatusCode::OK);
    let confirm_json: Value = serde_json::from_str(&body_str(confirm_resp).await).unwrap();
    assert_eq!(confirm_json["recovery_codes"].as_array().unwrap().len(), 6);
    assert!(svc.authenticate_session_token(s1.token.expose()).await.is_ok());
    assert!(svc.authenticate_session_token(s2.token.expose()).await.is_err());
    assert!(audit.events().iter().any(|e| e.event_type == AuditEventType::AuthMfaEnabled));

    // Re-enroll blocked when allow_totp_reenroll == false -> 403 Forbidden.
    let reenroll_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/mfa/setup")
                .header(COOKIE, format!("unbatch_sid={}", s1.token.expose()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reenroll_resp.status(), StatusCode::FORBIDDEN);

    // POST /auth/mfa/disable missing code returns 403 WITHOUT incrementing failed_attempts!
    let missing_code = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/mfa/disable")
                .header(CONTENT_TYPE, "application/json")
                .header(COOKIE, format!("unbatch_sid={}", s1.token.expose()))
                .body(Body::from(r#"{"password":"AliceStrong!2026"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_code.status(), StatusCode::FORBIDDEN);
    assert_eq!(store.find_by_id(&alice.id).await.unwrap().unwrap().failed_attempts, 0);

    // POST /auth/mfa/disable rejects wrong password even with valid code -> 401 and increments failed_attempts.
    let live_code = totp_at_time(&raw_secret, now_unix_secs()).unwrap();
    let bad_disable = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/mfa/disable")
                .header(CONTENT_TYPE, "application/json")
                .header(COOKIE, format!("unbatch_sid={}", s1.token.expose()))
                .body(Body::from(format!(r#"{{"password":"WrongPassword!2026","code":"{live_code}"}}"#)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_disable.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(store.find_by_id(&alice.id).await.unwrap().unwrap().failed_attempts, 1);

    // POST /auth/mfa/disable rejects valid password + wrong code -> 401.
    let bad_code = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/mfa/disable")
                .header(CONTENT_TYPE, "application/json")
                .header(COOKIE, format!("unbatch_sid={}", s1.token.expose()))
                .body(Body::from(r#"{"password":"AliceStrong!2026","code":"000000"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_code.status(), StatusCode::UNAUTHORIZED);

    // POST /auth/mfa/disable succeeds with BOTH valid password AND valid TOTP code -> 204 No Content.
    let ok_disable = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/mfa/disable")
                .header(CONTENT_TYPE, "application/json")
                .header(COOKIE, format!("unbatch_sid={}", s1.token.expose()))
                .body(Body::from(format!(r#"{{"password":"AliceStrong!2026","code":"{live_code}"}}"#)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_disable.status(), StatusCode::NO_CONTENT);
    let updated = store.find_by_id(&alice.id).await.unwrap().unwrap();
    assert!(!updated.totp_enabled);
    assert!(updated.totp_secret_enc.is_none());
    assert_eq!(updated.recovery_hashes, Vec::<String>::new());
    assert_eq!(updated.failed_attempts, 0);

    // Passwordless external user (OIDC) can disable TOTP using a valid TOTP code, AND admin_reset_totp revokes sessions.
    let mut oidc_user = UserRecord::new("u-oidc-mfa", "oidc_bob", now_unix_secs());
    oidc_user.external_provider = Some("oidc:corp".into());
    oidc_user.external_sub = Some("sub-bob".into());
    store.create_user(oidc_user.clone()).await.unwrap();

    let bob_sess = svc
        .issue_session(
            &oidc_user,
            AuthMethod::Oidc,
            vec![unbatch_auth::Amr::Sso],
            "sub-bob".into(),
            std::collections::BTreeMap::new(),
            &ctx,
        )
        .await
        .unwrap();
    let bob_enroll = svc.begin_totp_enrollment(&oidc_user.id).await.unwrap();
    let bob_raw = base32_decode(bob_enroll.secret_base32.expose()).unwrap();
    let bob_prev = totp_at_time(&bob_raw, now_unix_secs() - 30).unwrap();
    svc.confirm_totp_enrollment(&oidc_user.id, &bob_prev, &ctx).await.unwrap();

    // Disable without code fails for passwordless user.
    assert!(svc.disable_totp(&bob_sess.principal, None, None, &ctx).await.is_err());
    // Disable with current TOTP code succeeds!
    let bob_now = totp_at_time(&bob_raw, now_unix_secs()).unwrap();
    svc.disable_totp(&bob_sess.principal, None, Some(&bob_now), &ctx).await.unwrap();
    assert!(!store.find_by_id(&oidc_user.id).await.unwrap().unwrap().totp_enabled);

    // Re-enable for bob, warm cache, and test admin_reset_totp revokes bob's session and evicts cache!
    let bob_enroll2 = svc.begin_totp_enrollment(&oidc_user.id).await.unwrap();
    let bob_raw2 = base32_decode(bob_enroll2.secret_base32.expose()).unwrap();
    let bob_code2 = totp_at_time(&bob_raw2, now_unix_secs()).unwrap();
    svc.confirm_totp_enrollment(&oidc_user.id, &bob_code2, &ctx).await.unwrap();
    let _ = svc.authenticate_session_token(bob_sess.token.expose()).await.unwrap();
    assert!(cache.get(&sha256_hex(bob_sess.token.expose().as_bytes())).is_some());

    let revoked = svc.admin_reset_totp(&oidc_user.id, &s1.principal, &ctx).await.unwrap();
    assert_eq!(revoked, 1);
    assert!(cache.get(&sha256_hex(bob_sess.token.expose().as_bytes())).is_none());
    assert!(svc.authenticate_session_token(bob_sess.token.expose()).await.is_err());
    assert!(!store.find_by_id(&oidc_user.id).await.unwrap().unwrap().totp_enabled);
    assert!(audit.events().iter().any(|e| e.event_type == AuditEventType::AuthMfaDisabled));
}

// ── 3. Scoped API Tokens & Anti-Escalation ─────────────────────────────────

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end scoped API tokens CRUD, auth, disable invalidation, and anti-escalation test"
)]
async fn scoped_api_tokens_crud_auth_disable_invalidation_and_anti_escalation() {
    let (svc, store, audit) = AuthService::in_memory(AuthConfig::default());
    let svc = Arc::new(svc.with_master_key(MasterKey::generate()));

    svc.ensure_bootstrap_admin(
        BootstrapAdminConfig::new("dev", SecretString::new("DevStrongPass!2026")).with_must_change_password(false),
    )
    .await
    .unwrap();
    let dev_user = store.find_by_username("dev").await.unwrap().unwrap();
    let ctx = RequestContext::new(Some("127.0.0.1".into()), None);
    let session = svc.login_local("dev", SecretString::new("DevStrongPass!2026"), &ctx).await.unwrap();

    let app = auth_router(AuthHttpState::new(
        Arc::clone(&svc),
        AuthHttpConfig::new().with_allow_any_origin_insecure(true).with_require_csrf_header(false),
    ));

    // Create API token via POST /auth/tokens -> 201 Created.
    let create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/tokens")
                .header(CONTENT_TYPE, "application/json")
                .header(COOKIE, format!("unbatch_sid={}", session.token.expose()))
                .body(Body::from(r#"{"name":"ci-reader","scopes":["read:reports","export:csv"]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created_json: Value = serde_json::from_str(&body_str(create_resp).await).unwrap();
    let raw_token = created_json["token"].as_str().unwrap().to_owned();
    assert!(raw_token.starts_with("ubt_"));
    let token_id = created_json["metadata"]["id"].as_str().unwrap().to_owned();
    let created_ev = audit
        .events()
        .into_iter()
        .find(|e| e.event_type == AuditEventType::AuthTokenCreated)
        .expect("AuthTokenCreated audit event expected");
    assert_eq!(
        created_ev.details.get("token_name").map(String::as_str),
        Some("ci-reader"),
        "token_name must not be redacted in AUTH_TOKEN_CREATED"
    );

    // List tokens via GET /auth/tokens -> contains metadata, never raw token.
    let list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/auth/tokens")
                .header(COOKIE, format!("unbatch_sid={}", session.token.expose()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_body = body_str(list_resp).await;
    assert!(!list_body.contains(&raw_token));
    let listed: Vec<ApiTokenSummary> = serde_json::from_str(&list_body).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, token_id);
    assert!(listed[0].is_active);

    // Authenticate GET /auth/me with Bearer API token -> Principal has ApiToken method and exact scopes.
    let me_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/auth/me")
                .header(AUTHORIZATION, format!("Bearer {raw_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_resp.status(), StatusCode::OK);
    let tok_principal: Principal = serde_json::from_str(&body_str(me_resp).await).unwrap();
    assert_eq!(tok_principal.auth_method, AuthMethod::ApiToken);
    assert!(tok_principal.is_api_token());
    assert!(tok_principal.has_scope("read:reports"));
    assert!(!tok_principal.has_scope("admin:write"));

    // Anti-escalation: API token MUST be rejected with 403 on interactive management endpoints!
    for (method, uri, body) in [
        (Method::GET, "/auth/tokens", ""),
        (Method::POST, "/auth/tokens", r#"{"name":"escalated","scopes":["*"]}"#),
        (Method::DELETE, &format!("/auth/tokens/{token_id}"), ""),
        (
            Method::POST,
            "/auth/password",
            r#"{"current_password":"DevStrongPass!2026","new_password":"HackedPass!2026"}"#,
        ),
        (Method::POST, "/auth/mfa/setup", ""),
        (Method::POST, "/auth/logout-all", ""),
    ] {
        let mut req = Request::builder().method(method).uri(uri).header(AUTHORIZATION, format!("Bearer {raw_token}"));
        if !body.is_empty() {
            req = req.header(CONTENT_TYPE, "application/json");
        }
        let resp = app.clone().oneshot(req.body(Body::from(body.to_owned())).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "API token must be forbidden on {uri}");
    }

    // Disabling owning user immediately invalidates the API token -> 401.
    store.set_user_disabled(&dev_user.id, true).await.unwrap();
    assert!(svc.authenticate_api_token(&raw_token).await.is_err());
    store.set_user_disabled(&dev_user.id, false).await.unwrap();
    assert!(svc.authenticate_api_token(&raw_token).await.is_ok());

    // Revoke token via DELETE /auth/tokens/{id} -> 200 OK with is_active = false, then 401 on use.
    let del_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/auth/tokens/{token_id}"))
                .header(COOKIE, format!("unbatch_sid={}", session.token.expose()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);
    let summary: ApiTokenSummary = serde_json::from_str(&body_str(del_resp).await).unwrap();
    assert!(!summary.is_active);
    assert!(svc.authenticate_api_token(&raw_token).await.is_err());
    let revoked_count_first =
        audit.events().iter().filter(|e| e.event_type == AuditEventType::AuthTokenRevoked).count();
    assert_eq!(revoked_count_first, 1);

    // Repeating DELETE /auth/tokens/{id} returns 404 and MUST NOT emit a duplicate AUTH_TOKEN_REVOKED audit event!
    let del_again = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/auth/tokens/{token_id}"))
                .header(COOKIE, format!("unbatch_sid={}", session.token.expose()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_again.status(), StatusCode::NOT_FOUND);
    let revoked_count_second =
        audit.events().iter().filter(|e| e.event_type == AuditEventType::AuthTokenRevoked).count();
    assert_eq!(revoked_count_second, 1, "repeated DELETE must not emit duplicate AUTH_TOKEN_REVOKED");

    // Revoking non-existent token returns 404 Not Found.
    let not_found = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/auth/tokens/does-not-exist")
                .header(COOKIE, format!("unbatch_sid={}", session.token.expose()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
}

// ── 4. Dynamic OIDC Resolver, Probe, JIT Control & RP-Initiated Logout ─────

#[derive(Clone)]
struct MockOidcState {
    issuer: String,
    keypair: Arc<Ed25519KeyPair>,
    pub_x_b64: String,
    pending: Arc<Mutex<HashMap<String, (String, String)>>>,
    last_id_token: Arc<Mutex<Option<String>>>,
}

async fn start_mock_oidc_idp() -> (String, MockOidcState) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let keypair = Arc::new(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap());
    let pub_x_b64 = URL_SAFE_NO_PAD.encode(keypair.public_key().as_ref());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");

    let state = MockOidcState {
        issuer: issuer.clone(),
        keypair,
        pub_x_b64,
        pending: Arc::new(Mutex::new(HashMap::new())),
        last_id_token: Arc::new(Mutex::new(None)),
    };

    let router = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|State(st): State<MockOidcState>| async move {
                Json(json!({
                    "issuer": st.issuer,
                    "authorization_endpoint": format!("{}/authorize", st.issuer),
                    "token_endpoint": format!("{}/token", st.issuer),
                    "jwks_uri": format!("{}/jwks.json", st.issuer),
                    "end_session_endpoint": format!("{}/discovered-logout", st.issuer),
                }))
            }),
        )
        .route(
            "/jwks.json",
            get(|State(st): State<MockOidcState>| async move {
                Json(json!({
                    "keys": [{
                        "kty": "OKP",
                        "crv": "Ed25519",
                        "kid": "dyn-ed-1",
                        "use": "sig",
                        "alg": "EdDSA",
                        "x": st.pub_x_b64
                    }]
                }))
            }),
        )
        .route(
            "/token",
            post(|State(st): State<MockOidcState>, body: String| async move {
                let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
                let code = form.get("code").ok_or(StatusCode::BAD_REQUEST)?;
                let verifier = form.get("code_verifier").ok_or(StatusCode::BAD_REQUEST)?;
                let (expected_challenge, nonce) =
                    st.pending.lock().unwrap().get(code).cloned().ok_or(StatusCode::BAD_REQUEST)?;
                if pkce_s256_challenge(verifier) != expected_challenge {
                    return Err(StatusCode::BAD_REQUEST);
                }
                let now = now_unix_secs();
                let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": "dyn-ed-1" });
                let claims = json!({
                    "iss": st.issuer,
                    "sub": "dyn-sub-42",
                    "aud": "dyn-client",
                    "exp": now + 300,
                    "iat": now,
                    "nonce": nonce,
                    "preferred_username": "dyn_user",
                    "email": "dyn@example.com",
                    "name": "Dynamic User"
                });
                let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
                let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
                let signing_input = format!("{h_b64}.{p_b64}");
                let sig = st.keypair.sign(signing_input.as_bytes());
                let id_token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()));
                *st.last_id_token.lock().unwrap() = Some(id_token.clone());
                Ok::<_, StatusCode>(Json(json!({
                    "access_token": "mock-access",
                    "token_type": "Bearer",
                    "id_token": id_token
                })))
            }),
        )
        .with_state(state.clone());

    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (issuer, state)
}

struct DynamicOidcResolver {
    providers: Mutex<HashMap<String, Arc<OidcProvider>>>,
}

#[async_trait]
impl OidcProviderResolver for DynamicOidcResolver {
    async fn resolve_oidc_provider(&self, name: &str) -> Result<Option<Arc<OidcProvider>>, AuthError> {
        Ok(self.providers.lock().unwrap().get(name).cloned())
    }

    async fn list_oidc_provider_names(&self) -> Result<Vec<String>, AuthError> {
        let mut names: Vec<String> = self.providers.lock().unwrap().keys().cloned().collect();
        names.sort();
        Ok(names)
    }
}

#[tokio::test]
async fn dynamic_oidc_resolver_probe_jit_policy_and_logout_with_encrypted_id_token_hint() {
    let (issuer, idp) = start_mock_oidc_idp().await;
    let override_logout = format!("{issuer}/custom-end-session");

    let cfg_no_jit =
        OidcProviderConfig::new("dyn-idp", &issuer, "dyn-client", "http://127.0.0.1:8080/auth/oidc/dyn-idp/callback")
            .with_allow_insecure_http(true)
            .with_allow_jit_provisioning(false)
            .with_end_session_endpoint_override(override_logout.clone());
    let provider_no_jit = Arc::new(OidcProvider::new(cfg_no_jit).unwrap());

    // OidcProvider::probe() succeeds and reports discovered endpoints.
    let probe = provider_no_jit.probe().await.unwrap();
    assert_eq!(probe.issuer, issuer);
    assert!(probe.has_end_session_endpoint);
    assert!(probe.jwks_uri.ends_with("/jwks.json"));

    let resolver = Arc::new(DynamicOidcResolver {
        providers: Mutex::new(HashMap::from([("dyn-idp".to_owned(), Arc::clone(&provider_no_jit))])),
    });
    let (svc, store, _audit) = AuthService::in_memory(AuthConfig::default());
    let svc = Arc::new(
        svc.with_master_key(MasterKey::generate())
            .with_oidc_provider_resolver(Arc::clone(&resolver) as Arc<dyn OidcProviderResolver>),
    );

    let app = auth_router(AuthHttpState::new(
        Arc::clone(&svc),
        AuthHttpConfig::new().with_allow_any_origin_insecure(true).with_require_csrf_header(false),
    ));

    // GET /auth/providers includes dynamically resolved OIDC provider.
    let prov_resp = app
        .clone()
        .oneshot(Request::builder().method(Method::GET).uri("/auth/providers").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(prov_resp.status(), StatusCode::OK);
    let prov_info: ActiveProvidersInfo = serde_json::from_str(&body_str(prov_resp).await).unwrap();
    assert_eq!(prov_info.oidc, vec!["dyn-idp".to_owned()]);

    // Helper to execute start -> callback against app.
    let run_flow = |app: Router, idp: MockOidcState, code_name: &'static str| async move {
        let start_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/auth/oidc/dyn-idp/start?redirect_to=/dashboard")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(start_resp.status(), StatusCode::TEMPORARY_REDIRECT);
        let loc = start_resp.headers().get(LOCATION).unwrap().to_str().unwrap().to_owned();
        let state_cookie = extract_cookie_pair(&start_resp, "unbatch_oidc_state").unwrap();
        let parsed = url::Url::parse(&loc).unwrap();
        let qs: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
        let state = qs["state"].clone();
        idp.pending.lock().unwrap().insert(code_name.to_owned(), (qs["code_challenge"].clone(), qs["nonce"].clone()));

        app.oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/auth/oidc/dyn-idp/callback?code={code_name}&state={state}"))
                .header(COOKIE, format!("unbatch_oidc_state={state_cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
    };

    // With allow_jit_provisioning = false -> 403 Forbidden, user is NOT created!
    let cb_denied = run_flow(app.clone(), idp.clone(), "code-no-jit").await;
    assert_eq!(cb_denied.status(), StatusCode::FORBIDDEN);
    assert!(store.find_by_external_sub("oidc:dyn-idp", "dyn-sub-42").await.unwrap().is_none());

    // Dynamically swap provider in resolver to allow_jit_provisioning = true (no AuthService restart!).
    let cfg_jit =
        OidcProviderConfig::new("dyn-idp", &issuer, "dyn-client", "http://127.0.0.1:8080/auth/oidc/dyn-idp/callback")
            .with_allow_insecure_http(true)
            .with_allow_jit_provisioning(true)
            .with_end_session_endpoint_override(override_logout.clone());
    resolver.providers.lock().unwrap().insert("dyn-idp".to_owned(), Arc::new(OidcProvider::new(cfg_jit).unwrap()));

    let cb_ok = run_flow(app.clone(), idp.clone(), "code-jit-ok").await;
    assert_eq!(cb_ok.status(), StatusCode::TEMPORARY_REDIRECT);
    let sid = extract_cookie_pair(&cb_ok, "unbatch_sid").unwrap();
    let raw_id_token = idp.last_id_token.lock().unwrap().clone().unwrap();

    // Persisted SessionRecord has provider_name == Some("dyn-idp") and AEAD-encrypted session_secret_enc (never plaintext!).
    let stored_session = store.find_by_token_hash(&sha256_hex(sid.as_bytes())).await.unwrap().unwrap();
    assert_eq!(stored_session.provider_name.as_deref(), Some("dyn-idp"));
    let enc = stored_session.session_secret_enc.as_deref().expect("encrypted id_token_hint expected");
    assert!(!enc.contains(&raw_id_token));

    // logout_with_redirect revokes local session AND returns end_session_endpoint_override with decrypted id_token_hint!
    let ctx = RequestContext::new(Some("127.0.0.1".into()), None);
    let logout_url = svc
        .logout_with_redirect(&sid, Some("https://app.example.com/signed-out"), &ctx)
        .await
        .unwrap()
        .expect("RP-initiated logout URL expected");
    assert!(logout_url.starts_with(&override_logout));
    let parsed_logout = url::Url::parse(&logout_url).unwrap();
    let lq: HashMap<String, String> = parsed_logout.query_pairs().into_owned().collect();
    assert_eq!(lq.get("id_token_hint").map(String::as_str), Some(raw_id_token.as_str()));
    assert_eq!(lq.get("post_logout_redirect_uri").map(String::as_str), Some("https://app.example.com/signed-out"));
    assert!(svc.authenticate_session_token(&sid).await.is_err());
}

// ── 5. Multi-LDAP, Dynamic LdapProviderResolver & LdapProvider::probe ──────

fn ber_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = value.len();
    if let Ok(short) = u8::try_from(len) {
        if short < 0x80 {
            out.push(short);
        } else {
            out.push(0x81);
            out.push(short);
        }
    } else {
        let len16 = u16::try_from(len).unwrap();
        out.push(0x82);
        out.extend_from_slice(&len16.to_be_bytes());
    }
    out.extend_from_slice(value);
    out
}

fn ber_read_tlv(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = buf.first()?;
    let &len_byte = buf.get(1)?;
    let (len, hdr) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, 2usize)
    } else {
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let lb = buf.get(2..2 + n)?;
        let mut l = 0usize;
        for &b in lb {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    Some((tag, buf.get(hdr..end)?, buf.get(end..)?))
}

async fn read_ber_message(stream: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await.ok()?;
    let len_byte = header[1];
    let body_len = if (len_byte & 0x80) == 0 {
        len_byte as usize
    } else {
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut lb = vec![0u8; n];
        stream.read_exact(&mut lb).await.ok()?;
        let mut l = 0usize;
        for b in lb {
            l = (l << 8) | (b as usize);
        }
        l
    };
    let mut body = vec![0u8; body_len];
    stream.read_exact(&mut body).await.ok()?;
    Some(body)
}

fn ldap_msg(msg_id_bytes: &[u8], op_tlv: &[u8]) -> Vec<u8> {
    let mut inner = ber_tlv(0x02, msg_id_bytes);
    inner.extend_from_slice(op_tlv);
    ber_tlv(0x30, &inner)
}

fn ldap_result_op(app_tag: u8, result_code: u8) -> Vec<u8> {
    let mut body = ber_tlv(0x0A, &[result_code]);
    body.extend_from_slice(&ber_tlv(0x04, b""));
    body.extend_from_slice(&ber_tlv(0x04, b""));
    ber_tlv(app_tag, &body)
}

fn ldap_partial_attr(name: &str, values: &[&str]) -> Vec<u8> {
    let mut vals = Vec::new();
    for v in values {
        vals.extend_from_slice(&ber_tlv(0x04, v.as_bytes()));
    }
    let mut attr = ber_tlv(0x04, name.as_bytes());
    attr.extend_from_slice(&ber_tlv(0x31, &vals));
    ber_tlv(0x30, &attr)
}

async fn start_mock_ldap_dir(allowed_user: &'static str, user_dn: &'static str, user_pass: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                while let Some(msg_body) = read_ber_message(&mut stream).await {
                    let Some((0x02, msg_id_bytes, rest)) = ber_read_tlv(&msg_body) else { break };
                    let Some((op_tag, op_val, _)) = ber_read_tlv(rest) else { break };
                    match op_tag {
                        0x60 => {
                            let Some((_, _, r1)) = ber_read_tlv(op_val) else { break };
                            let Some((_, dn_bytes, r2)) = ber_read_tlv(r1) else { break };
                            let Some((_, pass_bytes, _)) = ber_read_tlv(r2) else { break };
                            let dn = std::str::from_utf8(dn_bytes).unwrap_or("");
                            let pass = std::str::from_utf8(pass_bytes).unwrap_or("");
                            let ok = (dn == "cn=svc,dc=corp,dc=local" && pass == "svc-secret")
                                || (dn == user_dn && pass == user_pass);
                            let reply = ldap_msg(msg_id_bytes, &ldap_result_op(0x61, if ok { 0 } else { 49 }));
                            let _ = stream.write_all(&reply).await;
                        }
                        0x63 => {
                            // Inspect baseObject & scope (0 = Base for probe, 2 = Subtree for user search).
                            let Some((_, base_bytes, r1)) = ber_read_tlv(op_val) else { break };
                            let Some((_, scope_bytes, _)) = ber_read_tlv(r1) else { break };
                            let base = std::str::from_utf8(base_bytes).unwrap_or("");
                            let scope = scope_bytes.first().copied().unwrap_or(2);
                            if scope == 0 {
                                // Scope::Base probe on user_base_dn -> return base entry.
                                let mut entry = ber_tlv(0x04, base.as_bytes());
                                entry.extend_from_slice(&ber_tlv(0x30, &ldap_partial_attr("objectClass", &["top"])));
                                let _ = stream.write_all(&ldap_msg(msg_id_bytes, &ber_tlv(0x64, &entry))).await;
                            } else if op_val.windows(allowed_user.len()).any(|w| w == allowed_user.as_bytes()) {
                                let mut attrs = Vec::new();
                                attrs.extend_from_slice(&ldap_partial_attr("uid", &[allowed_user]));
                                attrs.extend_from_slice(&ldap_partial_attr("cn", &[allowed_user]));
                                let mut entry = ber_tlv(0x04, user_dn.as_bytes());
                                entry.extend_from_slice(&ber_tlv(0x30, &attrs));
                                let _ = stream.write_all(&ldap_msg(msg_id_bytes, &ber_tlv(0x64, &entry))).await;
                            }
                            let _ = stream.write_all(&ldap_msg(msg_id_bytes, &ldap_result_op(0x65, 0))).await;
                        }
                        0x42 => break,
                        _ => {}
                    }
                }
            });
        }
    });
    format!("ldap://{addr}")
}

struct DynamicLdapResolver {
    dirs: Vec<(String, Arc<LdapProvider>)>,
}

#[async_trait]
impl LdapProviderResolver for DynamicLdapResolver {
    async fn resolve_ldap_provider(&self, name: &str) -> Result<Option<Arc<LdapProvider>>, AuthError> {
        Ok(self.dirs.iter().find(|(n, _)| n == name).map(|(_, p)| Arc::clone(p)))
    }

    async fn list_ldap_providers(&self) -> Result<Vec<(String, Arc<LdapProvider>)>, AuthError> {
        Ok(self.dirs.clone())
    }
}

#[tokio::test]
async fn multi_ldap_dynamic_resolver_probe_and_jit_enforcement() {
    let url_a = start_mock_ldap_dir("alice_a", "uid=alice_a,dc=corp,dc=local", "PassA!2026").await;
    let url_b = start_mock_ldap_dir("bob_b", "uid=bob_b,dc=corp,dc=local", "PassB!2026").await;

    let mut cfg_a = LdapConfig::active_directory(
        &url_a,
        "cn=svc,dc=corp,dc=local",
        SecretString::new("svc-secret"),
        "dc=corp,dc=local",
    )
    .with_name("corp_a")
    .with_allow_jit_provisioning(false);
    cfg_a.allow_insecure_plaintext = true;
    cfg_a.use_starttls = false;
    cfg_a.user_filter = "(uid={username})".into();

    let mut cfg_b = LdapConfig::active_directory(
        &url_b,
        "cn=svc,dc=corp,dc=local",
        SecretString::new("svc-secret"),
        "dc=corp,dc=local",
    )
    .with_name("corp_b");
    cfg_b.allow_insecure_plaintext = true;
    cfg_b.use_starttls = false;
    cfg_b.user_filter = "(uid={username})".into();

    let prov_a = LdapProvider::new(cfg_a).unwrap();
    let prov_b = Arc::new(LdapProvider::new(cfg_b).unwrap());

    // LdapProvider::probe() succeeds against mock server.
    let probe = prov_b.probe().await.unwrap();
    assert_eq!(probe.url, url_b);
    assert_eq!(probe.user_base_dn, "dc=corp,dc=local");

    let resolver = Arc::new(DynamicLdapResolver { dirs: vec![("corp_b".to_owned(), Arc::clone(&prov_b))] });
    let (svc, _store, _audit) = AuthService::in_memory(AuthConfig::default());
    let svc =
        Arc::new(svc.with_ldap_provider(prov_a).with_ldap_provider_resolver(resolver as Arc<dyn LdapProviderResolver>));

    let app = auth_router(AuthHttpState::new(
        Arc::clone(&svc),
        AuthHttpConfig::new().with_allow_any_origin_insecure(true).with_require_csrf_header(false),
    ));

    // GET /auth/providers lists both static corp_a and dynamic corp_b.
    let info_resp = app
        .clone()
        .oneshot(Request::builder().method(Method::GET).uri("/auth/providers").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let info: ActiveProvidersInfo = serde_json::from_str(&body_str(info_resp).await).unwrap();
    assert!(info.ldap);
    assert_eq!(info.ldap_providers, vec!["corp_a".to_owned(), "corp_b".to_owned()]);

    // Login without explicit provider tries corp_a (miss) -> succeeds on dynamic corp_b!
    let login_b = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"username":"bob_b","password":"PassB!2026"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_b.status(), StatusCode::OK);
    let p_b: Principal = serde_json::from_str(&body_str(login_b).await).unwrap();
    assert_eq!(p_b.auth_method, AuthMethod::Ldap);
    assert_eq!(p_b.username, "bob_b");

    // Explicit provider: "corp_b" also works via HTTP /auth/login.
    let login_b_explicit = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"username":"bob_b","password":"PassB!2026","provider":"corp_b"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_b_explicit.status(), StatusCode::OK);

    // corp_a has allow_jit_provisioning = false -> unprovisioned alice_a is rejected with 403!
    let login_a_denied = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"username":"alice_a","password":"PassA!2026","provider":"corp_a"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_a_denied.status(), StatusCode::FORBIDDEN);
}

// ── 6. Audit Sanitization, CSRF Clear Cookie & Safe Redirect Exports ───────

#[tokio::test]
async fn audit_auto_sanitizes_details_logout_clears_csrf_and_safe_redirect_helper_works() {
    assert!(is_safe_relative_redirect("/dashboard?tab=1#top"));
    assert!(!is_safe_relative_redirect("//evil.example.com"));
    assert!(!is_safe_relative_redirect("/\\evil.example.com"));
    assert!(!is_safe_relative_redirect("https://evil.example.com"));

    let (svc, _store, audit) = AuthService::in_memory(AuthConfig::default());
    let svc = Arc::new(svc);
    let ev = AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
        .with_detail("client_secret", "super-secret-value")
        .with_detail("endpoint", "https://svc:topsecret@idp.example.com/token");
    svc.emit_audit_event(ev).await.unwrap();
    let stored = audit.events();
    assert_eq!(stored[0].details.get("client_secret").map(String::as_str), Some("[REDACTED]"));
    assert_eq!(stored[0].details.get("endpoint").map(String::as_str), Some("https://svc@idp.example.com/token"));

    // Logout clears double-submit CSRF cookie when present.
    let http_cfg = AuthHttpConfig::new().with_allow_any_origin_insecure(true).with_require_csrf_header(false);
    let csrf_hdr = build_csrf_cookie_header(&svc, &http_cfg, "csrf-tok-123").unwrap();
    assert!(csrf_hdr.to_str().unwrap().contains("unbatch_csrf=csrf-tok-123"));

    let app = auth_router(AuthHttpState::new(Arc::clone(&svc), http_cfg));
    let logout_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/logout")
                .header(COOKIE, "unbatch_csrf=csrf-tok-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_resp.status(), StatusCode::NO_CONTENT);
    let set_cookies: Vec<&str> =
        logout_resp.headers().get_all(SET_COOKIE).iter().filter_map(|v| v.to_str().ok()).collect();
    assert!(set_cookies.iter().any(|c| c.starts_with("unbatch_sid=") && c.contains("Max-Age=0")));
    assert!(set_cookies.iter().any(|c| c.starts_with("unbatch_csrf=") && c.contains("Max-Age=0")));
}

// ── 7. Round-2 Security Hardening Regression Suite ─────────────────────────

#[tokio::test]
async fn totp_default_fail_closed_reenroll_toctou_and_setup_rate_limit() {
    use unbatch_auth::http_axum::ClientIpSource;

    // Default AuthConfig has allow_totp_reenroll == false.
    assert!(!AuthConfig::default().allow_totp_reenroll);

    let mut cfg = AuthConfig::default();
    cfg.rate_limit.max_attempts_per_ip = 2;
    let (svc, store, _audit) = AuthService::in_memory(cfg);
    let svc = Arc::new(svc.with_master_key(MasterKey::generate()));

    svc.ensure_bootstrap_admin(
        BootstrapAdminConfig::new("toctou", SecretString::new("StrongPass!2026")).with_must_change_password(false),
    )
    .await
    .unwrap();
    let user = store.find_by_username("toctou").await.unwrap().unwrap();
    let ctx = RequestContext::new(Some("10.0.1.1".into()), None);

    // Begin pending enrollment while TOTP is disabled.
    let enroll = svc.begin_totp_enrollment(&user.id).await.unwrap();
    let raw = base32_decode(enroll.secret_base32.expose()).unwrap();
    let code = totp_at_time(&raw, now_unix_secs()).unwrap();

    // Simulate concurrent race: another request commits TOTP first!
    store.enable_totp(&user.id, true).await.unwrap();

    // Confirming the racing pending enrollment MUST fail closed with Forbidden when allow_totp_reenroll == false!
    let err = svc.confirm_totp_enrollment(&user.id, &code, &ctx).await.unwrap_err();
    assert!(matches!(err, AuthError::Forbidden(_)));

    // Verify /auth/mfa/setup enforces IP rate limit (429 on 3rd request).
    let sess = svc
        .issue_session(
            &user,
            AuthMethod::Local,
            vec![unbatch_auth::Amr::Pwd],
            user.id.clone(),
            std::collections::BTreeMap::new(),
            &ctx,
        )
        .await
        .unwrap();
    let app = auth_router(AuthHttpState::new(
        Arc::clone(&svc),
        AuthHttpConfig::new()
            .with_allow_any_origin_insecure(true)
            .with_require_csrf_header(false)
            .with_client_ip_source(ClientIpSource::SingleHeader("x-real-ip".into())),
    ));
    let mut statuses = Vec::new();
    for _ in 0..3 {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/mfa/setup")
                    .header("x-real-ip", "203.0.113.55")
                    .header(COOKIE, format!("unbatch_sid={}", sess.token.expose()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        statuses.push(resp.status());
    }
    assert_eq!(statuses[0], StatusCode::FORBIDDEN);
    assert_eq!(statuses[1], StatusCode::FORBIDDEN);
    assert_eq!(statuses[2], StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn logout_is_strictly_local_and_logout_with_redirect_rejects_revoked_sessions() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    let issuer_clone = issuer.clone();
    let router = Router::new().route(
        "/.well-known/openid-configuration",
        get(move || {
            let hits_c = Arc::clone(&hits_clone);
            let iss = issuer_clone.clone();
            async move {
                hits_c.fetch_add(1, Ordering::SeqCst);
                Json(json!({
                    "issuer": iss,
                    "authorization_endpoint": format!("{iss}/authorize"),
                    "token_endpoint": format!("{iss}/token"),
                    "jwks_uri": format!("{iss}/jwks.json"),
                    "end_session_endpoint": format!("{iss}/logout"),
                }))
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let oidc_cfg =
        OidcProviderConfig::new("corp", &issuer, "cid", "http://127.0.0.1/cb").with_allow_insecure_http(true);
    let oidc = OidcProvider::new(oidc_cfg).unwrap();
    let (svc, store, _audit) = AuthService::in_memory(AuthConfig::default());
    let mk = MasterKey::generate();
    let svc = svc.with_master_key(mk.clone()).with_oidc_provider(oidc);

    let now = now_unix_secs();
    let mut u = UserRecord::new("u-oidc-lo", "lo_user", now);
    u.external_provider = Some("oidc:corp".into());
    u.external_sub = Some("sub-lo".into());
    store.create_user(u.clone()).await.unwrap();
    let ctx = RequestContext::new(Some("127.0.0.1".into()), None);

    // Issue two OIDC sessions with provider_name and encrypted id_token_hint.
    let s1 = svc
        .issue_session(
            &u,
            AuthMethod::Oidc,
            vec![unbatch_auth::Amr::Sso],
            "sub-lo".into(),
            std::collections::BTreeMap::new(),
            &ctx,
        )
        .await
        .unwrap();
    let s2 = svc
        .issue_session(
            &u,
            AuthMethod::Oidc,
            vec![unbatch_auth::Amr::Sso],
            "sub-lo".into(),
            std::collections::BTreeMap::new(),
            &ctx,
        )
        .await
        .unwrap();
    for s in [&s1, &s2] {
        let mut rec = store.find_by_token_hash(&sha256_hex(s.token.expose().as_bytes())).await.unwrap().unwrap();
        rec.provider_name = Some("corp".into());
        rec.session_secret_enc =
            Some(mk.encrypt_aead(b"unbatch-auth:session-secret:v1", rec.session_id.as_bytes(), b"hint-jwt").unwrap());
        store.create_session(rec).await.unwrap();
    }

    // 1. logout() MUST be strictly local: ZERO OIDC discovery HTTP hits!
    svc.logout(s1.token.expose(), &ctx).await.unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 0, "logout() must never perform OIDC discovery I/O");
    assert!(svc.authenticate_session_token(s1.token.expose()).await.is_err());

    // 2. logout_with_redirect() on ALREADY-REVOKED s1 MUST return Ok(None) with ZERO OIDC discovery hits!
    let none_url = svc.logout_with_redirect(s1.token.expose(), None, &ctx).await.unwrap();
    assert!(none_url.is_none());
    assert_eq!(hits.load(Ordering::SeqCst), 0, "logout_with_redirect on revoked session must not hit OIDC IdP");

    // 3. logout_with_redirect() on ACTIVE s2 revokes first and returns IdP logout URL with decrypted id_token_hint!
    let url =
        svc.logout_with_redirect(s2.token.expose(), Some("https://app.example.com"), &ctx).await.unwrap().unwrap();
    assert!(url.contains("id_token_hint=hint-jwt"));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(svc.authenticate_session_token(s2.token.expose()).await.is_err());

    // Calling logout_with_redirect() a second time on s2 returns Ok(None).
    assert!(svc.logout_with_redirect(s2.token.expose(), None, &ctx).await.unwrap().is_none());
}

#[tokio::test]
async fn ldap_disable_totp_enforces_dual_factor_and_handles_collision_suffix() {
    let url = start_mock_ldap_dir("jdoe", "uid=jdoe,dc=corp,dc=local", "LdapPass!2026").await;
    let mut cfg = LdapConfig::active_directory(
        &url,
        "cn=svc,dc=corp,dc=local",
        SecretString::new("svc-secret"),
        "dc=corp,dc=local",
    )
    .with_name("corp_dir");
    cfg.allow_insecure_plaintext = true;
    cfg.use_starttls = false;
    cfg.user_filter = "(uid={username})".into();
    let prov = LdapProvider::new(cfg).unwrap();

    let (svc, store, _audit) = AuthService::in_memory(AuthConfig::default());
    let svc = svc.with_master_key(MasterKey::generate()).with_ldap_provider(prov);
    let now = now_unix_secs();
    let ctx = RequestContext::new(Some("127.0.0.1".into()), None);

    // Pre-create collision-suffixed LDAP user: `jdoe@ldap:corp_dir_a1b2c3d4`.
    let mut ldap_user = UserRecord::new("u-ldap-col", "jdoe@ldap:corp_dir_a1b2c3d4", now);
    ldap_user.external_provider = Some("ldap:corp_dir".into());
    ldap_user.external_sub = Some("uid=jdoe,dc=corp,dc=local".into());
    store.create_user(ldap_user.clone()).await.unwrap();

    let enroll = svc.begin_totp_enrollment(&ldap_user.id).await.unwrap();
    let raw = base32_decode(enroll.secret_base32.expose()).unwrap();
    let prev_code = totp_at_time(&raw, now - 30).unwrap();
    svc.confirm_totp_enrollment(&ldap_user.id, &prev_code, &ctx).await.unwrap();

    let sess = svc
        .issue_session(
            &ldap_user,
            AuthMethod::Ldap,
            vec![unbatch_auth::Amr::Pwd, unbatch_auth::Amr::Otp],
            "uid=jdoe,dc=corp,dc=local".into(),
            std::collections::BTreeMap::new(),
            &ctx,
        )
        .await
        .unwrap();

    let live_code = totp_at_time(&raw, now_unix_secs()).unwrap();

    // Missing password -> Forbidden WITHOUT incrementing failed_attempts!
    let err_missing = svc.disable_totp(&sess.principal, None, Some(&live_code), &ctx).await.unwrap_err();
    assert!(matches!(err_missing, AuthError::Forbidden(_)));
    assert_eq!(store.find_by_id(&ldap_user.id).await.unwrap().unwrap().failed_attempts, 0);

    // CRITICAL REGRESSION: Wrong LDAP password + VALID TOTP code MUST BE REJECTED (never ignored)!
    let err_wrong_pw = svc
        .disable_totp(&sess.principal, Some(SecretString::new("WrongLdapPass!")), Some(&live_code), &ctx)
        .await
        .unwrap_err();
    assert!(matches!(err_wrong_pw, AuthError::InvalidCredentials));
    assert_eq!(store.find_by_id(&ldap_user.id).await.unwrap().unwrap().failed_attempts, 1);
    assert!(store.find_by_id(&ldap_user.id).await.unwrap().unwrap().totp_enabled);

    // Valid LDAP password + wrong TOTP code -> rejected!
    let err_wrong_code = svc
        .disable_totp(&sess.principal, Some(SecretString::new("LdapPass!2026")), Some("000000"), &ctx)
        .await
        .unwrap_err();
    assert!(matches!(err_wrong_code, AuthError::InvalidCredentials));

    // Valid LDAP password + valid TOTP code on collision-suffixed username -> succeeds!
    svc.disable_totp(&sess.principal, Some(SecretString::new("LdapPass!2026")), Some(&live_code), &ctx).await.unwrap();
    let after = store.find_by_id(&ldap_user.id).await.unwrap().unwrap();
    assert!(!after.totp_enabled);
    assert_eq!(after.failed_attempts, 0);
}

#[tokio::test]
async fn api_token_hardening_rollback_validation_must_change_and_has_scope_fail_closed() {
    use std::collections::BTreeSet;
    use unbatch_auth::{ApiTokenConfig, ApiTokenRecord, ApiTokenStore, AuditSink, MemoryAuthStore};

    struct FailSink;
    #[async_trait]
    impl AuditSink for FailSink {
        async fn emit(&self, _event: AuditEvent) -> Result<(), AuthError> {
            Err(AuthError::storage("audit db down"))
        }
    }

    // Prefix validation rejects whitespace and < 2 chars.
    assert!(ApiTokenConfig::default().with_prefix(" ubt_").validate().is_err());
    assert!(ApiTokenConfig::default().with_prefix("ubt_ ").validate().is_err());
    assert!(ApiTokenConfig::default().with_prefix("x").validate().is_err());
    assert!(ApiTokenConfig::default().with_prefix("my_long_prefix_1").validate().is_ok());

    // ApiTokenRecord::new constructor works cleanly from outside the crate.
    let rec = ApiTokenRecord::new(
        "t-1",
        "u-1",
        "my-tok",
        "ubt_12345678",
        "deadbeef",
        BTreeSet::from(["read".to_owned()]),
        1_700_000_000,
    );
    assert_eq!(rec.name, "my-tok");
    assert!(rec.is_active_at(1_700_000_001));

    // Principal::has_scope fails closed for ApiToken with token_scopes == None.
    let p_api_no_scopes = Principal::new("u-1", "u-1", "alice", AuthMethod::ApiToken, vec![], "tok:1", 100, 200);
    assert!(!p_api_no_scopes.has_scope("read"));
    let p_interactive = Principal::new("u-1", "u-1", "alice", AuthMethod::Local, vec![], "sid:1", 100, 200);
    assert!(p_interactive.has_scope("read"));

    // Long prefix preserves 8 random characters in token_prefix, non-expiring expires_at is JS-safe,
    // subject uses external_sub, and must_change_password blocks token creation.
    let cfg = AuthConfig::default().with_api_tokens(ApiTokenConfig::default().with_prefix("my_long_prefix_1"));
    let (svc, store, _audit) = AuthService::in_memory(cfg);
    let now = now_unix_secs();
    let mut u = UserRecord::new("u-tok-1", "tok_owner", now);
    u.external_sub = Some("ext-sub-999".into());
    u.must_change_password = true;
    store.create_user(u.clone()).await.unwrap();

    let ctx = RequestContext::new(Some("127.0.0.1".into()), None);
    let sess = svc
        .issue_session(
            &u,
            AuthMethod::Local,
            vec![unbatch_auth::Amr::Pwd],
            "ext-sub-999".into(),
            std::collections::BTreeMap::new(),
            &ctx,
        )
        .await
        .unwrap();

    // Blocked while must_change_password == true.
    let err = svc
        .create_api_token(&sess.principal, "blocked", BTreeSet::from(["read".into()]), None, &ctx)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::Forbidden(_)));

    // Clear must_change_password and mint non-expiring token.
    u.must_change_password = false;
    store.update_user(u).await.unwrap();
    let issued =
        svc.create_api_token(&sess.principal, "long-pref", BTreeSet::from(["read".into()]), None, &ctx).await.unwrap();
    assert_eq!(issued.metadata.token_prefix.len(), 16 + 8);
    assert!(issued.metadata.token_prefix.starts_with("my_long_prefix_1"));

    let authed = svc.authenticate_api_token(issued.token.expose()).await.unwrap();
    assert_eq!(authed.subject, "ext-sub-999");
    assert_eq!(authed.expires_at, 253_402_300_799);
    assert!(authed.expires_at < 9_007_199_254_740_991); // JS Number.MAX_SAFE_INTEGER

    // Durable audit failure rolls back (revokes) newly created API token!
    let store2 = Arc::new(MemoryAuthStore::new());
    let u2 = UserRecord::new("u-rb", "rb_user", now);
    store2.create_user(u2.clone()).await.unwrap();
    let svc2 = AuthService::new(
        AuthConfig::default().with_require_durable_audit(true),
        Arc::clone(&store2) as Arc<dyn UserStore>,
        Arc::clone(&store2) as Arc<dyn SessionStore>,
        Arc::clone(&store2) as Arc<dyn unbatch_auth::ChallengeStore>,
        Arc::new(FailSink),
    )
    .with_api_token_store(Arc::clone(&store2) as Arc<dyn ApiTokenStore>);
    let p2 = Principal::new("u-rb", "u-rb", "rb_user", AuthMethod::Local, vec![], "sid-rb", now, now + 600);
    let err_rb =
        svc2.create_api_token(&p2, "should-rollback", BTreeSet::from(["read".into()]), None, &ctx).await.unwrap_err();
    assert!(matches!(err_rb, AuthError::Storage { .. }));
    let tokens = store2.list_api_tokens_for_user("u-rb").await.unwrap();
    assert_eq!(tokens.len(), 1);
    assert!(tokens[0].revoked_at.is_some(), "failed durable audit must roll back newly created API token");
}

#[tokio::test]
async fn oidc_probe_bypasses_cache_and_detects_live_failure() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let healthy = Arc::new(AtomicBool::new(true));
    let h1 = Arc::clone(&healthy);
    let h2 = Arc::clone(&healthy);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    let iss1 = issuer.clone();
    let router = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || {
                let ok = h1.load(Ordering::SeqCst);
                let iss = iss1.clone();
                async move {
                    if !ok {
                        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error":"down"})));
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "issuer": iss,
                            "authorization_endpoint": format!("{iss}/authorize"),
                            "token_endpoint": format!("{iss}/token"),
                            "jwks_uri": format!("{iss}/jwks.json"),
                        })),
                    )
                }
            }),
        )
        .route(
            "/jwks.json",
            get(move || {
                let ok = h2.load(Ordering::SeqCst);
                async move {
                    if !ok {
                        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error":"down"})));
                    }
                    (StatusCode::OK, Json(json!({"keys": []})))
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let cfg = OidcProviderConfig::new("live-idp", &issuer, "cid", "http://127.0.0.1/cb").with_allow_insecure_http(true);
    let prov = OidcProvider::new(cfg).unwrap();

    // Warm discovery cache + live probe succeeds.
    assert!(prov.discovery().await.is_ok());
    assert!(prov.probe().await.is_ok());

    // Flip IdP to unhealthy: cached discovery() still succeeds, but probe() MUST FAIL live!
    healthy.store(false, Ordering::SeqCst);
    assert!(prov.discovery().await.is_ok());
    let probe_err = prov.probe().await.unwrap_err();
    assert!(matches!(probe_err, AuthError::ProviderUnavailable { .. }));
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "end-to-end break-glass local login and unknown provider rate-limiting test")]
async fn break_glass_local_login_survives_broken_resolvers_and_unknown_providers_are_rate_limited() {
    use unbatch_auth::http_axum::ClientIpSource;

    struct BrokenResolver;
    #[async_trait]
    impl OidcProviderResolver for BrokenResolver {
        async fn resolve_oidc_provider(&self, _name: &str) -> Result<Option<Arc<OidcProvider>>, AuthError> {
            Err(AuthError::storage("oidc db offline"))
        }
        async fn list_oidc_provider_names(&self) -> Result<Vec<String>, AuthError> {
            Err(AuthError::storage("oidc db offline"))
        }
    }
    #[async_trait]
    impl LdapProviderResolver for BrokenResolver {
        async fn resolve_ldap_provider(&self, _name: &str) -> Result<Option<Arc<LdapProvider>>, AuthError> {
            Err(AuthError::storage("ldap db offline"))
        }
        async fn list_ldap_providers(&self) -> Result<Vec<(String, Arc<LdapProvider>)>, AuthError> {
            Err(AuthError::storage("ldap db offline"))
        }
    }

    let mut cfg = AuthConfig::default();
    cfg.rate_limit.max_attempts_per_ip = 2;
    let (svc, store, _audit) = AuthService::in_memory(cfg);
    svc.ensure_bootstrap_admin(
        BootstrapAdminConfig::new("bg_admin", SecretString::new("BreakGlass!2026")).with_must_change_password(false),
    )
    .await
    .unwrap();
    let svc = Arc::new(
        svc.with_oidc_provider_resolver(Arc::new(BrokenResolver)).with_ldap_provider_resolver(Arc::new(BrokenResolver)),
    );

    let app = auth_router(AuthHttpState::new(
        Arc::clone(&svc),
        AuthHttpConfig::new()
            .with_allow_any_origin_insecure(true)
            .with_require_csrf_header(false)
            .with_client_ip_source(ClientIpSource::SingleHeader("x-real-ip".into())),
    ));

    // Break-glass explicit `"provider":"local"` succeeds even though both resolvers return Err!
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .header("x-real-ip", "198.51.100.10")
                .body(Body::from(r#"{"username":"bg_admin","password":"BreakGlass!2026","provider":"local"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // OIDC callback rate-limits BEFORE hitting resolver on unknown/broken provider!
    let mut cb_statuses = Vec::new();
    for _ in 0..3 {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/auth/oidc/nonexistent/callback?code=x&state=y")
                    .header("x-real-ip", "198.51.100.99")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        cb_statuses.push(r.status());
    }
    assert_eq!(cb_statuses[2], StatusCode::TOO_MANY_REQUESTS);

    // Disabled admin still satisfies has_user_with_role (prevents unwanted re-bootstrap on restart).
    let admin = store.find_by_username("bg_admin").await.unwrap().unwrap();
    store.set_user_disabled(&admin.id, true).await.unwrap();
    assert!(store.has_user_with_role("admin").await.unwrap());
    assert!(
        svc.ensure_bootstrap_admin(BootstrapAdminConfig::new("recreated", SecretString::new("NewAdmin!2026")))
            .await
            .unwrap()
            .is_none()
    );

    // Provider name validation rejects "local" and leading/trailing whitespace.
    let mut bad_ldap = LdapConfig::active_directory("ldaps://ad.local:636", "cn=svc", SecretString::new("pw"), "dc=x")
        .with_name("local");
    assert!(bad_ldap.validate().is_err());
    bad_ldap.name = " corp ".into();
    assert!(bad_ldap.validate().is_err());

    assert!(
        OidcProvider::new(OidcProviderConfig::new(
            " corp",
            "https://idp.example.com",
            "cid",
            "https://app.example.com/cb"
        ))
        .is_err()
    );

    // touch_interval_secs == 0 bypasses SessionCache completely.
    let mut cfg0 = AuthConfig::default();
    cfg0.session.touch_interval_secs = 0;
    let (svc0, store0, _audit0) = AuthService::in_memory(cfg0);
    let cache0 = Arc::new(SessionCache::new(16, Duration::from_secs(60)));
    let svc0 = svc0.with_session_cache(Arc::clone(&cache0));
    let u0 = UserRecord::new("u0", "u0", now_unix_secs());
    store0.create_user(u0.clone()).await.unwrap();
    let s0 = svc0
        .issue_session(
            &u0,
            AuthMethod::Local,
            vec![],
            "u0".into(),
            std::collections::BTreeMap::new(),
            &RequestContext::default(),
        )
        .await
        .unwrap();
    let _ = svc0.authenticate_session_token(s0.token.expose()).await.unwrap();
    assert!(cache0.is_empty(), "touch_interval_secs == 0 must not populate SessionCache");
}
