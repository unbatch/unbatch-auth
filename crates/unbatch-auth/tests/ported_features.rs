#![cfg(all(
    feature = "local",
    feature = "totp",
    feature = "oidc",
    feature = "ldap",
    feature = "api-tokens",
    feature = "axum"
))]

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

    // POST /auth/mfa/disable rejects wrong password -> 401.
    let bad_disable = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/mfa/disable")
                .header(CONTENT_TYPE, "application/json")
                .header(COOKIE, format!("unbatch_sid={}", s1.token.expose()))
                .body(Body::from(r#"{"password":"WrongPassword!2026"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_disable.status(), StatusCode::UNAUTHORIZED);

    // POST /auth/mfa/disable succeeds with valid password -> 204 No Content.
    let ok_disable = app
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
    assert_eq!(ok_disable.status(), StatusCode::NO_CONTENT);
    let updated = store.find_by_id(&alice.id).await.unwrap().unwrap();
    assert!(!updated.totp_enabled);
    assert!(updated.totp_secret_enc.is_none());
    assert!(updated.recovery_hashes.is_empty());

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
            Default::default(),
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
    assert!(audit.events().iter().any(|e| e.event_type == AuditEventType::AuthTokenCreated));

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
    assert!(audit.events().iter().any(|e| e.event_type == AuditEventType::AuthTokenRevoked));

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
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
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
                            let resp = ldap_msg(msg_id_bytes, &ldap_result_op(0x61, if ok { 0 } else { 49 }));
                            let _ = stream.write_all(&resp).await;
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
