#![cfg(all(feature = "local", feature = "cef", feature = "axum"))]
#![expect(clippy::unwrap_used, clippy::expect_used, reason = "integration test assertions")]

use std::sync::Arc;

use axum::body::Body;
use axum::http::header::{COOKIE, ORIGIN, SET_COOKIE};
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;
use unbatch_auth::audit::cef::{CefFormatter, FileAuditFormat, FileAuditSink};
use unbatch_auth::http_axum::{AuthHttpConfig, AuthHttpState, auth_router};
use unbatch_auth::providers::local::hash_password;
use unbatch_auth::{
    AuditEventType, AuthConfig, AuthService, MasterKey, MemoryAuditSink, MemoryAuthStore, Principal, ProblemDetails,
    RateLimitConfig, SecretString, SessionStore, UserRecord, UserStore,
};

async fn read_body_string(resp: axum::response::Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn extract_set_cookie_token(resp: &axum::response::Response, cookie_name: &str) -> Option<String> {
    for val in resp.headers().get_all(SET_COOKIE) {
        let s = val.to_str().ok()?;
        let first = s.split(';').next()?;
        if let Some((k, v)) = first.split_once('=')
            && k == cookie_name
            && !v.is_empty()
        {
            return Some(v.to_owned());
        }
    }
    None
}

async fn setup_app() -> (axum::Router, Arc<MemoryAuthStore>, Arc<MemoryAuditSink>) {
    let store = Arc::new(MemoryAuthStore::new());
    let audit = Arc::new(MemoryAuditSink::new());

    let pw_hash = hash_password(SecretString::new("S3cur3!Pass#2026")).await.unwrap();
    let mut alice = UserRecord::new("user-alice", "alice", 1_700_000_000);
    alice.email = Some("alice@example.com".into());
    alice.display_name = Some("Alice".into());
    alice.password_hash = Some(pw_hash.clone());
    alice.groups.insert("BI_Admins".into());
    store.create_user(alice).await.unwrap();

    let mut disabled = UserRecord::new("user-disabled", "disabled_user", 1_700_000_000);
    disabled.password_hash = Some(pw_hash);
    disabled.disabled = true;
    store.create_user(disabled).await.unwrap();

    let mut cfg = AuthConfig::default();
    cfg.session.cookie_name = "app_sid".into();
    cfg.session.cookie_secure = true;
    cfg.rate_limit = RateLimitConfig::default().with_ip_limit(100, 900).with_account_lockout(3, 900);

    let svc = Arc::new(
        AuthService::new(
            cfg,
            Arc::clone(&store) as Arc<dyn UserStore>,
            Arc::clone(&store) as Arc<dyn SessionStore>,
            Arc::clone(&store) as Arc<dyn unbatch_auth::ChallengeStore>,
            Arc::clone(&audit) as Arc<dyn unbatch_auth::AuditSink>,
        )
        .with_master_key(MasterKey::generate()),
    );
    let http_cfg =
        AuthHttpConfig::new().with_allowed_origins(["https://bi.example.com"]).with_require_csrf_header(true);
    let app = auth_router(AuthHttpState::new(svc, http_cfg));
    (app, store, audit)
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "end-to-end local login, cookie, session, and logout integration test")]
async fn login_me_logout_and_opaque_token_hash_only_storage() {
    let (app, store, audit) = setup_app().await;

    // Login succeeds with valid origin + X-Requested-With.
    let login_req = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header("content-type", "application/json")
        .header(ORIGIN, "https://bi.example.com")
        .header("x-requested-with", "XMLHttpRequest")
        .body(Body::from(r#"{"username":"alice","password":"S3cur3!Pass#2026"}"#))
        .unwrap();
    let resp = app.clone().oneshot(login_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let set_cookie = resp.headers().get(SET_COOKIE).unwrap().to_str().unwrap().to_owned();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(set_cookie.contains("Path=/"));

    let raw_token = extract_set_cookie_token(&resp, "app_sid").unwrap();
    let body = read_body_string(resp).await;
    let principal: Principal = serde_json::from_str(&body).unwrap();
    assert_eq!(principal.username, "alice");
    assert!(principal.groups.contains("BI_Admins"));

    // Verify store holds ONLY SHA-256(token), never the raw token!
    assert!(store.find_by_token_hash(&raw_token).await.unwrap().is_none());
    let stored = store
        .find_by_token_hash(&unbatch_auth::sha256_hex(raw_token.as_bytes()))
        .await
        .unwrap()
        .expect("hashed session must exist");
    assert_eq!(stored.user_id, "user-alice");

    // GET /auth/me with valid cookie succeeds.
    let me_req = Request::builder()
        .method(Method::GET)
        .uri("/auth/me")
        .header(COOKIE, format!("app_sid={raw_token}"))
        .body(Body::empty())
        .unwrap();
    let me_resp = app.clone().oneshot(me_req).await.unwrap();
    assert_eq!(me_resp.status(), StatusCode::OK);

    // Tampered cookie -> 401.
    let tampered_req = Request::builder()
        .method(Method::GET)
        .uri("/auth/me")
        .header(COOKIE, format!("app_sid={raw_token}tampered"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.clone().oneshot(tampered_req).await.unwrap().status(), StatusCode::UNAUTHORIZED);

    // Logout without CSRF header -> 403!
    let logout_no_csrf = Request::builder()
        .method(Method::POST)
        .uri("/auth/logout")
        .header(ORIGIN, "https://bi.example.com")
        .header(COOKIE, format!("app_sid={raw_token}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.clone().oneshot(logout_no_csrf).await.unwrap().status(), StatusCode::FORBIDDEN);

    // Logout with evil Origin -> 403!
    let logout_evil_origin = Request::builder()
        .method(Method::POST)
        .uri("/auth/logout")
        .header(ORIGIN, "https://evil.attacker.example")
        .header("x-requested-with", "fetch")
        .header(COOKIE, format!("app_sid={raw_token}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.clone().oneshot(logout_evil_origin).await.unwrap().status(), StatusCode::FORBIDDEN);

    // CSRF bypass attempt with non-Bearer or empty Authorization header MUST still return 403!
    for bad_auth in ["Basic Zm9vOmJhcg==", "Bearer ", "Bearer"] {
        let csrf_bypass = Request::builder()
            .method(Method::POST)
            .uri("/auth/logout")
            .header("authorization", bad_auth)
            .header(ORIGIN, "https://evil.attacker.example")
            .header(COOKIE, format!("app_sid={raw_token}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(csrf_bypass).await.unwrap().status(),
            StatusCode::FORBIDDEN,
            "bad auth header `{bad_auth}` must not bypass cookie CSRF checks"
        );
    }

    // Unsupported provider in POST /auth/login returns 403 (not 500)!
    let bad_provider = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header("content-type", "application/json")
        .header(ORIGIN, "https://bi.example.com")
        .header("x-requested-with", "fetch")
        .body(Body::from(r#"{"username":"alice","password":"S3cur3!Pass#2026","provider":"nonexistent"}"#))
        .unwrap();
    assert_eq!(app.clone().oneshot(bad_provider).await.unwrap().status(), StatusCode::FORBIDDEN);

    // Re-login while holding an existing session cookie rotates the session (revokes old token).
    let relogin = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header("content-type", "application/json")
        .header(ORIGIN, "https://bi.example.com")
        .header("x-requested-with", "fetch")
        .header(COOKIE, format!("app_sid={raw_token}"))
        .body(Body::from(r#"{"username":"alice","password":"S3cur3!Pass#2026"}"#))
        .unwrap();
    let relogin_resp = app.clone().oneshot(relogin).await.unwrap();
    assert_eq!(relogin_resp.status(), StatusCode::OK);
    let rotated_token = extract_set_cookie_token(&relogin_resp, "app_sid").unwrap();
    assert_ne!(rotated_token, raw_token);
    // Old token must now be revoked (401).
    let old_me = Request::builder()
        .method(Method::GET)
        .uri("/auth/me")
        .header(COOKIE, format!("app_sid={raw_token}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.clone().oneshot(old_me).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    let raw_token = rotated_token;

    // Logout with valid double-submit CSRF cookie -> 204!
    let logout_ok = Request::builder()
        .method(Method::POST)
        .uri("/auth/logout")
        .header(ORIGIN, "https://bi.example.com")
        .header(COOKIE, format!("app_sid={raw_token}; unbatch_csrf=tok123"))
        .header("x-csrf-token", "tok123")
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.clone().oneshot(logout_ok).await.unwrap().status(), StatusCode::NO_CONTENT);

    // Revoked token -> 401 on subsequent /auth/me!
    let me_after = Request::builder()
        .method(Method::GET)
        .uri("/auth/me")
        .header(COOKIE, format!("app_sid={raw_token}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.clone().oneshot(me_after).await.unwrap().status(), StatusCode::UNAUTHORIZED);

    let events = audit.events();
    assert!(events.iter().any(|e| e.event_type == AuditEventType::AuthLoginOk));
    assert!(events.iter().any(|e| e.event_type == AuditEventType::AuthLogout));
}

#[tokio::test]
async fn brute_force_lockout_and_uniform_non_enumerating_errors() {
    let (app, _store, audit) = setup_app().await;

    let try_login = |username: &str, password: &str| {
        let app = app.clone();
        let body = format!(r#"{{"username":"{username}","password":"{password}"}}"#);
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header("content-type", "application/json")
                .header(ORIGIN, "https://bi.example.com")
                .header("x-requested-with", "fetch")
                .body(Body::from(body))
                .unwrap();
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let problem: ProblemDetails = serde_json::from_str(&read_body_string(resp).await).unwrap();
            (status, problem)
        }
    };

    // Non-existent user, disabled user, and wrong password MUST return identical public 401 ProblemDetails!
    let (s_ghost, p_ghost) = try_login("nobody", "wrong").await;
    let (s_dis, p_dis) = try_login("disabled_user", "S3cur3!Pass#2026").await;
    let (s_bad1, p_bad1) = try_login("alice", "wrong1").await;

    assert_eq!(s_ghost, StatusCode::UNAUTHORIZED);
    assert_eq!(s_dis, StatusCode::UNAUTHORIZED);
    assert_eq!(s_bad1, StatusCode::UNAUTHORIZED);
    assert_eq!(p_ghost, p_dis);
    assert_eq!(p_ghost, p_bad1);
    assert_eq!(p_ghost.problem_type, "urn:unbatch:auth:invalid-credentials");

    // 2nd and 3rd failures trigger lockout (max_failed_per_account = 3).
    let (s_bad2, _) = try_login("alice", "wrong2").await;
    let (s_bad3, p_bad3) = try_login("alice", "wrong3").await;
    assert_eq!(s_bad2, StatusCode::UNAUTHORIZED);
    assert_eq!(s_bad3, StatusCode::UNAUTHORIZED);
    assert_eq!(p_bad3, p_ghost);

    // Even with the CORRECT password now, locked account must fail!
    let (s_locked, p_locked) = try_login("alice", "S3cur3!Pass#2026").await;
    assert_eq!(s_locked, StatusCode::UNAUTHORIZED);
    assert_eq!(p_locked, p_ghost);

    // Audit log captured exact internal reasons & AUTH_LOCKOUT event.
    let events = audit.events();
    assert!(events.iter().any(|e| e.event_type == AuditEventType::AuthLockout));
    assert!(events.iter().any(|e| e.reason.as_deref() == Some("user_not_found")));
    assert!(events.iter().any(|e| e.reason.as_deref() == Some("account_disabled")));
    assert!(events.iter().any(|e| e.reason.as_deref() == Some("account_locked")));
}

#[tokio::test]
async fn zero_secret_debug_and_file_cef_sink() {
    let secret = SecretString::new("super-secret-password-999");
    assert_eq!(format!("{secret:?}"), "[REDACTED]");
    assert!(!format!("{secret:?}").contains("super-secret"));

    let mk = MasterKey::generate();
    assert_eq!(format!("{mk:?}"), "MasterKey([REDACTED])");

    let mut u = UserRecord::new("u1", "alice", 100);
    u.password_hash = Some("$argon2id$sensitive-hash".into());
    u.totp_secret_enc = Some("sensitive-totp-blob".into());
    let dbg = format!("{u:?}");
    assert!(!dbg.contains("sensitive-hash"));
    assert!(!dbg.contains("sensitive-totp-blob"));

    // AuthError::MfaRequired must redact challenge_token in Debug output.
    let mfa_err = unbatch_auth::AuthError::MfaRequired { challenge_token: SecretString::new("secret-mfa-tok-98765") };
    assert!(!format!("{mfa_err:?}").contains("secret-mfa-tok-98765"));

    // Post-lockout recovery: after lockout expires, a single failed attempt resets counter to 1 (no instant re-lock).
    let store = MemoryAuthStore::new();
    let user = UserRecord::new("u-lock", "lock_test", 1_000);
    store.create_user(user).await.unwrap();
    let (_, l1) = store.record_login_failure("u-lock", 1_000, 3, 60).await.unwrap();
    assert!(l1.is_none());
    let (_, l2) = store.record_login_failure("u-lock", 1_001, 3, 60).await.unwrap();
    assert!(l2.is_none());
    let (c3, l3) = store.record_login_failure("u-lock", 1_002, 3, 60).await.unwrap();
    assert_eq!(c3, 3);
    assert_eq!(l3, Some(1_062));
    // After lockout expires (t = 1_100 >= 1_062), one typo should count as 1, NOT re-lock immediately!
    let (c_after, l_after) = store.record_login_failure("u-lock", 1_100, 3, 60).await.unwrap();
    assert_eq!(c_after, 1);
    assert!(l_after.is_none());

    // Verify FileAuditSink writes clean CEF lines.
    let path = std::env::temp_dir().join(format!("unbatch_auth_cef_{}.log", uuid::Uuid::new_v4()));
    let sink = FileAuditSink::new(&path, FileAuditFormat::Cef, CefFormatter::new("demo-app", "0.1"));
    let ev = unbatch_auth::AuditEvent::new(AuditEventType::AuthLoginOk, unbatch_auth::AuditOutcome::Success)
        .with_actor(Some("u1".into()), Some("alice".into()));
    unbatch_auth::AuditSink::emit(&sink, ev).await.unwrap();
    let content = tokio::fs::read_to_string(&path).await.unwrap();
    let _ = tokio::fs::remove_file(&path).await;
    assert!(content.contains("CEF:0|Unbatch|demo-app|0.1|AUTH_LOGIN_OK|"));
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "HTTP hardening matrix covering mount prefixes, client IP, CSRF, body limits, and audit"
)]
async fn wave3_http_hardening_root_prefix_ip_source_csrf_body_limit_and_audit() {
    use axum::extract::ConnectInfo;
    use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, PRAGMA, REFERER};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use unbatch_auth::CookieSameSite;
    use unbatch_auth::http_axum::ClientIpSource;

    let store = Arc::new(MemoryAuthStore::new());
    let audit = Arc::new(MemoryAuditSink::new());
    let pw_hash = hash_password(SecretString::new("S3cur3!Pass#2026")).await.unwrap();
    let mut alice = UserRecord::new("user-alice", "alice", 1_700_000_000);
    alice.password_hash = Some(pw_hash);
    store.create_user(alice).await.unwrap();

    let mut cfg = AuthConfig::default();
    cfg.session.cookie_name = "app_sid".into();
    cfg.session.cookie_secure = true;
    cfg.session.cookie_same_site = CookieSameSite::Strict;
    cfg.rate_limit = RateLimitConfig::default().with_ip_limit(2, 900).with_account_lockout(10, 900);
    let svc = Arc::new(
        AuthService::new(
            cfg,
            Arc::clone(&store) as Arc<dyn UserStore>,
            Arc::clone(&store) as Arc<dyn SessionStore>,
            Arc::clone(&store) as Arc<dyn unbatch_auth::ChallengeStore>,
            Arc::clone(&audit) as Arc<dyn unbatch_auth::AuditSink>,
        )
        .with_master_key(MasterKey::generate()),
    );

    // 1. Root mount_prefix ("/" and "") must NOT panic and must attach Cache-Control: no-store + Pragma: no-cache.
    for prefix in ["", "/"] {
        let root_app =
            auth_router(AuthHttpState::new(Arc::clone(&svc), AuthHttpConfig::new().with_mount_prefix(prefix)));
        let resp = root_app
            .oneshot(Request::builder().method(Method::GET).uri("/providers").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "root mount_prefix `{prefix}` must work");
        assert_eq!(resp.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(resp.headers().get(PRAGMA).unwrap(), "no-cache");
    }

    // 2. TrustedProxyHops(1) walks X-Forwarded-For from the RIGHT (ignoring attacker's spoofed left IP),
    //    and SameSite=Strict is honored.
    let app = auth_router(AuthHttpState::new(
        Arc::clone(&svc),
        AuthHttpConfig::new()
            .with_allowed_origins(["HTTPS://BI.EXAMPLE.COM/"])
            .with_require_csrf_header(true)
            .with_client_ip_source(ClientIpSource::TrustedProxyHops(1)),
    ));

    // Duplicate Origin headers MUST fail closed with 403 and emit AUTH_ACCESS_DENIED.
    let dup_origin = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header("content-type", "application/json")
        .header(ORIGIN, "https://bi.example.com")
        .header(ORIGIN, "https://evil.example.com")
        .header("x-requested-with", "fetch")
        .body(Body::from(r#"{"username":"alice","password":"S3cur3!Pass#2026"}"#))
        .unwrap();
    assert_eq!(app.clone().oneshot(dup_origin).await.unwrap().status(), StatusCode::FORBIDDEN);

    // Duplicate Referer headers (when Origin is absent) MUST also fail closed with 403.
    let dup_referer = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header("content-type", "application/json")
        .header(REFERER, "https://bi.example.com/login")
        .header(REFERER, "https://evil.example.com/phish")
        .header("x-requested-with", "fetch")
        .body(Body::from(r#"{"username":"alice","password":"S3cur3!Pass#2026"}"#))
        .unwrap();
    assert_eq!(app.clone().oneshot(dup_referer).await.unwrap().status(), StatusCode::FORBIDDEN);

    // Bearer header MUST NOT bypass CSRF on /auth/login (browser-only endpoint).
    let bearer_bypass = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header("content-type", "application/json")
        .header("authorization", "Bearer some-fake-token")
        .header(ORIGIN, "https://evil.example.com")
        .body(Body::from(r#"{"username":"alice","password":"S3cur3!Pass#2026"}"#))
        .unwrap();
    assert_eq!(app.clone().oneshot(bearer_bypass).await.unwrap().status(), StatusCode::FORBIDDEN);

    // Missing X-Requested-With on /auth/login (even without session cookie) MUST return 403!
    let no_xrw = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header("content-type", "application/json")
        .header(ORIGIN, "https://bi.example.com")
        .body(Body::from(r#"{"username":"alice","password":"S3cur3!Pass#2026"}"#))
        .unwrap();
    assert_eq!(app.clone().oneshot(no_xrw).await.unwrap().status(), StatusCode::FORBIDDEN);

    // Oversized body (> 16 KiB) rejected by DefaultBodyLimit (413 Payload Too Large).
    let huge_body = format!(r#"{{"username":"alice","password":"{}"}}"#, "x".repeat(20_000));
    let too_big = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header("content-type", "application/json")
        .header(ORIGIN, "https://bi.example.com")
        .header("x-requested-with", "fetch")
        .body(Body::from(huge_body))
        .unwrap();
    assert_eq!(app.clone().oneshot(too_big).await.unwrap().status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Oversized username (> 256 bytes) returns RFC 7807 400 Bad Request.
    let long_user = format!(r#"{{"username":"{}","password":"pw"}}"#, "a".repeat(300));
    let bad_len = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header("content-type", "application/json")
        .header(ORIGIN, "https://bi.example.com")
        .header("x-requested-with", "fetch")
        .body(Body::from(long_user))
        .unwrap();
    let bad_len_resp = app.clone().oneshot(bad_len).await.unwrap();
    assert_eq!(bad_len_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(bad_len_resp.headers().get(CONTENT_TYPE).unwrap(), "application/problem+json");

    // Malformed JSON returns RFC 7807 400 Bad Request.
    let bad_json = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header("content-type", "application/json")
        .header(ORIGIN, "https://bi.example.com")
        .header("x-requested-with", "fetch")
        .body(Body::from("{not-json"))
        .unwrap();
    let bad_json_resp = app.clone().oneshot(bad_json).await.unwrap();
    assert_eq!(bad_json_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(bad_json_resp.headers().get(CONTENT_TYPE).unwrap(), "application/problem+json");

    // Valid Referer with query string (?x=1) + right-most X-Forwarded-For IP (ignoring left spoofed IP).
    let login1 = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header("content-type", "application/json")
        .header(REFERER, "https://bi.example.com?next=/home")
        .header("x-requested-with", "fetch")
        .header("x-forwarded-for", "1.1.1.1, 198.51.100.42")
        .body(Body::from(r#"{"username":"alice","password":"S3cur3!Pass#2026"}"#))
        .unwrap();
    let resp1 = app.clone().oneshot(login1).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let set_cookie = resp1.headers().get(SET_COOKIE).unwrap().to_str().unwrap().to_owned();
    assert!(set_cookie.contains("SameSite=Strict"), "CookieSameSite::Strict must be set");
    let token = extract_set_cookie_token(&resp1, "app_sid").unwrap();

    // Case-insensitive `bEaReR` token works on /auth/me.
    let me_bearer = Request::builder()
        .method(Method::GET)
        .uri("/auth/me")
        .header("authorization", format!("bEaReR {token}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.clone().oneshot(me_bearer).await.unwrap().status(), StatusCode::OK);

    // Spoofing a DIFFERENT left X-Forwarded-For IP still hits rate limit for 198.51.100.42 (limit = 2).
    let login2 = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header("content-type", "application/json")
        .header(ORIGIN, "https://bi.example.com")
        .header("x-requested-with", "fetch")
        .header("x-forwarded-for", "2.2.2.2, 198.51.100.42")
        .body(Body::from(r#"{"username":"alice","password":"wrong"}"#))
        .unwrap();
    assert_eq!(app.clone().oneshot(login2).await.unwrap().status(), StatusCode::UNAUTHORIZED);

    let login3 = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header("content-type", "application/json")
        .header(ORIGIN, "https://bi.example.com")
        .header("x-requested-with", "fetch")
        .header("x-forwarded-for", "3.3.3.3, 198.51.100.42")
        .body(Body::from(r#"{"username":"alice","password":"wrong"}"#))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(login3).await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS,
        "spoofed left XFF IP must not bypass rate limit for real right-most IP"
    );

    // 3. GET /auth/me with NO cookie returns 401 quietly (no SIEM alert flood), while
    //    an invalid/forged cookie emits AUTH_ACCESS_DENIED with PeerAddr ConnectInfo IP.
    let peer_app = auth_router(AuthHttpState::new(
        Arc::clone(&svc),
        AuthHttpConfig::new().with_allow_any_origin_insecure(true).with_require_csrf_header(false),
    ));
    let before_missing_count = audit.events().len();
    let mut missing_cookie_req = Request::builder().method(Method::GET).uri("/auth/me").body(Body::empty()).unwrap();
    missing_cookie_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)), 4444)));
    assert_eq!(peer_app.clone().oneshot(missing_cookie_req).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        audit.events().len(),
        before_missing_count,
        "GET /auth/me without cookie must not flood SIEM with AUTH_ACCESS_DENIED"
    );

    let mut forged_req = Request::builder()
        .method(Method::GET)
        .uri("/auth/me")
        .header(COOKIE, "app_sid=forged-invalid-token")
        .body(Body::empty())
        .unwrap();
    forged_req.extensions_mut().insert(ConnectInfo(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 4444)));
    assert_eq!(peer_app.oneshot(forged_req).await.unwrap().status(), StatusCode::UNAUTHORIZED);

    let events = audit.events();
    assert!(
        events
            .iter()
            .any(|e| e.event_type == AuditEventType::AuthAccessDenied
                && e.reason.as_deref() == Some("csrf_check_failed")),
        "CSRF rejection must emit AUTH_ACCESS_DENIED"
    );
    assert!(
        events
            .iter()
            .any(|e| e.event_type == AuditEventType::AuthAccessDenied && e.ip_addr.as_deref() == Some("203.0.113.9")),
        "PeerAddr ConnectInfo IP must populate AUTH_ACCESS_DENIED ip_addr on invalid token"
    );
}

#[tokio::test]
async fn authenticate_session_token_recomputes_expires_at_within_touch_interval_and_cookie_error_rolls_back() {
    use unbatch_auth::crypto::{now_unix_secs, sha256_hex};
    use unbatch_auth::{Amr, AuthMethod, Principal, SessionRecord, SessionStore};

    let store = Arc::new(MemoryAuthStore::new());
    let audit = Arc::new(MemoryAuditSink::new());
    let now = now_unix_secs();

    let pw_hash = hash_password(SecretString::new("S3cur3!Pass#2026")).await.unwrap();
    let mut alice = UserRecord::new("u-exp", "alice_exp", now);
    alice.password_hash = Some(pw_hash);
    store.create_user(alice).await.unwrap();

    // 1. Stale principal_snapshot.expires_at within touch_interval_secs MUST still return effective_expires_at().
    let mut cfg = AuthConfig::default();
    cfg.session.touch_interval_secs = 600;
    let svc = Arc::new(AuthService::new(
        cfg,
        Arc::clone(&store) as Arc<dyn UserStore>,
        Arc::clone(&store) as Arc<dyn SessionStore>,
        Arc::clone(&store) as Arc<dyn unbatch_auth::ChallengeStore>,
        Arc::clone(&audit) as Arc<dyn unbatch_auth::AuditSink>,
    ));

    let raw_tok = "raw-token-for-stale-expires-test";
    let stale_principal = Principal::new(
        "u-exp",
        "u-exp",
        "alice_exp",
        AuthMethod::Local,
        vec![Amr::Pwd],
        "sid-stale",
        now - 200,
        now - 50, // deliberately stale in the past!
    );
    let expected_idle = now + 1800;
    let mut rec = SessionRecord::new(
        "sid-stale",
        sha256_hex(raw_tok.as_bytes()),
        "u-exp",
        stale_principal,
        now - 200,
        expected_idle,
        now + 43_200,
    );
    rec.last_seen_at = now; // within touch_interval_secs -> should_touch == false
    store.create_session(rec).await.unwrap();

    let principal = svc.authenticate_session_token(raw_tok).await.unwrap();
    assert_eq!(principal.expires_at, expected_idle, "returned expires_at must match effective_expires_at()");

    // 2. If build_session_cookie_header fails (e.g. invalid cookie_path with CRLF), finalize_session_json_response
    //    MUST roll back the newly created session and NOT destroy any existing session cookie!
    let mut bad_cfg = AuthConfig::default();
    bad_cfg.session.cookie_path = "/bad\r\npath".into();
    let bad_svc = Arc::new(AuthService::new(
        bad_cfg,
        Arc::clone(&store) as Arc<dyn UserStore>,
        Arc::clone(&store) as Arc<dyn SessionStore>,
        Arc::clone(&store) as Arc<dyn unbatch_auth::ChallengeStore>,
        Arc::clone(&audit) as Arc<dyn unbatch_auth::AuditSink>,
    ));
    let app = auth_router(AuthHttpState::new(
        Arc::clone(&bad_svc),
        AuthHttpConfig::new()
            .with_allow_any_origin_insecure(true)
            .with_require_csrf_header(false)
            .with_mount_prefix("//auth/"),
    ));
    let login_req = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header("content-type", "application/json")
        .header("cookie", format!("unbatch_sid={raw_tok}"))
        .body(Body::from(r#"{"username":"alice_exp","password":"S3cur3!Pass#2026"}"#))
        .unwrap();
    let resp = app.oneshot(login_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

    // Existing session MUST remain active (not prematurely revoked before cookie header validation).
    assert!(svc.authenticate_session_token(raw_tok).await.is_ok());

    // Newly issued session from the failed login MUST have been rolled back (revoked in store),
    // leaving only 1 active session (`sid-stale`) for `u-exp`.
    let revoked_remaining = store.revoke_all_user_sessions("u-exp", now + 1).await.unwrap();
    assert_eq!(revoked_remaining, 1, "failed cookie build must roll back newly issued session");
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end CSRF fail-closed, optional principal 500, refresh, and audit rollback test"
)]
async fn csrf_fail_closed_by_default_optional_principal_500_session_refresh_and_audit_rollback() {
    use async_trait::async_trait;
    use axum::Router;
    use axum::middleware;
    use axum::routing::{get, post};
    use unbatch_auth::crypto::now_unix_secs;
    use unbatch_auth::http_axum::{
        OptionalAuthPrincipal, build_csrf_cookie_header, csrf_middleware, mount_auth_routes,
    };
    use unbatch_auth::{Amr, AuditEvent, AuditSink, AuthError, AuthMethod, RequestContext, SessionRecord};

    struct FailingSessionStore;
    #[async_trait]
    impl SessionStore for FailingSessionStore {
        async fn create_session(&self, _session: SessionRecord) -> Result<(), AuthError> {
            Err(AuthError::storage("pg down"))
        }
        async fn find_by_token_hash(&self, _token_hash: &str) -> Result<Option<SessionRecord>, AuthError> {
            Err(AuthError::storage("pg down"))
        }
        async fn touch_session(&self, _session_id: &str, _last_seen_at: i64, _idle: i64) -> Result<bool, AuthError> {
            Err(AuthError::storage("pg down"))
        }
        async fn revoke_session(&self, _session_id: &str, _revoked_at: i64) -> Result<bool, AuthError> {
            Err(AuthError::storage("pg down"))
        }
        async fn revoke_active_user_session(&self, _sid: &str, _uid: &str, _now: i64) -> Result<bool, AuthError> {
            Err(AuthError::storage("pg down"))
        }
        async fn revoke_all_user_sessions(&self, _user_id: &str, _revoked_at: i64) -> Result<u64, AuthError> {
            Err(AuthError::storage("pg down"))
        }
        async fn purge_expired(&self, _now_unix: i64) -> Result<u64, AuthError> {
            Err(AuthError::storage("pg down"))
        }
    }

    struct FailingAuditSink;
    #[async_trait]
    impl AuditSink for FailingAuditSink {
        async fn emit(&self, _event: AuditEvent) -> Result<(), AuthError> {
            Err(AuthError::storage("audit disk full"))
        }
    }

    // 1. Default AuthHttpConfig (empty allowed_origins, allow_any_origin_insecure = false) FAILS CLOSED!
    let (svc, store, _audit) = AuthService::in_memory(AuthConfig::default());
    let now = now_unix_secs();
    let mut u = UserRecord::new("u-ref", "refresh_user", now);
    u.password_hash = Some(hash_password(SecretString::new("Pass!2026#Strong")).await.unwrap());
    u.roles.insert("viewer".into());
    u.attributes.insert("tenant".into(), "acme".into());
    store.create_user(u).await.unwrap();

    let svc = Arc::new(svc);
    let strict_app = auth_router(AuthHttpState::new(Arc::clone(&svc), AuthHttpConfig::default()));
    let blocked = strict_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header("content-type", "application/json")
                .header(ORIGIN, "https://any.example.com")
                .header("x-requested-with", "fetch")
                .body(Body::from(r#"{"username":"refresh_user","password":"Pass!2026#Strong"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN, "empty allowed_origins must fail closed by default");

    // 2. Session refresh immediately reflects updated user roles/groups/display_name/email/attributes
    //    within `touch_interval_secs`, while preserving ephemeral `session_attributes` (e.g. KZ `bin`).
    let mut cfg = AuthConfig::default();
    cfg.session.touch_interval_secs = 3600;
    let svc_ref = Arc::new(AuthService::new(
        cfg,
        Arc::clone(&store) as Arc<dyn UserStore>,
        Arc::clone(&store) as Arc<dyn SessionStore>,
        Arc::clone(&store) as Arc<dyn unbatch_auth::ChallengeStore>,
        Arc::new(MemoryAuditSink::new()),
    ));
    let raw_tok = "tok-refresh-check";
    let base_principal = Principal::new(
        "u-ref",
        "u-ref",
        "refresh_user",
        AuthMethod::Local,
        vec![Amr::Pwd],
        "sid-ref",
        now - 10,
        now + 1800,
    );
    let mut srec = SessionRecord::new(
        "sid-ref",
        unbatch_auth::sha256_hex(raw_tok.as_bytes()),
        "u-ref",
        base_principal,
        now - 10,
        now + 1800,
        now + 43_200,
    );
    srec.last_seen_at = now;
    srec.session_attributes.insert("bin".into(), "240540001234".into());
    store.create_session(srec).await.unwrap();

    // Mutate UserRecord via narrow admin API while session is still within touch_interval_secs!
    let mut new_roles = std::collections::BTreeSet::new();
    new_roles.insert("admin".into());
    let mut new_groups = std::collections::BTreeSet::new();
    new_groups.insert("Ops".into());
    let mut new_attrs = std::collections::BTreeMap::new();
    new_attrs.insert("tenant".into(), "beta".into());
    new_attrs.insert("region".into(), "ALA".into());
    store.update_user_roles_groups_attrs("u-ref", new_roles, new_groups, new_attrs).await.unwrap();

    let refreshed = svc_ref.authenticate_session_token(raw_tok).await.unwrap();
    assert!(refreshed.has_role("admin"));
    assert!(!refreshed.has_role("viewer"));
    assert!(refreshed.has_group("Ops"));
    assert_eq!(refreshed.attribute("tenant"), Some("beta"));
    assert_eq!(refreshed.attribute("region"), Some("ALA"));
    assert_eq!(refreshed.attribute("bin"), Some("240540001234"), "ephemeral session attribute must be preserved");

    // 3. rotate_session fails closed on wrong user_id, expired/revoked session, and disabled user.
    let other_user = UserRecord::new("other-user", "other", now);
    let wrong_user = svc_ref
        .rotate_session(
            "sid-ref",
            &other_user,
            AuthMethod::Local,
            vec![Amr::Pwd, Amr::Otp],
            "other-user".into(),
            std::collections::BTreeMap::new(),
            &RequestContext::default(),
        )
        .await;
    assert!(matches!(wrong_user, Err(AuthError::Unauthorized)));

    store.set_user_disabled("u-ref", true).await.unwrap();
    let u_ref_disabled = store.find_by_id("u-ref").await.unwrap().unwrap();
    let disabled_rot = svc_ref
        .rotate_session(
            "sid-ref",
            &u_ref_disabled,
            AuthMethod::Local,
            vec![Amr::Pwd, Amr::Otp],
            "u-ref".into(),
            std::collections::BTreeMap::new(),
            &RequestContext::default(),
        )
        .await;
    assert!(matches!(disabled_rot, Err(AuthError::Unauthorized)));
    store.set_user_disabled("u-ref", false).await.unwrap();

    let u_ref_enabled = store.find_by_id("u-ref").await.unwrap().unwrap();
    let rotated = svc_ref
        .rotate_session(
            "sid-ref",
            &u_ref_enabled,
            AuthMethod::Local,
            vec![Amr::Pwd, Amr::Otp],
            "u-ref".into(),
            std::collections::BTreeMap::new(),
            &RequestContext::default(),
        )
        .await
        .unwrap();
    assert!(rotated.principal.has_recent_amr(Amr::Otp, now_unix_secs(), 60));
    // Reusing already-rotated session ID fails closed!
    let replay_rot = svc_ref
        .rotate_session(
            "sid-ref",
            &u_ref_enabled,
            AuthMethod::Local,
            vec![Amr::Pwd, Amr::Otp],
            "u-ref".into(),
            std::collections::BTreeMap::new(),
            &RequestContext::default(),
        )
        .await;
    assert!(matches!(replay_rot, Err(AuthError::Unauthorized)));

    // 4. OptionalAuthPrincipal returns 500 on Storage outage (never silently degrades to None).
    let failing_svc = Arc::new(AuthService::new(
        AuthConfig::default(),
        Arc::clone(&store) as Arc<dyn UserStore>,
        Arc::new(FailingSessionStore),
        Arc::clone(&store) as Arc<dyn unbatch_auth::ChallengeStore>,
        Arc::new(MemoryAuditSink::new()),
    ));
    let http_cfg = AuthHttpConfig::new().with_allowed_origins(["https://app.example.com"]);
    let csrf_hdr = build_csrf_cookie_header(&failing_svc, &http_cfg, "csrf-xyz").unwrap();
    assert!(csrf_hdr.to_str().unwrap().contains("unbatch_csrf=csrf-xyz"));
    assert!(!csrf_hdr.to_str().unwrap().contains("HttpOnly"));

    let state = AuthHttpState::new(failing_svc, http_cfg);
    let custom_router = mount_auth_routes(
        Router::new()
            .route(
                "/opt",
                get(|OptionalAuthPrincipal(p): OptionalAuthPrincipal| async move { format!("{}", p.is_some()) }),
            )
            .route(
                "/mutate",
                post(|| async { "ok" })
                    .route_layer(middleware::from_fn_with_state(state.clone(), csrf_middleware::<AuthHttpState>)),
            ),
        "/auth",
    )
    .with_state(state);

    // No cookie -> 200 "false"
    let no_ck = custom_router
        .clone()
        .oneshot(Request::builder().method(Method::GET).uri("/opt").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(no_ck.status(), StatusCode::OK);
    // With cookie when DB is down -> 500 (NOT 200 "false"!)
    let db_err = custom_router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/opt")
                .header(COOKIE, "unbatch_sid=some-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(db_err.status(), StatusCode::INTERNAL_SERVER_ERROR);

    // Reusable csrf_middleware blocks missing CSRF header and allows matching double-submit cookie.
    let csrf_block = custom_router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mutate")
                .header(ORIGIN, "https://app.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(csrf_block.status(), StatusCode::FORBIDDEN);
    let csrf_ok = custom_router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mutate")
                .header(ORIGIN, "https://app.example.com")
                .header(COOKIE, "unbatch_csrf=csrf-xyz")
                .header("x-csrf-token", "csrf-xyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(csrf_ok.status(), StatusCode::OK);

    // 5. Durable audit failure with `require_durable_audit = true` MUST roll back newly created session!
    let audit_store = Arc::new(MemoryAuthStore::new());
    let mut u_aud = UserRecord::new("u-aud", "audit_user", now);
    u_aud.password_hash = Some(hash_password(SecretString::new("Pass!2026#Strong")).await.unwrap());
    audit_store.create_user(u_aud).await.unwrap();
    let mut dur_cfg = AuthConfig::default();
    dur_cfg.require_durable_audit = true;
    let dur_svc = AuthService::new(
        dur_cfg,
        Arc::clone(&audit_store) as Arc<dyn UserStore>,
        Arc::clone(&audit_store) as Arc<dyn SessionStore>,
        Arc::clone(&audit_store) as Arc<dyn unbatch_auth::ChallengeStore>,
        Arc::new(FailingAuditSink),
    );
    let login_err =
        dur_svc.login_local("audit_user", SecretString::new("Pass!2026#Strong"), &RequestContext::default()).await;
    assert!(matches!(login_err, Err(AuthError::Storage { .. })));
    let remaining = audit_store.revoke_all_user_sessions("u-aud", now + 1).await.unwrap();
    assert_eq!(remaining, 0, "failed durable audit must roll back newly issued session");
}
