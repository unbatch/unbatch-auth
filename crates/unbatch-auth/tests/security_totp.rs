#![cfg(all(feature = "local", feature = "totp", feature = "axum"))]
#![expect(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "integration test assertions")]

use std::sync::Arc;

use axum::body::Body;
use axum::http::header::SET_COOKIE;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;
use unbatch_auth::crypto::now_unix_secs;
use unbatch_auth::http_axum::{AuthHttpConfig, AuthHttpState, auth_router};
use unbatch_auth::providers::local::hash_password;
use unbatch_auth::providers::totp::{base32_decode, totp_at_time};
use unbatch_auth::{
    Amr, AuditEventType, AuthConfig, AuthService, MasterKey, Principal, ProblemDetails, SecretString, UserRecord,
    UserStore,
};

async fn body_str(resp: axum::response::Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "end-to-end TOTP enrollment, replay, and recovery code integration test")]
async fn totp_two_step_login_replay_rejection_and_recovery_code_single_use() {
    let (svc, store, audit) = AuthService::in_memory(AuthConfig::default());

    let pw_hash = hash_password(SecretString::new("StrongPass!2026")).await.unwrap();
    let mut user = UserRecord::new("u-mfa", "mfa_user", now_unix_secs());
    user.password_hash = Some(pw_hash);
    store.create_user(user).await.unwrap();

    let svc = Arc::new(svc.with_master_key(MasterKey::generate()));

    // Enroll TOTP and confirm with live code at current time.
    let enroll = svc.begin_totp_enrollment("u-mfa").await.unwrap();
    assert!(!format!("{enroll:?}").contains(enroll.secret_base32.expose()));
    let raw_secret = base32_decode(enroll.secret_base32.expose()).unwrap();

    // Confirm using previous 30s step so current step is still available for login test!
    let ctx = unbatch_auth::RequestContext::new(Some("127.0.0.1".into()), None);
    let prev_code = totp_at_time(&raw_secret, now_unix_secs() - 30).unwrap();
    svc.confirm_totp_enrollment("u-mfa", &prev_code, &ctx).await.unwrap();

    let app = auth_router(AuthHttpState::new(
        Arc::clone(&svc),
        AuthHttpConfig::new().with_allow_any_origin_insecure(true).with_require_csrf_header(false),
    ));

    // Step 1: password login returns 202 MfaRequired with challenge_token and NO session cookie.
    let login_req = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"username":"mfa_user","password":"StrongPass!2026"}"#))
        .unwrap();
    let resp1 = app.clone().oneshot(login_req).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::ACCEPTED);
    assert!(resp1.headers().get(SET_COOKIE).is_none());
    let problem: ProblemDetails = serde_json::from_str(&body_str(resp1).await).unwrap();
    let challenge_token = problem.challenge_token.expect("challenge_token expected");

    // Step 2: verify current TOTP code -> 200 OK + session cookie + [Pwd, Otp].
    let current_code = totp_at_time(&raw_secret, now_unix_secs()).unwrap();
    let mfa_req = Request::builder()
        .method(Method::POST)
        .uri("/auth/mfa/verify")
        .header("content-type", "application/json")
        .body(Body::from(format!(r#"{{"challenge_token":"{challenge_token}","code":"{current_code}"}}"#)))
        .unwrap();
    let resp2 = app.clone().oneshot(mfa_req).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    assert!(resp2.headers().get(SET_COOKIE).is_some());
    let principal: Principal = serde_json::from_str(&body_str(resp2).await).unwrap();
    assert_eq!(principal.amr, vec![Amr::Pwd, Amr::Otp]);

    // Start a NEW login challenge and attempt to REPLAY the exact same 6-digit TOTP code in the same 30s window -> 401!
    let login_req2 = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"username":"mfa_user","password":"StrongPass!2026"}"#))
        .unwrap();
    let resp3 = app.clone().oneshot(login_req2).await.unwrap();
    assert_eq!(resp3.status(), StatusCode::ACCEPTED);
    let challenge_token2 =
        serde_json::from_str::<ProblemDetails>(&body_str(resp3).await).unwrap().challenge_token.unwrap();

    let replay_req = Request::builder()
        .method(Method::POST)
        .uri("/auth/mfa/verify")
        .header("content-type", "application/json")
        .body(Body::from(format!(r#"{{"challenge_token":"{challenge_token2}","code":"{current_code}"}}"#)))
        .unwrap();
    let replay_resp = app.clone().oneshot(replay_req).await.unwrap();
    assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);
    assert!(audit.events().iter().any(|e| e.event_type == AuditEventType::AuthMfaFail));

    // Complete challenge_token2 using a one-time recovery code -> 200 OK with Amr::RecoveryCode.
    let rc = enroll.recovery_codes[0].expose().to_owned();
    let rc_req = Request::builder()
        .method(Method::POST)
        .uri("/auth/mfa/verify")
        .header("content-type", "application/json")
        .body(Body::from(format!(r#"{{"challenge_token":"{challenge_token2}","code":"{rc}"}}"#)))
        .unwrap();
    let rc_resp = app.clone().oneshot(rc_req).await.unwrap();
    assert_eq!(rc_resp.status(), StatusCode::OK);
    let p_rc: Principal = serde_json::from_str(&body_str(rc_resp).await).unwrap();
    assert_eq!(p_rc.amr, vec![Amr::Pwd, Amr::RecoveryCode]);

    // Attempting to reuse the SAME recovery code on a third login must fail (401)!
    let login_req3 = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"username":"mfa_user","password":"StrongPass!2026"}"#))
        .unwrap();
    let resp4 = app.clone().oneshot(login_req3).await.unwrap();
    let challenge_token3 =
        serde_json::from_str::<ProblemDetails>(&body_str(resp4).await).unwrap().challenge_token.unwrap();
    let reuse_rc_req = Request::builder()
        .method(Method::POST)
        .uri("/auth/mfa/verify")
        .header("content-type", "application/json")
        .body(Body::from(format!(r#"{{"challenge_token":"{challenge_token3}","code":"{rc}"}}"#)))
        .unwrap();
    assert_eq!(app.clone().oneshot(reuse_rc_req).await.unwrap().status(), StatusCode::UNAUTHORIZED);

    // Repeated wrong MFA guesses (5 total) MUST destroy the pending challenge token (anti-brute-force).
    for _ in 0..4 {
        let bad_mfa = Request::builder()
            .method(Method::POST)
            .uri("/auth/mfa/verify")
            .header("content-type", "application/json")
            .body(Body::from(format!(r#"{{"challenge_token":"{challenge_token3}","code":"000000"}}"#)))
            .unwrap();
        assert_eq!(app.clone().oneshot(bad_mfa).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    }
    // Even with a valid unused recovery code, the burned challenge must now fail with 401 InvalidChallenge!
    let rc2 = enroll.recovery_codes[1].expose().to_owned();
    let burned_req = Request::builder()
        .method(Method::POST)
        .uri("/auth/mfa/verify")
        .header("content-type", "application/json")
        .body(Body::from(format!(r#"{{"challenge_token":"{challenge_token3}","code":"{rc2}"}}"#)))
        .unwrap();
    let burned_resp = app.oneshot(burned_req).await.unwrap();
    assert_eq!(burned_resp.status(), StatusCode::UNAUTHORIZED);
    let burned_prob: ProblemDetails = serde_json::from_str(&body_str(burned_resp).await).unwrap();
    assert_eq!(burned_prob.problem_type, "urn:unbatch:auth:invalid-challenge");
}

#[tokio::test]
async fn wave2_h_core_1_6_7_lockout_reset_pending_enrollment_and_disabled_session_revocation() {
    use unbatch_auth::{AuthError, RequestContext};

    let mut cfg = AuthConfig::default().with_allow_totp_reenroll(true);
    cfg.rate_limit.max_failed_per_account = 3;
    cfg.rate_limit.lockout_secs = 600;
    let (svc, store, _audit) = AuthService::in_memory(cfg);
    let svc = svc.with_master_key(MasterKey::generate());
    let ctx = RequestContext::new(Some("10.0.0.9".into()), None);

    let pw_hash = hash_password(SecretString::new("ValidPass!2026")).await.unwrap();
    let mut user = UserRecord::new("u-sec", "sec_user", now_unix_secs());
    user.password_hash = Some(pw_hash);
    store.create_user(user).await.unwrap();

    // Enroll and confirm TOTP.
    let enroll1 = svc.begin_totp_enrollment("u-sec").await.unwrap();
    let raw1 = base32_decode(enroll1.secret_base32.expose()).unwrap();
    let code1 = totp_at_time(&raw1, now_unix_secs() - 30).unwrap();
    svc.confirm_totp_enrollment("u-sec", &code1, &ctx).await.unwrap();
    let saved_secret_after_confirm = store.find_by_id("u-sec").await.unwrap().unwrap().totp_secret_enc.clone();
    assert!(saved_secret_after_confirm.is_some());

    // Starting a new TOTP enrollment MUST NOT disable existing active TOTP before confirmation!
    let _pending_enroll2 = svc.begin_totp_enrollment("u-sec").await.unwrap();
    let u_after_begin = store.find_by_id("u-sec").await.unwrap().unwrap();
    assert!(u_after_begin.totp_enabled, "pending enrollment must not disable active TOTP");
    assert_eq!(u_after_begin.totp_secret_enc, saved_secret_after_confirm);

    // Re-calling login_local with valid password MUST NOT reset failed_attempts before MFA completes!
    let AuthError::MfaRequired { challenge_token: ch1 } =
        svc.login_local("sec_user", SecretString::new("ValidPass!2026"), &ctx).await.unwrap_err()
    else {
        panic!("expected MfaRequired");
    };
    // ProblemDetails::Debug must redact challenge_token!
    let prob = AuthError::MfaRequired { challenge_token: ch1.clone() }.to_problem_details();
    assert!(!format!("{prob:?}").contains(ch1.expose()));

    // 2 wrong MFA attempts
    assert!(matches!(svc.verify_mfa(ch1.expose(), "000000", &ctx).await, Err(AuthError::InvalidCredentials)));
    assert!(matches!(svc.verify_mfa(ch1.expose(), "000000", &ctx).await, Err(AuthError::InvalidCredentials)));

    // Re-login with valid password -> MUST NOT reset failed_attempts to 0!
    let AuthError::MfaRequired { challenge_token: ch2 } =
        svc.login_local("sec_user", SecretString::new("ValidPass!2026"), &ctx).await.unwrap_err()
    else {
        panic!("expected MfaRequired");
    };
    // 3rd wrong MFA attempt triggers AccountLocked immediately!
    assert!(matches!(svc.verify_mfa(ch2.expose(), "000000", &ctx).await, Err(AuthError::AccountLocked { .. })));

    // Disabling a user immediately invalidates their active session!
    store.reset_login_failures("u-sec").await.unwrap();
    let AuthError::MfaRequired { challenge_token: ch3 } =
        svc.login_local("sec_user", SecretString::new("ValidPass!2026"), &ctx).await.unwrap_err()
    else {
        panic!("expected MfaRequired");
    };
    let live = totp_at_time(&raw1, now_unix_secs()).unwrap();
    let issued = svc.verify_mfa(ch3.expose(), &live, &ctx).await.unwrap();
    assert!(svc.authenticate_session_token(issued.token.expose()).await.is_ok());
    assert!(issued.principal.has_recent_amr(Amr::Otp, now_unix_secs(), 60));

    // Step-up TOTP on an already-revoked session with a valid recovery code MUST fail with Unauthorized
    // AND MUST NOT burn the one-time recovery code!
    let recovery_code = enroll1.recovery_codes[0].expose().to_owned();
    let next_code = totp_at_time(&raw1, now_unix_secs() + 30).unwrap();
    // Record 1 prior failed attempt so we also verify successful step-up resets `failed_attempts` to 0.
    assert!(matches!(svc.step_up_totp(&issued.principal, "000000", &ctx).await, Err(AuthError::InvalidCredentials)));
    assert_eq!(store.find_by_id("u-sec").await.unwrap().unwrap().failed_attempts, 1);

    let stepped = svc.step_up_totp(&issued.principal, &next_code, &ctx).await.unwrap();
    assert_ne!(stepped.session.session_id, issued.session.session_id);
    assert!(stepped.principal.has_recent_amr(Amr::Otp, now_unix_secs(), 60));
    assert_eq!(
        store.find_by_id("u-sec").await.unwrap().unwrap().failed_attempts,
        0,
        "successful step_up_totp must reset failed_attempts"
    );
    assert!(
        svc.authenticate_session_token(issued.token.expose()).await.is_err(),
        "old session must be revoked on step-up"
    );

    // Calling step_up_totp on the already-revoked `issued.principal` with a valid recovery code MUST
    // fail closed with Unauthorized WITHOUT burning `recovery_code`!
    let revoked_step = svc.step_up_totp(&issued.principal, &recovery_code, &ctx).await;
    assert!(matches!(revoked_step, Err(AuthError::Unauthorized)));
    // Recovery code MUST still be intact and usable on the active `stepped.principal`!
    let stepped_rc = svc.step_up_totp(&stepped.principal, &recovery_code, &ctx).await.unwrap();
    assert!(stepped_rc.principal.has_recent_amr(Amr::RecoveryCode, now_unix_secs(), 60));

    let mut u_dis = store.find_by_id("u-sec").await.unwrap().unwrap();
    u_dis.disabled = true;
    store.update_user(u_dis).await.unwrap();
    assert!(matches!(svc.authenticate_session_token(stepped_rc.token.expose()).await, Err(AuthError::Unauthorized)));
}
