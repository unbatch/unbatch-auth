#![cfg(all(feature = "oidc", feature = "axum"))]
#![expect(clippy::unwrap_used, clippy::expect_used, reason = "integration test assertions")]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::State;
use axum::http::header::{CONTENT_TYPE, COOKIE, SET_COOKIE};
use axum::http::{Method, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;
use unbatch_auth::crypto::{now_unix_secs, pkce_s256_challenge, sha256_hex};
use unbatch_auth::http_axum::{AuthHttpConfig, AuthHttpState, ClientIpSource, auth_router};
use unbatch_auth::providers::oidc::{OidcProvider, OidcProviderConfig};
use unbatch_auth::{
    Amr, AuditEventType, AuthConfig, AuthError, AuthMethod, AuthService, ProblemDetails, RequestContext, SecretString,
};

#[derive(Clone)]
enum MockTokenMode {
    Valid,
    AlgNone,
    Hs256Confusion,
    WrongNonce,
    WrongAudience,
    Expired,
}

#[derive(Clone)]
struct MockIdpState {
    issuer: String,
    keypair: Arc<Ed25519KeyPair>,
    pub_x_b64: String,
    /// Expected PKCE challenge & nonce captured from the `start` URL.
    pending: Arc<Mutex<HashMap<String, (String, String)>>>,
    mode: Arc<Mutex<MockTokenMode>>,
}

impl MockIdpState {
    fn sign_eddsa(&self, claims: &Value) -> String {
        let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": "ed-key-1" });
        let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let signing_input = format!("{h_b64}.{p_b64}");
        let sig = self.keypair.sign(signing_input.as_bytes());
        let s_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
        format!("{signing_input}.{s_b64}")
    }
}

async fn handle_discovery(State(st): State<MockIdpState>) -> Json<Value> {
    Json(json!({
        "issuer": st.issuer,
        "authorization_endpoint": format!("{}/authorize", st.issuer),
        "token_endpoint": format!("{}/token", st.issuer),
        "jwks_uri": format!("{}/jwks.json", st.issuer),
        "end_session_endpoint": format!("{}/logout", st.issuer),
    }))
}

async fn handle_jwks(State(st): State<MockIdpState>) -> Json<Value> {
    Json(json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": "ed-key-1",
            "use": "sig",
            "alg": "EdDSA",
            "x": st.pub_x_b64
        }]
    }))
}

async fn handle_token(State(st): State<MockIdpState>, body: String) -> Result<Json<Value>, StatusCode> {
    let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
    let code = form.get("code").ok_or(StatusCode::BAD_REQUEST)?;
    let verifier = form.get("code_verifier").ok_or(StatusCode::BAD_REQUEST)?;
    let (expected_challenge, nonce) = st.pending.lock().unwrap().get(code).cloned().ok_or(StatusCode::BAD_REQUEST)?;

    // Enforce PKCE S256 server-side on the mock IdP as well!
    if pkce_s256_challenge(verifier) != expected_challenge {
        return Err(StatusCode::BAD_REQUEST);
    }

    let now = now_unix_secs();
    let mode = st.mode.lock().unwrap().clone();
    let id_token = match mode {
        MockTokenMode::Valid => st.sign_eddsa(&json!({
            "iss": st.issuer,
            "sub": "idp-user-99",
            "aud": "demo-client",
            "exp": now + 300,
            "iat": now,
            "nbf": now - 5,
            "nonce": nonce,
            "preferred_username": "corp_alice",
            "email": "alice@corp.local",
            "name": "Alice Corp",
            "groups": ["BI_Analysts", "Region_North"],
            "department": "Analytics",
            "region_code": "AST"
        })),
        MockTokenMode::AlgNone => {
            let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
            let p = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&json!({
                    "iss": st.issuer,
                    "sub": "idp-user-99",
                    "aud": "demo-client",
                    "exp": now + 300,
                    "nonce": nonce,
                }))
                .unwrap(),
            );
            format!("{h}.{p}.")
        }
        MockTokenMode::Hs256Confusion => {
            // Sign with HS256 using the public key bytes as HMAC secret (classic algorithm confusion attack).
            let key = jsonwebtoken::EncodingKey::from_secret(st.pub_x_b64.as_bytes());
            let mut hdr = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
            hdr.kid = Some("ed-key-1".into());
            jsonwebtoken::encode(
                &hdr,
                &json!({
                    "iss": st.issuer,
                    "sub": "idp-user-99",
                    "aud": "demo-client",
                    "exp": now + 300,
                    "nonce": nonce,
                }),
                &key,
            )
            .unwrap()
        }
        MockTokenMode::WrongNonce => st.sign_eddsa(&json!({
            "iss": st.issuer,
            "sub": "idp-user-99",
            "aud": "demo-client",
            "exp": now + 300,
            "nonce": "wrong-nonce-value",
        })),
        MockTokenMode::WrongAudience => st.sign_eddsa(&json!({
            "iss": st.issuer,
            "sub": "idp-user-99",
            "aud": "other-application-client",
            "exp": now + 300,
            "nonce": nonce,
        })),
        MockTokenMode::Expired => st.sign_eddsa(&json!({
            "iss": st.issuer,
            "sub": "idp-user-99",
            "aud": "demo-client",
            "exp": now - 3600,
            "iat": now - 7200,
            "nonce": nonce,
        })),
    };

    Ok(Json(json!({
        "access_token": "mock-access-token",
        "token_type": "Bearer",
        "id_token": id_token
    })))
}

async fn start_mock_idp() -> MockIdpState {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let keypair = Arc::new(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap());
    let pub_x_b64 = URL_SAFE_NO_PAD.encode(keypair.public_key().as_ref());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");

    let state = MockIdpState {
        issuer,
        keypair,
        pub_x_b64,
        pending: Arc::new(Mutex::new(HashMap::new())),
        mode: Arc::new(Mutex::new(MockTokenMode::Valid)),
    };

    let app = Router::new()
        .route("/.well-known/openid-configuration", get(handle_discovery))
        .route("/jwks.json", get(handle_jwks))
        .route("/token", post(handle_token))
        .with_state(state.clone());

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    state
}

fn extract_query_param(url_str: &str, name: &str) -> String {
    let parsed = url::Url::parse(url_str).unwrap();
    parsed.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned()).unwrap()
}

fn find_set_cookie_header(resp: &axum::response::Response, cookie_name: &str) -> Option<String> {
    let prefix = format!("{cookie_name}=");
    for val in resp.headers().get_all(SET_COOKIE) {
        if let Ok(s) = val.to_str()
            && s.starts_with(&prefix)
        {
            return Some(s.to_owned());
        }
    }
    None
}

fn extract_set_cookie_pair(resp: &axum::response::Response, cookie_name: &str) -> Option<String> {
    let hdr = find_set_cookie_header(resp, cookie_name)?;
    hdr.split(';').next().map(str::to_owned)
}

async fn read_body_string(resp: axum::response::Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "end-to-end OIDC PKCE and negative JWT security test suite")]
async fn oidc_pkce_flow_and_all_negative_jwt_security_cases() {
    let idp = start_mock_idp().await;

    let mut oidc_cfg =
        OidcProviderConfig::new("corp", &idp.issuer, "demo-client", "https://bi.example.com/auth/oidc/corp/callback");
    // Plain http:// issuer must be rejected unless explicitly enabled for local dev/tests.
    assert!(OidcProvider::new(oidc_cfg.clone()).is_err());
    oidc_cfg.allow_insecure_http = true;
    oidc_cfg.client_secret = Some(SecretString::new("super-secret-client"));
    oidc_cfg.attribute_claims.insert("department".into(), "department".into());
    oidc_cfg.attribute_claims.insert("region_code".into(), "region_code".into());
    assert!(!format!("{oidc_cfg:?}").contains("super-secret-client"));

    let provider = OidcProvider::new(oidc_cfg).unwrap();
    let logout_url = provider
        .build_logout_url(Some("hint-token"), Some("https://bi.example.com/"))
        .await
        .unwrap()
        .expect("end_session_endpoint must produce logout url");
    assert!(logout_url.contains("id_token_hint=hint-token"));

    let (svc, _store, _audit) = AuthService::in_memory(AuthConfig::default());
    let svc = svc.with_oidc_provider(provider);
    let svc_logout_url = svc
        .build_oidc_logout_url("corp", Some("hint-token"), Some("https://bi.example.com/"))
        .await
        .unwrap()
        .expect("AuthService::build_oidc_logout_url must delegate cleanly");
    assert_eq!(svc_logout_url, logout_url);
    let ctx = RequestContext::new(Some("127.0.0.1".into()), Some("test-agent".into()));

    // 1. Happy path: start -> mock IdP code -> callback -> Principal + groups + mapped attributes.
    let start = svc.start_oidc_login("corp", Some("/dashboards".into())).await.unwrap();
    // Zero-secret Debug: state must not be printed by Debug.
    assert!(!format!("{start:?}").contains(start.state.expose()));
    let challenge = extract_query_param(&start.authorization_url, "code_challenge");
    let nonce = extract_query_param(&start.authorization_url, "nonce");
    assert_eq!(extract_query_param(&start.authorization_url, "code_challenge_method"), "S256");

    idp.pending.lock().unwrap().insert("code-valid".into(), (challenge, nonce));

    let (issued, redirect_to) =
        svc.complete_oidc_callback("corp", "code-valid", start.state.expose(), &ctx).await.unwrap();
    assert_eq!(redirect_to.as_deref(), Some("/dashboards"));
    assert_eq!(issued.principal.auth_method, AuthMethod::Oidc);
    assert_eq!(issued.principal.amr, vec![Amr::Sso]);
    assert_eq!(issued.principal.username, "corp_alice");
    assert!(issued.principal.has_group("BI_Analysts"));
    assert_eq!(issued.principal.attribute("department"), Some("Analytics"));
    assert_eq!(issued.principal.attribute("region_code"), Some("AST"));
    // No hardcoded KZ fields leaked into global OIDC principal!
    assert_eq!(issued.principal.attribute("iin"), None);

    // 2. Replayed state MUST be rejected (ChallengeStore::consume_challenge_once).
    let replay_err = svc.complete_oidc_callback("corp", "code-valid", start.state.expose(), &ctx).await.unwrap_err();
    assert!(matches!(replay_err, AuthError::InvalidChallenge));

    // 3. Negative JWT attacks: alg=none, HS256 confusion, wrong nonce, wrong aud, expired.
    for (label, mode) in [
        ("alg_none", MockTokenMode::AlgNone),
        ("hs256_confusion", MockTokenMode::Hs256Confusion),
        ("wrong_nonce", MockTokenMode::WrongNonce),
        ("wrong_aud", MockTokenMode::WrongAudience),
        ("expired", MockTokenMode::Expired),
    ] {
        *idp.mode.lock().unwrap() = mode;
        let st = svc.start_oidc_login("corp", None).await.unwrap();
        let ch = extract_query_param(&st.authorization_url, "code_challenge");
        let nc = extract_query_param(&st.authorization_url, "nonce");
        let code = format!("code-{label}");
        idp.pending.lock().unwrap().insert(code.clone(), (ch, nc));

        let err = svc.complete_oidc_callback("corp", &code, st.state.expose(), &ctx).await.unwrap_err();
        assert!(
            matches!(err, AuthError::InvalidCredentials),
            "attack case {label} must fail with InvalidCredentials, got {err:?}"
        );
    }

    // 4. Open-redirect hardening on GET /auth/oidc/{provider}/start (`/\evil.com`, `//evil.com`).
    let app = auth_router(AuthHttpState::new(Arc::new(svc), AuthHttpConfig::default()));
    for evil in ["//evil.example", "/\\evil.example", "https://evil.example"] {
        let encoded = url::form_urlencoded::byte_serialize(evil.as_bytes()).collect::<String>();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/auth/oidc/corp/start?redirect_to={encoded}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        let state_cookie_pair =
            extract_set_cookie_pair(&resp, "unbatch_oidc_state").expect("start must set state cookie");
        let loc = resp.headers().get("location").unwrap().to_str().unwrap();
        let state = extract_query_param(loc, "state");
        let ch = extract_query_param(loc, "code_challenge");
        let nc = extract_query_param(loc, "nonce");
        *idp.mode.lock().unwrap() = MockTokenMode::Valid;
        let code = format!("code-redir-{}", state.chars().take(6).collect::<String>());
        idp.pending.lock().unwrap().insert(code.clone(), (ch, nc));
        let cb_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/auth/oidc/corp/callback?code={code}&state={state}"))
                    .header(COOKIE, &state_cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cb_resp.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            cb_resp.headers().get("location").unwrap().to_str().unwrap(),
            "/",
            "evil redirect `{evil}` must be rejected and fall back to `/`"
        );
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end OIDC state cookie binding, error redirect, and cross-provider isolation test"
)]
async fn oidc_login_csrf_cookie_binding_idp_error_and_unknown_provider() {
    let idp = start_mock_idp().await;

    let mut oidc_cfg =
        OidcProviderConfig::new("corp", &idp.issuer, "demo-client", "https://bi.example.com/auth/oidc/corp/callback");
    oidc_cfg.allow_insecure_http = true;
    oidc_cfg.challenge_ttl_secs = 420;
    let provider = OidcProvider::new(oidc_cfg).unwrap();

    let mut auth_cfg = AuthConfig::default();
    auth_cfg.session.cookie_name = "app_sid".into();
    auth_cfg.session.cookie_secure = true;
    let (svc, _store, audit) = AuthService::in_memory(auth_cfg);
    let svc = Arc::new(svc.with_oidc_provider(provider));
    let app = auth_router(AuthHttpState::new(svc, AuthHttpConfig::default()));

    // 1. Unknown OIDC provider on /start and /callback must return 403 Forbidden (NOT 500 Internal Server Error)
    // and must NOT echo untrusted provider names in ProblemDetails.detail.
    for uri in ["/auth/oidc/unknown-idp/start", "/auth/oidc/unknown-idp/callback?code=abc&state=xyz"] {
        let resp = app
            .clone()
            .oneshot(Request::builder().method(Method::GET).uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "uri {uri} must return 403");
        assert_eq!(resp.headers().get(CONTENT_TYPE).unwrap(), "application/problem+json");
        let problem: ProblemDetails = serde_json::from_str(&read_body_string(resp).await).unwrap();
        assert_eq!(problem.problem_type, "urn:unbatch:auth:forbidden");
        assert!(!problem.detail.contains("unknown-idp"));
    }

    // 2. Start OIDC login -> verify state cookie attributes (HttpOnly, SameSite=Lax, Secure, Path=/auth, Max-Age=420, SHA-256(state)).
    let start_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/auth/oidc/corp/start?redirect_to=%2Freports")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let loc = start_resp.headers().get("location").unwrap().to_str().unwrap().to_owned();
    let state = extract_query_param(&loc, "state");
    let ch = extract_query_param(&loc, "code_challenge");
    let nc = extract_query_param(&loc, "nonce");
    idp.pending.lock().unwrap().insert("code-csrf-ok".into(), (ch, nc));

    let set_cookie_hdr =
        find_set_cookie_header(&start_resp, "unbatch_oidc_state").expect("start must set state cookie");
    let expected_hash = sha256_hex(format!("corp:{state}").as_bytes());
    assert!(set_cookie_hdr.starts_with(&format!("unbatch_oidc_state={expected_hash}")));
    assert!(set_cookie_hdr.contains("HttpOnly"));
    assert!(set_cookie_hdr.contains("SameSite=Lax"));
    assert!(set_cookie_hdr.contains("Secure"));
    assert!(set_cookie_hdr.contains("Path=/auth"));
    assert!(set_cookie_hdr.contains("Max-Age=420"));
    assert!(!set_cookie_hdr.contains(&state), "cookie must store SHA-256(state), not raw state");

    // 3a. Login CSRF: callback WITHOUT state cookie MUST fail with 401 InvalidChallenge,
    //     NOT clear any in-flight state cookie, AND leave the legitimate pending state unconsumed!
    let missing_ck_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/auth/oidc/corp/callback?code=code-csrf-ok&state={state}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_ck_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(missing_ck_resp.headers().get(CONTENT_TYPE).unwrap(), "application/problem+json");
    assert!(
        find_set_cookie_header(&missing_ck_resp, "unbatch_oidc_state").is_none(),
        "unauthenticated callback without cookie must NOT clear victim's in-flight state cookie"
    );
    let prob: ProblemDetails = serde_json::from_str(&read_body_string(missing_ck_resp).await).unwrap();
    assert_eq!(prob.problem_type, "urn:unbatch:auth:invalid-challenge");

    // 3b. Login CSRF: callback WITH MISMATCHED state cookie MUST fail with 401 InvalidChallenge,
    //     NOT wipe the browser's active state cookie, AND leave the legitimate pending state unconsumed!
    let wrong_hash = sha256_hex(b"attacker-other-state");
    let bad_ck_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/auth/oidc/corp/callback?code=code-csrf-ok&state={state}"))
                .header(COOKIE, format!("unbatch_oidc_state={wrong_hash}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_ck_resp.status(), StatusCode::UNAUTHORIZED);
    assert!(
        find_set_cookie_header(&bad_ck_resp, "unbatch_oidc_state").is_none(),
        "mismatched callback must NOT clear victim's legitimate in-flight state cookie"
    );
    let prob: ProblemDetails = serde_json::from_str(&read_body_string(bad_ck_resp).await).unwrap();
    assert_eq!(prob.problem_type, "urn:unbatch:auth:invalid-challenge");

    // 3c. Legitimate browser callback WITH matching state cookie succeeds (proving CSRF attempts did not consume state),
    // sets session cookie, redirects to /reports, AND clears the state cookie!
    let valid_cb_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/auth/oidc/corp/callback?code=code-csrf-ok&state={state}"))
                .header(COOKIE, format!("unbatch_oidc_state={expected_hash}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(valid_cb_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(valid_cb_resp.headers().get("location").unwrap(), "/reports");
    assert!(find_set_cookie_header(&valid_cb_resp, "app_sid").is_some(), "must set session cookie");
    let clear_hdr = find_set_cookie_header(&valid_cb_resp, "unbatch_oidc_state")
        .expect("callback must clear state cookie on success");
    assert!(clear_hdr.contains("Max-Age=0"));

    // 4. Standard OIDC IdP error redirect (`?error=access_denied&error_description=...`) MUST:
    //    - return RFC 7807 ProblemDetails (401, NOT Axum raw 400 query error),
    //    - clear the state cookie,
    //    - emit AuthLoginFail audit event with idp_error,
    //    - NOT reflect attacker-controlled error_description in HTTP response body.
    let err_start = app
        .clone()
        .oneshot(Request::builder().method(Method::GET).uri("/auth/oidc/corp/start").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let err_state = extract_query_param(err_start.headers().get("location").unwrap().to_str().unwrap(), "state");
    let err_ck_pair = extract_set_cookie_pair(&err_start, "unbatch_oidc_state").unwrap();

    let idp_err_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/auth/oidc/corp/callback?error=access_denied&error_description=User+cancelled+%3Cscript%3E&state={err_state}"
                ))
                .header(COOKIE, &err_ck_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(idp_err_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(idp_err_resp.headers().get(CONTENT_TYPE).unwrap(), "application/problem+json");
    let clear_hdr = find_set_cookie_header(&idp_err_resp, "unbatch_oidc_state")
        .expect("callback must clear state cookie on IdP error");
    assert!(clear_hdr.contains("Max-Age=0"));
    let body = read_body_string(idp_err_resp).await;
    assert!(!body.contains("<script>"), "error_description must never be reflected in HTTP response");
    let err_prob: ProblemDetails = serde_json::from_str(&body).unwrap();
    assert_eq!(err_prob.problem_type, "urn:unbatch:auth:invalid-credentials");

    let events = audit.events();
    assert!(
        events.iter().any(|e| {
            e.event_type == AuditEventType::AuthLoginFail
                && e.details.get("idp_error").map(String::as_str) == Some("access_denied")
        }),
        "IdP error callback must emit AuthLoginFail audit event with idp_error"
    );

    // 5. IdP server_error without matching state cookie returns 503 ProblemDetails WITHOUT wiping state cookie.
    let srv_err_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/auth/oidc/corp/callback?error=server_error&error_description=upstream+down")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(srv_err_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(srv_err_resp.headers().get(CONTENT_TYPE).unwrap(), "application/problem+json");
    assert!(find_set_cookie_header(&srv_err_resp, "unbatch_oidc_state").is_none());

    // 6. Malformed / duplicate query params on /callback MUST return RFC 7807 ProblemDetails (401)
    //    without clearing any in-flight state cookie (NOT raw Axum 400 plain-text query rejection).
    let dup_query_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/auth/oidc/corp/callback?code=a&code=b&state=x")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_query_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(dup_query_resp.headers().get(CONTENT_TYPE).unwrap(), "application/problem+json");
    assert!(find_set_cookie_header(&dup_query_resp, "unbatch_oidc_state").is_none());
    let dup_prob: ProblemDetails = serde_json::from_str(&read_body_string(dup_query_resp).await).unwrap();
    assert_eq!(dup_prob.problem_type, "urn:unbatch:auth:invalid-challenge");

    // 7. Cross-provider IdP error redirect MUST NOT discard another provider's pending state,
    //    and per-IP rate limiting MUST throttle repeated IdP error / CSRF callback floods.
    let mut p2_cfg = OidcProviderConfig::new(
        "partner",
        &idp.issuer,
        "demo-client",
        "https://bi.example.com/auth/oidc/partner/callback",
    );
    p2_cfg.allow_insecure_http = true;
    let p2 = OidcProvider::new(p2_cfg).unwrap();
    let mut p1_cfg =
        OidcProviderConfig::new("corp", &idp.issuer, "demo-client", "https://bi.example.com/auth/oidc/corp/callback");
    p1_cfg.allow_insecure_http = true;
    let p1 = OidcProvider::new(p1_cfg).unwrap();
    let mut rl_auth_cfg = AuthConfig::default();
    rl_auth_cfg.rate_limit.max_attempts_per_ip = 2;
    let (svc2, _store2, _audit2) = AuthService::in_memory(rl_auth_cfg);
    let svc2 = Arc::new(svc2.with_oidc_provider(p1).with_oidc_provider(p2));
    let app2 = auth_router(AuthHttpState::new(
        svc2,
        AuthHttpConfig::new().with_client_ip_source(ClientIpSource::TrustedProxyHops(1)),
    ));

    let st_corp = app2
        .clone()
        .oneshot(Request::builder().method(Method::GET).uri("/auth/oidc/corp/start").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let loc_corp = st_corp.headers().get("location").unwrap().to_str().unwrap().to_owned();
    let state_corp = extract_query_param(&loc_corp, "state");
    let ch_corp = extract_query_param(&loc_corp, "code_challenge");
    let nc_corp = extract_query_param(&loc_corp, "nonce");
    let cookie_corp = extract_set_cookie_pair(&st_corp, "unbatch_oidc_state").unwrap();
    idp.pending.lock().unwrap().insert("code-corp-survives".into(), (ch_corp, nc_corp));

    // Error callback sent to `partner` with `corp`'s state + cookie must NOT delete `corp`'s state.
    let cross_err = app2
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/auth/oidc/partner/callback?error=access_denied&state={state_corp}"))
                .header(COOKIE, &cookie_corp)
                .header("x-forwarded-for", "198.51.100.7")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_err.status(), StatusCode::UNAUTHORIZED);

    // `corp` callback with original state + cookie MUST still succeed!
    let corp_ok = app2
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/auth/oidc/corp/callback?code=code-corp-survives&state={state_corp}"))
                .header(COOKIE, &cookie_corp)
                .header("x-forwarded-for", "198.51.100.8")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(corp_ok.status(), StatusCode::TEMPORARY_REDIRECT);

    // Per-IP rate limit on error callback floods (limit = 2, IP 198.51.100.7 already used 1 above -> 2nd gets 401, 3rd gets 429).
    let second = app2
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/auth/oidc/partner/callback?error=access_denied")
                .header("x-forwarded-for", "198.51.100.7")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::UNAUTHORIZED);

    let third = app2
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/auth/oidc/partner/callback?error=access_denied")
                .header("x-forwarded-for", "198.51.100.7")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(third.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(find_set_cookie_header(&third, "unbatch_oidc_state").is_none());
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "end-to-end OIDC lockout, optional local MFA, and email_verified test")]
async fn oidc_enforces_locked_until_optional_local_mfa_and_email_verified() {
    use unbatch_auth::UserStore;
    let idp = start_mock_idp().await;
    let mut oidc_cfg =
        OidcProviderConfig::new("corp", &idp.issuer, "demo-client", "https://bi.example.com/auth/oidc/corp/callback");
    oidc_cfg.allow_insecure_http = true;
    oidc_cfg.require_email_verified = true;

    let mut auth_cfg = AuthConfig::default();
    auth_cfg.enforce_local_mfa_for_oidc = true;
    let (svc, store, _audit) = AuthService::in_memory(auth_cfg);
    let svc = svc
        .with_master_key(unbatch_auth::MasterKey::generate())
        .with_oidc_provider(OidcProvider::new(oidc_cfg).unwrap());
    let ctx = RequestContext::new(Some("127.0.0.1".into()), None);

    // 1. First login: mock ID token omits `email_verified`, so `email` MUST be None when `require_email_verified = true`.
    let st1 = svc.start_oidc_login("corp", None).await.unwrap();
    let ch1 = extract_query_param(&st1.authorization_url, "code_challenge");
    let nc1 = extract_query_param(&st1.authorization_url, "nonce");
    idp.pending.lock().unwrap().insert("c1".into(), (ch1, nc1));
    let (sess1, _) = svc.complete_oidc_callback("corp", "c1", st1.state.expose(), &ctx).await.unwrap();
    assert_eq!(sess1.principal.email, None, "unverified email must be stripped when require_email_verified=true");

    // 2. Lock the user -> OIDC login MUST fail with AccountLocked!
    let mut u = store.find_by_id(&sess1.principal.user_id).await.unwrap().unwrap();
    u.locked_until = Some(now_unix_secs() + 600);
    store.update_user(u).await.unwrap();

    let st2 = svc.start_oidc_login("corp", None).await.unwrap();
    let ch2 = extract_query_param(&st2.authorization_url, "code_challenge");
    let nc2 = extract_query_param(&st2.authorization_url, "nonce");
    idp.pending.lock().unwrap().insert("c2".into(), (ch2, nc2));
    let locked_err = svc.complete_oidc_callback("corp", "c2", st2.state.expose(), &ctx).await.unwrap_err();
    assert!(matches!(locked_err, AuthError::AccountLocked { .. }));

    // 3. Unlock + enable TOTP -> OIDC login MUST return MfaRequired AND HTTP callback redirects
    //    with HttpOnly MFA cookie when `oidc_mfa_redirect_path` is configured!
    #[cfg(feature = "totp")]
    {
        use unbatch_auth::providers::totp::{base32_decode, totp_at_time};

        store.reset_login_failures(&sess1.principal.user_id).await.unwrap();
        let enroll = svc.begin_totp_enrollment(&sess1.principal.user_id).await.unwrap();
        let raw_secret = base32_decode(enroll.secret_base32.expose()).unwrap();
        let prev_code = totp_at_time(&raw_secret, now_unix_secs() - 30).unwrap();
        svc.confirm_totp_enrollment(&sess1.principal.user_id, &prev_code, &ctx).await.unwrap();

        let st3 = svc.start_oidc_login("corp", None).await.unwrap();
        let ch3 = extract_query_param(&st3.authorization_url, "code_challenge");
        let nc3 = extract_query_param(&st3.authorization_url, "nonce");
        idp.pending.lock().unwrap().insert("c3".into(), (ch3, nc3));
        let mfa_err = svc.complete_oidc_callback("corp", "c3", st3.state.expose(), &ctx).await.unwrap_err();
        assert!(matches!(mfa_err, AuthError::MfaRequired { .. }));

        // Browser UX: OIDC callback with oidc_mfa_redirect_path + oidc_error_redirect_path
        let app = auth_router(AuthHttpState::new(
            Arc::new(svc),
            AuthHttpConfig::new()
                .with_allowed_origins(["https://bi.example.com"])
                .with_oidc_mfa_redirect_path(Some("/mfa".into()))
                .with_oidc_error_redirect_path(Some("/login".into())),
        ));
        let start_resp = app
            .clone()
            .oneshot(Request::builder().method(Method::GET).uri("/auth/oidc/corp/start").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let loc = start_resp.headers().get("location").unwrap().to_str().unwrap().to_owned();
        let state = extract_query_param(&loc, "state");
        let ch = extract_query_param(&loc, "code_challenge");
        let nc = extract_query_param(&loc, "nonce");
        let st_ck = extract_set_cookie_pair(&start_resp, "unbatch_oidc_state").unwrap();
        idp.pending.lock().unwrap().insert("c4-browser-mfa".into(), (ch, nc));

        let cb_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/auth/oidc/corp/callback?code=c4-browser-mfa&state={state}"))
                    .header(COOKIE, &st_ck)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cb_resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(cb_resp.headers().get("location").unwrap(), "/mfa");
        let mfa_ck_hdr =
            find_set_cookie_header(&cb_resp, "unbatch_mfa_challenge").expect("must set HttpOnly MFA cookie");
        assert!(mfa_ck_hdr.contains("HttpOnly"));
        let mfa_ck_pair = extract_set_cookie_pair(&cb_resp, "unbatch_mfa_challenge").unwrap();

        // POST /auth/mfa/verify using ONLY the cookie (no challenge_token in JSON body!)
        let live_code = totp_at_time(&raw_secret, now_unix_secs()).unwrap();
        let verify_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/mfa/verify")
                    .header("content-type", "application/json")
                    .header("origin", "https://bi.example.com")
                    .header("x-requested-with", "fetch")
                    .header(COOKIE, &mfa_ck_pair)
                    .body(Body::from(format!(r#"{{"code":"{live_code}"}}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(verify_resp.status(), StatusCode::OK);
        assert!(find_set_cookie_header(&verify_resp, "unbatch_sid").is_some());
        let cleared_mfa = find_set_cookie_header(&verify_resp, "unbatch_mfa_challenge").unwrap();
        assert!(cleared_mfa.contains("Max-Age=0"));

        // OIDC error redirect path redirects with `?error=invalid_credentials`
        let err_redir = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/auth/oidc/corp/callback?error=access_denied")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(err_redir.status(), StatusCode::SEE_OTHER);
        assert_eq!(err_redir.headers().get("location").unwrap(), "/login?error=invalid_credentials");
    }
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "end-to-end ES256 and multi-audience azp OIDC integration test")]
async fn oidc_es256_and_multi_audience_azp_validation() {
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};

    #[derive(Clone)]
    struct EcIdp {
        issuer: String,
        kp: Arc<EcdsaKeyPair>,
        x: String,
        y: String,
        pending: Arc<Mutex<HashMap<String, (String, String)>>>,
        azp: Arc<Mutex<Option<String>>>,
    }

    let rng = SystemRandom::new();
    let ec_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let ec_kp = Arc::new(EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, ec_pkcs8.as_ref(), &rng).unwrap());
    // Uncompressed SEC1 point: 0x04 || X(32) || Y(32)
    let pub_bytes = ec_kp.public_key().as_ref();
    assert_eq!(pub_bytes.len(), 65);
    assert_eq!(pub_bytes[0], 0x04);
    let x_b64 = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
    let y_b64 = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    let st = EcIdp {
        issuer: issuer.clone(),
        kp: ec_kp,
        x: x_b64,
        y: y_b64,
        pending: Arc::new(Mutex::new(HashMap::new())),
        azp: Arc::new(Mutex::new(Some("demo-client".into()))),
    };

    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|State(s): State<EcIdp>| async move {
                Json(json!({
                    "issuer": s.issuer,
                    "authorization_endpoint": format!("{}/authorize", s.issuer),
                    "token_endpoint": format!("{}/token", s.issuer),
                    "jwks_uri": format!("{}/jwks.json", s.issuer),
                }))
            }),
        )
        .route(
            "/jwks.json",
            get(|State(s): State<EcIdp>| async move {
                Json(json!({
                    "keys": [{
                        "kty": "EC",
                        "crv": "P-256",
                        "kid": "ec-key-1",
                        "use": "sig",
                        "alg": "ES256",
                        "x": s.x,
                        "y": s.y
                    }]
                }))
            }),
        )
        .route(
            "/token",
            post(|State(s): State<EcIdp>, body: String| async move {
                let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
                let code = form.get("code").ok_or(StatusCode::BAD_REQUEST)?;
                let (_, nonce) = s.pending.lock().unwrap().get(code).cloned().ok_or(StatusCode::BAD_REQUEST)?;
                let now = now_unix_secs();
                let azp = s.azp.lock().unwrap().clone();
                let mut claims = json!({
                    "iss": s.issuer,
                    "sub": "ec-user-1",
                    "aud": ["demo-client", "other-service"],
                    "exp": now + 300,
                    "iat": now,
                    "nonce": nonce,
                    "preferred_username": "ec_alice"
                });
                if let Some(a) = azp {
                    claims["azp"] = Value::String(a);
                }
                let header = json!({ "alg": "ES256", "typ": "JWT", "kid": "ec-key-1" });
                let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
                let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
                let signing_input = format!("{h_b64}.{p_b64}");
                let rng = SystemRandom::new();
                let sig = s.kp.sign(&rng, signing_input.as_bytes()).unwrap();
                let s_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
                Ok::<_, StatusCode>(Json(json!({
                    "access_token": "tok",
                    "token_type": "Bearer",
                    "id_token": format!("{signing_input}.{s_b64}")
                })))
            }),
        )
        .with_state(st.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut cfg =
        OidcProviderConfig::new("ec", &issuer, "demo-client", "https://app.example.com/auth/oidc/ec/callback");
    cfg.allow_insecure_http = true;
    let (svc, _store, _audit) = AuthService::in_memory(AuthConfig::default());
    let svc = svc.with_oidc_provider(OidcProvider::new(cfg).unwrap());
    let ctx = RequestContext::default();

    // 1. Valid ES256 + multi-aud + matching azp succeeds!
    let s1 = svc.start_oidc_login("ec", None).await.unwrap();
    let ch1 = extract_query_param(&s1.authorization_url, "code_challenge");
    let nc1 = extract_query_param(&s1.authorization_url, "nonce");
    st.pending.lock().unwrap().insert("ec-ok".into(), (ch1, nc1));
    let (session_ok, _) = svc.complete_oidc_callback("ec", "ec-ok", s1.state.expose(), &ctx).await.unwrap();
    assert_eq!(session_ok.principal.username, "ec_alice");

    // 2. Multi-aud with WRONG azp fails closed!
    *st.azp.lock().unwrap() = Some("other-service".into());
    let s2 = svc.start_oidc_login("ec", None).await.unwrap();
    let ch2 = extract_query_param(&s2.authorization_url, "code_challenge");
    let nc2 = extract_query_param(&s2.authorization_url, "nonce");
    st.pending.lock().unwrap().insert("ec-bad-azp".into(), (ch2, nc2));
    let bad_azp = svc.complete_oidc_callback("ec", "ec-bad-azp", s2.state.expose(), &ctx).await.unwrap_err();
    assert!(matches!(bad_azp, AuthError::InvalidCredentials));

    // 3. Multi-aud with MISSING azp fails closed per OIDC Core §3.1.3.7!
    *st.azp.lock().unwrap() = None;
    let s3 = svc.start_oidc_login("ec", None).await.unwrap();
    let ch3 = extract_query_param(&s3.authorization_url, "code_challenge");
    let nc3 = extract_query_param(&s3.authorization_url, "nonce");
    st.pending.lock().unwrap().insert("ec-no-azp".into(), (ch3, nc3));
    let no_azp = svc.complete_oidc_callback("ec", "ec-no-azp", s3.state.expose(), &ctx).await.unwrap_err();
    assert!(matches!(no_azp, AuthError::InvalidCredentials));
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "end-to-end RS256 signing and JWKS key rotation test")]
async fn oidc_rs256_signing_and_jwks_key_rotation_refresh() {
    use base64::engine::general_purpose::STANDARD as BASE64_STD;
    use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};

    fn rsa_jwk(kid: &str, n: &str) -> Value {
        json!({ "kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": n, "e": "AQAB" })
    }

    #[derive(Clone)]
    struct RsaIdp {
        issuer: String,
        kp1: Arc<RsaKeyPair>,
        kp2: Arc<RsaKeyPair>,
        rotated: Arc<std::sync::atomic::AtomicBool>,
        pending: Arc<Mutex<HashMap<String, (String, String)>>>,
    }

    // Synthetic test-only 2048-bit RSA PKCS#8 DER fixtures (never used outside this offline test).
    const TEST_RSA_PKCS8_B64_1: &str = concat!(
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDMnU7KTAAkCG5v",
        "h4LCSivNER6gpayp/3vobriIJp6exzx+b3IkagdzyvmsSU+G0V50CkbhJwuZWF+M",
        "BAhhDGyICPU+4+NBrMecgz6Dl7qxY9kUXyn7FYAlmPtdCkhTV1HBxDQSrFV1Ay16",
        "TxV4vvFRFQXuCviu0lgfiRAtg0f7IsOI44qIQ4rcY4i9vwkYsTqozCb04dRiRHoh",
        "GW2GQ9J5ct8ndn/gIFHb8f+dzbG/eVLsp578O4YCKq1O+qjtTHuqvZZMV6Z4uOb5",
        "94eO0d3LTOJacRRmXjcbMACqCav/FEgN6WB1cS2K7E7aptUh4wj9SS+WU8DnD9GX",
        "OHhKlPZHAgMBAAECggEAEp7wQthsHNtdkthzYxNqmAofo5a1jMT7iu657BNjqmck",
        "T2H8smlUeJ+3XWFQk6At0dlLk7BAzc7tPGnzie1zr7pCTgZhh00I32qm6kUz0B1E",
        "7fsucAiytaPjSuzQIdws9w7QKbDgQrqsIq4xceB38p07VxX4MA9kG1PsZ8/uNuGh",
        "wUPreVzJXub+C32nWuID73I5vj+bX/eR3/CqjrUD63YIM0+UhBRcpj/JfIkNcywi",
        "c1ov23ixMszN/XdKxCh8//5me07R43mpvP3iOooygZ9Z5/aFfPj6S2UG4yoR5Ij0",
        "mI75uga4iVaxVP4ebS6lGfBjbnSgsy4d6tiD/1LRhQKBgQD2tXr+QRp3IBnmDFca",
        "9pNs+IQlsJpvq+d/MRA6NNgmT2Ag27XX/+7aw1HJb4VJLM11zrKXR3eLqYcyAFyS",
        "xcojCTdGVF8iWsrJs6w8fbHYQsJgC1cStrSnsphoFAdwhvPdLNEqY152LkYhmxwr",
        "LNmCg7tlI3f2AAPX2DUxY6hzQwKBgQDUUf7C1db0kosyDnuwRcFXPoOaQn8x9474",
        "imn4cooryFqYwI41Cu2mvj1mYGwip++iRvxTPmriR/SqTadpjk5WlB2RJTwEtXBi",
        "OUiAPMuXDqj9g17g76l6KPWV2FHHzwYMzHA6F0pe0tBBZIH0OPeK7ZUWDMj8UoMs",
        "/ZyazU6GrQKBgQDViW1EpusWUvW3tdSrJOOj/VK8IKj7oWpFIB1wlA7G0gtdRW6W",
        "4BJIzah71wghtyK7JkZURGqHuxumvsNh0srMGoz6VcrmPHmrrdWVoiIOEnKVmRsr",
        "unKReDcMVtG9p0FqngEJVGsNla3kJpJyGGbH3eeUeee6SHcLGzunXSAPawKBgDj9",
        "VUuIyGzXVON3vb1/y7iWQA7M4IVR9J9Dz9PvMqUz3xV3QfR83XNPRv3Ozdezif/d",
        "2+agL2JTfBmmRFRx7RcSJKmL/AMrjGHhDFPXfbIrLjL16yanTa9LhTfWW4UtTWts",
        "CIefLsgq/9k9mCAslk1FHipP/ja0Ex+lZz6p8vT1AoGAH5Snk9qUFa8Mq9s6WSnb",
        "iiI39QCazXxAQKF8KxU/fb03uK3ZgnReXVp99nv/JGaXdfaMQCUeRl4K0tP4Yp8I",
        "eokU2Xf4lCAiSoWT/wOenhOFCEY+Sla6UifNb9FaQOpGs09F2InjFjbsUTVmgcj3",
        "k0LY0TSgDFmQ7a2w4SkZ/i4="
    );
    const TEST_RSA_PKCS8_B64_2: &str = concat!(
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQChcTDREK4z7CqJ",
        "eQDDxN3isibEya33yNZBqwEjxQ9M9u1cObMjZj1NAM7xZiLrtN/i5uww8nl3SFmR",
        "sz9CmeKzFc1YsX1uTqNPWAfFc9KenSlFs2P3a3RUsCKYlOlB8kYg+D22GAGEo9Xq",
        "/vY/Mrur5Xk3TFMrkcCAsTQI9DVihnspW4JXb1wmONuhJ/yKSso6o3pE1xCZKrcY",
        "OQparE6g5uosz1H+RgBc77FWkMwKuAogkrVMXeQPmpAvXHQS70flsgGtqNQMskBL",
        "jO54bL4j5KJib0lzPXLX/VEE1ZnKolhQzJoS/7GNylE/R6ktNH0Acm4QgGT1+e2H",
        "7hWn6vbjAgMBAAECggEATFV0Uw3ziGpszHaR1X8CuRsqOJbxsnzcTc146vxUmTwS",
        "DC7eFGlVp9CviLWV4mQyDhvI5vXnV+62Jy2dRjTz22B+KSc3Gw6EqlIBzqtOlZ/S",
        "8Xl6VXUR2q8zlHiod/2BijpGF5DvOtOqpIPsVAJ9eTA16d8lXi762f6vj2JE0bHr",
        "E0U2Kq44EPI7kNlRC9HOTNrjKl32KvlrOsvz66iQrioyYc+NlJmanrRPkaHHLU3r",
        "pc8oDUTd+YmUqMRlFSL0VeMAM5e2J001MmxV0nciq2aeS/IHOApdyefPW5gMIhw/",
        "rwDXkACqYGIwiz3EeNFdBTYk5ngLYXE++bkEmHz1fQKBgQDVlqrtviZEesrJCqmB",
        "XAZWr2/2dEcnrrbvJ2Xyvlo16xCLHFoa+QuRzaeL6bn3pJKwZyTdRQ97S2Pm/rA1",
        "iaoB7i+EAmKGozP6A1Yo/8KdFadt3VCww84Gprr4h+tjsdsWEbLTPZF4yvg+FyOH",
        "Ncon2mKh8ggCQq70IqYy0l0uHQKBgQDBf8TQKhFCiWLse0P2Ysx3SfnYl04055jk",
        "xnzQAyePV5BAmr3lPEfZxxWAZ3yv4gmAcIDTWE5Jlaj8DqwwDLJbZOI6M5raAz48",
        "gO6rAwGRDhikiSX9MFECfFE31vcCrkHDu8gN7rzJ4VqrWlnxB4W2U6z3IH2ZiAbi",
        "a8MNdoOo/wKBgCJ6Pr8/yYeWVrObL/98rl1B1o3u+Slzr33tWyyTA5beif4apoTi",
        "HLb9foU8RlOuUit9itrY8gXSBp9cD2+k+Dd1jl/9zo+zOomqDjdyCaU3wJ4gco0G",
        "HnS+Z0IFFr8yD46Bbt9geeIIyYekTozd5vMF8pP3sMlEoF8yVKexg28VAoGASqVB",
        "hZRU6Dgbw2KiCzB99B7DlXx5HQui/c5cY9pzrmZ3LZUEYKRqi2azsr85aJhoVfYQ",
        "nHdabCSh9eqrHjYnr/4xD4bM3AGYRrruV2Znek/XzdFiqFO1TKIsqr/wtkYG9L1C",
        "Ja3Ngou+8I+AVu0x9e49sXAFQ+8nyL0Nl+n6TH0CgYEAyJG72FKUZkT6w99GgN+a",
        "j1wR1EPhndknzDybp86J2krojoGDL2G56JK+J2WxQnZ7RoGby2FwzfcJ9Pqw/HNk",
        "HUxsbHsDgqpInaQGEbQpFa1znqEQY0rXAWEOp7AUyQh2DKxX50fF0Z6G6ibFFs6B",
        "r9zIKIJ6Kbf+eJ+JotKIcJs="
    );

    const TEST_RSA_N_1: &str = "zJ1OykwAJAhub4eCwkorzREeoKWsqf976G64iCaensc8fm9yJGoHc8r5rElPhtFedApG4ScLmVhfjAQIYQxsiAj1PuPjQazHnIM-g5e6sWPZFF8p-xWAJZj7XQpIU1dRwcQ0EqxVdQMtek8VeL7xURUF7gr4rtJYH4kQLYNH-yLDiOOKiEOK3GOIvb8JGLE6qMwm9OHUYkR6IRlthkPSeXLfJ3Z_4CBR2_H_nc2xv3lS7Kee_DuGAiqtTvqo7Ux7qr2WTFemeLjm-feHjtHdy0ziWnEUZl43GzAAqgmr_xRIDelgdXEtiuxO2qbVIeMI_UkvllPA5w_Rlzh4SpT2Rw";
    const TEST_RSA_N_2: &str = "oXEw0RCuM-wqiXkAw8Td4rImxMmt98jWQasBI8UPTPbtXDmzI2Y9TQDO8WYi67Tf4ubsMPJ5d0hZkbM_QpnisxXNWLF9bk6jT1gHxXPSnp0pRbNj92t0VLAimJTpQfJGIPg9thgBhKPV6v72PzK7q-V5N0xTK5HAgLE0CPQ1YoZ7KVuCV29cJjjboSf8ikrKOqN6RNcQmSq3GDkKWqxOoObqLM9R_kYAXO-xVpDMCrgKIJK1TF3kD5qQL1x0Eu9H5bIBrajUDLJAS4zueGy-I-SiYm9Jcz1y1_1RBNWZyqJYUMyaEv-xjcpRP0epLTR9AHJuEIBk9fnth-4Vp-r24w";

    let der1 = BASE64_STD.decode(TEST_RSA_PKCS8_B64_1).unwrap();
    let der2 = BASE64_STD.decode(TEST_RSA_PKCS8_B64_2).unwrap();
    let kp1 = Arc::new(RsaKeyPair::from_pkcs8(&der1).unwrap());
    let kp2 = Arc::new(RsaKeyPair::from_pkcs8(&der2).unwrap());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    let st = RsaIdp {
        issuer: issuer.clone(),
        kp1,
        kp2,
        rotated: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        pending: Arc::new(Mutex::new(HashMap::new())),
    };

    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|State(s): State<RsaIdp>| async move {
                Json(json!({
                    "issuer": s.issuer,
                    "authorization_endpoint": format!("{}/authorize", s.issuer),
                    "token_endpoint": format!("{}/token", s.issuer),
                    "jwks_uri": format!("{}/jwks.json", s.issuer),
                }))
            }),
        )
        .route(
            "/jwks.json",
            get(|State(s): State<RsaIdp>| async move {
                let keys = if s.rotated.load(std::sync::atomic::Ordering::Relaxed) {
                    vec![rsa_jwk("rsa-2", TEST_RSA_N_2)]
                } else {
                    vec![rsa_jwk("rsa-1", TEST_RSA_N_1)]
                };
                Json(json!({ "keys": keys }))
            }),
        )
        .route(
            "/token",
            post(|State(s): State<RsaIdp>, body: String| async move {
                let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
                let code = form.get("code").ok_or(StatusCode::BAD_REQUEST)?;
                let (_, nonce) = s.pending.lock().unwrap().get(code).cloned().ok_or(StatusCode::BAD_REQUEST)?;
                let now = now_unix_secs();
                let (kid, kp) = if s.rotated.load(std::sync::atomic::Ordering::Relaxed) {
                    ("rsa-2", &s.kp2)
                } else {
                    ("rsa-1", &s.kp1)
                };
                let header = json!({ "alg": "RS256", "typ": "JWT", "kid": kid });
                let claims = json!({
                    "iss": s.issuer,
                    "sub": "rsa-user-1",
                    "aud": "demo-client",
                    "exp": now + 300,
                    "iat": now,
                    "nonce": nonce,
                    "preferred_username": "rsa_alice"
                });
                let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
                let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
                let signing_input = format!("{h_b64}.{p_b64}");
                let rng = SystemRandom::new();
                let mut sig = vec![0u8; kp.public().modulus_len()];
                kp.sign(&RSA_PKCS1_SHA256, &rng, signing_input.as_bytes(), &mut sig).unwrap();
                let s_b64 = URL_SAFE_NO_PAD.encode(&sig);
                Ok::<_, StatusCode>(Json(json!({
                    "access_token": "tok",
                    "token_type": "Bearer",
                    "id_token": format!("{signing_input}.{s_b64}")
                })))
            }),
        )
        .with_state(st.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut cfg =
        OidcProviderConfig::new("rsa", &issuer, "demo-client", "https://app.example.com/auth/oidc/rsa/callback");
    cfg.allow_insecure_http = true;
    cfg.jwks_refresh_cooldown_secs = 0; // allow immediate rotation refresh in test
    let (svc, _store, _audit) = AuthService::in_memory(AuthConfig::default());
    let svc = svc.with_oidc_provider(OidcProvider::new(cfg).unwrap());
    let ctx = RequestContext::default();

    // 1. RS256 login with initial key `rsa-1` succeeds!
    let s1 = svc.start_oidc_login("rsa", None).await.unwrap();
    let ch1 = extract_query_param(&s1.authorization_url, "code_challenge");
    let nc1 = extract_query_param(&s1.authorization_url, "nonce");
    st.pending.lock().unwrap().insert("rsa-c1".into(), (ch1, nc1));
    let (issued1, _) = svc.complete_oidc_callback("rsa", "rsa-c1", s1.state.expose(), &ctx).await.unwrap();
    assert_eq!(issued1.principal.username, "rsa_alice");

    // 2. Rotate IdP JWKS to `rsa-2` -> unknown `kid` triggers live JWKS refresh and succeeds!
    st.rotated.store(true, std::sync::atomic::Ordering::Relaxed);
    let s2 = svc.start_oidc_login("rsa", None).await.unwrap();
    let ch2 = extract_query_param(&s2.authorization_url, "code_challenge");
    let nc2 = extract_query_param(&s2.authorization_url, "nonce");
    st.pending.lock().unwrap().insert("rsa-c2".into(), (ch2, nc2));
    let (issued2, _) = svc.complete_oidc_callback("rsa", "rsa-c2", s2.state.expose(), &ctx).await.unwrap();
    assert_eq!(issued2.principal.username, "rsa_alice");
}
