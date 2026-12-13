#![cfg(all(feature = "kz", feature = "cef", feature = "axum"))]
#![expect(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "integration test assertions")]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::header::{AUTHORIZATION, HOST, ORIGIN, SET_COOKIE};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;
use unbatch_auth::audit::cef::{CefCustomField, CefFormatter, MaskPolicy};
use unbatch_auth::crypto::now_unix_secs;
use unbatch_auth::http_axum::{AuthHttpConfig, AuthHttpState, auth_router};
use unbatch_auth::providers::kz::egov_qr::{
    EgovQrDataResponse, EgovQrInitResponse, EgovQrMetaResponse, EgovQrStatus, EgovQrStatusResponse,
};
use unbatch_auth::providers::kz::iin_bin::compute_iin_bin_check_digit;
use unbatch_auth::providers::kz::ncalayer::NcaLayerChallengeResponse;
use unbatch_auth::providers::kz::ncanode::{NcaNodeConfig, NcaNodeVerifier};
use unbatch_auth::providers::kz::openncalayer::{OpenNcaLayerConfig, OpenNcaLayerHttpVerifier};
use unbatch_auth::providers::kz::{
    KZ_EXTERNAL_PROVIDER, KzAccountBinding, KzCertUsage, KzConfig, KzEdsVerifier, KzKeyUsagePolicy, KzVerifiedCert,
    KzVerifyOptions, MockKzBehavior, MockKzVerifier, RevocationMode,
};
use unbatch_auth::{
    Amr, AuditEventType, AuthConfig, AuthError, AuthMethod, AuthService, KzRejectCode, MemoryAuditSink,
    MemoryAuthStore, Principal, RequestContext, SecretString, UserRecord, UserStore,
};

fn valid_iin(prefix11: &str) -> String {
    format!("{prefix11}{}", compute_iin_bin_check_digit(prefix11).unwrap())
}

fn valid_bin(prefix11: &str) -> String {
    format!("{prefix11}{}", compute_iin_bin_check_digit(prefix11).unwrap())
}

fn sample_valid_cert(iin: &str, bin: Option<String>) -> KzVerifiedCert {
    let now = now_unix_secs();
    KzVerifiedCert::new(
        iin,
        bin,
        "АБДРАХМАНОВ АСЕТ",
        Some("ТОО UNBATCH".into()),
        "AB12CD34EF56",
        "ҰЛТТЫҚ КУӘЛАНДЫРУШЫ ОРТАЛЫҚ (GOST) 2022",
        now - 86_400,
        now + 86_400 * 180,
        KzCertUsage::Auth,
        true,
        Vec::new(),
    )
}

async fn body_str(resp: axum::response::Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "end-to-end NCALayer IIN/BIN and scope integration test")]
async fn kz_ncalayer_global_vs_opt_in_iin_bin_and_app_access_scope() {
    let iin = valid_iin("90010130012");
    let bin = valid_bin("24054000123");

    // 1. Default global KzConfig (NO iin_attribute / bin_attribute configured):
    // Principal does NOT expose `iin` or `bin` attributes unless product explicitly opts in!
    let store1 = Arc::new(MemoryAuthStore::new());
    let audit1 = Arc::new(MemoryAuditSink::new());
    let mut u1 = UserRecord::new("u-global", "aset", now_unix_secs());
    u1.external_provider = Some(KZ_EXTERNAL_PROVIDER.into());
    u1.external_sub = Some(format!("iin:{iin}"));
    store1.create_user(u1).await.unwrap();

    let kz_global_cfg = KzConfig::new("global-app", "https://app.example.com");
    assert!(kz_global_cfg.validate_production().is_ok());

    let verifier = Arc::new(MockKzVerifier::accepting(sample_valid_cert(&iin, Some(bin.clone()))));
    let svc1 = AuthService::new(
        AuthConfig::default(),
        store1,
        Arc::new(MemoryAuthStore::new()),
        Arc::new(MemoryAuthStore::new()),
        audit1,
    )
    .with_kz_eds(kz_global_cfg, Arc::clone(&verifier) as Arc<dyn KzEdsVerifier>);

    let ch1 = svc1.kz_ncalayer_challenge().await.unwrap();
    let issued1 = svc1.kz_ncalayer_verify(&ch1.challenge_id, "bW9jay1jbXM=", &RequestContext::default()).await.unwrap();
    assert_eq!(issued1.principal.auth_method, AuthMethod::KzEds);
    assert_eq!(issued1.principal.amr, vec![Amr::KzEdsNcalayer]);
    assert_eq!(issued1.principal.attribute("iin"), None);
    assert_eq!(issued1.principal.attribute("bin"), None);

    // 2. Application-specific opt-in: opts in to `iin` & `bin` in Principal.attributes
    // and maps Principal -> fail-closed application AccessScope.
    let store2 = Arc::new(MemoryAuthStore::new());
    let audit2 = Arc::new(MemoryAuditSink::new());
    let mut u2 = UserRecord::new("u-app", "aset_kz", now_unix_secs());
    u2.attributes.insert("iin".into(), iin.clone());
    u2.attributes.insert("region_code".into(), "ALA".into());
    u2.groups.insert("BI_Finance".into());
    store2.create_user(u2).await.unwrap();

    let mut kz_app_cfg = KzConfig::new("demo-app", "https://bi.client.kz").with_iin_bin_attributes("iin", "bin");
    kz_app_cfg.allowed_bins.insert(bin.clone());
    assert!(kz_app_cfg.validate_production().is_ok());

    let svc2 = Arc::new(
        AuthService::new(
            AuthConfig::default(),
            Arc::clone(&store2) as Arc<dyn UserStore>,
            Arc::clone(&store2) as Arc<dyn unbatch_auth::SessionStore>,
            Arc::clone(&store2) as Arc<dyn unbatch_auth::ChallengeStore>,
            Arc::clone(&audit2) as Arc<dyn unbatch_auth::AuditSink>,
        )
        .with_kz_eds(kz_app_cfg, verifier),
    );
    let app =
        auth_router(AuthHttpState::new(svc2, AuthHttpConfig::new().with_allowed_origins(["https://bi.client.kz"])));

    let ch_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/kz/ncalayer/challenge")
                .header(ORIGIN, "https://bi.client.kz")
                .header("x-requested-with", "fetch")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ch_resp.status(), StatusCode::OK);
    let ch: NcaLayerChallengeResponse = serde_json::from_str(&body_str(ch_resp).await).unwrap();

    let ver_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/kz/ncalayer/verify")
                .header("content-type", "application/json")
                .header(ORIGIN, "https://bi.client.kz")
                .header("x-requested-with", "fetch")
                .body(Body::from(json!({ "challenge_id": ch.challenge_id, "cms_b64": "bW9jay1jbXM=" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ver_resp.status(), StatusCode::OK);
    assert!(ver_resp.headers().get(SET_COOKIE).is_some());
    let principal: Principal = serde_json::from_str(&body_str(ver_resp).await).unwrap();
    assert_eq!(principal.attribute("iin"), Some(iin.as_str()));
    assert_eq!(principal.attribute("bin"), Some(bin.as_str()));

    // Application-side optional identity wrapper & fail-closed AccessScope mapping.
    let mut group_to_categories: BTreeMap<String, Vec<String>> = BTreeMap::new();
    group_to_categories.insert("BI_Finance".into(), vec!["budget".into(), "procurement".into()]);
    let mut allowed_categories = BTreeSet::new();
    for g in &principal.groups {
        if let Some(cats) = group_to_categories.get(g) {
            allowed_categories.extend(cats.iter().cloned());
        }
    }
    if let Some(region) = principal.attribute("region_code") {
        allowed_categories.insert(format!("region:{region}"));
    }
    assert!(allowed_categories.contains("budget"));
    assert!(allowed_categories.contains("region:ALA"));

    // Verify CEF audit formatting masks opt-in IIN when configured on the application formatter.
    let ok_ev = audit2
        .events()
        .into_iter()
        .find(|e| e.event_type == AuditEventType::AuthKzEdsOk)
        .expect("AUTH_KZ_EDS_OK must be emitted");
    let cef = CefFormatter::new("demo-app", "0.1")
        .with_custom_field(CefCustomField::new("iin", 2, "IIN", MaskPolicy::Last4))
        .format_cef(&ok_ev);
    assert!(cef.contains("AUTH_KZ_EDS_OK"));
    assert!(cef.contains(&format!("cs2=***{} cs2Label=IIN", &iin[8..])));
    assert!(!cef.contains(&iin));
}

#[tokio::test]
async fn kz_all_six_mandatory_negative_security_tests() {
    let iin = valid_iin("90010130012");
    let bin = valid_bin("24054000123");

    let store = Arc::new(MemoryAuthStore::new());
    let audit = Arc::new(MemoryAuditSink::new());
    let mut user = UserRecord::new("u-1", "aset", now_unix_secs());
    user.external_provider = Some(KZ_EXTERNAL_PROVIDER.into());
    user.external_sub = Some(format!("iin:{iin}"));
    store.create_user(user).await.unwrap();

    let mut cfg = KzConfig::new("demo-app", "https://bi.client.kz").with_iin_bin_attributes("iin", "bin");
    cfg.allowed_bins.insert(bin.clone());

    let mock = Arc::new(MockKzVerifier::accepting(sample_valid_cert(&iin, Some(bin.clone()))));
    let svc = AuthService::new(
        AuthConfig::default(),
        Arc::clone(&store) as Arc<dyn UserStore>,
        Arc::clone(&store) as Arc<dyn unbatch_auth::SessionStore>,
        Arc::clone(&store) as Arc<dyn unbatch_auth::ChallengeStore>,
        Arc::clone(&audit) as Arc<dyn unbatch_auth::AuditSink>,
    )
    .with_kz_eds(cfg.clone(), Arc::clone(&mock) as Arc<dyn KzEdsVerifier>);
    let ctx = RequestContext::new(Some("198.51.100.7".into()), None);

    // 1. Invalid IIN mod-11 checksum
    let mut bad_iin_cert = sample_valid_cert("900101300129", Some(bin.clone()));
    if unbatch_auth::providers::kz::iin_bin::is_valid_iin(&bad_iin_cert.iin) {
        bad_iin_cert.iin = "900101300128".into();
    }
    mock.set_behavior(MockKzBehavior::AcceptMatchingPayload(bad_iin_cert));
    let ch = svc.kz_ncalayer_challenge().await.unwrap();
    let err = svc.kz_ncalayer_verify(&ch.challenge_id, "Y21z", &ctx).await.unwrap_err();
    assert!(matches!(err, AuthError::KzEdsRejected { code: KzRejectCode::InvalidIinBin, .. }));

    // 2. Replayed challenge_id (must fail because challenge was atomically consumed above!)
    mock.set_behavior(MockKzBehavior::AcceptMatchingPayload(sample_valid_cert(&iin, Some(bin.clone()))));
    let err = svc.kz_ncalayer_verify(&ch.challenge_id, "Y21z", &ctx).await.unwrap_err();
    assert!(matches!(err, AuthError::KzEdsRejected { code: KzRejectCode::ChallengeExpiredOrReplayed, .. }));

    // 3. Payload mismatch / tampered origin in signed CMS payload
    let mut wrong_payload_cert = sample_valid_cert(&iin, Some(bin.clone()));
    wrong_payload_cert.payload_bytes = br#"{"v":1,"origin":"https://evil.example"}"#.to_vec();
    mock.set_behavior(MockKzBehavior::Accept(wrong_payload_cert));
    let ch = svc.kz_ncalayer_challenge().await.unwrap();
    let err = svc.kz_ncalayer_verify(&ch.challenge_id, "Y21z", &ctx).await.unwrap_err();
    assert!(matches!(err, AuthError::KzEdsRejected { code: KzRejectCode::PayloadMismatch, .. }));

    // 4. Expired certificate
    let mut expired_cert = sample_valid_cert(&iin, Some(bin.clone()));
    expired_cert.not_after = now_unix_secs() - 10;
    mock.set_behavior(MockKzBehavior::AcceptMatchingPayload(expired_cert));
    let ch = svc.kz_ncalayer_challenge().await.unwrap();
    let err = svc.kz_ncalayer_verify(&ch.challenge_id, "Y21z", &ctx).await.unwrap_err();
    assert!(matches!(err, AuthError::KzEdsRejected { code: KzRejectCode::CertificateExpired, .. }));

    // 5. SIGN certificate presented instead of AUTH certificate
    let mut sign_cert = sample_valid_cert(&iin, Some(bin.clone()));
    sign_cert.key_usage = KzCertUsage::Sign;
    mock.set_behavior(MockKzBehavior::AcceptMatchingPayload(sign_cert));
    let ch = svc.kz_ncalayer_challenge().await.unwrap();
    let err = svc.kz_ncalayer_verify(&ch.challenge_id, "Y21z", &ctx).await.unwrap_err();
    assert!(matches!(err, AuthError::KzEdsRejected { code: KzRejectCode::InvalidKeyUsage, .. }));

    // 6a. Revoked certificate reported by verifier
    mock.set_behavior(MockKzBehavior::Reject {
        code: KzRejectCode::CertificateRevoked,
        reason: "OCSP returned revoked".into(),
    });
    let ch = svc.kz_ncalayer_challenge().await.unwrap();
    let err = svc.kz_ncalayer_verify(&ch.challenge_id, "Y21z", &ctx).await.unwrap_err();
    assert!(matches!(err, AuthError::KzEdsRejected { code: KzRejectCode::CertificateRevoked, .. }));

    // 6b. Fail-closed when revocation_checked == false
    let mut unchecked_cert = sample_valid_cert(&iin, Some(bin.clone()));
    unchecked_cert.revocation_checked = false;
    mock.set_behavior(MockKzBehavior::AcceptMatchingPayload(unchecked_cert));
    let ch = svc.kz_ncalayer_challenge().await.unwrap();
    let err = svc.kz_ncalayer_verify(&ch.challenge_id, "Y21z", &ctx).await.unwrap_err();
    assert!(matches!(err, AuthError::KzEdsRejected { code: KzRejectCode::RevocationCheckFailed, .. }));

    // 7. Disallowed BIN rejected
    let other_bin = valid_bin("21014000999");
    mock.set_behavior(MockKzBehavior::AcceptMatchingPayload(sample_valid_cert(&iin, Some(other_bin))));
    let ch = svc.kz_ncalayer_challenge().await.unwrap();
    let err = svc.kz_ncalayer_verify(&ch.challenge_id, "Y21z", &ctx).await.unwrap_err();
    assert!(matches!(err, AuthError::KzEdsRejected { code: KzRejectCode::BinNotAllowed, .. }));

    // Every failure must have emitted AUTH_KZ_EDS_FAIL in audit (and format cleanly as CEF)!
    let fail_events: Vec<_> =
        audit.events().into_iter().filter(|e| e.event_type == AuditEventType::AuthKzEdsFail).collect();
    assert_eq!(fail_events.len(), 8);
    let cef = CefFormatter::new("demo-app", "0.1").format_cef(&fail_events[0]);
    assert!(cef.contains("AUTH_KZ_EDS_FAIL"));

    // Production config validator rejects DisabledForTests!
    let mut dev_cfg = cfg;
    dev_cfg.revocation_mode = RevocationMode::DisabledForTests;
    assert!(dev_cfg.validate_production().is_err());
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "end-to-end eGov Mobile QR flow and hijack defense test")]
async fn kz_egov_qr_end_to_end_and_hijack_defense() {
    let iin = valid_iin("91051540023");
    let store = Arc::new(MemoryAuthStore::new());
    let audit = Arc::new(MemoryAuditSink::new());

    let mut cfg = KzConfig::new("demo-app", "https://bi.client.kz");
    cfg.account_binding = KzAccountBinding::AutoProvision { default_role: "portal_viewer".into() };
    let mock = Arc::new(MockKzVerifier::accepting(sample_valid_cert(&iin, None)));

    let svc = Arc::new(
        AuthService::new(
            AuthConfig::default(),
            Arc::clone(&store) as Arc<dyn UserStore>,
            Arc::clone(&store) as Arc<dyn unbatch_auth::SessionStore>,
            Arc::clone(&store) as Arc<dyn unbatch_auth::ChallengeStore>,
            Arc::clone(&audit) as Arc<dyn unbatch_auth::AuditSink>,
        )
        .with_kz_eds(cfg, mock),
    );
    let app = auth_router(AuthHttpState::new(
        svc,
        AuthHttpConfig::new().with_allow_any_origin_insecure(true).with_require_csrf_header(false),
    ));

    // 1. Browser calls POST /auth/kz/egov-qr/init
    let init_resp = app
        .clone()
        .oneshot(Request::builder().method(Method::POST).uri("/auth/kz/egov-qr/init").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(init_resp.status(), StatusCode::OK);
    let init: EgovQrInitResponse = serde_json::from_str(&body_str(init_resp).await).unwrap();
    assert!(init.qr_uri.starts_with("mobileSign:https://bi.client.kz/auth/kz/egov-qr/"));
    // Zero-secret Debug: exchange_token must NEVER appear in Debug output.
    assert!(!format!("{init:?}").contains(init.exchange_token.expose()));

    // 2. eGov Mobile fetches /meta and /data
    let meta_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/auth/kz/egov-qr/{}/meta", init.session_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(meta_resp.status(), StatusCode::OK);
    let _meta: EgovQrMetaResponse = serde_json::from_str(&body_str(meta_resp).await).unwrap();

    let data_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/auth/kz/egov-qr/{}/data", init.session_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(data_resp.status(), StatusCode::OK);
    let data: EgovQrDataResponse = serde_json::from_str(&body_str(data_resp).await).unwrap();
    assert_eq!(data.sign_method, "CMS_WITH_DATA");
    assert_eq!(data.documents_to_sign.len(), 1);

    // 3. eGov Mobile submits signed CMS via PUT /data
    let put_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/auth/kz/egov-qr/{}/data", init.session_id))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "documentsToSign": [{
                            "id": 1,
                            "document": {
                                "file": { "mime": "@file/json", "data": "bW9jay1lZ292LWNtcw==" }
                            }
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::OK);

    // 4. Browser polls /status -> Verified
    let st_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/auth/kz/egov-qr/{}/status", init.session_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let st: EgovQrStatusResponse = serde_json::from_str(&body_str(st_resp).await).unwrap();
    assert_eq!(st.status, EgovQrStatus::Verified);

    // 5. Attacker attempting /exchange with wrong exchange_token -> 401 AND does NOT destroy session!
    let hijack_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/auth/kz/egov-qr/{}/exchange", init.session_id))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"exchange_token":"stolen-guess"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hijack_resp.status(), StatusCode::UNAUTHORIZED);

    // 6. Legitimate browser exchanges with its bound exchange_token -> 200 OK + session cookie!
    let ex_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/auth/kz/egov-qr/{}/exchange", init.session_id))
                .header("content-type", "application/json")
                .body(Body::from(json!({ "exchange_token": init.exchange_token.expose() }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ex_resp.status(), StatusCode::OK);
    assert!(ex_resp.headers().get(SET_COOKIE).is_some());
    let principal: Principal = serde_json::from_str(&body_str(ex_resp).await).unwrap();
    assert_eq!(principal.amr, vec![Amr::KzEdsEgovQr]);
    assert!(principal.has_role("portal_viewer"));

    // 7. Replaying /exchange a second time -> 401!
    let replay_ex = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/auth/kz/egov-qr/{}/exchange", init.session_id))
                .header("content-type", "application/json")
                .body(Body::from(json!({ "exchange_token": init.exchange_token.expose() }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_ex.status(), StatusCode::UNAUTHORIZED);
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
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

fn der_oid(arcs: &[u64]) -> Vec<u8> {
    let mut body = vec![u8::try_from(arcs[0] * 40 + arcs[1]).unwrap()];
    for &arc in &arcs[2..] {
        let mut buf = Vec::new();
        let mut v = arc;
        buf.push(u8::try_from(v & 0x7f).unwrap());
        v >>= 7;
        while v > 0 {
            buf.push(u8::try_from(v & 0x7f).unwrap() | 0x80);
            v >>= 7;
        }
        buf.reverse();
        body.extend_from_slice(&buf);
    }
    der_tlv(0x06, &body)
}

fn der_rdn(oid: &[u64], value: &str) -> Vec<u8> {
    let mut ava = der_oid(oid);
    ava.extend_from_slice(&der_tlv(0x0C, value.as_bytes()));
    der_tlv(0x31, &der_tlv(0x30, &ava))
}

fn build_synthetic_nca_cert(
    serial: &[u8],
    iin: &str,
    bin: Option<&str>,
    cn: &str,
    auth_cert: bool,
    ski: Option<&[u8]>,
) -> Vec<u8> {
    let mut tbs = Vec::new();
    tbs.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x02, &[0x02]))); // v3
    tbs.extend_from_slice(&der_tlv(0x02, serial)); // serial
    tbs.extend_from_slice(&der_tlv(0x30, &der_oid(&[1, 2, 840, 113_549, 1, 1, 11]))); // sigAlg
    tbs.extend_from_slice(&der_tlv(0x30, &der_rdn(&[2, 5, 4, 3], "NCA RK GOST 2022"))); // issuer
    let mut val = der_tlv(0x17, b"250101000000Z");
    val.extend_from_slice(&der_tlv(0x17, b"300101000000Z"));
    tbs.extend_from_slice(&der_tlv(0x30, &val)); // validity
    let mut subj = Vec::new();
    subj.extend_from_slice(&der_rdn(&[2, 5, 4, 3], cn));
    subj.extend_from_slice(&der_rdn(&[2, 5, 4, 5], &format!("IIN{iin}")));
    if let Some(b) = bin {
        subj.extend_from_slice(&der_rdn(&[2, 5, 4, 11], &format!("BIN{b}")));
    }
    tbs.extend_from_slice(&der_tlv(0x30, &subj));
    tbs.extend_from_slice(&der_tlv(0x30, &[])); // spki
    let mut exts = Vec::new();
    if let Some(ski_bytes) = ski {
        let mut ski_ext = der_oid(&[2, 5, 29, 14]);
        ski_ext.extend_from_slice(&der_tlv(0x04, &der_tlv(0x04, ski_bytes)));
        exts.extend_from_slice(&der_tlv(0x30, &ski_ext));
    }
    if auth_cert {
        let mut ku = der_oid(&[2, 5, 29, 15]);
        ku.extend_from_slice(&der_tlv(0x04, &der_tlv(0x03, &[0x07, 0x80])));
        exts.extend_from_slice(&der_tlv(0x30, &ku));
        let mut eku = der_oid(&[2, 5, 29, 37]);
        eku.extend_from_slice(&der_tlv(0x04, &der_tlv(0x30, &der_oid(&[1, 3, 6, 1, 5, 5, 7, 3, 2]))));
        exts.extend_from_slice(&der_tlv(0x30, &eku));
    } else {
        let mut ku = der_oid(&[2, 5, 29, 15]);
        ku.extend_from_slice(&der_tlv(0x04, &der_tlv(0x03, &[0x06, 0xC0])));
        exts.extend_from_slice(&der_tlv(0x30, &ku));
    }
    tbs.extend_from_slice(&der_tlv(0xA3, &der_tlv(0x30, &exts)));

    let mut cert = der_tlv(0x30, &tbs);
    cert.extend_from_slice(&der_tlv(0x30, &der_oid(&[1, 2, 840, 113_549, 1, 1, 11])));
    cert.extend_from_slice(&der_tlv(0x03, &[0x00, 0x01]));
    der_tlv(0x30, &cert)
}

fn build_synthetic_signer_info_serial(serial: &[u8]) -> Vec<u8> {
    let mut si = Vec::new();
    si.extend_from_slice(&der_tlv(0x02, &[0x01]));
    let mut ias = der_tlv(0x30, &der_rdn(&[2, 5, 4, 3], "NCA RK GOST 2022"));
    ias.extend_from_slice(&der_tlv(0x02, serial));
    si.extend_from_slice(&der_tlv(0x30, &ias));
    si.extend_from_slice(&der_tlv(0x30, &der_oid(&[2, 16, 840, 1, 101, 3, 4, 2, 1])));
    si.extend_from_slice(&der_tlv(0x30, &der_oid(&[1, 2, 840, 113_549, 1, 1, 11])));
    si.extend_from_slice(&der_tlv(0x04, &[0x01, 0x02]));
    der_tlv(0x30, &si)
}

fn build_synthetic_signer_info_ski(ski: &[u8]) -> Vec<u8> {
    let mut si = Vec::new();
    si.extend_from_slice(&der_tlv(0x02, &[0x03]));
    si.extend_from_slice(&der_tlv(0x80, ski));
    si.extend_from_slice(&der_tlv(0x30, &der_oid(&[2, 16, 840, 1, 101, 3, 4, 2, 1])));
    si.extend_from_slice(&der_tlv(0x30, &der_oid(&[1, 2, 840, 113_549, 1, 1, 11])));
    si.extend_from_slice(&der_tlv(0x04, &[0x01, 0x02]));
    der_tlv(0x30, &si)
}

fn build_synthetic_cms_multi(certs: &[&[u8]], signer_infos: &[&[u8]], attached_payload: Option<&[u8]>) -> String {
    let mut sd = Vec::new();
    sd.extend_from_slice(&der_tlv(0x02, &[0x01]));
    sd.extend_from_slice(&der_tlv(0x31, &[]));
    let mut encap = der_oid(&[1, 2, 840, 113_549, 1, 7, 1]);
    if let Some(payload) = attached_payload {
        encap.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x04, payload)));
    }
    sd.extend_from_slice(&der_tlv(0x30, &encap));
    let mut all_certs = Vec::new();
    for c in certs {
        all_certs.extend_from_slice(c);
    }
    sd.extend_from_slice(&der_tlv(0xA0, &all_certs));
    let mut all_sis = Vec::new();
    for si in signer_infos {
        all_sis.extend_from_slice(si);
    }
    sd.extend_from_slice(&der_tlv(0x31, &all_sis));

    let mut ci = der_oid(&[1, 2, 840, 113_549, 1, 7, 2]);
    ci.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x30, &sd)));
    BASE64_STD.encode(der_tlv(0x30, &ci))
}

fn build_synthetic_nca_cms(iin: &str, bin: Option<&str>, auth_cert: bool, attached_payload: Option<&[u8]>) -> String {
    let serial = [0x00, 0xde, 0xad, 0xbe, 0xef, 0x01];
    let cert_der = build_synthetic_nca_cert(&serial, iin, bin, "ИВАНОВ ИВАН", auth_cert, None);
    let si = build_synthetic_signer_info_serial(&serial);
    build_synthetic_cms_multi(&[&cert_der], &[&si], attached_payload)
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "end-to-end OpenNCALayer HTTP verifier roundtrip and rejection test")]
async fn openncalayer_oncl_server_http_verifier_roundtrip_and_rejection() {
    #[derive(Clone)]
    struct MockOncl {
        expected_token: String,
        expected_host: String,
        revoked: Arc<std::sync::atomic::AtomicBool>,
        expect_detached: Arc<std::sync::atomic::AtomicBool>,
    }

    #[expect(clippy::too_many_lines, reason = "mock oncl-server handler validating multipart request format")]
    async fn handle_ops(
        State(st): State<MockOncl>,
        headers: HeaderMap,
        body: axum::body::Bytes,
    ) -> (StatusCode, Json<Value>) {
        let auth = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
        let host = headers.get(HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
        if auth != format!("Bearer {}", st.expected_token) || host != st.expected_host {
            return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" })));
        }

        // Parse the metadata JSON part and enforce the REAL upstream `arynyklas/OpenNCALayer`
        // `validate_metadata` & `InspectTarget` wire invariants!
        let body_str = String::from_utf8_lossy(&body);
        let meta_marker = "Content-Type: application/json\r\n\r\n";
        let meta_start = body_str.find(meta_marker).expect("missing metadata json part") + meta_marker.len();
        let meta_end = body_str[meta_start..].find("\r\n--").expect("missing boundary after metadata") + meta_start;
        let meta: Value = serde_json::from_str(&body_str[meta_start..meta_end]).expect("valid metadata JSON");

        let items = meta["items"].as_array().expect("items array");
        let parts = meta["parts"].as_array().expect("parts array");
        // Least-privilege verify-only token contract: ALWAYS exactly 1 `verify` item (no unused `inspect` item!).
        assert_eq!(items.len(), 1, "oncl-server requests must send only the verify item");
        let first_profile = items[0]["operation"]["profile"].as_str().unwrap();
        assert!(first_profile == "cms" || first_profile == "xml_kalkan");

        // Enforce strict per-item part ownership and part-name uniqueness (mirrors oncl-server validate_metadata).
        let mut used_parts = BTreeSet::new();
        for item in items {
            let id = item["id"].as_str().unwrap();
            let op = &item["operation"];
            match op["kind"].as_str().unwrap() {
                "verify" => {
                    let profile = op["profile"].as_str().unwrap();
                    assert!(profile == "cms" || profile == "xml_kalkan");
                    let inp = op["input"].as_str().unwrap();
                    assert!(used_parts.insert(inp.to_owned()), "duplicate part input {inp}");
                    assert!(parts.iter().any(|p| p["name"] == inp && p["item_id"] == id && p["role"] == "document"));
                    if profile == "cms" {
                        let has_detached = op.get("detached").is_some();
                        assert_eq!(has_detached, st.expect_detached.load(std::sync::atomic::Ordering::Relaxed));
                    }
                    if let Some(det) = op.get("detached").and_then(Value::as_str) {
                        assert!(used_parts.insert(det.to_owned()), "duplicate detached part {det}");
                        assert!(
                            parts.iter().any(|p| p["name"] == det && p["item_id"] == id && p["role"] == "document")
                        );
                    }
                }
                other => panic!("unexpected operation kind (must be verify-only): {other}"),
            }
        }
        assert_eq!(used_parts.len(), parts.len());

        if st.revoked.load(std::sync::atomic::Ordering::Relaxed) {
            return (
                StatusCode::OK,
                Json(json!({
                    "type": "final",
                    "operation_id": 2,
                    "status": "completed",
                    "results": [{
                        "item_id": "verify",
                        "applied": "not_applied",
                        "result": {
                            "kind": "verification",
                            "profile": "cms",
                            "verdict": "Invalid",
                            "policy": "strict_online",
                            "checked_at_unix": now_unix_secs(),
                            "signers": [{
                                "signature": "Passed",
                                "chain": "Passed",
                                "validity": "Passed",
                                "revocation": "Failed",
                                "timestamp": "Unavailable",
                                "key_usage": "Passed",
                                "reasons": ["certificate revoked by OCSP"]
                            }]
                        }
                    }]
                })),
            );
        }

        let now = now_unix_secs();
        (
            StatusCode::OK,
            Json(json!({
                "type": "final",
                "operation_id": 1,
                "status": "completed",
                "results": [
                    {
                        "item_id": "verify",
                        "applied": "not_applied",
                        "result": {
                            "kind": "verification",
                            "profile": "cms",
                            "verdict": "Valid",
                            "policy": "strict_online",
                            "checked_at_unix": now,
                            "signers": [{
                                "signature": "Passed",
                                "chain": "Passed",
                                "validity": "Passed",
                                "revocation": "Passed",
                                "timestamp": "Unavailable",
                                "key_usage": "Passed",
                                "reasons": []
                            }]
                        }
                    },
                    {
                        "item_id": "inspect",
                        "applied": "not_applied",
                        "result": {
                            "kind": "inspection",
                            "target": "cms",
                            "bytes_in": 128,
                            "entries": [{
                                "subject_cn": "ИВАНОВ ИВАН",
                                "serial_hex": "deadbeef01",
                                "not_before_unix": now - 3600,
                                "not_after_unix": now + 3600
                            }]
                        }
                    }
                ]
            })),
        )
    }

    let iin = valid_iin("90010130012");
    let bin = valid_bin("24054000123");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let revoked_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let expect_detached = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let state = MockOncl {
        expected_token: "oncl-secret-token-xyz".into(),
        expected_host: "oncl.internal:13579".into(),
        revoked: Arc::clone(&revoked_flag),
        expect_detached: Arc::clone(&expect_detached),
    };
    let app = Router::new().route("/v1/operations", post(handle_ops)).with_state(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut cfg = OpenNcaLayerConfig::new(format!("http://{addr}"), SecretString::new("oncl-secret-token-xyz"));
    cfg.host_header = Some("oncl.internal:13579".into());
    assert!(!format!("{cfg:?}").contains("oncl-secret-token-xyz"));
    let verifier = OpenNcaLayerHttpVerifier::new(cfg).unwrap();

    let opts_auth = KzVerifyOptions::new(KzKeyUsagePolicy::AuthOnly, RevocationMode::Ocsp);
    let opts_sign = KzVerifyOptions::new(KzKeyUsagePolicy::SignOnly, RevocationMode::Ocsp);
    let opts_any = KzVerifyOptions::new(KzKeyUsagePolicy::Any, RevocationMode::Ocsp);

    // 1. Attached AUTH CMS (NCALayer / eGov Mobile CMS_WITH_DATA): must NOT send `detached`,
    // must extract actual encapsulated payload, and parse real X.509 AUTH EKU & Subject DN.
    let attached_auth_cms = build_synthetic_nca_cms(&iin, Some(&bin), true, Some(b"{\"v\":1,\"real\":true}"));
    let cert = verifier.verify_cms(&attached_auth_cms, b"{\"v\":1,\"real\":true}", opts_auth).await.unwrap();
    assert_eq!(cert.iin, iin);
    assert_eq!(cert.bin.as_deref(), Some(bin.as_str()));
    assert_eq!(cert.cert_serial, "deadbeef01");
    assert_eq!(cert.key_usage, KzCertUsage::Auth);
    assert!(cert.revocation_checked);
    assert_eq!(cert.payload_bytes, b"{\"v\":1,\"real\":true}");

    // 2. Attached CMS whose encapsulated content differs from expected_payload MUST expose the REAL
    // encapsulated content (never silently echo expected_payload!) so challenge matching fails closed.
    let tampered_payload_cert =
        verifier.verify_cms(&attached_auth_cms, b"{\"v\":1,\"different\":true}", opts_auth).await.unwrap();
    assert_eq!(tampered_payload_cert.payload_bytes, b"{\"v\":1,\"real\":true}");

    // 3. SIGN-only certificate presented with policy=AuthOnly MUST be rejected with InvalidKeyUsage
    // (never blindly echo AuthOnly even when oncl-server returns signer.key_usage="Passed"!),
    // while policy=Any reports its real KzCertUsage::Sign usage.
    let attached_sign_cms = build_synthetic_nca_cms(&iin, Some(&bin), false, Some(b"{\"v\":1}"));
    let sign_err = verifier.verify_cms(&attached_sign_cms, b"{\"v\":1}", opts_auth).await.unwrap_err();
    assert!(matches!(sign_err, AuthError::KzEdsRejected { code: KzRejectCode::InvalidKeyUsage, .. }));
    let sign_cert = verifier.verify_cms(&attached_sign_cms, b"{\"v\":1}", opts_any).await.unwrap();
    assert_eq!(sign_cert.key_usage, KzCertUsage::Sign);

    // 3b. Decoy AUTH cert stuffed first in SignedData.certificates + real SIGN cert second,
    // while SignerInfo references the SIGN cert (by IssuerAndSerialNumber AND by [0] SKI):
    // verify_cms + AuthOnly MUST reject it (and NEVER select the decoy AUTH cert!).
    let decoy_auth_cert = build_synthetic_nca_cert(
        &[0x00, 0xde, 0xad, 0xbe, 0xef, 0x01], // matches mock `inspect` entry!
        &iin,
        Some(&bin),
        "ИВАНОВ ИВАН",
        true,
        Some(&[0xaa, 0xbb, 0xcc, 0xdd]),
    );
    let real_sign_cert = build_synthetic_nca_cert(
        &[0x22, 0x33, 0x44, 0x55],
        &iin,
        Some(&bin),
        "SIGNER REAL",
        false,
        Some(&[0x10, 0x20, 0x30, 0x40]),
    );

    let spoofed_cms_serial = build_synthetic_cms_multi(
        &[&decoy_auth_cert, &real_sign_cert],
        &[&build_synthetic_signer_info_serial(&[0x22, 0x33, 0x44, 0x55])],
        Some(b"{\"v\":1}"),
    );
    let err_spoof_serial = verifier.verify_cms(&spoofed_cms_serial, b"{\"v\":1}", opts_auth).await.unwrap_err();
    assert!(matches!(err_spoof_serial, AuthError::KzEdsRejected { code: KzRejectCode::InvalidKeyUsage, .. }));
    let any_spoof_serial = verifier.verify_cms(&spoofed_cms_serial, b"{\"v\":1}", opts_any).await.unwrap();
    assert_eq!(any_spoof_serial.cert_serial, "22334455");
    assert_eq!(any_spoof_serial.key_usage, KzCertUsage::Sign);

    let spoofed_cms_ski = build_synthetic_cms_multi(
        &[&decoy_auth_cert, &real_sign_cert],
        &[&build_synthetic_signer_info_ski(&[0x10, 0x20, 0x30, 0x40])],
        Some(b"{\"v\":1}"),
    );
    let err_spoof_ski = verifier.verify_cms(&spoofed_cms_ski, b"{\"v\":1}", opts_auth).await.unwrap_err();
    assert!(matches!(err_spoof_ski, AuthError::KzEdsRejected { code: KzRejectCode::InvalidKeyUsage, .. }));

    // 3c. CMS with empty signerInfos MUST fail closed (MalformedInput).
    let empty_si_cms = build_synthetic_cms_multi(&[&decoy_auth_cert], &[], Some(b"{\"v\":1}"));
    let err_empty_si = verifier.verify_cms(&empty_si_cms, b"{\"v\":1}", opts_auth).await.unwrap_err();
    assert!(matches!(err_empty_si, AuthError::KzEdsRejected { code: KzRejectCode::MalformedInput, .. }));

    // 3d. Forged AUTH cert reusing the exact same serial+issuer as the real SIGN cert MUST fail closed.
    let forged_dup_auth =
        build_synthetic_nca_cert(&[0x22, 0x33, 0x44, 0x55], &iin, Some(&bin), "FORGED DUP AUTH", true, None);
    let dup_cms = build_synthetic_cms_multi(
        &[&forged_dup_auth, &real_sign_cert],
        &[&build_synthetic_signer_info_serial(&[0x22, 0x33, 0x44, 0x55])],
        Some(b"{\"v\":1}"),
    );
    let err_dup = verifier.verify_cms(&dup_cms, b"{\"v\":1}", opts_auth).await.unwrap_err();
    assert!(matches!(err_dup, AuthError::KzEdsRejected { code: KzRejectCode::MalformedInput, .. }));

    // 4. Detached AUTH CMS: must send `detached: "payload"` and bind `payload` part to `verify`.
    expect_detached.store(true, std::sync::atomic::Ordering::Relaxed);
    let detached_auth_cms = build_synthetic_nca_cms(&iin, Some(&bin), true, None);
    let det_cert = verifier.verify_cms(&detached_auth_cms, b"{\"v\":1,\"det\":true}", opts_auth).await.unwrap();
    assert_eq!(det_cert.key_usage, KzCertUsage::Auth);
    assert_eq!(det_cert.payload_bytes, b"{\"v\":1,\"det\":true}");

    // 4b. XMLDSig spoofing defense via verify_xml:
    let decoy_b64 = BASE64_STD.encode(&decoy_auth_cert);
    let sign_b64 = BASE64_STD.encode(&real_sign_cert);
    let xml_comment_spoof = format!(
        "<doc><!-- <X509Certificate>{decoy_b64}</X509Certificate> -->\
         <payload><X509Certificate>{decoy_b64}</X509Certificate></payload>\
         <ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
         <ds:SignedInfo><ds:Reference URI=\"\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/></ds:Transforms></ds:Reference></ds:SignedInfo>\
         <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{sign_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature></doc>"
    );
    let xml_auth_err = verifier.verify_xml(&xml_comment_spoof, opts_auth).await.unwrap_err();
    assert!(matches!(xml_auth_err, AuthError::KzEdsRejected { code: KzRejectCode::InvalidKeyUsage, .. }));
    let xml_sign_ok = verifier.verify_xml(&xml_comment_spoof, opts_sign).await.unwrap();
    assert_eq!(xml_sign_ok.cert_serial, "22334455");
    assert_eq!(xml_sign_ok.key_usage, KzCertUsage::Sign);

    let xml_stuffed = format!(
        "<doc><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
         <ds:SignedInfo><ds:Reference URI=\"\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/></ds:Transforms></ds:Reference></ds:SignedInfo>\
         <ds:KeyInfo><ds:X509Data>\
         <ds:X509Certificate>{decoy_b64}</ds:X509Certificate>\
         <ds:X509Certificate>{sign_b64}</ds:X509Certificate>\
         </ds:X509Data></ds:KeyInfo></ds:Signature></doc>"
    );
    let xml_stuffed_err = verifier.verify_xml(&xml_stuffed, opts_auth).await.unwrap_err();
    assert!(matches!(xml_stuffed_err, AuthError::KzEdsRejected { code: KzRejectCode::MalformedInput, .. }));

    // 5. Flip mock oncl-server to revoked -> must return KzRejectCode::CertificateRevoked!
    revoked_flag.store(true, std::sync::atomic::Ordering::Relaxed);
    let err = verifier.verify_cms(&detached_auth_cms, b"{\"v\":1}", opts_auth).await.unwrap_err();
    assert!(matches!(err, AuthError::KzEdsRejected { code: KzRejectCode::CertificateRevoked, .. }));
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "end-to-end NCANode v3 CMS, XML, and OCSP fallback integration test")]
async fn ncanode_v3_openapi_cms_attached_replay_defense_xml_and_ocsp_fallback() {
    let iin = valid_iin("90010130012");
    let iin_cms = iin.clone();
    let iin_xml = iin.clone();
    let fail_ocsp_503 = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fail_ocsp_clone = Arc::clone(&fail_ocsp_503);
    let saw_crl_fallback = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_crl_clone = Arc::clone(&saw_crl_fallback);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new()
        .route(
            "/cms/verify",
            post(move |Json(req): Json<Value>| {
                let iin_inner = iin_cms.clone();
                let fail_ocsp = Arc::clone(&fail_ocsp_clone);
                let saw_crl = Arc::clone(&saw_crl_clone);
                async move {
                    let check_ocsp = req["checkOcsp"].as_bool().unwrap_or(false);
                    let check_crl = req["checkCrl"].as_bool().unwrap_or(false);
                    // OcspWithCrlFallback MUST NOT send both OCSP and CRL in the same request!
                    assert!(!(check_ocsp && check_crl), "must try OCSP first and CRL only on fallback");
                    if check_ocsp && fail_ocsp.load(std::sync::atomic::Ordering::Relaxed) {
                        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "message": "OCSP upstream timeout" })));
                    }
                    if check_crl {
                        saw_crl.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    // Real NCANode v3 CmsVerificationResponse NEVER contains `data`; it uses `keyUsage` (string) & `status`.
                    (
                        StatusCode::OK,
                        Json(json!({
                            "valid": true,
                            "signers": [{
                                "status": "VALID",
                                "certificates": [{
                                    "valid": true,
                                    "serialNumber": "998877",
                                    "notBefore": "2025-01-15T10:30:00Z",
                                    "notAfter": "2030-01-15T15:30:00+05:00",
                                    "keyUsage": "AUTH",
                                    "keyUser": ["INDIVIDUAL"],
                                    "subject": {
                                        "commonName": "TEST USER",
                                        "iin": iin_inner
                                    },
                                    "issuer": { "commonName": "NCA RK" },
                                    "revocations": [{ "revoked": false }]
                                }]
                            }]
                        })),
                    )
                }
            }),
        )
        .route(
            "/xml/verify",
            post(move || {
                let iin_inner = iin_xml.clone();
                async move {
                    // Real NCANode v3 XmlVerificationResponse: `signers` is CertificateInfo[] directly (no `certificates` wrapper!).
                    Json(json!({
                        "valid": true,
                        "signers": [{
                            "valid": true,
                            "serialNumber": "554433",
                            "notBefore": "2025-01-15T10:30:00Z",
                            "notAfter": "2030-01-15T15:30:00+05:00",
                            "keyUsage": "SIGN",
                            "keyUser": ["INDIVIDUAL"],
                            "subject": {
                                "commonName": "XML SIGNER",
                                "iin": iin_inner
                            },
                            "issuer": { "commonName": "NCA RK" },
                            "revocations": [{ "revoked": false }]
                        }]
                    }))
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let verifier = NcaNodeVerifier::new(NcaNodeConfig::new(format!("http://{addr}"))).unwrap();

    let opts_auth = KzVerifyOptions::new(KzKeyUsagePolicy::AuthOnly, RevocationMode::OcspWithCrlFallback);
    let opts_sign = KzVerifyOptions::new(KzKeyUsagePolicy::SignOnly, RevocationMode::OcspWithCrlFallback);

    // Attached CMS with encapsulated payload `"actual-old-payload"` MUST return `"actual-old-payload"`,
    // NEVER silently echo `"fresh-expected-challenge"`!
    let attached_cms = build_synthetic_nca_cms(&iin, None, true, Some(b"actual-old-payload"));
    let cert = verifier.verify_cms(&attached_cms, b"fresh-expected-challenge", opts_auth).await.unwrap();
    assert_eq!(cert.iin, iin);
    assert_eq!(cert.key_usage, KzCertUsage::Auth);
    assert!(cert.revocation_checked);
    assert_eq!(cert.payload_bytes, b"actual-old-payload");
    assert_eq!(cert.not_before, 1_736_937_000);
    assert_eq!(cert.not_after, 1_894_703_400);

    // Detached CMS returns expected_payload.
    let detached_cms = build_synthetic_nca_cms(&iin, None, true, None);
    let det = verifier.verify_cms(&detached_cms, b"expected-detached", opts_auth).await.unwrap();
    assert_eq!(det.payload_bytes, b"expected-detached");

    // Policy enforcement on NCANode: AUTH cert MUST be rejected under SignOnly!
    let policy_err = verifier.verify_cms(&detached_cms, b"expected-detached", opts_sign).await.unwrap_err();
    assert!(matches!(policy_err, AuthError::KzEdsRejected { code: KzRejectCode::InvalidKeyUsage, .. }));

    // Real NCANode v3 /xml/verify schema (flat `signers: CertificateInfo[]` + `keyUsage: "SIGN"`).
    let valid_enveloped_xml = r#"<doc><payload>1</payload><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature></doc>"#;
    let xml_cert = verifier.verify_xml(valid_enveloped_xml, opts_sign).await.unwrap();
    assert_eq!(xml_cert.iin, iin);
    assert_eq!(xml_cert.cert_serial, "554433");
    assert_eq!(xml_cert.key_usage, KzCertUsage::Sign);

    // OcspWithCrlFallback falls back to CRL when OCSP returns 503.
    fail_ocsp_503.store(true, std::sync::atomic::Ordering::Relaxed);
    let fallback_cert = verifier.verify_cms(&detached_cms, b"expected-detached", opts_auth).await.unwrap();
    assert_eq!(fallback_cert.iin, iin);
    assert!(saw_crl_fallback.load(std::sync::atomic::Ordering::Relaxed));
}

#[tokio::test]
async fn kz_bin_is_session_scoped_and_egov_qr_accepts_string_id_and_preserves_pending_on_503() {
    let iin = valid_iin("92031030045");
    let bin = valid_bin("24054000123");
    let store = Arc::new(MemoryAuthStore::new());
    let audit = Arc::new(MemoryAuditSink::new());

    let mut cfg = KzConfig::new("demo-app", "https://bi.client.kz").with_iin_bin_attributes("iin", "bin");
    cfg.account_binding = KzAccountBinding::AutoProvision { default_role: "viewer".into() };
    let mock = Arc::new(MockKzVerifier::accepting(sample_valid_cert(&iin, Some(bin.clone()))));
    let svc = AuthService::new(
        AuthConfig::default(),
        Arc::clone(&store) as Arc<dyn UserStore>,
        Arc::clone(&store) as Arc<dyn unbatch_auth::SessionStore>,
        Arc::clone(&store) as Arc<dyn unbatch_auth::ChallengeStore>,
        Arc::clone(&audit) as Arc<dyn unbatch_auth::AuditSink>,
    )
    .with_kz_eds(cfg, Arc::clone(&mock) as Arc<dyn KzEdsVerifier>);

    // 1. First login with org cert (BIN present) -> Principal has BIN, UserRecord does NOT persist ephemeral BIN!
    let ch1 = svc.kz_ncalayer_challenge().await.unwrap();
    let sess1 = svc.kz_ncalayer_verify(&ch1.challenge_id, "Y21z", &RequestContext::default()).await.unwrap();
    assert_eq!(sess1.principal.attribute("bin"), Some(bin.as_str()));
    let stored_user = store.find_by_id(&sess1.principal.user_id).await.unwrap().unwrap();
    assert_eq!(stored_user.attributes.get("bin"), None, "ephemeral BIN must not persist on UserRecord");

    // 2. Subsequent login with personal cert (BIN = None) -> Principal must NOT leak prior employer BIN!
    mock.set_behavior(MockKzBehavior::AcceptMatchingPayload(sample_valid_cert(&iin, None)));
    let ch2 = svc.kz_ncalayer_challenge().await.unwrap();
    let sess2 = svc.kz_ncalayer_verify(&ch2.challenge_id, "Y21z", &RequestContext::default()).await.unwrap();
    assert_eq!(sess2.principal.attribute("bin"), None);

    // 3. eGov QR accepts string "id": "1" and malformed PUT (0 docs) does NOT flip Pending -> Rejected!
    let init = svc.kz_egov_qr_init("/auth").await.unwrap();
    let bad_put: unbatch_auth::providers::kz::egov_qr::EgovQrPutDataRequest =
        serde_json::from_value(json!({ "documentsToSign": [] })).unwrap();
    let err = svc.kz_egov_qr_put_data(&init.session_id, bad_put, &RequestContext::default()).await.unwrap_err();
    assert!(matches!(err, AuthError::KzEdsRejected { code: KzRejectCode::MalformedInput, .. }));
    assert_eq!(svc.kz_egov_qr_status(&init.session_id).await.unwrap().status, EgovQrStatus::Pending);

    let str_id_put: unbatch_auth::providers::kz::egov_qr::EgovQrPutDataRequest = serde_json::from_value(json!({
        "documentsToSign": [{
            "id": "1",
            "document": { "file": { "mime": "@file/json", "data": "Y21z" } }
        }]
    }))
    .unwrap();
    let st = svc.kz_egov_qr_put_data(&init.session_id, str_id_put, &RequestContext::default()).await.unwrap();
    assert_eq!(st, EgovQrStatus::Verified);

    // Invalid exchange_token must emit AUTH_KZ_EDS_FAIL!
    let bad_ex = svc.kz_egov_qr_exchange(&init.session_id, "wrong-token", &RequestContext::default()).await;
    assert!(bad_ex.is_err());
    assert!(audit.events().iter().any(|e| e.event_type == AuditEventType::AuthKzEdsFail
        && e.reason.as_deref() == Some("egov_qr_invalid_exchange_token")));
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "end-to-end KZ EDS lockout and XMLDSig XSW/DTD rejection test")]
async fn kz_eds_enforces_locked_until_and_http_verifiers_reject_xmldsig_xsw_and_dtd() {
    let iin = valid_iin("91051540023");
    let store = Arc::new(MemoryAuthStore::new());
    let audit = Arc::new(MemoryAuditSink::new());
    let now = now_unix_secs();

    let mut user = UserRecord::new("u-kz-lock", "kz_locked_user", now);
    user.external_provider = Some("kz_eds".into());
    user.external_sub = Some(format!("iin:{iin}"));
    user.locked_until = Some(now + 600);
    store.create_user(user).await.unwrap();

    let mut cfg = KzConfig::new("demo-app", "https://bi.client.kz");
    cfg.account_binding = KzAccountBinding::StrictExisting;
    let mock = Arc::new(MockKzVerifier::accepting(sample_valid_cert(&iin, None)));
    let svc = AuthService::new(
        AuthConfig::default(),
        Arc::clone(&store) as Arc<dyn UserStore>,
        Arc::clone(&store) as Arc<dyn unbatch_auth::SessionStore>,
        Arc::clone(&store) as Arc<dyn unbatch_auth::ChallengeStore>,
        Arc::clone(&audit) as Arc<dyn unbatch_auth::AuditSink>,
    )
    .with_kz_eds(cfg, mock);

    // 1. Locked user MUST be rejected on NCALayer verify with AccountLocked + AUTH_KZ_EDS_FAIL.
    let ch = svc.kz_ncalayer_challenge().await.unwrap();
    let err = svc.kz_ncalayer_verify(&ch.challenge_id, "Y21z", &RequestContext::default()).await.unwrap_err();
    assert!(matches!(err, AuthError::AccountLocked { .. }));
    assert!(
        audit
            .events()
            .iter()
            .any(|e| e.event_type == AuditEventType::AuthKzEdsFail && e.reason.as_deref() == Some("account_locked"))
    );

    // 2. Locked user MUST be rejected on eGov QR PUT /data with AccountLocked.
    let qr1 = svc.kz_egov_qr_init("/auth").await.unwrap();
    let put_body: unbatch_auth::providers::kz::egov_qr::EgovQrPutDataRequest = serde_json::from_value(json!({
        "documentsToSign": [{
            "id": 1,
            "document": { "file": { "mime": "@file/json", "data": "Y21z" } }
        }]
    }))
    .unwrap();
    let put_err =
        svc.kz_egov_qr_put_data(&qr1.session_id, put_body.clone(), &RequestContext::default()).await.unwrap_err();
    assert!(matches!(put_err, AuthError::AccountLocked { .. }));
    assert_eq!(svc.kz_egov_qr_status(&qr1.session_id).await.unwrap().status, EgovQrStatus::Rejected);

    // 3. Unlock for PUT /data, then lock BEFORE /exchange -> /exchange MUST reject with AccountLocked!
    let mut u = store.find_by_id("u-kz-lock").await.unwrap().unwrap();
    u.locked_until = None;
    store.update_user(u).await.unwrap();

    let qr2 = svc.kz_egov_qr_init("/auth").await.unwrap();
    assert_eq!(
        svc.kz_egov_qr_put_data(&qr2.session_id, put_body, &RequestContext::default()).await.unwrap(),
        EgovQrStatus::Verified
    );

    let mut u_locked = store.find_by_id("u-kz-lock").await.unwrap().unwrap();
    u_locked.locked_until = Some(now + 600);
    store.update_user(u_locked).await.unwrap();

    let ex_err = svc
        .kz_egov_qr_exchange(&qr2.session_id, qr2.exchange_token.expose(), &RequestContext::default())
        .await
        .unwrap_err();
    assert!(matches!(ex_err, AuthError::AccountLocked { .. }));

    // 4. Both NcaNodeVerifier and OpenNcaLayerHttpVerifier MUST reject DTD/XXE and XSW XML locally
    //    (even without reaching any HTTP server)!
    let ncanode = NcaNodeVerifier::new(NcaNodeConfig::new("http://127.0.0.1:1")).unwrap();
    let oncl =
        OpenNcaLayerHttpVerifier::new(OpenNcaLayerConfig::new("http://127.0.0.1:1", SecretString::new("tok"))).unwrap();

    let cert_der = build_synthetic_nca_cert(&[0x01, 0x02], &iin, None, "TEST", false, None);
    let cert_b64 = BASE64_STD.encode(&cert_der);
    let xsw_cases = [
        // DTD / XXE
        format!(
            "<!DOCTYPE doc [<!ENTITY x \"boom\">]><doc><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
             <ds:SignedInfo><ds:Reference URI=\"\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/></ds:Transforms></ds:Reference></ds:SignedInfo>\
             <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature></doc>"
        ),
        // Nested <ds:Signature> (not direct child of root)
        format!(
            "<doc><wrapper><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
             <ds:SignedInfo><ds:Reference URI=\"\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/></ds:Transforms></ds:Reference></ds:SignedInfo>\
             <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature></wrapper></doc>"
        ),
        // Reference URI targets non-root element
        format!(
            "<doc><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
             <ds:SignedInfo><ds:Reference URI=\"#decoy\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/></ds:Transforms></ds:Reference></ds:SignedInfo>\
             <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature></doc>"
        ),
        // Missing enveloped-signature transform
        format!(
            "<doc><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
             <ds:SignedInfo><ds:Reference URI=\"\"/></ds:SignedInfo>\
             <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature></doc>"
        ),
        // Duplicate-ID XSW (#5/#6)
        format!(
            "<doc Id=\"root1\"><evil/><nested><doc Id=\"root1\"><good/></doc></nested>\
             <ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
             <ds:SignedInfo><ds:Reference URI=\"#root1\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/></ds:Transforms></ds:Reference></ds:SignedInfo>\
             <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature></doc>"
        ),
        // Disallowed XPath filter transform alongside enveloped-signature
        format!(
            "<doc><payload>1</payload><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
             <ds:SignedInfo><ds:Reference URI=\"\"><ds:Transforms>\
             <ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/>\
             <ds:Transform Algorithm=\"http://www.w3.org/TR/1999/REC-xpath-19991116\"><ds:XPath>self::none</ds:XPath></ds:Transform>\
             </ds:Transforms></ds:Reference></ds:SignedInfo>\
             <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature></doc>"
        ),
    ];

    let opts_sign = KzVerifyOptions::new(KzKeyUsagePolicy::SignOnly, RevocationMode::Ocsp);
    for bad_xml in &xsw_cases {
        let e_ncanode = ncanode.verify_xml(bad_xml, opts_sign).await.unwrap_err();
        assert!(
            matches!(e_ncanode, AuthError::KzEdsRejected { code: KzRejectCode::MalformedInput, .. }),
            "NcaNodeVerifier must reject XSW/DTD XML locally, got {e_ncanode:?}"
        );
        let e_oncl = oncl.verify_xml(bad_xml, opts_sign).await.unwrap_err();
        assert!(
            matches!(e_oncl, AuthError::KzEdsRejected { code: KzRejectCode::MalformedInput, .. }),
            "OpenNcaLayerHttpVerifier must reject XSW/DTD XML locally, got {e_oncl:?}"
        );
    }
}

#[tokio::test]
async fn egov_qr_multi_poll_uses_dedicated_polling_limiter_without_exhausting_login_limiter() {
    use unbatch_auth::http_axum::ClientIpSource;

    let iin = valid_iin("91051540023");
    let store = Arc::new(MemoryAuthStore::new());
    let audit = Arc::new(MemoryAuditSink::new());

    let mut auth_cfg = AuthConfig::default();
    auth_cfg.rate_limit = unbatch_auth::RateLimitConfig::default().with_ip_limit(5, 600).with_polling_limit(60, 60);

    let mut kz_cfg = KzConfig::new("demo-app", "https://bi.client.kz");
    kz_cfg.account_binding = KzAccountBinding::AutoProvision { default_role: "viewer".into() };
    let mock = Arc::new(MockKzVerifier::accepting(sample_valid_cert(&iin, None)));

    let svc = Arc::new(
        AuthService::new(
            auth_cfg,
            Arc::clone(&store) as Arc<dyn UserStore>,
            Arc::clone(&store) as Arc<dyn unbatch_auth::SessionStore>,
            Arc::clone(&store) as Arc<dyn unbatch_auth::ChallengeStore>,
            Arc::clone(&audit) as Arc<dyn unbatch_auth::AuditSink>,
        )
        .with_kz_eds(kz_cfg, mock),
    );
    let app = auth_router(AuthHttpState::new(
        svc,
        AuthHttpConfig::new()
            .with_allow_any_origin_insecure(true)
            .with_require_csrf_header(false)
            .with_client_ip_source(ClientIpSource::TrustedProxyHops(1)),
    ));

    let client_ip = "198.51.100.77";
    let init_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/kz/egov-qr/init")
                .header("x-forwarded-for", client_ip)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(init_resp.status(), StatusCode::OK);
    let init: EgovQrInitResponse = serde_json::from_str(&body_str(init_resp).await).unwrap();

    // Perform 35 rapid status polls (far above max_attempts_per_ip=5!) -> ALL must return 200 OK!
    for i in 0..35 {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/auth/kz/egov-qr/{}/status", init.session_id))
                    .header("x-forwarded-for", client_ip)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "poll #{i} must not hit login rate limit");
    }

    // Complete PUT /data + POST /exchange from the SAME IP -> must still succeed (login limiter not exhausted!).
    let put_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/auth/kz/egov-qr/{}/data", init.session_id))
                .header("content-type", "application/json")
                .header("x-forwarded-for", client_ip)
                .body(Body::from(
                    json!({
                        "documentsToSign": [{
                            "id": 1,
                            "document": { "file": { "mime": "@file/json", "data": "bW9jaw==" } }
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::OK);

    let ex_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/auth/kz/egov-qr/{}/exchange", init.session_id))
                .header("content-type", "application/json")
                .header("x-forwarded-for", client_ip)
                .body(Body::from(json!({ "exchange_token": init.exchange_token.expose() }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ex_resp.status(), StatusCode::OK, "exchange must succeed after 35 status polls");
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end NCANode suspended cert, document signing, and step-up toggles test"
)]
async fn ncanode_negative_crl_fallback_on_suspended_and_doc_signing_and_step_up_toggles() {
    let iin = valid_iin("90010130012");
    let saw_crl = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_crl_srv = Arc::clone(&saw_crl);
    let iin_srv = iin.clone();

    // 1. Mock NCANode returning SUSPENDED on OCSP -> OcspWithCrlFallback MUST NOT fall back to CRL!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let nca_app = Router::new().route(
        "/cms/verify",
        post(move |Json(req): Json<Value>| {
            let saw_crl = Arc::clone(&saw_crl_srv);
            let iin_inner = iin_srv.clone();
            async move {
                if req["checkCrl"].as_bool().unwrap_or(false) {
                    saw_crl.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                Json(json!({
                    "valid": false,
                    "signers": [{
                        "status": "SUSPENDED",
                        "certificates": [{
                            "valid": false,
                            "serialNumber": "112233",
                            "notBefore": "2025-01-15T10:30:00Z",
                            "notAfter": "2030-01-15T15:30:00+05:00",
                            "keyUsage": "AUTH",
                            "subject": { "commonName": "", "iin": "", "dn": format!("CN=FALLBACK USER,SERIALNUMBER=IIN{iin_inner}") },
                            "issuer": { "commonName": "NCA RK" },
                            "revocations": [{ "revoked": true, "reason": "certificateHold" }]
                        }]
                    }]
                }))
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, nca_app).await;
    });

    let ncanode = NcaNodeVerifier::new(NcaNodeConfig::new(format!("http://{addr}"))).unwrap();
    let cms = build_synthetic_nca_cms(&iin, None, true, None);
    let err = ncanode
        .verify_cms(
            &cms,
            b"payload",
            KzVerifyOptions::new(KzKeyUsagePolicy::AuthOnly, RevocationMode::OcspWithCrlFallback),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::KzEdsRejected { code: KzRejectCode::CertificateRevoked, .. }));
    assert!(!saw_crl.load(std::sync::atomic::Ordering::Relaxed), "SUSPENDED/REVOKED must never fall back to CRL");

    // 2. Document signature verification (`SignOnly`), `step_up_kz_ncalayer`, and `enable_egov_qr = false`.
    let store = Arc::new(MemoryAuthStore::new());
    let audit = Arc::new(MemoryAuditSink::new());
    let mut user = UserRecord::new("u-doc", "doc_user", now_unix_secs());
    user.external_provider = Some(KZ_EXTERNAL_PROVIDER.into());
    user.external_sub = Some(format!("iin:{iin}"));
    store.create_user(user).await.unwrap();

    let mut kz_cfg = KzConfig::new("demo-app", "https://bi.client.kz").with_egov_qr_enabled(false);
    kz_cfg.account_binding = KzAccountBinding::StrictExisting;
    let mock = Arc::new(MockKzVerifier::accepting(sample_valid_cert(&iin, None)));
    let svc = Arc::new(
        AuthService::new(
            AuthConfig::default(),
            Arc::clone(&store) as Arc<dyn UserStore>,
            Arc::clone(&store) as Arc<dyn unbatch_auth::SessionStore>,
            Arc::clone(&store) as Arc<dyn unbatch_auth::ChallengeStore>,
            Arc::clone(&audit) as Arc<dyn unbatch_auth::AuditSink>,
        )
        .with_kz_eds(kz_cfg, Arc::clone(&mock) as Arc<dyn KzEdsVerifier>),
    );
    let ctx = RequestContext::new(Some("10.0.0.5".into()), None);

    // AUTH-only cert rejected by verify_kz_document_signature (SignOnly)!
    let doc_err = svc.verify_kz_document_signature("Y21z", b"contract-pdf-hash", &ctx).await.unwrap_err();
    assert!(matches!(doc_err, AuthError::KzEdsRejected { code: KzRejectCode::InvalidKeyUsage, .. }));

    // SIGN cert accepted by verify_kz_document_signature!
    let mut sign_cert = sample_valid_cert(&iin, None);
    sign_cert.key_usage = KzCertUsage::Sign;
    mock.set_behavior(MockKzBehavior::AcceptMatchingPayload(sign_cert));
    let doc_ok = svc.verify_kz_document_signature("Y21z", b"contract-pdf-hash", &ctx).await.unwrap();
    assert_eq!(doc_ok.iin, iin);
    assert_eq!(doc_ok.key_usage, KzCertUsage::Sign);

    // Step-up NCALayer elevates an existing session atomically and sets amr_verified_at[KzEdsNcalayer]!
    mock.set_behavior(MockKzBehavior::AcceptMatchingPayload(sample_valid_cert(&iin, None)));
    let doc_user = store.find_by_id("u-doc").await.unwrap().unwrap();
    let initial = svc
        .issue_session(&doc_user, AuthMethod::Local, vec![Amr::Pwd], "u-doc".into(), BTreeMap::new(), &ctx)
        .await
        .unwrap();
    assert!(!initial.principal.has_recent_amr(Amr::KzEdsNcalayer, now_unix_secs(), 60));
    let step_ch = svc.kz_ncalayer_challenge().await.unwrap();
    let elevated = svc.step_up_kz_ncalayer(&initial.principal, &step_ch.challenge_id, "Y21z", &ctx).await.unwrap();
    assert_ne!(elevated.session.session_id, initial.session.session_id);
    assert!(elevated.principal.has_recent_amr(Amr::KzEdsNcalayer, now_unix_secs(), 60));
    assert!(svc.authenticate_session_token(initial.token.expose()).await.is_err());

    // `enable_egov_qr = false` disables eGov QR endpoints while keeping NCALayer enabled.
    assert!(!svc.active_providers().kz_egov_qr);
    assert!(svc.active_providers().kz_ncalayer);
    let app = auth_router(AuthHttpState::new(
        svc,
        AuthHttpConfig::new().with_allow_any_origin_insecure(true).with_require_csrf_header(false),
    ));
    let disabled_qr = app
        .oneshot(Request::builder().method(Method::POST).uri("/auth/kz/egov-qr/init").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(disabled_qr.status(), StatusCode::FORBIDDEN);

    // 3. Cross-crate Kalkan IPC wire contract: KzVerifiedCert serializes `payload_bytes` as Base64 string!
    let mut with_payload = sample_valid_cert(&iin, None);
    with_payload.payload_bytes = b"hello-wire".to_vec();
    let json_val = serde_json::to_value(&with_payload).unwrap();
    assert_eq!(json_val["payload_bytes"], Value::String(BASE64_STD.encode(b"hello-wire")));
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end personal cert BIN isolation and eGov QR stale verifying reclaim test"
)]
async fn kz_personal_cert_session_refresh_never_leaks_stale_user_bin_and_egov_qr_reclaims_stale_verifying() {
    use async_trait::async_trait;

    struct FailingAuditSink;
    #[async_trait]
    impl AuditSink for FailingAuditSink {
        async fn emit(&self, _event: AuditEvent) -> Result<(), AuthError> {
            Err(AuthError::storage("audit sink down"))
        }
    }
    use unbatch_auth::{AuditEvent, AuditSink, ChallengeStore};

    let iin = valid_iin("92031030045");
    let stale_bin = valid_bin("24054000123");
    let org_bin = valid_bin("21014000999");

    let store = Arc::new(MemoryAuthStore::new());
    let audit = Arc::new(MemoryAuditSink::new());
    let now = now_unix_secs();

    // Pre-existing user with a stale persisted `bin` on `UserRecord.attributes`.
    let mut user = UserRecord::new("u-stale-bin", "stale_bin_user", now);
    user.external_provider = Some(KZ_EXTERNAL_PROVIDER.into());
    user.external_sub = Some(format!("iin:{iin}"));
    user.attributes.insert("bin".into(), stale_bin.clone());
    user.attributes.insert("region_code".into(), "AST".into());
    store.create_user(user).await.unwrap();

    let cfg = KzConfig::new("demo-app", "https://bi.client.kz").with_iin_bin_attributes("iin", "bin");
    let mock = Arc::new(MockKzVerifier::accepting(sample_valid_cert(&iin, None)));
    let svc = AuthService::new(
        AuthConfig::default(),
        Arc::clone(&store) as Arc<dyn UserStore>,
        Arc::clone(&store) as Arc<dyn unbatch_auth::SessionStore>,
        Arc::clone(&store) as Arc<dyn ChallengeStore>,
        Arc::clone(&audit) as Arc<dyn AuditSink>,
    )
    .with_kz_eds(cfg.clone(), Arc::clone(&mock) as Arc<dyn KzEdsVerifier>);

    // 1. Personal certificate login (cert.bin == None): BOTH initial Principal AND subsequent
    //    `authenticate_session_token` refresh MUST NOT leak stale persisted UserRecord `bin`!
    let ch1 = svc.kz_ncalayer_challenge().await.unwrap();
    let personal_sess = svc.kz_ncalayer_verify(&ch1.challenge_id, "Y21z", &RequestContext::default()).await.unwrap();
    assert_eq!(personal_sess.principal.attribute("bin"), None);
    let refreshed_personal = svc.authenticate_session_token(personal_sess.token.expose()).await.unwrap();
    assert_eq!(
        refreshed_personal.attribute("bin"),
        None,
        "authenticate_session_token must never leak stale persisted UserRecord bin onto personal KZ session"
    );
    assert_eq!(refreshed_personal.attribute("region_code"), Some("AST"));

    // 2. Org certificate login (cert.bin == Some(org_bin)): ephemeral `org_bin` MUST override stale
    //    `UserRecord.attributes["bin"]` on both initial login AND subsequent `authenticate_session_token`!
    mock.set_behavior(MockKzBehavior::AcceptMatchingPayload(sample_valid_cert(&iin, Some(org_bin.clone()))));
    let ch2 = svc.kz_ncalayer_challenge().await.unwrap();
    let org_sess = svc.kz_ncalayer_verify(&ch2.challenge_id, "Y21z", &RequestContext::default()).await.unwrap();
    assert_eq!(org_sess.principal.attribute("bin"), Some(org_bin.as_str()));
    let refreshed_org = svc.authenticate_session_token(org_sess.token.expose()).await.unwrap();
    assert_eq!(refreshed_org.attribute("bin"), Some(org_bin.as_str()));

    // 3. eGov QR `verifying_since` stale reclaim: fresh verifying claim rejects concurrent PUT,
    //    while a stale verifying claim (>= 15s old) is atomically reclaimed by a retry!
    let qr = svc.kz_egov_qr_init("/auth").await.unwrap();
    let existing = store
        .get_challenge(&qr.session_id, unbatch_auth::providers::kz::egov_qr::EGOV_QR_CHALLENGE_KIND)
        .await
        .unwrap()
        .unwrap();
    let mut fresh_payload = existing.payload.clone();
    fresh_payload["verifying_since"] = Value::Number((now - 2).into());
    assert!(
        store
            .transition_challenge_status(
                &qr.session_id,
                unbatch_auth::providers::kz::egov_qr::EGOV_QR_CHALLENGE_KIND,
                "pending",
                "verifying:active_claim",
                fresh_payload,
            )
            .await
            .unwrap()
    );

    let put_req: unbatch_auth::providers::kz::egov_qr::EgovQrPutDataRequest = serde_json::from_value(json!({
        "documentsToSign": [{
            "id": 1,
            "document": { "file": { "mime": "@file/json", "data": "Y21z" } }
        }]
    }))
    .unwrap();
    // Fresh in-flight claim (< 15s) MUST block concurrent retry.
    assert!(matches!(
        svc.kz_egov_qr_put_data(&qr.session_id, put_req.clone(), &RequestContext::default()).await,
        Err(AuthError::InvalidChallenge)
    ));

    // Age `verifying_since` past 15s -> `/meta`, `/data`, and `PUT /data` reclaim cleanly!
    let mut stale_payload = existing.payload;
    stale_payload["verifying_since"] = Value::Number((now - 20).into());
    assert!(
        store
            .transition_challenge_status(
                &qr.session_id,
                unbatch_auth::providers::kz::egov_qr::EGOV_QR_CHALLENGE_KIND,
                "verifying:active_claim",
                "verifying:stale_claim",
                stale_payload,
            )
            .await
            .unwrap()
    );
    assert!(svc.kz_egov_qr_meta(&qr.session_id, "/auth").await.is_ok());
    assert!(svc.kz_egov_qr_data(&qr.session_id).await.is_ok());
    let reclaimed = svc.kz_egov_qr_put_data(&qr.session_id, put_req.clone(), &RequestContext::default()).await.unwrap();
    assert_eq!(reclaimed, EgovQrStatus::Verified);

    // 4. Durable audit failure during `put_egov_qr_data` verifier error MUST restore `pending` immediately
    //    instead of stranding the session in `verifying:*`!
    let dur_store = Arc::new(MemoryAuthStore::new());
    let dur_mock = Arc::new(MockKzVerifier::rejecting(KzRejectCode::InvalidSignature, "bad sig"));
    let dur_svc = AuthService::new(
        AuthConfig::default().with_require_durable_audit(true),
        Arc::clone(&dur_store) as Arc<dyn UserStore>,
        Arc::clone(&dur_store) as Arc<dyn unbatch_auth::SessionStore>,
        Arc::clone(&dur_store) as Arc<dyn ChallengeStore>,
        Arc::new(FailingAuditSink),
    )
    .with_kz_eds(cfg, dur_mock);
    let qr_dur = dur_svc.kz_egov_qr_init("/auth").await.unwrap();
    let err = dur_svc.kz_egov_qr_put_data(&qr_dur.session_id, put_req, &RequestContext::default()).await.unwrap_err();
    assert!(matches!(err, AuthError::Storage { .. }));
    let rec_after = dur_store
        .get_challenge(&qr_dur.session_id, unbatch_auth::providers::kz::egov_qr::EGOV_QR_CHALLENGE_KIND)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec_after.status, "pending", "durable audit failure must immediately roll back verifying -> pending");
}
