#![cfg(all(feature = "ldap", feature = "totp", feature = "axum"))]
#![expect(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "integration test assertions")]

use std::sync::Arc;

use axum::body::Body;
use axum::http::header::SET_COOKIE;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;
use unbatch_auth::crypto::now_unix_secs;
use unbatch_auth::http_axum::{AuthHttpConfig, AuthHttpState, auth_router};
use unbatch_auth::providers::ldap::{LdapConfig, LdapProvider};
use unbatch_auth::providers::totp::{base32_decode, totp_at_time};
use unbatch_auth::{
    Amr, AuditEventType, AuthConfig, AuthError, AuthMethod, AuthService, MasterKey, Principal, ProblemDetails,
    RequestContext, SecretString,
};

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
    let mut body = ber_tlv(0x0A, &[result_code]); // ENUMERATED resultCode
    body.extend_from_slice(&ber_tlv(0x04, b"")); // matchedDN
    body.extend_from_slice(&ber_tlv(0x04, b"")); // diagnosticMessage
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

async fn start_mock_ldap_server(user_dn: String, expected_user_pass: String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let user_dn = user_dn.clone();
            let expected_user_pass = expected_user_pass.clone();
            tokio::spawn(async move {
                while let Some(msg_body) = read_ber_message(&mut stream).await {
                    let Some((0x02, msg_id_bytes, rest)) = ber_read_tlv(&msg_body) else {
                        break;
                    };
                    let Some((op_tag, op_val, _)) = ber_read_tlv(rest) else {
                        break;
                    };
                    match op_tag {
                        0x60 => {
                            // BindRequest ::= [APPLICATION 0] SEQUENCE { version, name, authentication }
                            let Some((_, _, r1)) = ber_read_tlv(op_val) else { break };
                            let Some((_, dn_bytes, r2)) = ber_read_tlv(r1) else { break };
                            let Some((_, pass_bytes, _)) = ber_read_tlv(r2) else { break };
                            let dn = std::str::from_utf8(dn_bytes).unwrap_or("");
                            let pass = std::str::from_utf8(pass_bytes).unwrap_or("");
                            let ok = (dn == "cn=svc,dc=corp,dc=local" && pass == "svc-secret")
                                || (dn == user_dn && pass == expected_user_pass);
                            let code = if ok { 0 } else { 49 };
                            let reply = ldap_msg(msg_id_bytes, &ldap_result_op(0x61, code));
                            if stream.write_all(&reply).await.is_err() {
                                break;
                            }
                        }
                        0x63 => {
                            // SearchRequest -> emit one matching entry + SearchResultDone(success)
                            let mut attrs = Vec::new();
                            attrs.extend_from_slice(&ldap_partial_attr("displayName", &["LDAP Alice"]));
                            attrs.extend_from_slice(&ldap_partial_attr("mail", &["alice@corp.local"]));
                            attrs.extend_from_slice(&ldap_partial_attr("userAccountControl", &["512"]));
                            attrs.extend_from_slice(&ldap_partial_attr(
                                "memberOf",
                                &["CN=BI_Admins,OU=Groups,DC=corp,DC=local"],
                            ));

                            let mut entry_body = ber_tlv(0x04, user_dn.as_bytes());
                            entry_body.extend_from_slice(&ber_tlv(0x30, &attrs));
                            let entry_msg = ldap_msg(msg_id_bytes, &ber_tlv(0x64, &entry_body));
                            let done_msg = ldap_msg(msg_id_bytes, &ldap_result_op(0x65, 0));
                            if stream.write_all(&entry_msg).await.is_err() || stream.write_all(&done_msg).await.is_err()
                            {
                                break;
                            }
                        }
                        _ => break, // UnbindRequest (0x42) or unsupported op
                    }
                }
            });
        }
    });

    format!("ldap://{addr}")
}

async fn body_str(resp: axum::response::Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "end-to-end LDAP + TOTP two-step login and lockout integration test")]
async fn ldap_login_enforces_totp_mfa_and_completes_two_step_flow() {
    let user_dn = "cn=ldap_alice,ou=Users,dc=corp,dc=local".to_owned();
    let ldap_url = start_mock_ldap_server(user_dn.clone(), "CorpPass!2026".into()).await;

    let mut ldap_cfg = LdapConfig::active_directory(
        ldap_url.clone(),
        "cn=svc,dc=corp,dc=local",
        SecretString::new("svc-secret"),
        "ou=Users,dc=corp,dc=local",
    );
    ldap_cfg.allow_insecure_plaintext = true;
    ldap_cfg.nested_groups = false;
    let ldap_provider = LdapProvider::new(ldap_cfg).unwrap();

    let (svc, _store, audit) = AuthService::in_memory(AuthConfig::default());
    let svc = Arc::new(svc.with_master_key(MasterKey::generate()).with_ldap_provider(ldap_provider));
    let ctx = RequestContext::new(Some("10.0.0.5".into()), Some("ldap-test".into()));

    // 1. Initial LDAP login before TOTP enrollment succeeds and creates the external LDAP user.
    let first = svc.login_ldap("ldap_alice", SecretString::new("CorpPass!2026"), &ctx).await.unwrap();
    assert_eq!(first.principal.auth_method, AuthMethod::Ldap);
    assert_eq!(first.principal.amr, vec![Amr::Pwd]);
    assert!(first.principal.subject.eq_ignore_ascii_case(&user_dn));
    assert!(first.principal.has_group("BI_Admins"));

    // 2. Enroll and confirm TOTP for this LDAP user.
    let enroll = svc.begin_totp_enrollment(&first.principal.user_id).await.unwrap();
    let raw_secret = base32_decode(enroll.secret_base32.expose()).unwrap();
    let prev_code = totp_at_time(&raw_secret, now_unix_secs() - 30).unwrap();
    svc.confirm_totp_enrollment(&first.principal.user_id, &prev_code, &ctx).await.unwrap();

    // 3. Direct service call: login_ldap MUST NOT bypass MFA — it must return AuthError::MfaRequired.
    let mfa_err = svc.login_ldap("ldap_alice", SecretString::new("CorpPass!2026"), &ctx).await.unwrap_err();
    assert!(
        matches!(mfa_err, AuthError::MfaRequired { .. }),
        "LDAP login with TOTP enabled must require MFA, got {mfa_err:?}"
    );

    // 4. HTTP Axum flow: POST /auth/login (provider=ldap) returns 202 Accepted + challenge_token (NO session cookie),
    //    then POST /auth/mfa/verify with TOTP code issues a session with AuthMethod::Ldap + [Amr::Pwd, Amr::Otp].
    let app = auth_router(AuthHttpState::new(
        Arc::clone(&svc),
        AuthHttpConfig::new().with_allow_any_origin_insecure(true).with_require_csrf_header(false),
    ));

    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"username":"ldap_alice","password":"CorpPass!2026","provider":"ldap"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::ACCEPTED);
    assert!(login_resp.headers().get(SET_COOKIE).is_none(), "MFA challenge must not issue session cookie");
    let problem: ProblemDetails = serde_json::from_str(&body_str(login_resp).await).unwrap();
    let challenge_token = problem.challenge_token.expect("challenge_token expected");

    let live_code = totp_at_time(&raw_secret, now_unix_secs()).unwrap();
    let mfa_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/mfa/verify")
                .header("content-type", "application/json")
                .body(Body::from(format!(r#"{{"challenge_token":"{challenge_token}","code":"{live_code}"}}"#)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mfa_resp.status(), StatusCode::OK);
    assert!(mfa_resp.headers().get(SET_COOKIE).is_some(), "completed MFA must set session cookie");
    let principal: Principal = serde_json::from_str(&body_str(mfa_resp).await).unwrap();
    assert_eq!(principal.auth_method, AuthMethod::Ldap);
    assert_eq!(principal.amr, vec![Amr::Pwd, Amr::Otp]);
    assert!(principal.subject.eq_ignore_ascii_case(&user_dn));
    assert!(
        audit
            .events()
            .iter()
            .any(|e| e.event_type == AuditEventType::AuthMfaOk && e.auth_method == Some(AuthMethod::Ldap)),
        "audit log must record AUTH_MFA_OK for LDAP method"
    );

    // 5. Repeated failed MFA attempts lock the account, emit AUTH_LOCKOUT, and block subsequent
    //    `login_ldap` calls with AuthError::AccountLocked (HTTP 401, NOT 202 MfaRequired).
    let mut lock_cfg = AuthConfig::default();
    lock_cfg.rate_limit.max_failed_per_account = 2;
    lock_cfg.rate_limit.lockout_secs = 600;
    let mut ldap_cfg2 = LdapConfig::active_directory(
        ldap_url,
        "cn=svc,dc=corp,dc=local",
        SecretString::new("svc-secret"),
        "ou=Users,dc=corp,dc=local",
    );
    ldap_cfg2.allow_insecure_plaintext = true;
    ldap_cfg2.nested_groups = false;
    let (svc2, _store2, audit2) = AuthService::in_memory(lock_cfg);
    let svc2 =
        Arc::new(svc2.with_master_key(MasterKey::generate()).with_ldap_provider(LdapProvider::new(ldap_cfg2).unwrap()));
    let init = svc2.login_ldap("ldap_alice", SecretString::new("CorpPass!2026"), &ctx).await.unwrap();
    let enr2 = svc2.begin_totp_enrollment(&init.principal.user_id).await.unwrap();
    let raw_secret2 = base32_decode(enr2.secret_base32.expose()).unwrap();
    let code2 = totp_at_time(&raw_secret2, now_unix_secs() - 30).unwrap();
    svc2.confirm_totp_enrollment(&init.principal.user_id, &code2, &ctx).await.unwrap();

    let AuthError::MfaRequired { challenge_token: ch2 } =
        svc2.login_ldap("ldap_alice", SecretString::new("CorpPass!2026"), &ctx).await.unwrap_err()
    else {
        panic!("expected MfaRequired");
    };
    let e1 = svc2.verify_mfa(ch2.expose(), "000000", &ctx).await.unwrap_err();
    assert!(matches!(e1, AuthError::InvalidCredentials));
    let e2 = svc2.verify_mfa(ch2.expose(), "000000", &ctx).await.unwrap_err();
    assert!(matches!(e2, AuthError::AccountLocked { .. }));
    assert!(
        audit2
            .events()
            .iter()
            .any(|e| e.event_type == AuditEventType::AuthLockout && e.auth_method == Some(AuthMethod::Ldap)),
        "MFA lockout must emit AUTH_LOCKOUT"
    );

    // Subsequent login_ldap while locked MUST fail with AccountLocked (never issue a new MFA challenge!).
    let locked_err = svc2.login_ldap("ldap_alice", SecretString::new("CorpPass!2026"), &ctx).await.unwrap_err();
    assert!(matches!(locked_err, AuthError::AccountLocked { .. }));
    assert!(
        audit2
            .events()
            .iter()
            .any(|e| e.event_type == AuditEventType::AuthLoginFail && e.reason.as_deref() == Some("account_locked")),
        "locked LDAP login must emit AuthLoginFail(account_locked)"
    );
}

#[tokio::test]
async fn ldap_uses_immutable_object_guid_across_ou_moves_preserving_totp_and_disabled() {
    use std::sync::Mutex;
    let current_dn = Arc::new(Mutex::new("CN=MoveUser,OU=DeptA,DC=corp,DC=local".to_owned()));
    let dn_srv = Arc::clone(&current_dn);
    let guid_bytes: [u8; 16] =
        [0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let dn_inner = Arc::clone(&dn_srv);
            tokio::spawn(async move {
                while let Some(msg_body) = read_ber_message(&mut stream).await {
                    let Some((0x02, msg_id_bytes, rest)) = ber_read_tlv(&msg_body) else { break };
                    let Some((op_tag, _op_val, _)) = ber_read_tlv(rest) else { break };
                    match op_tag {
                        0x60 => {
                            let reply = ldap_msg(msg_id_bytes, &ldap_result_op(0x61, 0));
                            if stream.write_all(&reply).await.is_err() {
                                break;
                            }
                        }
                        0x63 => {
                            let dn = dn_inner.lock().unwrap().clone();
                            let mut attrs = Vec::new();
                            attrs.extend_from_slice(&ldap_partial_attr("userAccountControl", &["512"]));
                            // Binary objectGUID attribute
                            let mut guid_attr = ber_tlv(0x04, b"objectGUID");
                            guid_attr.extend_from_slice(&ber_tlv(0x31, &ber_tlv(0x04, &guid_bytes)));
                            attrs.extend_from_slice(&ber_tlv(0x30, &guid_attr));

                            let mut entry_body = ber_tlv(0x04, dn.as_bytes());
                            entry_body.extend_from_slice(&ber_tlv(0x30, &attrs));
                            let entry_msg = ldap_msg(msg_id_bytes, &ber_tlv(0x64, &entry_body));
                            let done_msg = ldap_msg(msg_id_bytes, &ldap_result_op(0x65, 0));
                            if stream.write_all(&entry_msg).await.is_err() || stream.write_all(&done_msg).await.is_err()
                            {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            });
        }
    });

    let mut cfg = LdapConfig::active_directory(
        format!("ldap://{addr}"),
        "cn=svc,dc=corp,dc=local",
        SecretString::new("svc"),
        "dc=corp,dc=local",
    );
    cfg.allow_insecure_plaintext = true;
    cfg.nested_groups = false;

    let (svc, store, _audit) = AuthService::in_memory(AuthConfig::default());
    let svc = svc.with_master_key(MasterKey::generate()).with_ldap_provider(LdapProvider::new(cfg).unwrap());
    let ctx = RequestContext::default();

    // Login 1 in OU=DeptA -> subject is immutable `guid:12345678-9abc-def0-1234-56789abcdef0`
    let s1 = svc.login_ldap("move_user", SecretString::new("pass"), &ctx).await.unwrap();
    assert_eq!(s1.principal.subject, "guid:12345678-9abc-def0-1234-56789abcdef0");

    // Enable TOTP on the user
    let enr = svc.begin_totp_enrollment(&s1.principal.user_id).await.unwrap();
    let raw = base32_decode(enr.secret_base32.expose()).unwrap();
    let code = totp_at_time(&raw, now_unix_secs() - 30).unwrap();
    svc.confirm_totp_enrollment(&s1.principal.user_id, &code, &ctx).await.unwrap();

    // Move user in Active Directory to a completely different OU with different case!
    *current_dn.lock().unwrap() = "cn=MoveUser,ou=DeptB,dc=corp,dc=local".to_owned();

    // Login 2 MUST bind to the exact same UserRecord and STILL require MFA (no duplicate account!).
    let err = svc.login_ldap("move_user", SecretString::new("pass"), &ctx).await.unwrap_err();
    assert!(matches!(err, AuthError::MfaRequired { .. }));
    let u = unbatch_auth::UserStore::find_by_id(&*store, &s1.principal.user_id).await.unwrap().unwrap();
    assert!(u.totp_enabled);
}

#[tokio::test]
async fn ldap_case_insensitive_lockout_disabled_precheck_and_single_audit_on_ldap_or_local() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use unbatch_auth::UserStore;

    let bind_hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&bind_hits);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let user_dn = "CN=Alice Case,OU=Users,DC=corp,DC=local";
    let user_dn_srv = user_dn.to_owned();

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let hits = Arc::clone(&hits_srv);
            let dn_owned = user_dn_srv.clone();
            tokio::spawn(async move {
                while let Some(msg_body) = read_ber_message(&mut stream).await {
                    let Some((0x02, msg_id_bytes, rest)) = ber_read_tlv(&msg_body) else { break };
                    let Some((op_tag, op_val, _)) = ber_read_tlv(rest) else { break };
                    match op_tag {
                        0x60 => {
                            let Some((_, _, after_ver)) = ber_read_tlv(op_val) else { break };
                            let Some((_, name_bytes, after_name)) = ber_read_tlv(after_ver) else { break };
                            let Some((_, pw_bytes, _)) = ber_read_tlv(after_name) else { break };
                            let name = std::str::from_utf8(name_bytes).unwrap_or("");
                            let pw = std::str::from_utf8(pw_bytes).unwrap_or("");
                            let ok = if name == "cn=svc,dc=corp,dc=local" {
                                hits.fetch_add(1, Ordering::SeqCst);
                                pw == "svc"
                            } else {
                                pw == "GoodPass!2026"
                            };
                            let rc = if ok { 0 } else { 49 };
                            let reply = ldap_msg(msg_id_bytes, &ldap_result_op(0x61, rc));
                            if stream.write_all(&reply).await.is_err() {
                                break;
                            }
                        }
                        0x63 => {
                            let attrs = ldap_partial_attr("userAccountControl", &["512"]);
                            let mut entry_body = ber_tlv(0x04, dn_owned.as_bytes());
                            entry_body.extend_from_slice(&ber_tlv(0x30, &attrs));
                            let entry_msg = ldap_msg(msg_id_bytes, &ber_tlv(0x64, &entry_body));
                            let done_msg = ldap_msg(msg_id_bytes, &ldap_result_op(0x65, 0));
                            if stream.write_all(&entry_msg).await.is_err() || stream.write_all(&done_msg).await.is_err()
                            {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            });
        }
    });

    let mut auth_cfg = AuthConfig::default();
    auth_cfg.rate_limit.max_failed_per_account = 2;
    auth_cfg.rate_limit.lockout_secs = 600;
    auth_cfg.ldap_fallback_to_local = true;

    let mut ldap_cfg = LdapConfig::active_directory(
        format!("ldap://{addr}"),
        "cn=svc,dc=corp,dc=local",
        SecretString::new("svc"),
        "ou=Users,dc=corp,dc=local",
    );
    ldap_cfg.allow_insecure_plaintext = true;
    ldap_cfg.nested_groups = false;

    let (svc, store, audit) = AuthService::in_memory(auth_cfg);
    let svc = svc.with_ldap_provider(LdapProvider::new(ldap_cfg).unwrap());
    let ctx = RequestContext::default();

    // 1. Provision LDAP user with lowercase username `alice_case`.
    let issued = svc.login_ldap("alice_case", SecretString::new("GoodPass!2026"), &ctx).await.unwrap();
    let uid = issued.principal.user_id.clone();

    // 2. Wrong password attempts with UPPERCASE / MixedCase MUST still count toward `alice_case` lockout!
    let e1 = svc.login_ldap("ALICE_CASE", SecretString::new("wrong1"), &ctx).await.unwrap_err();
    assert!(matches!(e1, AuthError::InvalidCredentials));
    let e2 = svc.login_ldap("AlIcE_CaSe", SecretString::new("wrong2"), &ctx).await.unwrap_err();
    assert!(matches!(e2, AuthError::AccountLocked { .. }));

    // 3. Subsequent uppercase attempt while locked MUST fail pre-bind without hitting the DC!
    let hits_before = bind_hits.load(Ordering::SeqCst);
    let locked = svc.login_ldap("ALICE_CASE", SecretString::new("GoodPass!2026"), &ctx).await.unwrap_err();
    assert!(matches!(locked, AuthError::AccountLocked { .. }));
    assert_eq!(bind_hits.load(Ordering::SeqCst), hits_before, "locked user must be rejected pre-bind");

    // 4. Clear lockout, disable user, and verify `login_ldap_or_local("ALICE_CASE", ...)`
    //    blocks pre-bind AND emits exactly ONE `account_disabled` audit event (no double audit!).
    let mut u = store.find_by_id(&uid).await.unwrap().unwrap();
    u.locked_until = None;
    u.failed_attempts = 0;
    u.disabled = true;
    store.update_user(u).await.unwrap();
    audit.clear();

    let hits_before_disabled = bind_hits.load(Ordering::SeqCst);
    let disabled_err =
        svc.login_ldap_or_local("ALICE_CASE", SecretString::new("GoodPass!2026"), &ctx).await.unwrap_err();
    assert!(matches!(disabled_err, AuthError::InvalidCredentials));
    assert_eq!(bind_hits.load(Ordering::SeqCst), hits_before_disabled, "disabled LDAP user must be rejected pre-bind");
    let fail_events: Vec<_> =
        audit.events().into_iter().filter(|e| e.event_type == AuditEventType::AuthLoginFail).collect();
    assert_eq!(fail_events.len(), 1, "disabled LDAP user in login_ldap_or_local must emit exactly 1 audit event");
    assert_eq!(fail_events[0].reason.as_deref(), Some("account_disabled"));
}

#[cfg(feature = "local")]
#[tokio::test]
async fn ldap_collision_username_lockout_no_invalid_password_fallback_and_full_group_dn_normalization() {
    use unbatch_auth::providers::local::hash_password;
    use unbatch_auth::{UserRecord, UserStore};

    let user_dn = "CN=Alice,OU=Users,DC=corp,DC=local".to_owned();
    let ldap_url = start_mock_ldap_server(user_dn.clone(), "LdapOnlyPass!2026".into()).await;

    let mut auth_cfg = AuthConfig::default();
    auth_cfg.ldap_fallback_to_local = true;
    auth_cfg.rate_limit.max_failed_per_account = 2;
    auth_cfg.rate_limit.lockout_secs = 600;

    let mut ldap_cfg = LdapConfig::active_directory(
        format!("  {ldap_url}  "), // leading/trailing whitespace must be trimmed cleanly
        "cn=svc,dc=corp,dc=local",
        SecretString::new("svc-secret"),
        "ou=Users,dc=corp,dc=local",
    );
    ldap_cfg.allow_insecure_plaintext = true;
    ldap_cfg.nested_groups = false;
    ldap_cfg.use_full_group_dns = true;

    let (svc, store, _audit) = AuthService::in_memory(auth_cfg);
    let svc = svc.with_ldap_provider(LdapProvider::new(ldap_cfg).unwrap());
    let ctx = RequestContext::new(Some("10.0.0.42".into()), None);

    // Pre-existing LOCAL user named `alice` with a different local password!
    let mut local_alice = UserRecord::new("local-alice", "alice", now_unix_secs());
    local_alice.password_hash = Some(hash_password(SecretString::new("LocalOnlyPass!2026")).await.unwrap());
    store.create_user(local_alice).await.unwrap();

    // 1. Provision colliding LDAP user -> stored as `alice@ldap`, and `use_full_group_dns = true`
    //    lowercases/normalizes the full DN!
    let ldap_sess = svc.login_ldap("alice", SecretString::new("LdapOnlyPass!2026"), &ctx).await.unwrap();
    assert_eq!(ldap_sess.principal.username, "alice@ldap");
    assert!(
        ldap_sess.principal.has_group("cn=bi_admins,ou=groups,dc=corp,dc=local"),
        "use_full_group_dns must normalize/lowercase group DNs: {:?}",
        ldap_sess.principal.groups
    );

    // 2. `login_ldap_or_local("alice", "LocalOnlyPass!2026")` MUST NOT fall back to local `alice`
    //    because LDAP found the directory entry and rejected with `invalid_password`!
    let no_fb = svc.login_ldap_or_local("alice", SecretString::new("LocalOnlyPass!2026"), &ctx).await.unwrap_err();
    assert!(
        matches!(no_fb, AuthError::InvalidCredentials),
        "invalid_password on LDAP user must NEVER fall back to local account: {no_fb:?}"
    );
    // And the failure MUST have been recorded on `alice@ldap`, NOT local `alice`!
    let local_after1 = store.find_by_id("local-alice").await.unwrap().unwrap();
    assert_eq!(local_after1.failed_attempts, 0, "local alice must not receive LDAP failure count");
    let ldap_after1 = store.find_by_id(&ldap_sess.principal.user_id).await.unwrap().unwrap();
    assert_eq!(ldap_after1.failed_attempts, 1, "alice@ldap must record LDAP bind failure");

    // 3. Second wrong LDAP password locks `alice@ldap` and third attempt is blocked pre-bind via `alice@ldap` lookup!
    let e2 = svc.login_ldap("alice", SecretString::new("wrong2"), &ctx).await.unwrap_err();
    assert!(matches!(e2, AuthError::AccountLocked { .. }));
    let e3 = svc.login_ldap("alice", SecretString::new("LdapOnlyPass!2026"), &ctx).await.unwrap_err();
    assert!(matches!(e3, AuthError::AccountLocked { .. }), "locked alice@ldap must be rejected pre-bind");
}

#[tokio::test]
async fn ldap_nested_groups_paged_search_resolves_recursive_membership() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let search_count = Arc::new(AtomicUsize::new(0));
    let search_srv = Arc::clone(&search_count);
    let user_dn = "CN=NestedUser,OU=Users,DC=corp,DC=local".to_owned();
    let user_dn_srv = user_dn.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let searches = Arc::clone(&search_srv);
            let dn_owned = user_dn_srv.clone();
            tokio::spawn(async move {
                while let Some(msg_body) = read_ber_message(&mut stream).await {
                    let Some((0x02, msg_id_bytes, rest)) = ber_read_tlv(&msg_body) else { break };
                    let Some((op_tag, _op_val, _)) = ber_read_tlv(rest) else { break };
                    match op_tag {
                        0x60 => {
                            let reply = ldap_msg(msg_id_bytes, &ldap_result_op(0x61, 0));
                            if stream.write_all(&reply).await.is_err() {
                                break;
                            }
                        }
                        0x63 => {
                            let idx = searches.fetch_add(1, Ordering::SeqCst);
                            if idx == 0 {
                                // First search: user lookup returning direct `memberOf` group.
                                let mut attrs = Vec::new();
                                attrs.extend_from_slice(&ldap_partial_attr("userAccountControl", &["512"]));
                                attrs.extend_from_slice(&ldap_partial_attr(
                                    "memberOf",
                                    &["CN=Direct_Team,OU=Groups,DC=corp,DC=local"],
                                ));
                                let mut entry_body = ber_tlv(0x04, dn_owned.as_bytes());
                                entry_body.extend_from_slice(&ber_tlv(0x30, &attrs));
                                let entry_msg = ldap_msg(msg_id_bytes, &ber_tlv(0x64, &entry_body));
                                let done_msg = ldap_msg(msg_id_bytes, &ldap_result_op(0x65, 0));
                                if stream.write_all(&entry_msg).await.is_err()
                                    || stream.write_all(&done_msg).await.is_err()
                                {
                                    break;
                                }
                            } else {
                                // Second search: AD `1.2.840.113556.1.4.1941` nested group search!
                                let group_dn = "CN=Parent_Admins,OU=Groups,DC=corp,DC=local";
                                let attrs = ldap_partial_attr("cn", &["Parent_Admins"]);
                                let mut entry_body = ber_tlv(0x04, group_dn.as_bytes());
                                entry_body.extend_from_slice(&ber_tlv(0x30, &attrs));
                                let entry_msg = ldap_msg(msg_id_bytes, &ber_tlv(0x64, &entry_body));
                                // SearchResultDone with empty SimplePagedResults cookie control (signals last page).
                                let mut paged_val = ber_tlv(0x02, &[0]); // size = 0
                                paged_val.extend_from_slice(&ber_tlv(0x04, b"")); // empty cookie
                                let mut ctrl = ber_tlv(0x04, b"1.2.840.113556.1.4.319");
                                ctrl.extend_from_slice(&ber_tlv(0x04, &ber_tlv(0x30, &paged_val)));
                                let controls = ber_tlv(0xA0, &ber_tlv(0x30, &ctrl));
                                let mut done_inner = ber_tlv(0x02, msg_id_bytes);
                                done_inner.extend_from_slice(&ldap_result_op(0x65, 0));
                                done_inner.extend_from_slice(&controls);
                                let done_msg = ber_tlv(0x30, &done_inner);
                                if stream.write_all(&entry_msg).await.is_err()
                                    || stream.write_all(&done_msg).await.is_err()
                                {
                                    break;
                                }
                            }
                        }
                        _ => break, // UnbindRequest (0x42) or unsupported op
                    }
                }
            });
        }
    });

    let mut cfg = LdapConfig::active_directory(
        format!("ldap://{addr}"),
        "cn=svc,dc=corp,dc=local",
        SecretString::new("svc"),
        "dc=corp,dc=local",
    );
    cfg.allow_insecure_plaintext = true;
    cfg.nested_groups = true;
    cfg.group_base_dn = Some("OU=Groups,DC=corp,DC=local".into());
    cfg.allowed_groups.insert("Parent_Admins".into());

    let (svc, _store, _audit) = AuthService::in_memory(AuthConfig::default());
    let svc = svc.with_ldap_provider(LdapProvider::new(cfg).unwrap());
    let issued = svc.login_ldap("nested_user", SecretString::new("pass"), &RequestContext::default()).await.unwrap();
    assert!(issued.principal.has_group("Direct_Team"));
    assert!(issued.principal.has_group("Parent_Admins"), "nested AD group must be resolved via paged search");
    assert_eq!(search_count.load(Ordering::SeqCst), 2, "must execute user search + nested group search");
}
