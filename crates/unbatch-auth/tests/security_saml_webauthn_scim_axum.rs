#![cfg(all(
    feature = "axum",
    any(
        all(feature = "saml", feature = "cef"),
        all(feature = "webauthn", feature = "local", feature = "redb", feature = "api-tokens"),
        all(feature = "scim", feature = "api-tokens", feature = "redb")
    )
))]
#![expect(clippy::unwrap_used, clippy::expect_used, reason = "integration test assertions")]

async fn read_body_bytes(resp: axum::response::Response) -> Vec<u8> {
    use http_body_util::BodyExt as _;
    resp.into_body().collect().await.unwrap().to_bytes().to_vec()
}

async fn read_body_string(resp: axum::response::Response) -> String {
    String::from_utf8(read_body_bytes(resp).await).unwrap()
}

#[cfg(any(
    all(feature = "saml", feature = "cef"),
    all(feature = "webauthn", feature = "local", feature = "redb", feature = "api-tokens")
))]
fn extract_set_cookie(resp: &axum::response::Response, cookie_name: &str) -> Option<String> {
    for val in resp.headers().get_all(axum::http::header::SET_COOKIE) {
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

#[cfg(all(feature = "saml", feature = "cef"))]
fn has_cleared_cookie(resp: &axum::response::Response, cookie_name: &str) -> bool {
    for val in resp.headers().get_all(axum::http::header::SET_COOKIE) {
        if let Ok(s) = val.to_str()
            && s.starts_with(&format!("{cookie_name}="))
            && s.contains("Max-Age=0")
        {
            return true;
        }
    }
    false
}

// ============================================================================
// 1. SAML 2.0 SP Axum HTTP Integration & Security Tests
// ============================================================================

#[cfg(all(feature = "saml", feature = "axum", feature = "cef"))]
mod saml_axum_tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;
    use std::io::Read as _;
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, COOKIE, LOCATION, PRAGMA, SET_COOKIE};
    use axum::http::{Method, Request, StatusCode};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STD;
    use flate2::read::DeflateDecoder;
    use ring::digest;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
    use roxmltree::{Document, Node, NodeType};
    use tower::ServiceExt as _;
    use unbatch_auth::audit::cef::CefFormatter;
    use unbatch_auth::crypto::now_unix_secs;
    use unbatch_auth::http_axum::{AuthHttpConfig, AuthHttpState, auth_router};
    use unbatch_auth::providers::saml::{SamlBinding, SamlProvider, SamlProviderConfig};
    use unbatch_auth::{
        ActiveProvidersInfo, Amr, AuditEventType, AuditOutcome, AuthConfig, AuthMethod, AuthService, MasterKey,
        MemoryAuditSink, MemoryAuthStore, Principal, RateLimitConfig, SessionStore, UserStore,
    };
    use url::Url;

    use super::{extract_set_cookie, has_cleared_cookie, read_body_string};

    const SP_ENTITY_ID: &str = "https://sp.example.com/saml/metadata";
    const SP_ACS_URL: &str = "https://sp.example.com/auth/saml/corp/acs";
    const IDP_ENTITY_ID: &str = "https://idp.example.com/entity";
    const IDP_SSO_URL: &str = "https://idp.example.com/sso/saml";

    fn format_rfc3339_utc(unix_secs: i64) -> String {
        let clamped = unix_secs.clamp(0, 253_402_300_799);
        let days = clamped.div_euclid(86_400);
        let sod = clamped.rem_euclid(86_400);
        let hour = sod / 3600;
        let minute = (sod % 3600) / 60;
        let second = sod % 60;
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097).cast_unsigned();
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe.cast_signed() + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = if m <= 2 { y + 1 } else { y };
        format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
    }

    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(val.len() + 5);
        out.push(tag);
        let len = val.len();
        if len < 0x80 {
            out.push(u8::try_from(len).unwrap());
        } else if len <= 0xff {
            out.push(0x81);
            out.push(u8::try_from(len).unwrap());
        } else {
            out.push(0x82);
            out.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        }
        out.extend_from_slice(val);
        out
    }

    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        der_tlv(0x30, &body)
    }

    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(bytes.len() + 1);
        body.push(0x00);
        body.extend_from_slice(bytes);
        der_tlv(0x03, &body)
    }

    fn ecdsa_p256_idp_cert() -> (EcdsaKeyPair, String) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let ec_oid = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]);
        let p256_oid = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]);
        let spki = der_seq(&[der_seq(&[ec_oid, p256_oid]), der_bit_string(kp.public_key().as_ref())]);
        let sig_alg = der_seq(&[der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]);
        let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[0x01]);
        let rdn = der_tlv(0x31, &der_seq(&[der_tlv(0x06, &[0x55, 0x04, 0x03]), der_tlv(0x0C, b"Test SAML IdP")]));
        let name = der_seq(&[rdn]);
        let validity = der_seq(&[der_tlv(0x17, b"240101000000Z"), der_tlv(0x17, b"350101000000Z")]);
        let tbs = der_seq(&[version, serial, sig_alg.clone(), name.clone(), validity, name, spki]);
        let cert_der = der_seq(&[tbs, sig_alg, der_bit_string(&[0u8; 64])]);
        let b64 = BASE64_STD.encode(&cert_der);
        let pem = format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n");
        (kp, pem)
    }

    fn exc_c14n(doc: &Document<'_>, elem: Node<'_, '_>, rendered: &BTreeMap<String, String>) -> String {
        let raw = doc.input_text();
        let elem_slice = &raw[elem.range()];
        let after_lt = elem_slice.strip_prefix('<').unwrap();
        let name_end =
            after_lt.find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/').unwrap_or(after_lt.len());
        let qname = &after_lt[..name_end];
        let elem_prefix = qname.split_once(':').map_or("", |(p, _)| p);

        let mut in_scope = BTreeMap::new();
        if let Some(u) = elem.lookup_namespace_uri(None)
            && !u.is_empty()
        {
            in_scope.insert(String::new(), u.to_owned());
        }
        for ns in elem.namespaces() {
            let p = ns.name().unwrap_or("");
            if p != "xml"
                && let Some(u) = elem.lookup_namespace_uri(ns.name())
                && !u.is_empty()
            {
                in_scope.insert(p.to_owned(), u.to_owned());
            }
        }

        let mut utilized = BTreeSet::new();
        utilized.insert(elem_prefix.to_owned());
        let mut attrs = Vec::new();
        for a in elem.attributes() {
            let aq = &raw[a.range_qname()];
            if let Some((p, _)) = aq.split_once(':')
                && p != "xml"
            {
                utilized.insert(p.to_owned());
            }
            attrs.push((a.namespace().unwrap_or(""), a.name(), aq, a.value()));
        }
        attrs.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));

        let mut ns_emit = BTreeMap::new();
        for p in utilized {
            let cur = in_scope.get(&p).map_or("", String::as_str);
            let prev = rendered.get(&p).map_or("", String::as_str);
            if p.is_empty() {
                if cur.is_empty() && !prev.is_empty() {
                    ns_emit.insert(String::new(), String::new());
                } else if !cur.is_empty() && cur != prev {
                    ns_emit.insert(String::new(), cur.to_owned());
                }
            } else if !cur.is_empty() && cur != prev {
                ns_emit.insert(p, cur.to_owned());
            }
        }
        let mut next_rendered = rendered.clone();
        for (p, u) in &ns_emit {
            if u.is_empty() {
                next_rendered.remove(p);
            } else {
                next_rendered.insert(p.clone(), u.clone());
            }
        }

        let mut out = format!("<{qname}");
        for (p, u) in &ns_emit {
            if p.is_empty() {
                let _ = write!(out, " xmlns=\"{u}\"");
            } else {
                let _ = write!(out, " xmlns:{p}=\"{u}\"");
            }
        }
        for (_, _, aq, av) in attrs {
            let _ = write!(out, " {aq}=\"{av}\"");
        }
        out.push('>');
        for ch in elem.children() {
            match ch.node_type() {
                NodeType::Element => out.push_str(&exc_c14n(doc, ch, &next_rendered)),
                NodeType::Text => out.push_str(ch.text().unwrap_or("")),
                _ => {}
            }
        }
        let _ = write!(out, "</{qname}>");
        out
    }

    fn sign_element_ecdsa(target_xml: &str, target_id: &str, kp: &EcdsaKeyPair) -> String {
        let doc = Document::parse(target_xml).unwrap();
        let target_c14n = exc_c14n(&doc, doc.root_element(), &BTreeMap::new());
        let digest_val = BASE64_STD.encode(digest::digest(&digest::SHA256, target_c14n.as_bytes()).as_ref());
        let signed_info = format!(
            concat!(
                "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">",
                "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:CanonicalizationMethod>",
                "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256\"></ds:SignatureMethod>",
                "<ds:Reference URI=\"#{id}\">",
                "<ds:Transforms>",
                "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform>",
                "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Transform>",
                "</ds:Transforms>",
                "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>",
                "<ds:DigestValue>{digest}</ds:DigestValue>",
                "</ds:Reference>",
                "</ds:SignedInfo>"
            ),
            id = target_id,
            digest = digest_val
        );
        let rng = SystemRandom::new();
        let sig_b64 = BASE64_STD.encode(kp.sign(&rng, signed_info.as_bytes()).unwrap().as_ref());
        format!(
            "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{signed_info}<ds:SignatureValue>{sig_b64}</ds:SignatureValue></ds:Signature>"
        )
    }

    fn build_signed_saml_response_b64(
        kp: &EcdsaKeyPair,
        in_response_to: Option<&str>,
        assertion_id: &str,
        audience: &str,
        not_before: &str,
        not_on_or_after: &str,
        name_id: &str,
    ) -> String {
        let irt_attr = in_response_to.map_or_else(String::new, |id| format!(" InResponseTo=\"{id}\""));
        let scd_irt = in_response_to.map_or_else(String::new, |id| format!("InResponseTo=\"{id}\" "));
        let issue_instant = format_rfc3339_utc(now_unix_secs());

        let build_assertion = |sig: &str| {
            format!(
                concat!(
                    "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ",
                    "ID=\"{aid}\" Version=\"2.0\" IssueInstant=\"{ii}\">",
                    "<saml:Issuer>{idp}</saml:Issuer>",
                    "{sig}",
                    "<saml:Subject>",
                    "<saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">{nid}</saml:NameID>",
                    "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">",
                    "<saml:SubjectConfirmationData {scd_irt}NotOnOrAfter=\"{nooa}\" Recipient=\"{acs}\"/>",
                    "</saml:SubjectConfirmation>",
                    "</saml:Subject>",
                    "<saml:Conditions NotBefore=\"{nb}\" NotOnOrAfter=\"{nooa}\">",
                    "<saml:AudienceRestriction><saml:Audience>{aud}</saml:Audience></saml:AudienceRestriction>",
                    "</saml:Conditions>",
                    "<saml:AuthnStatement AuthnInstant=\"{ii}\" SessionIndex=\"_sess_1\">",
                    "<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>",
                    "</saml:AuthnStatement>",
                    "<saml:AttributeStatement>",
                    "<saml:Attribute Name=\"email\"><saml:AttributeValue>{nid}</saml:AttributeValue></saml:Attribute>",
                    "<saml:Attribute Name=\"displayName\"><saml:AttributeValue>Alice SAML</saml:AttributeValue></saml:Attribute>",
                    "<saml:Attribute Name=\"groups\"><saml:AttributeValue>analysts</saml:AttributeValue></saml:Attribute>",
                    "</saml:AttributeStatement>",
                    "</saml:Assertion>"
                ),
                aid = assertion_id,
                ii = issue_instant,
                idp = IDP_ENTITY_ID,
                sig = sig,
                nid = name_id,
                scd_irt = scd_irt,
                nooa = not_on_or_after,
                acs = SP_ACS_URL,
                nb = not_before,
                aud = audience,
            )
        };

        let unsigned_assertion = build_assertion("");
        let sig_xml = sign_element_ecdsa(&unsigned_assertion, assertion_id, kp);
        let signed_assertion = build_assertion(&sig_xml);

        let resp_xml = format!(
            concat!(
                "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ",
                "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ",
                "ID=\"_resp_{aid}\" Version=\"2.0\" IssueInstant=\"{ii}\" ",
                "Destination=\"{acs}\"{irt_attr}>",
                "<saml:Issuer>{idp}</saml:Issuer>",
                "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>",
                "{assertion}",
                "</samlp:Response>"
            ),
            aid = assertion_id,
            ii = issue_instant,
            acs = SP_ACS_URL,
            irt_attr = irt_attr,
            idp = IDP_ENTITY_ID,
            assertion = signed_assertion,
        );
        BASE64_STD.encode(resp_xml.as_bytes())
    }

    fn extract_authn_request_id_from_redirect(location: &str) -> (String, String) {
        let parsed = Url::parse(location).unwrap();
        let params: BTreeMap<String, String> = parsed.query_pairs().into_owned().collect();
        let saml_req_b64 = params.get("SAMLRequest").expect("SAMLRequest query param must exist");
        let relay_state = params.get("RelayState").expect("RelayState query param must exist").clone();
        let deflated = BASE64_STD.decode(saml_req_b64).unwrap();
        let mut decoder = DeflateDecoder::new(deflated.as_slice());
        let mut xml = String::new();
        decoder.read_to_string(&mut xml).unwrap();
        let doc = Document::parse(&xml).unwrap();
        let req_id = doc.root_element().attribute("ID").expect("AuthnRequest ID").to_owned();
        (req_id, relay_state)
    }

    fn encode_acs_form(saml_response: &str, relay_state: Option<&str>) -> String {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        ser.append_pair("SAMLResponse", saml_response);
        if let Some(rs) = relay_state {
            ser.append_pair("RelayState", rs);
        }
        ser.finish()
    }

    fn setup_saml_app(
        binding: SamlBinding,
    ) -> (axum::Router, Arc<AuthService>, Arc<MemoryAuthStore>, Arc<MemoryAuditSink>, EcdsaKeyPair) {
        let (kp, cert_pem) = ecdsa_p256_idp_cert();
        let saml_cfg = SamlProviderConfig::new(SP_ENTITY_ID, SP_ACS_URL, IDP_ENTITY_ID, IDP_SSO_URL, vec![cert_pem])
            .with_name("corp")
            .with_binding(binding)
            .with_email_attribute("email")
            .with_display_name_attribute("displayName")
            .with_group_attribute("groups");
        let provider = SamlProvider::new(saml_cfg).unwrap();

        let store = Arc::new(MemoryAuthStore::new());
        let audit = Arc::new(MemoryAuditSink::new());
        let mut cfg = AuthConfig::default();
        cfg.session.cookie_name = "app_sid".into();
        cfg.session.cookie_secure = true;
        cfg.rate_limit = RateLimitConfig::default().with_ip_limit(200, 900);

        let svc = Arc::new(
            AuthService::new(
                cfg,
                Arc::clone(&store) as Arc<dyn UserStore>,
                Arc::clone(&store) as Arc<dyn SessionStore>,
                Arc::clone(&store) as Arc<dyn unbatch_auth::ChallengeStore>,
                Arc::clone(&audit) as Arc<dyn unbatch_auth::AuditSink>,
            )
            .with_master_key(MasterKey::generate())
            .with_saml_provider(provider),
        );
        let http_cfg = AuthHttpConfig::new()
            .with_allowed_origins(["https://sp.example.com"])
            .with_default_post_login_redirect("/home");
        let app = auth_router(AuthHttpState::new(Arc::clone(&svc), http_cfg));
        (app, svc, store, audit, kp)
    }

    #[tokio::test]
    #[expect(clippy::too_many_lines, reason = "comprehensive SAML 2.0 SP HTTP security integration test")]
    async fn saml_metadata_login_acs_replay_csrf_xxe_open_redirect_and_cef() {
        let (app, _svc, _store, audit, kp) = setup_saml_app(SamlBinding::HttpRedirect);

        // 1. GET /auth/providers advertises configured SAML provider.
        let prov_resp = app
            .clone()
            .oneshot(Request::builder().method(Method::GET).uri("/auth/providers").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(prov_resp.status(), StatusCode::OK);
        let prov_info: ActiveProvidersInfo = serde_json::from_str(&read_body_string(prov_resp).await).unwrap();
        assert_eq!(prov_info.saml, vec!["corp".to_owned()]);

        // 2. GET /auth/saml/corp/metadata returns SP XML; unknown provider returns 403.
        let md_resp = app
            .clone()
            .oneshot(
                Request::builder().method(Method::GET).uri("/auth/saml/corp/metadata").body(Body::empty()).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(md_resp.status(), StatusCode::OK);
        assert!(
            md_resp.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap().contains("application/samlmetadata+xml")
        );
        assert_eq!(md_resp.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(), "no-store");
        assert_eq!(md_resp.headers().get(PRAGMA).unwrap().to_str().unwrap(), "no-cache");
        let md_xml = read_body_string(md_resp).await;
        assert!(md_xml.contains(SP_ENTITY_ID));
        assert!(md_xml.contains(SP_ACS_URL));

        let unk_md = app
            .clone()
            .oneshot(
                Request::builder().method(Method::GET).uri("/auth/saml/unknown/metadata").body(Body::empty()).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unk_md.status(), StatusCode::FORBIDDEN);

        // 3. Open-redirect attempts in ?redirect_to MUST fail closed (400 + AUTH_ACCESS_DENIED).
        for evil in [
            "https://evil.attacker.example/phish",
            "//evil.attacker.example/phish",
            "/\\evil.attacker.example",
            "javascript:alert(1)",
        ] {
            let encoded = url::form_urlencoded::byte_serialize(evil.as_bytes()).collect::<String>();
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri(format!("/auth/saml/corp/login?redirect_to={encoded}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "evil redirect_to must be rejected: {evil}");
        }

        // 4. Valid login start -> 307 redirect to IdP with opaque RelayState (NOT containing /dashboard)
        //    and HttpOnly SameSite=None; Secure state cookie.
        let login_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/auth/saml/corp/login?redirect_to=%2Fdashboard%3Ftab%3D1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::TEMPORARY_REDIRECT);
        let loc = login_resp.headers().get(LOCATION).unwrap().to_str().unwrap().to_owned();
        assert!(loc.starts_with(IDP_SSO_URL));
        let set_cookie_hdr = login_resp.headers().get(SET_COOKIE).unwrap().to_str().unwrap().to_owned();
        assert!(set_cookie_hdr.contains("HttpOnly"));
        assert!(set_cookie_hdr.contains("Secure"));
        assert!(set_cookie_hdr.contains("SameSite=None"));
        let state_cookie = extract_set_cookie(&login_resp, "unbatch_saml_state").unwrap();
        let (req_id, relay_state) = extract_authn_request_id_from_redirect(&loc);
        assert!(!relay_state.contains("dashboard"), "RelayState must be opaque random token, never raw URL");

        let now = now_unix_secs();
        let nb = format_rfc3339_utc(now - 60);
        let nooa = format_rfc3339_utc(now + 600);
        let signed_b64 = build_signed_saml_response_b64(
            &kp,
            Some(&req_id),
            "_assert_happy_1",
            SP_ENTITY_ID,
            &nb,
            &nooa,
            "alice@example.com",
        );

        // 5a. Login CSRF: ACS POST without state cookie MUST return 401 and MUST NOT clear cookie or burn challenge!
        let form_body = encode_acs_form(&signed_b64, Some(&relay_state));
        let no_cookie_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/saml/corp/acs")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_cookie_resp.status(), StatusCode::UNAUTHORIZED);
        assert!(!has_cleared_cookie(&no_cookie_resp, "unbatch_saml_state"));

        // 5b. Wrong Content-Type -> 400 Bad Request; oversized body (> 1 MiB) -> 413 Payload Too Large!
        let bad_ct = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/saml/corp/acs")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_ct.status(), StatusCode::BAD_REQUEST);

        let oversized = vec![b'A'; 1024 * 1024 + 128];
        let too_big = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/saml/corp/acs")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(oversized))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // 5c. Duplicate SAMLResponse parameter -> 400 Bad Request.
        let dup_form = format!("SAMLResponse=abc&SAMLResponse=def&RelayState={relay_state}");
        let dup_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/saml/corp/acs")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(dup_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dup_resp.status(), StatusCode::BAD_REQUEST);

        // Duplicate empty + non-empty RelayState (`RelayState=&RelayState=x`) MUST return 400 Bad Request!
        let dup_empty_rs = format!("SAMLResponse=abc&RelayState=&RelayState={relay_state}");
        let dup_empty_rs_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/saml/corp/acs")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(dup_empty_rs))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dup_empty_rs_resp.status(), StatusCode::BAD_REQUEST);

        // 5d. Valid ACS POST with matching state cookie -> 303 See Other to /dashboard?tab=1, sets session cookie,
        //     clears unbatch_saml_state, authenticates /auth/me, and emits CEF-safe AUTH_LOGIN_OK!
        let acs_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/saml/corp/acs")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(COOKIE, format!("unbatch_saml_state={state_cookie}"))
                    .body(Body::from(form_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(acs_ok.status(), StatusCode::SEE_OTHER);
        assert_eq!(acs_ok.headers().get(LOCATION).unwrap().to_str().unwrap(), "/dashboard?tab=1");
        assert!(has_cleared_cookie(&acs_ok, "unbatch_saml_state"));
        let sid_token = extract_set_cookie(&acs_ok, "app_sid").expect("session cookie must be set");

        let current_user_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/auth/me")
                    .header(COOKIE, format!("app_sid={sid_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(current_user_resp.status(), StatusCode::OK);
        let principal: Principal = serde_json::from_str(&read_body_string(current_user_resp).await).unwrap();
        assert_eq!(principal.auth_method, AuthMethod::Saml);
        assert_eq!(principal.amr, vec![Amr::Sso]);
        assert_eq!(principal.email.as_deref(), Some("alice@example.com"));
        assert!(principal.groups.contains("analysts"));

        // Verify CEF audit formatting works cleanly on the emitted SAML login event.
        let events = audit.events();
        let login_ok_ev = events
            .iter()
            .find(|e| e.event_type == AuditEventType::AuthLoginOk && e.auth_method == Some(AuthMethod::Saml))
            .expect("SAML AUTH_LOGIN_OK audit event must be emitted");
        let cef_line = CefFormatter::new("Unbatch", "0.3").format_cef(login_ok_ev);
        assert!(cef_line.contains("AUTH_LOGIN_OK"));
        assert!(cef_line.contains("saml"));

        // 6. Replay exact same SAMLResponse (InResponseTo already consumed) -> 401 InvalidChallenge!
        let replay_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/saml/corp/acs")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(COOKIE, format!("unbatch_saml_state={state_cookie}"))
                    .body(Body::from(form_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);

        // 7. Replay SAME Assertion/@ID ("_assert_happy_1") under a brand-new valid AuthnRequest -> 401!
        let login2 = app
            .clone()
            .oneshot(Request::builder().method(Method::GET).uri("/auth/saml/corp/login").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let loc2 = login2.headers().get(LOCATION).unwrap().to_str().unwrap().to_owned();
        let state_cookie2 = extract_set_cookie(&login2, "unbatch_saml_state").unwrap();
        let (req_id2, relay_state2) = extract_authn_request_id_from_redirect(&loc2);
        let replayed_assertion_b64 = build_signed_saml_response_b64(
            &kp,
            Some(&req_id2),
            "_assert_happy_1", // REUSED Assertion/@ID!
            SP_ENTITY_ID,
            &nb,
            &nooa,
            "alice@example.com",
        );
        let replay_id_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/saml/corp/acs")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(COOKIE, format!("unbatch_saml_state={state_cookie2}"))
                    .body(Body::from(encode_acs_form(&replayed_assertion_b64, Some(&relay_state2))))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay_id_resp.status(), StatusCode::UNAUTHORIZED);

        // 8. Security rejections: XXE/<!DOCTYPE, wrong audience, expired assertion, tampered signature,
        //    and unsolicited response missing InResponseTo -> all 401 + AUTH_LOGIN_FAIL!
        let login3 = app
            .clone()
            .oneshot(Request::builder().method(Method::GET).uri("/auth/saml/corp/login").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let loc3 = login3.headers().get(LOCATION).unwrap().to_str().unwrap().to_owned();
        let state_cookie3 = extract_set_cookie(&login3, "unbatch_saml_state").unwrap();
        let (req_id3, relay_state3) = extract_authn_request_id_from_redirect(&loc3);

        let xxe_xml = format!(
            "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" InResponseTo=\"{req_id3}\">&xxe;</samlp:Response>"
        );
        let xxe_b64 = BASE64_STD.encode(xxe_xml.as_bytes());
        let wrong_aud_b64 = build_signed_saml_response_b64(
            &kp,
            Some(&req_id3),
            "_assert_bad_aud",
            "https://other-sp.example.com",
            &nb,
            &nooa,
            "alice@example.com",
        );
        let expired_b64 = build_signed_saml_response_b64(
            &kp,
            Some(&req_id3),
            "_assert_expired",
            SP_ENTITY_ID,
            &format_rfc3339_utc(now - 900),
            &format_rfc3339_utc(now - 600),
            "alice@example.com",
        );
        let unsolicited_b64 = build_signed_saml_response_b64(
            &kp,
            None,
            "_assert_unsolicited",
            SP_ENTITY_ID,
            &nb,
            &nooa,
            "alice@example.com",
        );
        let mut tampered_xml = String::from_utf8(
            BASE64_STD
                .decode(build_signed_saml_response_b64(
                    &kp,
                    Some(&req_id3),
                    "_assert_tampered",
                    SP_ENTITY_ID,
                    &nb,
                    &nooa,
                    "alice@example.com",
                ))
                .unwrap(),
        )
        .unwrap();
        tampered_xml = tampered_xml.replace("alice@example.com", "admin@example.com");
        let tampered_b64 = BASE64_STD.encode(tampered_xml.as_bytes());

        let far_future_b64 = build_signed_saml_response_b64(
            &kp,
            Some(&req_id3),
            "_assert_too_long_48h",
            SP_ENTITY_ID,
            &nb,
            &format_rfc3339_utc(now + 48 * 3600),
            "alice@example.com",
        );

        for (label, bad_b64) in [
            ("xxe", xxe_b64),
            ("wrong_audience", wrong_aud_b64),
            ("expired", expired_b64),
            ("not_on_or_after_gt_24h", far_future_b64),
            ("unsolicited", unsolicited_b64),
            ("tampered_sig", tampered_b64),
        ] {
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/auth/saml/corp/acs")
                        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .header(COOKIE, format!("unbatch_saml_state={state_cookie3}"))
                        .body(Body::from(encode_acs_form(&bad_b64, Some(&relay_state3))))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "SAML negative case '{label}' must return 401");
        }

        assert!(
            audit
                .events()
                .iter()
                .any(|e| e.event_type == AuditEventType::AuthLoginFail && e.outcome == AuditOutcome::Failure),
            "SAML rejections must emit AUTH_LOGIN_FAIL audit events"
        );
    }

    #[tokio::test]
    async fn saml_http_post_binding_returns_json_descriptor_and_sets_state_cookie() {
        let (app, _svc, _store, _audit, _kp) = setup_saml_app(SamlBinding::HttpPost);
        let resp = app
            .clone()
            .oneshot(Request::builder().method(Method::GET).uri("/auth/saml/corp/login").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(extract_set_cookie(&resp, "unbatch_saml_state").is_some());
        let body: serde_json::Value = serde_json::from_str(&read_body_string(resp).await).unwrap();
        assert_eq!(body["binding"], "http_post");
        assert_eq!(body["action_url"], IDP_SSO_URL);
        assert_ne!(body["saml_request"].as_str().unwrap(), "");
        assert_ne!(body["relay_state"].as_str().unwrap(), "");
    }
}

// ============================================================================
// 2. WebAuthn / Passkeys Axum HTTP + RedbAuthStore Integration & Security Tests
// ============================================================================

#[cfg(all(feature = "webauthn", feature = "axum", feature = "local", feature = "redb", feature = "api-tokens"))]
mod webauthn_axum_tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, ORIGIN};
    use axum::http::{Method, Request, StatusCode};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ciborium::Value as CborValue;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
    use sha2::{Digest as _, Sha256};
    use tower::ServiceExt as _;
    use unbatch_auth::api_tokens::ApiTokenStore;
    use unbatch_auth::crypto::now_unix_secs;
    use unbatch_auth::http_axum::{AuthHttpConfig, AuthHttpState, auth_router};
    use unbatch_auth::providers::local::hash_password;
    use unbatch_auth::providers::webauthn::{
        AuthenticationCredentialResponse, AuthenticatorAssertionResponse, AuthenticatorAttestationResponse,
        RegistrationCredentialResponse, WebAuthnAuthenticationStartResponse, WebAuthnConfig, WebAuthnCredentialStore,
        WebAuthnCredentialSummary, WebAuthnProvider, WebAuthnRegistrationStartResponse,
    };
    use unbatch_auth::redb_store::RedbAuthStore;
    use unbatch_auth::{
        ActiveProvidersInfo, Amr, AuditEventType, AuthConfig, AuthMethod, AuthService, MasterKey, MemoryAuditSink,
        Principal, RateLimitConfig, RequestContext, SecretString, SessionStore, UserRecord, UserStore,
    };

    use super::{extract_set_cookie, read_body_string};

    const APP_ORIGIN: &str = "https://app.example.com";
    const RP_ID: &str = "example.com";

    struct VirtualEs256Key {
        cred_id: Vec<u8>,
        kp: EcdsaKeyPair,
    }

    impl VirtualEs256Key {
        fn new(cred_id: &[u8]) -> Self {
            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
            Self { cred_id: cred_id.to_vec(), kp }
        }

        fn cred_id_b64(&self) -> String {
            URL_SAFE_NO_PAD.encode(&self.cred_id)
        }

        fn cose_cbor(&self) -> Vec<u8> {
            let pub_bytes = self.kp.public_key().as_ref();
            let map = CborValue::Map(vec![
                (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
                (CborValue::Integer(3.into()), CborValue::Integer((-7).into())),
                (CborValue::Integer((-1).into()), CborValue::Integer(1.into())),
                (CborValue::Integer((-2).into()), CborValue::Bytes(pub_bytes[1..33].to_vec())),
                (CborValue::Integer((-3).into()), CborValue::Bytes(pub_bytes[33..65].to_vec())),
            ]);
            let mut out = Vec::new();
            ciborium::into_writer(&map, &mut out).unwrap();
            out
        }

        fn registration_response(&self, challenge_b64: &str) -> RegistrationCredentialResponse {
            let cd = serde_json::to_vec(&serde_json::json!({
                "type": "webauthn.create",
                "challenge": challenge_b64,
                "origin": APP_ORIGIN,
            }))
            .unwrap();
            let rp_hash = Sha256::digest(RP_ID.as_bytes());
            let cose = self.cose_cbor();
            let mut auth_data = Vec::new();
            auth_data.extend_from_slice(&rp_hash);
            auth_data.push(0x45); // UP | UV | AT
            auth_data.extend_from_slice(&0u32.to_be_bytes());
            auth_data.extend_from_slice(&[0x11u8; 16]);
            auth_data.extend_from_slice(&u16::try_from(self.cred_id.len()).unwrap().to_be_bytes());
            auth_data.extend_from_slice(&self.cred_id);
            auth_data.extend_from_slice(&cose);

            let att = CborValue::Map(vec![
                (CborValue::Text("fmt".into()), CborValue::Text("none".into())),
                (CborValue::Text("attStmt".into()), CborValue::Map(Vec::new())),
                (CborValue::Text("authData".into()), CborValue::Bytes(auth_data)),
            ]);
            let mut att_bytes = Vec::new();
            ciborium::into_writer(&att, &mut att_bytes).unwrap();

            let id = self.cred_id_b64();
            RegistrationCredentialResponse::new(
                id.clone(),
                AuthenticatorAttestationResponse::new(
                    URL_SAFE_NO_PAD.encode(cd),
                    URL_SAFE_NO_PAD.encode(att_bytes),
                    vec!["internal".into()],
                ),
            )
            .with_raw_id(id)
        }

        fn assertion_response(
            &self,
            challenge_b64: &str,
            sign_count: u32,
            user_handle: Option<&str>,
        ) -> AuthenticationCredentialResponse {
            let cd = serde_json::to_vec(&serde_json::json!({
                "type": "webauthn.get",
                "challenge": challenge_b64,
                "origin": APP_ORIGIN,
            }))
            .unwrap();
            let rp_hash = Sha256::digest(RP_ID.as_bytes());
            let mut auth_data = Vec::with_capacity(37);
            auth_data.extend_from_slice(&rp_hash);
            auth_data.push(0x05); // UP | UV
            auth_data.extend_from_slice(&sign_count.to_be_bytes());

            let cd_hash = Sha256::digest(&cd);
            let mut msg = Vec::with_capacity(auth_data.len() + 32);
            msg.extend_from_slice(&auth_data);
            msg.extend_from_slice(&cd_hash);
            let rng = SystemRandom::new();
            let sig = self.kp.sign(&rng, &msg).unwrap();

            let id = self.cred_id_b64();
            AuthenticationCredentialResponse::new(
                id.clone(),
                AuthenticatorAssertionResponse::new(
                    URL_SAFE_NO_PAD.encode(cd),
                    URL_SAFE_NO_PAD.encode(auth_data),
                    URL_SAFE_NO_PAD.encode(sig.as_ref()),
                    user_handle.map(|u| URL_SAFE_NO_PAD.encode(u.as_bytes())),
                ),
            )
            .with_raw_id(id)
        }
    }

    async fn setup_webauthn_app() -> (axum::Router, Arc<AuthService>, Arc<RedbAuthStore>, Arc<MemoryAuditSink>) {
        let store = Arc::new(RedbAuthStore::in_memory().unwrap());
        let audit = Arc::new(MemoryAuditSink::new());
        let now = now_unix_secs();
        let pw_hash = hash_password(SecretString::new("StrongPass!2026")).await.unwrap();

        let mut alice = UserRecord::new("u-alice", "alice", now);
        alice.password_hash = Some(pw_hash.clone());
        store.create_user(alice).await.unwrap();

        let mut bob = UserRecord::new("u-bob", "bob", now);
        bob.password_hash = Some(pw_hash);
        store.create_user(bob).await.unwrap();

        // Passwordless user with no external identity (to test last-factor lockout protection).
        let carol = UserRecord::new("u-carol", "carol", now);
        store.create_user(carol).await.unwrap();

        let mut wa_cfg = WebAuthnConfig::new(RP_ID, "Unbatch Auth Test", vec![APP_ORIGIN.to_owned()]);
        wa_cfg.allow_discoverable_login = true;
        let wa_provider = WebAuthnProvider::new(wa_cfg).unwrap();

        let mut cfg = AuthConfig::default();
        cfg.session.cookie_name = "app_sid".into();
        cfg.session.cookie_secure = true;
        cfg.rate_limit = RateLimitConfig::default().with_ip_limit(200, 900).with_account_lockout(3, 900);

        let svc = Arc::new(
            AuthService::new(
                cfg,
                Arc::clone(&store) as Arc<dyn UserStore>,
                Arc::clone(&store) as Arc<dyn SessionStore>,
                Arc::clone(&store) as Arc<dyn unbatch_auth::ChallengeStore>,
                Arc::clone(&audit) as Arc<dyn unbatch_auth::AuditSink>,
            )
            .with_master_key(MasterKey::generate())
            .with_api_token_store(Arc::clone(&store) as Arc<dyn ApiTokenStore>)
            .with_webauthn(wa_provider, Arc::clone(&store) as Arc<dyn WebAuthnCredentialStore>),
        );
        let http_cfg = AuthHttpConfig::new().with_allowed_origins([APP_ORIGIN]).with_require_csrf_header(true);
        let app = auth_router(AuthHttpState::new(Arc::clone(&svc), http_cfg));
        (app, svc, store, audit)
    }

    async fn login_cookie(app: &axum::Router, username: &str) -> String {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .body(Body::from(format!(r#"{{"username":"{username}","password":"StrongPass!2026"}}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        extract_set_cookie(&resp, "app_sid").unwrap()
    }

    #[tokio::test]
    #[expect(clippy::too_many_lines, reason = "end-to-end WebAuthn Axum security and RedbAuthStore test")]
    async fn webauthn_register_authenticate_clone_replay_isolation_and_lockout_protection() {
        let (app, svc, store, audit) = setup_webauthn_app().await;

        // 0. /auth/providers advertises webauthn = true.
        let prov = app
            .clone()
            .oneshot(Request::builder().method(Method::GET).uri("/auth/providers").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let prov_info: ActiveProvidersInfo = serde_json::from_str(&read_body_string(prov).await).unwrap();
        assert!(prov_info.webauthn);

        let alice_sid = login_cookie(&app, "alice").await;
        let bob_sid = login_cookie(&app, "bob").await;

        // 1. Registration requires active interactive session + CSRF; rejects unauth, missing CSRF, and API tokens.
        let unauth_reg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/register/begin")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_reg.status(), StatusCode::UNAUTHORIZED);

        let no_csrf_reg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/register/begin")
                    .header(COOKIE, format!("app_sid={alice_sid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_csrf_reg.status(), StatusCode::FORBIDDEN);

        let alice_principal = svc.authenticate_session_token(&alice_sid).await.unwrap();
        let ctx = RequestContext::new(Some("127.0.0.1".into()), None);
        let api_tok = svc
            .create_api_token(&alice_principal, "api-test", BTreeSet::from(["read".into()]), None, &ctx)
            .await
            .unwrap();
        let api_tok_reg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/register/begin")
                    .header(AUTHORIZATION, format!("Bearer {}", api_tok.token.expose()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(api_tok_reg.status(), StatusCode::FORBIDDEN);

        // 2. Oversized registration finish payload (> 128 KiB) -> 413 Payload Too Large!
        let huge_payload = vec![b' '; 130 * 1024];
        let oversized_reg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/register/finish")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .header(COOKIE, format!("app_sid={alice_sid}"))
                    .body(Body::from(huge_payload))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(oversized_reg.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // 3. Alice begins registration -> Bob tries to hijack Alice's challenge_id -> 401, Alice still succeeds!
        let begin_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/register/begin")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .header(COOKIE, format!("app_sid={alice_sid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(begin_resp.status(), StatusCode::OK);
        let reg_start: WebAuthnRegistrationStartResponse =
            serde_json::from_str(&read_body_string(begin_resp).await).unwrap();

        let alice_key = VirtualEs256Key::new(b"alice-passkey-001");
        let reg_cred = alice_key.registration_response(&reg_start.options.challenge);
        let finish_json = serde_json::json!({
            "challenge_id": reg_start.challenge_id,
            "credential": reg_cred,
            "label": "Alice YubiKey"
        })
        .to_string();

        // Bob cannot steal Alice's challenge (challenge storage key is bound to user_id).
        let hijack_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/register/finish")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .header(COOKIE, format!("app_sid={bob_sid}"))
                    .body(Body::from(finish_json.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hijack_resp.status(), StatusCode::UNAUTHORIZED);

        // Alice completes registration -> 201 Created!
        let finish_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/register/finish")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .header(COOKIE, format!("app_sid={alice_sid}"))
                    .body(Body::from(finish_json.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(finish_ok.status(), StatusCode::CREATED);
        let summary: WebAuthnCredentialSummary = serde_json::from_str(&read_body_string(finish_ok).await).unwrap();
        assert_eq!(summary.credential_id, alice_key.cred_id_b64());
        assert_eq!(summary.label.as_deref(), Some("Alice YubiKey"));

        // Replaying the same registration challenge -> 401 InvalidChallenge!
        let replay_reg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/register/finish")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .header(COOKIE, format!("app_sid={alice_sid}"))
                    .body(Body::from(finish_json))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay_reg.status(), StatusCode::UNAUTHORIZED);

        // Re-registering the same physical credential_id under a fresh challenge -> 403 (not 500!).
        let begin_dup = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/register/begin")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .header(COOKIE, format!("app_sid={alice_sid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let dup_start: WebAuthnRegistrationStartResponse =
            serde_json::from_str(&read_body_string(begin_dup).await).unwrap();
        let dup_finish = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/register/finish")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .header(COOKIE, format!("app_sid={alice_sid}"))
                    .body(Body::from(
                        serde_json::json!({
                            "challenge_id": dup_start.challenge_id,
                            "credential": alice_key.registration_response(&dup_start.options.challenge),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dup_finish.status(), StatusCode::FORBIDDEN);

        // 4. Anti-enumeration on authenticate/begin for nonexistent user -> 200 dummy options, finish -> 401!
        let ghost_begin = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/authenticate/begin")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .body(Body::from(r#"{"username":"does_not_exist"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ghost_begin.status(), StatusCode::OK);
        let ghost_opts: WebAuthnAuthenticationStartResponse =
            serde_json::from_str(&read_body_string(ghost_begin).await).unwrap();
        assert_eq!(ghost_opts.options.allow_credentials.len(), 1);
        let ghost_finish = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/authenticate/finish")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .body(Body::from(
                        serde_json::json!({
                            "challenge_id": ghost_opts.challenge_id,
                            "credential": alice_key.assertion_response(&ghost_opts.options.challenge, 1, None),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ghost_finish.status(), StatusCode::UNAUTHORIZED);

        // 5. Username-first authentication with sign_count = 5 -> 200 OK, sets rotated session cookie!
        let auth_begin = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/authenticate/begin")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .body(Body::from(r#"{"username":"alice"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_begin.status(), StatusCode::OK);
        let auth_start: WebAuthnAuthenticationStartResponse =
            serde_json::from_str(&read_body_string(auth_begin).await).unwrap();

        let assert_5 = alice_key.assertion_response(&auth_start.options.challenge, 5, Some("u-alice"));
        let assert_5_json =
            serde_json::json!({ "challenge_id": auth_start.challenge_id, "credential": assert_5 }).to_string();
        let auth_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/authenticate/finish")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .body(Body::from(assert_5_json.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_ok.status(), StatusCode::OK);
        assert!(extract_set_cookie(&auth_ok, "app_sid").is_some());
        let wa_principal: Principal = serde_json::from_str(&read_body_string(auth_ok).await).unwrap();
        assert_eq!(wa_principal.auth_method, AuthMethod::WebAuthn);
        assert_eq!(wa_principal.amr, vec![Amr::WebAuthn]);

        // Replaying the authentication challenge -> 401!
        let auth_replay = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/authenticate/finish")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .body(Body::from(assert_5_json))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_replay.status(), StatusCode::UNAUTHORIZED);

        // 6. Cloned authenticator (sign_count = 5 again after 5) -> 401 + AUTH_WEBAUTHN_CLONE_SUSPECTED!
        let clone_begin = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/authenticate/begin")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .body(Body::empty()) // Also tests discoverable empty-body begin!
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(clone_begin.status(), StatusCode::OK);
        let clone_start: WebAuthnAuthenticationStartResponse =
            serde_json::from_str(&read_body_string(clone_begin).await).unwrap();
        assert_eq!(clone_start.options.allow_credentials.len(), 0);

        let clone_finish = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/authenticate/finish")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .body(Body::from(
                        serde_json::json!({
                            "challenge_id": clone_start.challenge_id,
                            "credential": alice_key.assertion_response(&clone_start.options.challenge, 5, Some("u-alice")),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(clone_finish.status(), StatusCode::UNAUTHORIZED);
        assert!(
            audit.events().iter().any(|e| e.event_type == AuditEventType::AuthWebAuthnCloneSuspected),
            "cloned sign_count regression MUST emit AUTH_WEBAUTHN_CLONE_SUSPECTED"
        );

        // 7. Discoverable passkey login with sign_count = 6 succeeds!
        let disc_begin = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/authenticate/begin")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let disc_start: WebAuthnAuthenticationStartResponse =
            serde_json::from_str(&read_body_string(disc_begin).await).unwrap();
        let disc_finish = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/authenticate/finish")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .body(Body::from(
                        serde_json::json!({
                            "challenge_id": disc_start.challenge_id,
                            "credential": alice_key.assertion_response(&disc_start.options.challenge, 6, Some("u-alice")),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disc_finish.status(), StatusCode::OK);

        // 8. Cross-user credential substitution (Bob starts username-first login, submits Alice's credential_id):
        //    MUST return 401 AND MUST NOT increment Alice's failed_attempts!
        let bob_key = VirtualEs256Key::new(b"bob-passkey-001");
        let bob_reg_b = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/register/begin")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .header(COOKIE, format!("app_sid={bob_sid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bob_reg_start: WebAuthnRegistrationStartResponse =
            serde_json::from_str(&read_body_string(bob_reg_b).await).unwrap();
        let bob_reg_f = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/register/finish")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .header(COOKIE, format!("app_sid={bob_sid}"))
                    .body(Body::from(
                        serde_json::json!({
                            "challenge_id": bob_reg_start.challenge_id,
                            "credential": bob_key.registration_response(&bob_reg_start.options.challenge),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bob_reg_f.status(), StatusCode::CREATED);

        let bob_auth_b = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/authenticate/begin")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .body(Body::from(r#"{"username":"bob"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let bob_auth_start: WebAuthnAuthenticationStartResponse =
            serde_json::from_str(&read_body_string(bob_auth_b).await).unwrap();
        let cross_sub = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/authenticate/finish")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .body(Body::from(
                        serde_json::json!({
                            "challenge_id": bob_auth_start.challenge_id,
                            "credential": alice_key.assertion_response(&bob_auth_start.options.challenge, 7, Some("u-alice")),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_sub.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            store.find_by_id("u-alice").await.unwrap().unwrap().failed_attempts,
            0,
            "cross-user credential substitution MUST NOT increment victim failed_attempts"
        );

        // 9. List & Delete ownership isolation: Bob sees only Bob's key, cannot delete Alice's key (404).
        let bob_list_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/auth/webauthn/credentials")
                    .header(COOKIE, format!("app_sid={bob_sid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bob_list_resp.status(), StatusCode::OK);
        let bob_list_raw = read_body_string(bob_list_resp).await;
        assert!(!bob_list_raw.contains("cose_public_key"), "list response must never expose raw COSE public key bytes");
        let bob_list: Vec<WebAuthnCredentialSummary> = serde_json::from_str(&bob_list_raw).unwrap();
        assert_eq!(bob_list.len(), 1);
        assert_eq!(bob_list[0].credential_id, bob_key.cred_id_b64());

        let cross_del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/auth/webauthn/credentials/{}", alice_key.cred_id_b64()))
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .header(COOKIE, format!("app_sid={bob_sid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_del.status(), StatusCode::NOT_FOUND);
        assert!(store.find_by_credential_id(&alice_key.cred_id_b64()).await.unwrap().is_some());

        // 10. Last-factor lockout protection for passwordless user Carol!
        let carol_key1 = VirtualEs256Key::new(b"carol-passkey-001");
        let carol_key2 = VirtualEs256Key::new(b"carol-passkey-002");
        let carol_user = store.find_by_id("u-carol").await.unwrap().unwrap();
        let carol_p = Principal::new(
            &carol_user.id,
            &carol_user.id,
            &carol_user.username,
            AuthMethod::WebAuthn,
            vec![Amr::WebAuthn],
            "sess-carol",
            now_unix_secs(),
            now_unix_secs() + 600,
        );
        let c1_start = svc.begin_webauthn_registration(&carol_p, &ctx).await.unwrap();
        svc.finish_webauthn_registration(
            &carol_p,
            &c1_start.challenge_id,
            &carol_key1.registration_response(&c1_start.options.challenge),
            Some("Carol Key 1".into()),
            &ctx,
        )
        .await
        .unwrap();

        // Carol logs in via discoverable passkey to obtain an HTTP session cookie.
        let c_auth_b = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/authenticate/begin")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let c_auth_start: WebAuthnAuthenticationStartResponse =
            serde_json::from_str(&read_body_string(c_auth_b).await).unwrap();
        let c_auth_f = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/authenticate/finish")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .body(Body::from(
                        serde_json::json!({
                            "challenge_id": c_auth_start.challenge_id,
                            "credential": carol_key1.assertion_response(&c_auth_start.options.challenge, 1, Some("u-carol")),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(c_auth_f.status(), StatusCode::OK);
        let carol_sid = extract_set_cookie(&c_auth_f, "app_sid").unwrap();

        // Attempting to delete Carol's ONLY passkey -> 403 Forbidden (lockout prevented)!
        let lockout_del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/auth/webauthn/credentials/{}", carol_key1.cred_id_b64()))
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .header(COOKIE, format!("app_sid={carol_sid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(lockout_del.status(), StatusCode::FORBIDDEN);
        assert!(store.find_by_credential_id(&carol_key1.cred_id_b64()).await.unwrap().is_some());

        // Register a 2nd passkey for Carol -> now deleting key 1 succeeds (204 No Content + AUTH_WEBAUTHN_REMOVED)!
        let c2_start = svc.begin_webauthn_registration(&carol_p, &ctx).await.unwrap();
        svc.finish_webauthn_registration(
            &carol_p,
            &c2_start.challenge_id,
            &carol_key2.registration_response(&c2_start.options.challenge),
            Some("Carol Key 2".into()),
            &ctx,
        )
        .await
        .unwrap();
        let ok_del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/auth/webauthn/credentials/{}", carol_key1.cred_id_b64()))
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .header(COOKIE, format!("app_sid={carol_sid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_del.status(), StatusCode::NO_CONTENT);
        assert!(store.find_by_credential_id(&carol_key1.cred_id_b64()).await.unwrap().is_none());
        assert!(audit.events().iter().any(|e| e.event_type == AuditEventType::AuthWebAuthnRemoved));
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "regression tests for WebAuthn anti-enumeration, lockout DoS, and concurrency races"
    )]
    async fn webauthn_regressions_deterministic_dummy_no_lockout_dos_and_concurrent_quota_delete_races() {
        let (app, svc, store, _audit) = setup_webauthn_app().await;

        // 1. Anti-enumeration stability (HIGH #2): repeated probes for unknown username return the
        //    EXACT same deterministic dummy allow_credentials[0].id (case-insensitive), distinct from
        //    another unknown username.
        let probe_dummy = |uname: &str| {
            let router = app.clone();
            let u = uname.to_owned();
            async move {
                let r = router
                    .oneshot(
                        Request::builder()
                            .method(Method::POST)
                            .uri("/auth/webauthn/authenticate/begin")
                            .header(CONTENT_TYPE, "application/json")
                            .header(ORIGIN, APP_ORIGIN)
                            .header("x-requested-with", "fetch")
                            .body(Body::from(format!(r#"{{"username":"{u}"}}"#)))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(r.status(), StatusCode::OK);
                let parsed: WebAuthnAuthenticationStartResponse =
                    serde_json::from_str(&read_body_string(r).await).unwrap();
                parsed.options.allow_credentials[0].id.clone()
            }
        };
        let d1 = probe_dummy("nonexistent_probe").await;
        let d2 = probe_dummy("NONEXISTENT_PROBE").await;
        let d3 = probe_dummy("other_nonexistent_probe").await;
        assert_eq!(d1, d2, "dummy credential ID must be stable across repeated probes for the same username");
        assert_ne!(d1, d3, "distinct unknown usernames must yield distinct deterministic dummy credential IDs");

        // 2. Register Alice's passkey, then attempt remote Lockout DoS via discoverable WebAuthn
        //    using Alice's public credential_id + bogus signatures (HIGH #3).
        let alice_sid = login_cookie(&app, "alice").await;
        let alice_key = VirtualEs256Key::new(b"alice-dos-test-key");
        let reg_b = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/register/begin")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .header(COOKIE, format!("app_sid={alice_sid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let reg_start: WebAuthnRegistrationStartResponse =
            serde_json::from_str(&read_body_string(reg_b).await).unwrap();
        let reg_f = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/register/finish")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .header(COOKIE, format!("app_sid={alice_sid}"))
                    .body(Body::from(
                        serde_json::json!({
                            "challenge_id": reg_start.challenge_id,
                            "credential": alice_key.registration_response(&reg_start.options.challenge),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reg_f.status(), StatusCode::CREATED);

        // Send 5 (> max_failed_per_account = 3) bogus discoverable assertions referencing Alice's credential_id.
        let wrong_signer = VirtualEs256Key::new(b"alice-dos-test-key"); // same cred_id, DIFFERENT private key!
        for _ in 0..5 {
            let b = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/auth/webauthn/authenticate/begin")
                        .header(ORIGIN, APP_ORIGIN)
                        .header("x-requested-with", "fetch")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let st: WebAuthnAuthenticationStartResponse = serde_json::from_str(&read_body_string(b).await).unwrap();
            let f = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/auth/webauthn/authenticate/finish")
                        .header(CONTENT_TYPE, "application/json")
                        .header(ORIGIN, APP_ORIGIN)
                        .header("x-requested-with", "fetch")
                        .body(Body::from(
                            serde_json::json!({
                                "challenge_id": st.challenge_id,
                                "credential": wrong_signer.assertion_response(&st.options.challenge, 1, Some("u-alice")),
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(f.status(), StatusCode::UNAUTHORIZED);
        }
        let alice_after_dos = store.find_by_id("u-alice").await.unwrap().unwrap();
        assert_eq!(alice_after_dos.failed_attempts, 0, "invalid WebAuthn assertions must NEVER lock out victim");
        assert_eq!(alice_after_dos.locked_until, None);

        // Even when Alice IS locked, an invalid WebAuthn signature MUST return uniform InvalidCredentials
        // (401) and NEVER leak locked status prior to signature verification!
        for _ in 0..3 {
            let _ = store.record_login_failure("u-alice", now_unix_secs(), 3, 900).await.unwrap();
        }
        assert!(store.find_by_id("u-alice").await.unwrap().unwrap().locked_until.is_some());
        let locked_b = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/authenticate/begin")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let locked_st: WebAuthnAuthenticationStartResponse =
            serde_json::from_str(&read_body_string(locked_b).await).unwrap();
        let locked_bad_sig = svc
            .finish_webauthn_authentication(
                &locked_st.challenge_id,
                &wrong_signer.assertion_response(&locked_st.options.challenge, 1, Some("u-alice")),
                &RequestContext::new(Some("127.0.0.1".into()), None),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(locked_bad_sig, unbatch_auth::AuthError::InvalidCredentials),
            "invalid signature on locked account must return InvalidCredentials (not AccountLocked), got {locked_bad_sig:?}"
        );

        // 3. Concurrent registration quota race (HIGH #4a): max_credentials_per_user = 2 with 6 parallel
        //    HTTP finish requests -> EXACTLY 2 Created (201) and 4 Forbidden (403)!
        let q_store = Arc::new(RedbAuthStore::in_memory().unwrap());
        let q_audit = Arc::new(MemoryAuditSink::new());
        let now = now_unix_secs();
        let mut q_user = UserRecord::new("u-race", "race_user", now);
        q_user.password_hash = Some(hash_password(SecretString::new("StrongPass!2026")).await.unwrap());
        q_store.create_user(q_user).await.unwrap();

        let mut q_wa_cfg = WebAuthnConfig::new(RP_ID, "Quota Test", vec![APP_ORIGIN.to_owned()]);
        q_wa_cfg.max_credentials_per_user = 2;
        let q_wa = WebAuthnProvider::new(q_wa_cfg).unwrap();
        let mut q_cfg = AuthConfig::default();
        q_cfg.session.cookie_name = "app_sid".into();
        q_cfg.rate_limit = RateLimitConfig::default().with_ip_limit(200, 900);
        let q_svc = Arc::new(
            AuthService::new(
                q_cfg,
                Arc::clone(&q_store) as Arc<dyn UserStore>,
                Arc::clone(&q_store) as Arc<dyn SessionStore>,
                Arc::clone(&q_store) as Arc<dyn unbatch_auth::ChallengeStore>,
                Arc::clone(&q_audit) as Arc<dyn unbatch_auth::AuditSink>,
            )
            .with_master_key(MasterKey::generate())
            .with_webauthn(q_wa, Arc::clone(&q_store) as Arc<dyn WebAuthnCredentialStore>),
        );
        let q_app = auth_router(AuthHttpState::new(
            Arc::clone(&q_svc),
            AuthHttpConfig::new().with_allowed_origins([APP_ORIGIN]).with_require_csrf_header(true),
        ));
        let race_sid = login_cookie(&q_app, "race_user").await;

        let mut prepared = Vec::new();
        for i in 0..6u8 {
            let b = q_app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/auth/webauthn/register/begin")
                        .header(ORIGIN, APP_ORIGIN)
                        .header("x-requested-with", "fetch")
                        .header(COOKIE, format!("app_sid={race_sid}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(b.status(), StatusCode::OK);
            let st: WebAuthnRegistrationStartResponse = serde_json::from_str(&read_body_string(b).await).unwrap();
            let key = VirtualEs256Key::new(&[b'r', b'a', b'c', b'e', i]);
            let body = serde_json::json!({
                "challenge_id": st.challenge_id,
                "credential": key.registration_response(&st.options.challenge),
            })
            .to_string();
            prepared.push(body);
        }
        let mut reg_tasks = Vec::new();
        for payload in prepared {
            let router = q_app.clone();
            let sid = race_sid.clone();
            reg_tasks.push(tokio::spawn(async move {
                router
                    .oneshot(
                        Request::builder()
                            .method(Method::POST)
                            .uri("/auth/webauthn/register/finish")
                            .header(CONTENT_TYPE, "application/json")
                            .header(ORIGIN, APP_ORIGIN)
                            .header("x-requested-with", "fetch")
                            .header(COOKIE, format!("app_sid={sid}"))
                            .body(Body::from(payload))
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .status()
            }));
        }
        let mut created_201 = 0usize;
        let mut forbidden_403 = 0usize;
        for t in reg_tasks {
            let status = t.await.unwrap();
            assert!(
                matches!(status, StatusCode::CREATED | StatusCode::FORBIDDEN),
                "unexpected status in concurrent registration quota race: {status}"
            );
            if status == StatusCode::CREATED {
                created_201 += 1;
            } else {
                forbidden_403 += 1;
            }
        }
        assert_eq!(created_201, 2, "concurrent registration MUST enforce max_credentials_per_user=2");
        assert_eq!(forbidden_403, 4);
        assert_eq!(q_store.list_for_user("u-race").await.unwrap().len(), 2);

        // 4. Concurrent DELETE of the last 2 passkeys on a passwordless account (HIGH #4b):
        //    EXACTLY 1 returns 204 No Content and 1 returns 403 Forbidden; 1 passkey survives!
        let ctx = RequestContext::new(Some("127.0.0.1".into()), None);
        let carol_k1 = VirtualEs256Key::new(b"carol-race-key-1");
        let carol_k2 = VirtualEs256Key::new(b"carol-race-key-2");
        let carol_p = Principal::new(
            "u-carol",
            "u-carol",
            "carol",
            AuthMethod::WebAuthn,
            vec![Amr::WebAuthn],
            "sess-carol-race",
            now,
            now + 600,
        );
        for key in [&carol_k1, &carol_k2] {
            let st = svc.begin_webauthn_registration(&carol_p, &ctx).await.unwrap();
            svc.finish_webauthn_registration(
                &carol_p,
                &st.challenge_id,
                &key.registration_response(&st.options.challenge),
                None,
                &ctx,
            )
            .await
            .unwrap();
        }
        let carol_b = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/authenticate/begin")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let carol_st: WebAuthnAuthenticationStartResponse =
            serde_json::from_str(&read_body_string(carol_b).await).unwrap();
        let carol_f = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/webauthn/authenticate/finish")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, APP_ORIGIN)
                    .header("x-requested-with", "fetch")
                    .body(Body::from(
                        serde_json::json!({
                            "challenge_id": carol_st.challenge_id,
                            "credential": carol_k1.assertion_response(&carol_st.options.challenge, 1, Some("u-carol")),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(carol_f.status(), StatusCode::OK);
        let carol_sid = extract_set_cookie(&carol_f, "app_sid").unwrap();

        let (del1, del2) = tokio::join!(
            tokio::spawn({
                let r = app.clone();
                let sid = carol_sid.clone();
                let cid = carol_k1.cred_id_b64();
                async move {
                    r.oneshot(
                        Request::builder()
                            .method(Method::DELETE)
                            .uri(format!("/auth/webauthn/credentials/{cid}"))
                            .header(ORIGIN, APP_ORIGIN)
                            .header("x-requested-with", "fetch")
                            .header(COOKIE, format!("app_sid={sid}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .status()
                }
            }),
            tokio::spawn({
                let r = app.clone();
                let sid = carol_sid.clone();
                let cid = carol_k2.cred_id_b64();
                async move {
                    r.oneshot(
                        Request::builder()
                            .method(Method::DELETE)
                            .uri(format!("/auth/webauthn/credentials/{cid}"))
                            .header(ORIGIN, APP_ORIGIN)
                            .header("x-requested-with", "fetch")
                            .header(COOKIE, format!("app_sid={sid}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .status()
                }
            }),
        );
        let del_statuses = [del1.unwrap(), del2.unwrap()];
        assert_eq!(del_statuses.iter().filter(|&&s| s == StatusCode::NO_CONTENT).count(), 1);
        assert_eq!(del_statuses.iter().filter(|&&s| s == StatusCode::FORBIDDEN).count(), 1);
        assert_eq!(store.list_for_user("u-carol").await.unwrap().len(), 1);
    }
}

// ============================================================================
// 3. SCIM 2.0 in http_axum + RedbAuthStore Integration & Security Tests
// ============================================================================

#[cfg(all(feature = "scim", feature = "axum", feature = "api-tokens", feature = "redb"))]
mod scim_axum_tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use axum::Router;
    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, PRAGMA};
    use axum::http::{Method, Request, StatusCode};
    use tower::ServiceExt as _;
    use unbatch_auth::api_tokens::ApiTokenStore;
    use unbatch_auth::crypto::now_unix_secs;
    use unbatch_auth::http_axum::{AuthHttpConfig, AuthHttpState, auth_router, mount_scim_routes};
    use unbatch_auth::redb_store::RedbAuthStore;
    use unbatch_auth::scim::{ScimConfig, ScimGroupStore, ScimService};
    use unbatch_auth::{
        Amr, AuthConfig, AuthMethod, AuthService, MasterKey, MemoryAuditSink, Principal, RequestContext, SessionStore,
        UserRecord, UserStore,
    };

    use super::read_body_string;

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end SCIM 2.0 Axum auth_router + mount_scim_routes + RedbAuthStore test"
    )]
    async fn scim_mounted_in_http_axum_enforces_scopes_admin_role_filters_pagination_and_redb_persistence() {
        let store = Arc::new(RedbAuthStore::in_memory().unwrap());
        let audit = Arc::new(MemoryAuditSink::new());
        let now = now_unix_secs();

        // Regular user (NO admin role) and true admin user (WITH admin role).
        let regular = UserRecord::new("u-reg", "regular_svc", now);
        store.create_user(regular).await.unwrap();
        let mut admin_user = UserRecord::new("u-adm", "admin_svc", now);
        admin_user.roles.insert("admin".into());
        store.create_user(admin_user).await.unwrap();

        let svc = Arc::new(
            AuthService::new(
                AuthConfig::default(),
                Arc::clone(&store) as Arc<dyn UserStore>,
                Arc::clone(&store) as Arc<dyn SessionStore>,
                Arc::clone(&store) as Arc<dyn unbatch_auth::ChallengeStore>,
                Arc::clone(&audit) as Arc<dyn unbatch_auth::AuditSink>,
            )
            .with_master_key(MasterKey::generate())
            .with_api_token_store(Arc::clone(&store) as Arc<dyn ApiTokenStore>),
        );

        let ctx = RequestContext::new(Some("127.0.0.1".into()), None);
        let reg_p =
            Principal::new("u-reg", "u-reg", "regular_svc", AuthMethod::Local, vec![Amr::Pwd], "s1", now, now + 600);
        let adm_p =
            Principal::new("u-adm", "u-adm", "admin_svc", AuthMethod::Local, vec![Amr::Pwd], "s2", now, now + 600);

        let read_tok =
            svc.create_api_token(&reg_p, "scim-r", BTreeSet::from(["scim:read".into()]), None, &ctx).await.unwrap();
        let write_tok =
            svc.create_api_token(&reg_p, "scim-w", BTreeSet::from(["scim:write".into()]), None, &ctx).await.unwrap();
        // Anti-escalation token: has "admin" scope, but owner does NOT hold "admin" role!
        let fake_admin_tok =
            svc.create_api_token(&reg_p, "fake-adm", BTreeSet::from(["admin".into()]), None, &ctx).await.unwrap();
        let real_admin_tok =
            svc.create_api_token(&adm_p, "real-adm", BTreeSet::from(["admin".into()]), None, &ctx).await.unwrap();

        let scim_cfg = ScimConfig::default().with_allow_scoped_api_tokens(true).with_max_page_size(2);
        let scim = Arc::new(
            ScimService::try_new(
                Arc::clone(&store) as Arc<dyn UserStore>,
                Arc::clone(&store) as Arc<dyn SessionStore>,
                Arc::clone(&store) as Arc<dyn ScimGroupStore>,
                Arc::clone(&audit) as Arc<dyn unbatch_auth::AuditSink>,
                scim_cfg,
            )
            .unwrap()
            .with_api_token_store(Arc::clone(&store) as Arc<dyn ApiTokenStore>),
        );

        // 1. Without `.with_scim(...)`, `/auth/scim/v2/Users` fails closed with 403 application/scim+json.
        let app_no_scim = auth_router(AuthHttpState::new(Arc::clone(&svc), AuthHttpConfig::new()));
        let unconf = app_no_scim
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/auth/scim/v2/Users")
                    .header(AUTHORIZATION, format!("Bearer {}", read_tok.token.expose()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unconf.status(), StatusCode::FORBIDDEN);
        assert!(unconf.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap().contains("application/scim+json"));

        // 2. Mounted via both auth_router (/auth/scim/v2/*) and standalone mount_scim_routes (/scim/v2/*).
        let state = AuthHttpState::new(Arc::clone(&svc), AuthHttpConfig::new()).with_scim(Arc::clone(&scim));
        let app = auth_router(state.clone());
        let standalone = mount_scim_routes(Router::new(), "/scim/v2").with_state(state);

        // Missing auth -> 401; cache headers present even on standalone mount_scim_routes.
        let no_auth = standalone
            .clone()
            .oneshot(Request::builder().method(Method::GET).uri("/scim/v2/Users").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(no_auth.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(), "no-store");
        assert_eq!(no_auth.headers().get(PRAGMA).unwrap().to_str().unwrap(), "no-cache");

        // scim:read -> GET 200, POST 403.
        let get_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/auth/scim/v2/Users?count=9999")
                    .header(AUTHORIZATION, format!("Bearer {}", read_tok.token.expose()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_ok.status(), StatusCode::OK);
        let list_json: serde_json::Value = serde_json::from_str(&read_body_string(get_ok).await).unwrap();
        assert!(list_json["itemsPerPage"].as_u64().unwrap() <= 2, "count=9999 must clamp to max_page_size=2");

        let post_ro = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/scim/v2/Users")
                    .header(AUTHORIZATION, format!("Bearer {}", read_tok.token.expose()))
                    .header(CONTENT_TYPE, "application/scim+json")
                    .body(Body::from(r#"{"userName":"blocked_user"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(post_ro.status(), StatusCode::FORBIDDEN);

        // Anti-escalation: token with "admin" scope owned by non-admin user MUST return 403!
        let fake_adm_resp = standalone
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/scim/v2/Users")
                    .header(AUTHORIZATION, format!("Bearer {}", fake_admin_tok.token.expose()))
                    .header(CONTENT_TYPE, "application/scim+json")
                    .body(Body::from(r#"{"userName":"escalated"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fake_adm_resp.status(), StatusCode::FORBIDDEN);

        // Real admin token (scope "admin" + owner role "admin") succeeds -> 201 Created!
        let adm_create = standalone
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/scim/v2/Users")
                    .header(AUTHORIZATION, format!("Bearer {}", real_admin_tok.token.expose()))
                    .header(CONTENT_TYPE, "application/scim+json")
                    .body(Body::from(r#"{"userName":"provisioned_a","displayName":"User A"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(adm_create.status(), StatusCode::CREATED);
        let created_user: serde_json::Value = serde_json::from_str(&read_body_string(adm_create).await).unwrap();
        let created_uid = created_user["id"].as_str().unwrap().to_owned();

        // scim:write creates a Group persisted in RedbAuthStore!
        let grp_create = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/scim/v2/Groups")
                    .header(AUTHORIZATION, format!("Bearer {}", write_tok.token.expose()))
                    .header(CONTENT_TYPE, "application/scim+json")
                    .body(Body::from(
                        serde_json::json!({
                            "displayName": "RedbAnalysts",
                            "members": [{ "value": created_uid }]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(grp_create.status(), StatusCode::CREATED);
        let stored_grp = store.find_group_by_name("redbanalysts").await.unwrap().expect("group persisted in redb");
        assert!(stored_grp.member_user_ids.contains(&created_uid));

        // Filter depth validation (9 nested parens > default max_filter_depth 8) -> 400 invalidFilter!
        let deep_filter = "(((((((((userName eq \"a\")))))))))";
        let deep_enc = url::form_urlencoded::byte_serialize(deep_filter.as_bytes()).collect::<String>();
        let bad_filter = standalone
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/scim/v2/Users?filter={deep_enc}"))
                    .header(AUTHORIZATION, format!("Bearer {}", read_tok.token.expose()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_filter.status(), StatusCode::BAD_REQUEST);
        assert!(read_body_string(bad_filter).await.contains("invalidFilter"));

        // Oversized body (> 256 KiB) -> 413 Payload Too Large!
        let huge_scim = vec![b' '; 260 * 1024];
        let oversized = standalone
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/scim/v2/Users")
                    .header(AUTHORIZATION, format!("Bearer {}", write_tok.token.expose()))
                    .header(CONTENT_TYPE, "application/scim+json")
                    .body(Body::from(huge_scim))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // required_api_token_owner_role enforcement: rejects scim:write token whose owner lacks "scim_operator" role.
        let strict_scim = Arc::new(
            ScimService::try_new(
                Arc::clone(&store) as Arc<dyn UserStore>,
                Arc::clone(&store) as Arc<dyn SessionStore>,
                Arc::clone(&store) as Arc<dyn ScimGroupStore>,
                Arc::clone(&audit) as Arc<dyn unbatch_auth::AuditSink>,
                ScimConfig::default()
                    .with_allow_scoped_api_tokens(true)
                    .with_required_api_token_owner_role(Some("scim_operator".to_owned())),
            )
            .unwrap()
            .with_api_token_store(Arc::clone(&store) as Arc<dyn ApiTokenStore>),
        );
        let strict_state = AuthHttpState::new(Arc::clone(&svc), AuthHttpConfig::new()).with_scim(strict_scim);
        let strict_app = mount_scim_routes(Router::new(), "/scim/v2").with_state(strict_state);
        let denied_role = strict_app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/scim/v2/Users")
                    .header(AUTHORIZATION, format!("Bearer {}", write_tok.token.expose()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(denied_role.status(), StatusCode::FORBIDDEN);

        // Verify AUTH_ACCESS_DENIED SIEM audit was emitted on SCIM auth failures (MEDIUM #5).
        assert!(
            audit.events().iter().any(|e| e.event_type == unbatch_auth::AuditEventType::AuthAccessDenied),
            "SCIM 401/403 rejections MUST emit AUTH_ACCESS_DENIED audit events"
        );

        // Concurrent POST /scim/v2/Groups with duplicate displayName -> EXACTLY 1 gets 201 Created,
        // ALL others get 409 Conflict (scimType: "uniqueness"), ZERO 500 errors (MEDIUM #6b)!
        let mut grp_race = Vec::new();
        for _ in 0..10 {
            let r = standalone.clone();
            let tok = write_tok.token.expose().to_owned();
            grp_race.push(tokio::spawn(async move {
                let resp = r
                    .oneshot(
                        Request::builder()
                            .method(Method::POST)
                            .uri("/scim/v2/Groups")
                            .header(AUTHORIZATION, format!("Bearer {tok}"))
                            .header(CONTENT_TYPE, "application/scim+json")
                            .body(Body::from(r#"{"displayName":"ConcurrentUniqueGroup"}"#))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = resp.status();
                let body = read_body_string(resp).await;
                (status, body)
            }));
        }
        let mut grp_created = 0usize;
        let mut grp_conflict = 0usize;
        for t in grp_race {
            let (st, body) = t.await.unwrap();
            assert!(
                matches!(st, StatusCode::CREATED | StatusCode::CONFLICT),
                "unexpected status in concurrent SCIM group create race: {st} ({body})"
            );
            if st == StatusCode::CREATED {
                grp_created += 1;
            } else {
                assert!(body.contains("uniqueness"), "409 must include SCIM uniqueness type: {body}");
                grp_conflict += 1;
            }
        }
        assert_eq!(grp_created, 1);
        assert_eq!(grp_conflict, 9);

        // Rate-limiting regression (MEDIUM #5): tight polling limit trips 429 + Retry-After + AUTH_ACCESS_DENIED!
        let mut rl_cfg = AuthConfig::default();
        rl_cfg.rate_limit = unbatch_auth::RateLimitConfig::default().with_ip_limit(2, 60).with_polling_limit(2, 60);
        let rl_audit = Arc::new(MemoryAuditSink::new());
        let rl_svc = Arc::new(
            AuthService::new(
                rl_cfg,
                Arc::clone(&store) as Arc<dyn UserStore>,
                Arc::clone(&store) as Arc<dyn SessionStore>,
                Arc::clone(&store) as Arc<dyn unbatch_auth::ChallengeStore>,
                Arc::clone(&rl_audit) as Arc<dyn unbatch_auth::AuditSink>,
            )
            .with_master_key(MasterKey::generate()),
        );
        let rl_http_cfg = AuthHttpConfig::new()
            .with_client_ip_source(unbatch_auth::http_axum::ClientIpSource::SingleHeader("x-real-ip".into()));
        let rl_app = mount_scim_routes(Router::new(), "/scim/v2")
            .with_state(AuthHttpState::new(rl_svc, rl_http_cfg).with_scim(Arc::clone(&scim)));

        for i in 0..3 {
            let r = rl_app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri("/scim/v2/Users")
                        .header("x-real-ip", "203.0.113.42")
                        .header(AUTHORIZATION, format!("Bearer {}", read_tok.token.expose()))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            if i < 2 {
                assert_eq!(r.status(), StatusCode::OK);
            } else {
                assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
                assert!(r.headers().contains_key(axum::http::header::RETRY_AFTER));
                assert!(r.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap().contains("application/scim+json"));
            }
        }
        assert!(rl_audit.events().iter().any(|e| e.reason.as_deref() == Some("scim_rate_limited")));
    }
}
