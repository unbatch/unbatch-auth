#![cfg(feature = "saml")]
#![expect(clippy::unwrap_used, reason = "integration test assertions")]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Read as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use flate2::read::DeflateDecoder;
use ring::digest;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256, RsaKeyPair};
use roxmltree::{Document, Node, NodeType};
use unbatch_auth::AuthError;
use unbatch_auth::providers::saml::{SamlBinding, SamlProvider, SamlProviderConfig};
use url::Url;

const SP_ENTITY_ID: &str = "https://sp.example.com/saml/metadata";
const SP_ACS_URL: &str = "https://sp.example.com/auth/saml/acs";
const IDP_ENTITY_ID: &str = "https://idp.example.com/entity";
const IDP_SSO_URL: &str = "https://idp.example.com/sso/saml";
const NOW_UNIX: i64 = 1_750_000_000;

// Synthetic test-only 2048-bit RSA PKCS#8 DER fixtures (never used outside offline tests).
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

// ============================================================================
// Test Helpers: Minimal DER X.509 Cert Builder + Real XMLDSig Signer
// ============================================================================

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

fn build_self_signed_cert_der(spki: Vec<u8>, sig_alg_id: Vec<u8>, sig_bytes: &[u8]) -> Vec<u8> {
    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02])); // v3
    let serial = der_tlv(0x02, &[0x01]);
    let cn_oid = der_tlv(0x06, &[0x55, 0x04, 0x03]); // 2.5.4.3 CN
    let cn_val = der_tlv(0x0C, b"Test IdP");
    let rdn = der_tlv(0x31, &der_seq(&[cn_oid, cn_val]));
    let name = der_seq(&[rdn]);
    let validity = der_seq(&[der_tlv(0x17, b"240101000000Z"), der_tlv(0x17, b"350101000000Z")]);
    let tbs = der_seq(&[version, serial, sig_alg_id.clone(), name.clone(), validity, name, spki]);
    der_seq(&[tbs, sig_alg_id, der_bit_string(sig_bytes)])
}

fn rsa_key_and_cert(pkcs8_b64: &str) -> (RsaKeyPair, String, String) {
    let pkcs8 = BASE64_STD.decode(pkcs8_b64).unwrap();
    let kp = RsaKeyPair::from_pkcs8(&pkcs8).unwrap();
    let rsa_oid = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]);
    let alg_id = der_seq(&[rsa_oid, der_tlv(0x05, &[])]);
    let spki = der_seq(&[alg_id, der_bit_string(kp.public().as_ref())]);
    let sha256_rsa_oid = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]);
    let sig_alg = der_seq(&[sha256_rsa_oid, der_tlv(0x05, &[])]);
    let cert_der = build_self_signed_cert_der(spki, sig_alg, &[0u8; 32]);
    let b64 = BASE64_STD.encode(&cert_der);
    let pem = format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n");
    (kp, b64, pem)
}

fn ecdsa_p256_key_and_cert() -> (EcdsaKeyPair, String) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let ec_oid = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]); // 1.2.840.10045.2.1
    let p256_oid = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]); // 1.2.840.10045.3.1.7
    let alg_id = der_seq(&[ec_oid, p256_oid]);
    let spki = der_seq(&[alg_id, der_bit_string(kp.public_key().as_ref())]);
    let ecdsa_sha256_oid = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]);
    let sig_alg = der_seq(&[ecdsa_sha256_oid]);
    let cert_der = build_self_signed_cert_der(spki, sig_alg, &[0u8; 64]);
    (kp, BASE64_STD.encode(&cert_der))
}

/// Independent Exclusive C14N serializer used by the test signer to build authentic `XMLDSig` blobs.
fn test_exc_c14n(doc: &Document<'_>, elem: Node<'_, '_>, rendered: &BTreeMap<String, String>) -> String {
    let raw = doc.input_text();
    let elem_slice = &raw[elem.range()];
    let after_lt = elem_slice.strip_prefix('<').unwrap();
    let name_end = after_lt.find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/').unwrap_or(after_lt.len());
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
            NodeType::Element => out.push_str(&test_exc_c14n(doc, ch, &next_rendered)),
            NodeType::Text => out.push_str(ch.text().unwrap_or("")),
            _ => {}
        }
    }
    let _ = write!(out, "</{qname}>");
    out
}

#[derive(Clone, Copy)]
enum SignerAlg<'a> {
    RsaSha256(&'a RsaKeyPair),
    RsaSha256WithSha1Digest(&'a RsaKeyPair),
    RsaSha1Stub(&'a RsaKeyPair),
    EcdsaP256(&'a EcdsaKeyPair),
}

fn build_signature_xml(
    target_xml_with_ns: &str,
    target_id: &str,
    signer: SignerAlg<'_>,
    extra_transform: Option<&str>,
    inline_cert_b64: Option<&str>,
) -> String {
    let doc = Document::parse(target_xml_with_ns).unwrap();
    let target_c14n = test_exc_c14n(&doc, doc.root_element(), &BTreeMap::new());

    let (digest_alg_uri, digest_alg, sig_alg_uri) = match signer {
        SignerAlg::RsaSha256(_) => (
            "http://www.w3.org/2001/04/xmlenc#sha256",
            &digest::SHA256,
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        ),
        SignerAlg::RsaSha256WithSha1Digest(_) => (
            "http://www.w3.org/2000/09/xmldsig#sha1",
            &digest::SHA1_FOR_LEGACY_USE_ONLY,
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        ),
        SignerAlg::RsaSha1Stub(_) => (
            "http://www.w3.org/2000/09/xmldsig#sha1",
            &digest::SHA1_FOR_LEGACY_USE_ONLY,
            "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
        ),
        SignerAlg::EcdsaP256(_) => (
            "http://www.w3.org/2001/04/xmlenc#sha256",
            &digest::SHA256,
            "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
        ),
    };

    let digest_val = BASE64_STD.encode(digest::digest(digest_alg, target_c14n.as_bytes()).as_ref());
    let extra_tx = extra_transform.map_or_default(|u| format!("<ds:Transform Algorithm=\"{u}\"></ds:Transform>"));

    let signed_info_c14n = format!(
        concat!(
            "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">",
            "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:CanonicalizationMethod>",
            "<ds:SignatureMethod Algorithm=\"{sig_alg_uri}\"></ds:SignatureMethod>",
            "<ds:Reference URI=\"#{target_id}\">",
            "<ds:Transforms>",
            "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform>",
            "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Transform>",
            "{extra_tx}",
            "</ds:Transforms>",
            "<ds:DigestMethod Algorithm=\"{digest_alg_uri}\"></ds:DigestMethod>",
            "<ds:DigestValue>{digest_val}</ds:DigestValue>",
            "</ds:Reference>",
            "</ds:SignedInfo>"
        ),
        sig_alg_uri = sig_alg_uri,
        target_id = target_id,
        extra_tx = extra_tx,
        digest_alg_uri = digest_alg_uri,
        digest_val = digest_val,
    );

    let rng = SystemRandom::new();
    let sig_bytes: Vec<u8> = match signer {
        SignerAlg::RsaSha256(kp) | SignerAlg::RsaSha256WithSha1Digest(kp) => {
            let mut buf = vec![0u8; kp.public().modulus_len()];
            kp.sign(&RSA_PKCS1_SHA256, &rng, signed_info_c14n.as_bytes(), &mut buf).unwrap();
            buf
        }
        SignerAlg::RsaSha1Stub(kp) => vec![0u8; kp.public().modulus_len()],
        SignerAlg::EcdsaP256(kp) => kp.sign(&rng, signed_info_c14n.as_bytes()).unwrap().as_ref().to_vec(),
    };
    let sig_b64 = BASE64_STD.encode(&sig_bytes);
    let key_info = inline_cert_b64.map_or_else(String::new, |c| {
        format!("<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{c}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>")
    });

    format!(
        "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{signed_info_c14n}<ds:SignatureValue>{sig_b64}</ds:SignatureValue>{key_info}</ds:Signature>"
    )
}

#[derive(Clone)]
struct AssertionSpec<'a> {
    assertion_id: &'a str,
    issuer: &'a str,
    name_id: &'a str,
    recipient: &'a str,
    in_response_to: &'a str,
    audience: &'a str,
    not_before: &'a str,
    not_on_or_after: &'a str,
}

impl Default for AssertionSpec<'static> {
    fn default() -> Self {
        Self {
            assertion_id: "_assert_001",
            issuer: IDP_ENTITY_ID,
            name_id: "alice@example.com",
            recipient: SP_ACS_URL,
            in_response_to: "_req_1234",
            audience: SP_ENTITY_ID,
            not_before: "2025-06-15T15:00:00Z", // < NOW_UNIX (2025-06-15T15:06:40Z)
            not_on_or_after: "2025-06-15T15:30:00Z", // > NOW_UNIX
        }
    }
}

fn build_assertion_xml(spec: &AssertionSpec<'_>, embedded_sig: &str) -> String {
    format!(
        concat!(
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ",
            "ID=\"{id}\" Version=\"2.0\" IssueInstant=\"2025-06-15T17:45:00Z\">",
            "<saml:Issuer>{issuer}</saml:Issuer>",
            "{sig}",
            "<saml:Subject>",
            "<saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">{name_id}</saml:NameID>",
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">",
            "<saml:SubjectConfirmationData InResponseTo=\"{irt}\" NotOnOrAfter=\"{nooa}\" Recipient=\"{recipient}\"/>",
            "</saml:SubjectConfirmation>",
            "</saml:Subject>",
            "<saml:Conditions NotBefore=\"{nb}\" NotOnOrAfter=\"{nooa}\">",
            "<saml:AudienceRestriction><saml:Audience>{aud}</saml:Audience></saml:AudienceRestriction>",
            "</saml:Conditions>",
            "<saml:AuthnStatement AuthnInstant=\"2025-06-15T17:45:00Z\" SessionIndex=\"_sess_abc\">",
            "<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>",
            "</saml:AuthnStatement>",
            "<saml:AttributeStatement>",
            "<saml:Attribute Name=\"email\"><saml:AttributeValue>alice@example.com</saml:AttributeValue></saml:Attribute>",
            "<saml:Attribute Name=\"displayName\"><saml:AttributeValue>Alice Analyst</saml:AttributeValue></saml:Attribute>",
            "<saml:Attribute Name=\"groups\">",
            "<saml:AttributeValue>analysts</saml:AttributeValue>",
            "<saml:AttributeValue>admins</saml:AttributeValue>",
            "</saml:Attribute>",
            "<saml:Attribute Name=\"department\"><saml:AttributeValue>security</saml:AttributeValue></saml:Attribute>",
            "</saml:AttributeStatement>",
            "</saml:Assertion>"
        ),
        id = spec.assertion_id,
        issuer = spec.issuer,
        sig = embedded_sig,
        name_id = spec.name_id,
        irt = spec.in_response_to,
        nooa = spec.not_on_or_after,
        recipient = spec.recipient,
        nb = spec.not_before,
        aud = spec.audience,
    )
}

fn build_response_xml(
    response_id: &str,
    destination: &str,
    in_response_to: &str,
    status_code: &str,
    response_sig: &str,
    extensions_xml: &str,
    assertions_xml: &str,
) -> String {
    format!(
        concat!(
            "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ",
            "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ",
            "ID=\"{rid}\" Version=\"2.0\" IssueInstant=\"2025-06-15T17:45:00Z\" ",
            "Destination=\"{dest}\" InResponseTo=\"{irt}\">",
            "<saml:Issuer>{idp}</saml:Issuer>",
            "{resp_sig}",
            "{ext}",
            "<samlp:Status><samlp:StatusCode Value=\"{status}\"/></samlp:Status>",
            "{assertions}",
            "</samlp:Response>"
        ),
        rid = response_id,
        dest = destination,
        irt = in_response_to,
        idp = IDP_ENTITY_ID,
        resp_sig = response_sig,
        ext = extensions_xml,
        status = status_code,
        assertions = assertions_xml,
    )
}

fn default_provider(cert: String) -> SamlProvider {
    let mut attr_map = BTreeMap::new();
    attr_map.insert("dept".to_owned(), "department".to_owned());
    let cfg = SamlProviderConfig::new(SP_ENTITY_ID, SP_ACS_URL, IDP_ENTITY_ID, IDP_SSO_URL, vec![cert])
        .with_name("corp-saml")
        .with_email_attribute("email")
        .with_display_name_attribute("displayName")
        .with_group_attribute("groups")
        .with_attribute_map(attr_map);
    SamlProvider::new(cfg).unwrap()
}

// ============================================================================
// Tests
// ============================================================================

#[expect(clippy::too_many_lines, reason = "end-to-end RSA and ECDSA P-256 SAML verification test")]
#[test]
fn valid_assertion_signed_rsa_and_ecdsa_p256_and_response_signed_succeed() {
    let (rsa_kp, _rsa_b64, rsa_pem) = rsa_key_and_cert(TEST_RSA_PKCS8_B64_1);
    let (ec_kp, ec_b64) = ecdsa_p256_key_and_cert();

    // 1. Assertion-signed RSA-SHA256 (pinned via PEM)
    let spec = AssertionSpec::default();
    let unsigned_assertion = build_assertion_xml(&spec, "");
    let sig_rsa =
        build_signature_xml(&unsigned_assertion, spec.assertion_id, SignerAlg::RsaSha256(&rsa_kp), None, None);
    let signed_assertion = build_assertion_xml(&spec, &sig_rsa);
    let resp_rsa = build_response_xml(
        "_resp_001",
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "",
        "",
        &signed_assertion,
    );
    let provider_rsa = default_provider(rsa_pem.clone());
    let id = provider_rsa
        .verify_saml_response(&BASE64_STD.encode(resp_rsa.as_bytes()), Some("_req_1234"), NOW_UNIX)
        .unwrap();
    assert_eq!(id.provider, "corp-saml");
    assert_eq!(id.assertion_id, "_assert_001");
    assert_eq!(id.name_id, "alice@example.com");
    assert_eq!(id.username, "alice@example.com");
    assert_eq!(id.email.as_deref(), Some("alice@example.com"));
    assert_eq!(id.display_name.as_deref(), Some("Alice Analyst"));
    assert_eq!(id.session_index.as_deref(), Some("_sess_abc"));
    assert_eq!(id.groups, BTreeSet::from(["analysts".to_owned(), "admins".to_owned()]));
    assert_eq!(id.attributes.get("dept").map(String::as_str), Some("security"));

    // 2. Assertion-signed ECDSA P-256 SHA-256 (fixed-width r||s)
    let sig_ec = build_signature_xml(&unsigned_assertion, spec.assertion_id, SignerAlg::EcdsaP256(&ec_kp), None, None);
    let signed_assertion_ec = build_assertion_xml(&spec, &sig_ec);
    let resp_ec = build_response_xml(
        "_resp_002",
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "",
        "",
        &signed_assertion_ec,
    );
    let provider_ec = default_provider(ec_b64.clone());
    let id_ec =
        provider_ec.verify_saml_response(&BASE64_STD.encode(resp_ec.as_bytes()), Some("_req_1234"), NOW_UNIX).unwrap();
    assert_eq!(id_ec.name_id, "alice@example.com");

    // 3. Response-signed RSA-SHA256 & ECDSA-P256-SHA256 (succeeds when want_assertions_signed=false,
    //    rejected when want_assertions_signed=true; unsigned ALWAYS rejected!)
    let unsigned_resp = build_response_xml(
        "_resp_003",
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "",
        "",
        &unsigned_assertion,
    );
    let resp_sig_rsa = build_signature_xml(&unsigned_resp, "_resp_003", SignerAlg::RsaSha256(&rsa_kp), None, None);
    let signed_resp_rsa = build_response_xml(
        "_resp_003",
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        &resp_sig_rsa,
        "",
        &unsigned_assertion,
    );
    // Strict default (want_assertions_signed = true) rejects Response-only signature:
    assert!(matches!(
        provider_rsa.verify_saml_response(&BASE64_STD.encode(signed_resp_rsa.as_bytes()), Some("_req_1234"), NOW_UNIX),
        Err(AuthError::InvalidCredentials)
    ));
    // With want_assertions_signed = false, Response-signed succeeds:
    let provider_resp_ok = SamlProvider::new(
        SamlProviderConfig::new(SP_ENTITY_ID, SP_ACS_URL, IDP_ENTITY_ID, IDP_SSO_URL, vec![rsa_pem])
            .with_want_assertions_signed(false),
    )
    .unwrap();
    let id_resp = provider_resp_ok
        .verify_saml_response(&BASE64_STD.encode(signed_resp_rsa.as_bytes()), Some("_req_1234"), NOW_UNIX)
        .unwrap();
    assert_eq!(id_resp.assertion_id, "_assert_001");

    // Response-signed ECDSA P-256 also succeeds when want_assertions_signed = false:
    let resp_sig_ec = build_signature_xml(&unsigned_resp, "_resp_003", SignerAlg::EcdsaP256(&ec_kp), None, None);
    let signed_resp_ec = build_response_xml(
        "_resp_003",
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        &resp_sig_ec,
        "",
        &unsigned_assertion,
    );
    let provider_ec_resp_ok = SamlProvider::new(
        SamlProviderConfig::new(SP_ENTITY_ID, SP_ACS_URL, IDP_ENTITY_ID, IDP_SSO_URL, vec![ec_b64])
            .with_want_assertions_signed(false),
    )
    .unwrap();
    assert!(
        provider_ec_resp_ok
            .verify_saml_response(&BASE64_STD.encode(signed_resp_ec.as_bytes()), Some("_req_1234"), NOW_UNIX)
            .is_ok()
    );

    // Completely unsigned response is ALWAYS rejected even with want_assertions_signed = false:
    assert!(matches!(
        provider_resp_ok.verify_saml_response(
            &BASE64_STD.encode(unsigned_resp.as_bytes()),
            Some("_req_1234"),
            NOW_UNIX
        ),
        Err(AuthError::InvalidCredentials)
    ));
}

#[test]
fn xsw_attacks_duplicate_id_extra_assertion_extensions_and_rogue_inline_cert_rejected() {
    let (idp_kp, idp_b64, _idp_pem) = rsa_key_and_cert(TEST_RSA_PKCS8_B64_1);
    let (attacker_kp, attacker_b64, _attacker_pem) = rsa_key_and_cert(TEST_RSA_PKCS8_B64_2);
    let provider = default_provider(idp_b64);

    let legit_spec = AssertionSpec::default();
    let unsigned_legit = build_assertion_xml(&legit_spec, "");
    let sig_legit =
        build_signature_xml(&unsigned_legit, legit_spec.assertion_id, SignerAlg::RsaSha256(&idp_kp), None, None);
    let signed_legit = build_assertion_xml(&legit_spec, &sig_legit);

    // XSW-1: Duplicate ID across Response and Assertion (or forged element)
    let dup_id_resp = build_response_xml(
        "_assert_001", // collides with assertion ID!
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "",
        "",
        &signed_legit,
    );
    assert!(
        provider.verify_saml_response(&BASE64_STD.encode(dup_id_resp.as_bytes()), Some("_req_1234"), NOW_UNIX).is_err()
    );

    // XSW-2: Unsigned injected second Assertion alongside legitimately signed Assertion
    let evil_spec =
        AssertionSpec { assertion_id: "_evil_002", name_id: "superadmin@example.com", ..AssertionSpec::default() };
    let unsigned_evil = build_assertion_xml(&evil_spec, "");
    let dual_assertion_resp = build_response_xml(
        "_resp_xsw2",
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "",
        "",
        &format!("{signed_legit}{unsigned_evil}"),
    );
    assert!(
        provider
            .verify_saml_response(&BASE64_STD.encode(dual_assertion_resp.as_bytes()), Some("_req_1234"), NOW_UNIX)
            .is_err()
    );

    // XSW-3: Legitimate signed Assertion hidden inside <samlp:Extensions>, forged Assertion as direct child
    let ext_wrapped = format!("<samlp:Extensions>{signed_legit}</samlp:Extensions>");
    let xsw3_resp = build_response_xml(
        "_resp_xsw3",
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "",
        &ext_wrapped,
        &unsigned_evil,
    );
    assert!(
        provider.verify_saml_response(&BASE64_STD.encode(xsw3_resp.as_bytes()), Some("_req_1234"), NOW_UNIX).is_err()
    );

    // XSW-4: Single Assertion wrapped inside <samlp:Extensions> (not direct child of Response)
    let xsw4_resp = build_response_xml(
        "_resp_xsw4",
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "",
        &ext_wrapped,
        "",
    );
    assert!(
        provider.verify_saml_response(&BASE64_STD.encode(xsw4_resp.as_bytes()), Some("_req_1234"), NOW_UNIX).is_err()
    );

    // XSW-5: Rogue inline <ds:X509Certificate> signed by attacker key (must NEVER override pinned IdP cert)
    let rogue_sig = build_signature_xml(
        &unsigned_evil,
        evil_spec.assertion_id,
        SignerAlg::RsaSha256(&attacker_kp),
        None,
        Some(&attacker_b64),
    );
    let rogue_assertion = build_assertion_xml(&evil_spec, &rogue_sig);
    let rogue_resp = build_response_xml(
        "_resp_rogue",
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "",
        "",
        &rogue_assertion,
    );
    assert!(
        provider.verify_saml_response(&BASE64_STD.encode(rogue_resp.as_bytes()), Some("_req_1234"), NOW_UNIX).is_err()
    );

    // Tampered NameID after signing -> digest mismatch
    let tampered = signed_legit.replace("alice@example.com", "mallory@example.com");
    let tampered_resp = build_response_xml(
        "_resp_tamper",
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "",
        "",
        &tampered,
    );
    assert!(
        provider
            .verify_saml_response(&BASE64_STD.encode(tampered_resp.as_bytes()), Some("_req_1234"), NOW_UNIX)
            .is_err()
    );
}

#[test]
fn dtd_xxe_sha1_and_disallowed_transforms_rejected() {
    let (rsa_kp, rsa_b64, _rsa_pem) = rsa_key_and_cert(TEST_RSA_PKCS8_B64_1);
    let provider = default_provider(rsa_b64.clone());
    let spec = AssertionSpec::default();
    let unsigned_assertion = build_assertion_xml(&spec, "");

    // 1. DTD / XXE rejected
    let sig_ok = build_signature_xml(&unsigned_assertion, spec.assertion_id, SignerAlg::RsaSha256(&rsa_kp), None, None);
    let signed_assertion = build_assertion_xml(&spec, &sig_ok);
    let ok_resp = build_response_xml(
        "_resp_dtd",
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "",
        "",
        &signed_assertion,
    );
    let xxe_resp = format!("<!DOCTYPE foo [ <!ENTITY xxe SYSTEM \"file:///etc/passwd\"> ]>{ok_resp}");
    assert!(
        provider.verify_saml_response(&BASE64_STD.encode(xxe_resp.as_bytes()), Some("_req_1234"), NOW_UNIX).is_err()
    );

    // 2. SHA-1 digest & signature rejected by default (allow_sha1 = false);
    //    SHA-1 digest + RSA-SHA256 signature accepted ONLY when allow_sha1 = true.
    let sig_sha1_digest = build_signature_xml(
        &unsigned_assertion,
        spec.assertion_id,
        SignerAlg::RsaSha256WithSha1Digest(&rsa_kp),
        None,
        None,
    );
    let sha1_assertion = build_assertion_xml(&spec, &sig_sha1_digest);
    let sha1_resp = build_response_xml(
        "_resp_sha1",
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "",
        "",
        &sha1_assertion,
    );
    let sha1_b64 = BASE64_STD.encode(sha1_resp.as_bytes());
    assert!(provider.verify_saml_response(&sha1_b64, Some("_req_1234"), NOW_UNIX).is_err());

    let sig_rsa_sha1 =
        build_signature_xml(&unsigned_assertion, spec.assertion_id, SignerAlg::RsaSha1Stub(&rsa_kp), None, None);
    let rsa_sha1_resp = build_response_xml(
        "_resp_rsa_sha1",
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "",
        "",
        &build_assertion_xml(&spec, &sig_rsa_sha1),
    );
    assert!(
        provider
            .verify_saml_response(&BASE64_STD.encode(rsa_sha1_resp.as_bytes()), Some("_req_1234"), NOW_UNIX)
            .is_err()
    );

    let provider_sha1 = SamlProvider::new(
        SamlProviderConfig::new(SP_ENTITY_ID, SP_ACS_URL, IDP_ENTITY_ID, IDP_SSO_URL, vec![rsa_b64])
            .with_allow_sha1(true),
    )
    .unwrap();
    assert!(provider_sha1.verify_saml_response(&sha1_b64, Some("_req_1234"), NOW_UNIX).is_ok());

    // 3. Disallowed XSLT and XPath transforms rejected
    for bad_tx in ["http://www.w3.org/TR/1999/REC-xslt-19991116", "http://www.w3.org/TR/1999/REC-xpath-19991116"] {
        let bad_sig = build_signature_xml(
            &unsigned_assertion,
            spec.assertion_id,
            SignerAlg::RsaSha256(&rsa_kp),
            Some(bad_tx),
            None,
        );
        let bad_assertion = build_assertion_xml(&spec, &bad_sig);
        let bad_resp = build_response_xml(
            "_resp_badtx",
            SP_ACS_URL,
            "_req_1234",
            "urn:oasis:names:tc:SAML:2.0:status:Success",
            "",
            "",
            &bad_assertion,
        );
        assert!(
            provider
                .verify_saml_response(&BASE64_STD.encode(bad_resp.as_bytes()), Some("_req_1234"), NOW_UNIX)
                .is_err()
        );
    }
}

#[test]
fn protocol_claims_destination_in_response_to_audience_issuer_and_expiry_enforced() {
    let (rsa_kp, rsa_b64, _rsa_pem) = rsa_key_and_cert(TEST_RSA_PKCS8_B64_1);
    let provider = default_provider(rsa_b64);

    let sign_and_wrap = |spec: AssertionSpec<'_>, dest: &str, irt: &str, status: &str| -> String {
        let unsigned = build_assertion_xml(&spec, "");
        let sig = build_signature_xml(&unsigned, spec.assertion_id, SignerAlg::RsaSha256(&rsa_kp), None, None);
        let signed = build_assertion_xml(&spec, &sig);
        let resp = build_response_xml("_resp_claim", dest, irt, status, "", "", &signed);
        BASE64_STD.encode(resp.as_bytes())
    };

    // Wrong Destination
    let b64 = sign_and_wrap(
        AssertionSpec::default(),
        "https://evil.example.com/acs",
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
    );
    assert!(provider.verify_saml_response(&b64, Some("_req_1234"), NOW_UNIX).is_err());

    // Wrong InResponseTo
    let b64 =
        sign_and_wrap(AssertionSpec::default(), SP_ACS_URL, "_req_1234", "urn:oasis:names:tc:SAML:2.0:status:Success");
    assert!(provider.verify_saml_response(&b64, Some("_different_req"), NOW_UNIX).is_err());

    // Wrong Audience
    let b64 = sign_and_wrap(
        AssertionSpec { audience: "https://other-sp.example.com", ..AssertionSpec::default() },
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
    );
    assert!(provider.verify_saml_response(&b64, Some("_req_1234"), NOW_UNIX).is_err());

    // Wrong Issuer
    let b64 = sign_and_wrap(
        AssertionSpec { issuer: "https://wrong-idp.example.com", ..AssertionSpec::default() },
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
    );
    assert!(provider.verify_saml_response(&b64, Some("_req_1234"), NOW_UNIX).is_err());

    // Expired NotOnOrAfter
    let b64 = sign_and_wrap(
        AssertionSpec { not_on_or_after: "2025-06-15T15:00:00Z", ..AssertionSpec::default() },
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
    );
    assert!(provider.verify_saml_response(&b64, Some("_req_1234"), NOW_UNIX).is_err());

    // Future NotBefore (beyond clock_skew_secs)
    let b64 = sign_and_wrap(
        AssertionSpec {
            not_before: "2025-06-15T17:00:00Z",
            not_on_or_after: "2025-06-15T18:00:00Z",
            ..AssertionSpec::default()
        },
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
    );
    assert!(provider.verify_saml_response(&b64, Some("_req_1234"), NOW_UNIX).is_err());

    // Non-Success StatusCode
    let b64 = sign_and_wrap(
        AssertionSpec::default(),
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Responder",
    );
    assert!(provider.verify_saml_response(&b64, Some("_req_1234"), NOW_UNIX).is_err());
}

#[test]
fn idp_metadata_parsing_sp_metadata_roundtrip_and_authn_request_deflate_roundtrip() {
    let (_rsa_kp, rsa_b64, _rsa_pem) = rsa_key_and_cert(TEST_RSA_PKCS8_B64_1);
    let (_enc_kp, enc_b64, _enc_pem) = rsa_key_and_cert(TEST_RSA_PKCS8_B64_2);

    let idp_metadata = format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
            "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"{idp}\">",
            "  <md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">",
            "    <md:KeyDescriptor use=\"encryption\">",
            "      <ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">",
            "        <ds:X509Data><ds:X509Certificate>{enc}</ds:X509Certificate></ds:X509Data>",
            "      </ds:KeyInfo>",
            "    </md:KeyDescriptor>",
            "    <md:KeyDescriptor use=\"signing\">",
            "      <ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">",
            "        <ds:X509Data><ds:X509Certificate>{sig}</ds:X509Certificate></ds:X509Data>",
            "      </ds:KeyInfo>",
            "    </md:KeyDescriptor>",
            "    <md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"{sso}\"/>",
            "  </md:IDPSSODescriptor>",
            "</md:EntityDescriptor>"
        ),
        idp = IDP_ENTITY_ID,
        enc = enc_b64,
        sig = rsa_b64,
        sso = IDP_SSO_URL,
    );

    let cfg = SamlProviderConfig::from_idp_metadata_xml(&idp_metadata, SP_ENTITY_ID, SP_ACS_URL).unwrap();
    assert_eq!(cfg.idp_entity_id, IDP_ENTITY_ID);
    assert_eq!(cfg.idp_sso_url, IDP_SSO_URL);
    assert_eq!(cfg.binding, SamlBinding::HttpRedirect);
    assert_eq!(cfg.idp_certificates_pem_or_der.len(), 1, "encryption cert must be ignored");
    assert_eq!(cfg.idp_certificates_pem_or_der[0], rsa_b64);

    // Metadata with DTD must be rejected.
    let dtd_meta = format!("<!DOCTYPE md [<!ENTITY x \"y\">]>{idp_metadata}");
    assert!(SamlProviderConfig::from_idp_metadata_xml(&dtd_meta, SP_ENTITY_ID, SP_ACS_URL).is_err());

    let provider = SamlProvider::new(cfg).unwrap();

    // SP Metadata XML roundtrip
    let sp_xml = provider.sp_metadata_xml();
    let sp_doc = Document::parse(&sp_xml).unwrap();
    assert_eq!(sp_doc.root_element().attribute("entityID"), Some(SP_ENTITY_ID));
    let spsso = sp_doc.descendants().find(|n| n.tag_name().name() == "SPSSODescriptor").unwrap();
    assert_eq!(spsso.attribute("WantAssertionsSigned"), Some("true"));
    let acs = sp_doc.descendants().find(|n| n.tag_name().name() == "AssertionConsumerService").unwrap();
    assert_eq!(acs.attribute("Location"), Some(SP_ACS_URL));

    // HTTP-Redirect DEFLATE AuthnRequest roundtrip + HTTP-POST payload
    let req = provider.build_authn_request(Some("/dashboard"), NOW_UNIX).unwrap();
    assert!(req.id.starts_with('_'));
    assert_eq!(req.expires_at, NOW_UNIX + 300);
    assert_eq!(req.relay_state.as_deref(), Some("/dashboard"));

    let parsed_url = Url::parse(&req.redirect_url).unwrap();
    let params: BTreeMap<String, String> = parsed_url.query_pairs().into_owned().collect();
    assert_eq!(params.get("RelayState").map(String::as_str), Some("/dashboard"));
    let deflated = BASE64_STD.decode(params.get("SAMLRequest").unwrap().as_bytes()).unwrap();
    let mut inflated = String::new();
    DeflateDecoder::new(deflated.as_slice()).read_to_string(&mut inflated).unwrap();
    assert_eq!(inflated, req.xml);

    let post_xml = String::from_utf8(BASE64_STD.decode(req.post_saml_request_b64.as_bytes()).unwrap()).unwrap();
    assert_eq!(post_xml, req.xml);
    let req_doc = Document::parse(&req.xml).unwrap();
    assert_eq!(req_doc.root_element().attribute("ID"), Some(req.id.as_str()));
    assert_eq!(req_doc.root_element().attribute("Destination"), Some(IDP_SSO_URL));
    assert_eq!(req_doc.root_element().attribute("AssertionConsumerServiceURL"), Some(SP_ACS_URL));
}

#[test]
fn high1_unsigned_response_in_response_to_mismatch_rejected_even_without_expected_id() {
    let (rsa_kp, rsa_b64, _rsa_pem) = rsa_key_and_cert(TEST_RSA_PKCS8_B64_1);
    let provider = default_provider(rsa_b64);

    // Signed Assertion has SubjectConfirmationData/@InResponseTo="_req_signed"
    let spec = AssertionSpec { in_response_to: "_req_signed", ..AssertionSpec::default() };
    let unsigned_assertion = build_assertion_xml(&spec, "");
    let sig = build_signature_xml(&unsigned_assertion, spec.assertion_id, SignerAlg::RsaSha256(&rsa_kp), None, None);
    let signed_assertion = build_assertion_xml(&spec, &sig);

    // 1. Unsigned outer Response tampers InResponseTo -> MUST fail even when expected_request_id == None!
    let mismatched_resp = build_response_xml(
        "_resp_high1_a",
        SP_ACS_URL,
        "_req_spoofed",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "",
        "",
        &signed_assertion,
    );
    assert!(provider.verify_saml_response(&BASE64_STD.encode(mismatched_resp.as_bytes()), None, NOW_UNIX).is_err());

    // 2. Response omits InResponseTo while signed SubjectConfirmationData has one -> MUST fail!
    let missing_outer = mismatched_resp.replace(" InResponseTo=\"_req_spoofed\"", "");
    assert!(provider.verify_saml_response(&BASE64_STD.encode(missing_outer.as_bytes()), None, NOW_UNIX).is_err());

    // 3. Matching InResponseTo on both Response and signed SubjectConfirmationData succeeds and returns it.
    let matched_resp = build_response_xml(
        "_resp_high1_ok",
        SP_ACS_URL,
        "_req_signed",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "",
        "",
        &signed_assertion,
    );
    let verified = provider.verify_saml_response(&BASE64_STD.encode(matched_resp.as_bytes()), None, NOW_UNIX).unwrap();
    assert_eq!(verified.in_response_to.as_deref(), Some("_req_signed"));
}

#[test]
fn medium2_multiple_audience_restrictions_require_all_to_match() {
    let (rsa_kp, rsa_b64, _rsa_pem) = rsa_key_and_cert(TEST_RSA_PKCS8_B64_1);
    let provider = default_provider(rsa_b64);
    let spec = AssertionSpec::default();
    let base = build_assertion_xml(&spec, "");

    // Add a second AudienceRestriction that does NOT include SP_ENTITY_ID -> MUST reject (AND semantics).
    let one_bad = base.replace(
        "</saml:Conditions>",
        "<saml:AudienceRestriction><saml:Audience>https://other-sp.example.com</saml:Audience></saml:AudienceRestriction></saml:Conditions>",
    );
    let sig_bad = build_signature_xml(&one_bad, spec.assertion_id, SignerAlg::RsaSha256(&rsa_kp), None, None);
    let signed_bad = one_bad.replace("<saml:Subject>", &format!("{sig_bad}<saml:Subject>"));
    let resp_bad = build_response_xml(
        "_resp_aud_bad",
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "",
        "",
        &signed_bad,
    );
    assert!(
        provider.verify_saml_response(&BASE64_STD.encode(resp_bad.as_bytes()), Some("_req_1234"), NOW_UNIX).is_err()
    );

    // Two AudienceRestriction elements where BOTH include SP_ENTITY_ID -> succeeds.
    let both_ok = base.replace(
        "</saml:Conditions>",
        &format!(
            "<saml:AudienceRestriction><saml:Audience>https://other-sp.example.com</saml:Audience><saml:Audience>{SP_ENTITY_ID}</saml:Audience></saml:AudienceRestriction></saml:Conditions>"
        ),
    );
    let sig_ok = build_signature_xml(&both_ok, spec.assertion_id, SignerAlg::RsaSha256(&rsa_kp), None, None);
    let signed_ok = both_ok.replace("<saml:Subject>", &format!("{sig_ok}<saml:Subject>"));
    let resp_ok = build_response_xml(
        "_resp_aud_ok",
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "",
        "",
        &signed_ok,
    );
    assert!(provider.verify_saml_response(&BASE64_STD.encode(resp_ok.as_bytes()), Some("_req_1234"), NOW_UNIX).is_ok());
}

#[test]
fn medium3_weak_and_non_canonical_rsa_certificates_rejected() {
    let make_rsa_cert = |modulus_der_val: Vec<u8>, exp_der_val: Vec<u8>| -> String {
        let rsa_pub = der_seq(&[der_tlv(0x02, &modulus_der_val), der_tlv(0x02, &exp_der_val)]);
        let rsa_oid = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]);
        let alg_id = der_seq(&[rsa_oid, der_tlv(0x05, &[])]);
        let spki = der_seq(&[alg_id, der_bit_string(&rsa_pub)]);
        let sha256_rsa_oid = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]);
        let sig_alg = der_seq(&[sha256_rsa_oid, der_tlv(0x05, &[])]);
        BASE64_STD.encode(build_self_signed_cert_der(spki, sig_alg, &[0u8; 32]))
    };

    // 1. 1024-bit RSA (128 bytes with leading 0x00 sign byte) -> rejected
    let mut mod_1024 = vec![0x00, 0x80];
    mod_1024.extend_from_slice(&[0xAB; 127]);
    let cert_1024 = make_rsa_cert(mod_1024, vec![0x01, 0x00, 0x01]);
    assert!(
        SamlProvider::new(SamlProviderConfig::new(
            SP_ENTITY_ID,
            SP_ACS_URL,
            IDP_ENTITY_ID,
            IDP_SSO_URL,
            vec![cert_1024]
        ))
        .is_err()
    );

    // 2. 2047-bit RSA (256 bytes starting with 0x7F -> MSB is 0 -> only 2047 bits!) -> rejected
    let mut mod_2047 = vec![0x7F];
    mod_2047.extend_from_slice(&[0xFF; 255]);
    let cert_2047 = make_rsa_cert(mod_2047, vec![0x01, 0x00, 0x01]);
    assert!(
        SamlProvider::new(SamlProviderConfig::new(
            SP_ENTITY_ID,
            SP_ACS_URL,
            IDP_ENTITY_ID,
            IDP_SSO_URL,
            vec![cert_2047]
        ))
        .is_err()
    );

    // 3. Non-canonical leading-zero-padded RSA modulus (0x00, 0x00, 0x80, ...) -> rejected
    let mut mod_padded = vec![0x00, 0x00, 0x80];
    mod_padded.extend_from_slice(&[0xFF; 255]);
    let cert_padded = make_rsa_cert(mod_padded, vec![0x01, 0x00, 0x01]);
    assert!(
        SamlProvider::new(SamlProviderConfig::new(
            SP_ENTITY_ID,
            SP_ACS_URL,
            IDP_ENTITY_ID,
            IDP_SSO_URL,
            vec![cert_padded]
        ))
        .is_err()
    );

    // 4. Even RSA exponent (e = 4) -> rejected
    let mut mod_2048 = vec![0x00, 0x80];
    mod_2048.extend_from_slice(&[0xFF; 255]);
    let cert_even_exp = make_rsa_cert(mod_2048, vec![0x04]);
    assert!(
        SamlProvider::new(SamlProviderConfig::new(
            SP_ENTITY_ID,
            SP_ACS_URL,
            IDP_ENTITY_ID,
            IDP_SSO_URL,
            vec![cert_even_exp]
        ))
        .is_err()
    );
}

#[test]
fn low3_assertion_version_and_duplicate_xmldsig_children_rejected() {
    let (rsa_kp, rsa_b64, _rsa_pem) = rsa_key_and_cert(TEST_RSA_PKCS8_B64_1);
    let provider = default_provider(rsa_b64);
    let spec = AssertionSpec::default();

    // 1. Assertion Version="1.1" rejected even when validly signed
    let bad_ver = build_assertion_xml(&spec, "").replace("Version=\"2.0\"", "Version=\"1.1\"");
    let sig = build_signature_xml(&bad_ver, spec.assertion_id, SignerAlg::RsaSha256(&rsa_kp), None, None);
    let signed_bad_ver = bad_ver.replace("<saml:Subject>", &format!("{sig}<saml:Subject>"));
    let resp_bad_ver = build_response_xml(
        "_resp_bad_ver",
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "",
        "",
        &signed_bad_ver,
    );
    assert!(
        provider
            .verify_saml_response(&BASE64_STD.encode(resp_bad_ver.as_bytes()), Some("_req_1234"), NOW_UNIX)
            .is_err()
    );

    // 2. Duplicate <ds:SignatureValue> child inside <ds:Signature> rejected
    let unsigned = build_assertion_xml(&spec, "");
    let valid_sig = build_signature_xml(&unsigned, spec.assertion_id, SignerAlg::RsaSha256(&rsa_kp), None, None);
    let dup_sig = valid_sig.replace("</ds:Signature>", "<ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>");
    let dup_assertion = build_assertion_xml(&spec, &dup_sig);
    let resp_dup = build_response_xml(
        "_resp_dup_sigval",
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "",
        "",
        &dup_assertion,
    );
    assert!(
        provider.verify_saml_response(&BASE64_STD.encode(resp_dup.as_bytes()), Some("_req_1234"), NOW_UNIX).is_err()
    );
}

#[test]
fn low5_cve_2017_11427_xml_comment_splitting_in_name_id_and_attributes() {
    let (rsa_kp, rsa_b64, _rsa_pem) = rsa_key_and_cert(TEST_RSA_PKCS8_B64_1);
    let provider = default_provider(rsa_b64);

    // Sign an assertion containing XML comments inside NameID and AttributeValue (CVE-2017-11427 pattern).
    // C14N strips comments before hashing, and collect_element_text MUST concatenate all text nodes
    // so NameID resolves to the full "alice@example.com" (NEVER truncated at the comment to "alice"!).
    let spec = AssertionSpec { name_id: "alice<!-- comment -->@example.com", ..AssertionSpec::default() };
    let unsigned = build_assertion_xml(&spec, "").replace(
        "<saml:AttributeValue>analysts</saml:AttributeValue>",
        "<saml:AttributeValue>group<!-- split -->1</saml:AttributeValue>",
    );
    let sig = build_signature_xml(&unsigned, spec.assertion_id, SignerAlg::RsaSha256(&rsa_kp), None, None);
    let signed = unsigned.replace("<saml:Subject>", &format!("{sig}<saml:Subject>"));
    let resp = build_response_xml(
        "_resp_cve2017",
        SP_ACS_URL,
        "_req_1234",
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "",
        "",
        &signed,
    );

    let verified =
        provider.verify_saml_response(&BASE64_STD.encode(resp.as_bytes()), Some("_req_1234"), NOW_UNIX).unwrap();
    assert_eq!(verified.name_id, "alice@example.com");
    assert_eq!(verified.username, "alice@example.com");
    assert!(verified.groups.contains("group1"), "comment-split AttributeValue must concatenate completely");
    assert!(!verified.groups.contains("group"), "comment-split AttributeValue must never truncate at comment");

    // Tampering text after comment breaks C14N digest and MUST fail verification.
    let tampered_resp = resp.replace("alice<!-- comment -->@example.com", "alice<!-- comment -->@evil.com");
    assert!(
        provider
            .verify_saml_response(&BASE64_STD.encode(tampered_resp.as_bytes()), Some("_req_1234"), NOW_UNIX)
            .is_err()
    );
}
