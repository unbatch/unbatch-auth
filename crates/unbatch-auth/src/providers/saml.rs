//! Hardened, air-gap-safe SAML 2.0 Service Provider (`feature = "saml"`).
//!
//! Security guarantees:
//! - Pure-Rust ASN.1 X.509 `SubjectPublicKeyInfo` extraction + `ring` `XMLDSig` verification
//!   (RSA-SHA256/384/512 and ECDSA P-256/P-384; SHA-1 disabled by default).
//! - Pure-Rust W3C Exclusive XML Canonicalization (`http://www.w3.org/2001/10/xml-exc-c14n#`)
//!   with `InclusiveNamespaces PrefixList` support and enveloped-signature stripping.
//! - Anti-XSW (XML Signature Wrapping) structural enforcement:
//!   - `roxmltree` with `allow_dtd: false` and strict byte/node limits (blocks XXE / billion laughs).
//!   - Document-wide unique `ID` attribute check (rejects duplicate `ID` collisions).
//!   - Exactly one `<saml:Assertion>` in the entire document, which MUST be a direct child of
//!     root `<samlp:Response>` (blocks wrapped/nested assertions in `<Extensions>` / `<ds:Object>`).
//!   - `<ds:Signature>` accepted ONLY as a direct child of `<samlp:Response>` (referencing
//!     `#<response_id>`) or the single `<saml:Assertion>` (referencing `#<assertion_id>`).
//!   - Strict transform allowlist (`enveloped-signature`, `xml-exc-c14n#`, `REC-xml-c14n-20010315`).
//!   - Verification strictly against pinned `IdP` certificates (inline `<ds:X509Certificate>` is
//!     never trusted).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::io::Write as _;
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use flate2::Compression;
use flate2::write::DeflateEncoder;
use ring::digest;
use ring::signature::{
    self, ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512, UnparsedPublicKey,
};
use roxmltree::{Document, Node, NodeId, NodeType, ParsingOptions};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::crypto::{ct_eq, generate_random_hex, sha256_hex};
use crate::error::AuthError;
use crate::principal::SecretString;
use crate::providers::normalize_provider_slug;

/// Maximum decoded SAML Response XML size (512 KiB).
pub const MAX_SAML_RESPONSE_BYTES: usize = 512 * 1024;
/// Maximum base64-encoded SAML Response payload size (~700 KiB).
pub const MAX_SAML_RESPONSE_B64_BYTES: usize = 716 * 1024;
/// Maximum `IdP` metadata XML size (1 MiB).
pub const MAX_IDP_METADATA_BYTES: usize = 1024 * 1024;
/// Maximum accepted horizon for SAML assertion `NotOnOrAfter` relative to `now_unix` (24 hours).
///
/// OASIS SAML 2.0 Core §4.1.4.5 requires the SP assertion replay cache to retain every accepted
/// `Assertion/@ID` at least until its `NotOnOrAfter` expires; bounding `NotOnOrAfter` guarantees
/// no accepted assertion can outlive its replay-cache entry.
pub const MAX_SAML_ASSERTION_LIFETIME_SECS: i64 = 86_400;
/// Maximum decoded X.509 certificate DER size (64 KiB).
const MAX_CERT_DER_BYTES: usize = 64 * 1024;
/// Maximum XML DOM nodes permitted in `roxmltree`.
const MAX_XML_NODES: u32 = 16_384;
/// Maximum XML nesting depth during canonicalization.
const MAX_XML_DEPTH: usize = 64;
/// Maximum `RelayState` byte length accepted in `build_authn_request`.
const MAX_RELAY_STATE_BYTES: usize = 256;
/// Maximum DEFLATE-encoded `SAMLRequest` URL length.
const MAX_REDIRECT_URL_BYTES: usize = 16 * 1024;

/// `ChallengeStore` kind for tracking in-flight SAML `AuthnRequest` IDs (`InResponseTo`).
pub const SAML_REQUEST_CHALLENGE_KIND: &str = "saml_authn_request";
/// `ChallengeStore` kind for single-use SAML `Assertion/@ID` replay protection.
pub const SAML_REPLAY_CHALLENGE_KIND: &str = "saml_assertion_replay";

/// Returns the provider-scoped [`crate::ChallengeStore`] kind for in-flight SAML `AuthnRequest` state.
#[must_use]
pub fn saml_request_challenge_kind(provider: &str) -> String {
    format!("{SAML_REQUEST_CHALLENGE_KIND}:{provider}")
}

/// Returns the provider-scoped [`crate::ChallengeStore`] kind for SAML `Assertion/@ID` replay entries.
#[must_use]
pub fn saml_replay_challenge_kind(provider: &str) -> String {
    format!("{SAML_REPLAY_CHALLENGE_KIND}:{provider}")
}

/// Computes a collision-free hashed [`crate::ChallengeStore`] key for an in-flight SAML request ID.
#[must_use]
pub fn saml_request_storage_key(provider: &str, request_id: &str) -> String {
    format!("saml_req:{}", sha256_hex(format!("{provider}:{request_id}").as_bytes()))
}

/// Computes a collision-free hashed [`crate::ChallengeStore`] key for a consumed SAML `Assertion/@ID`.
#[must_use]
pub fn saml_replay_storage_key(provider: &str, assertion_id: &str) -> String {
    format!("saml_replay:{}", sha256_hex(format!("{provider}:{assertion_id}").as_bytes()))
}

/// Computes the browser-bound Login CSRF cookie hash (`SHA-256("{provider}:{relay_state}")`).
#[must_use]
pub fn saml_state_cookie_hash(provider: &str, relay_state: &str) -> String {
    sha256_hex(format!("{provider}:{relay_state}").as_bytes())
}

/// Safely extracts `InResponseTo` from the root `<samlp:Response>` of a base64-encoded `SAMLResponse`
/// without trusting any claim (enforces size limits, UTF-8, `allow_dtd: false`, and `MAX_XML_NODES`).
///
/// Rejects unsolicited IdP-initiated responses lacking `InResponseTo`.
///
/// # Errors
/// Returns [`AuthError::InvalidCredentials`] if the payload is oversized, invalid base64/UTF-8/XML,
/// contains a DTD/`<!DOCTYPE`, is not `<samlp:Response>`, or lacks a valid `InResponseTo` attribute.
pub fn extract_saml_in_response_to(saml_response_b64: &str) -> Result<String, AuthError> {
    if saml_response_b64.is_empty() || saml_response_b64.len() > MAX_SAML_RESPONSE_B64_BYTES {
        return Err(AuthError::InvalidCredentials);
    }
    let cleaned_b64: String = saml_response_b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned_b64.is_empty() {
        return Err(AuthError::InvalidCredentials);
    }
    let decoded = BASE64_STD.decode(cleaned_b64.as_bytes()).map_err(|_| AuthError::InvalidCredentials)?;
    if decoded.is_empty() || decoded.len() > MAX_SAML_RESPONSE_BYTES {
        return Err(AuthError::InvalidCredentials);
    }
    let xml = std::str::from_utf8(&decoded).map_err(|_| AuthError::InvalidCredentials)?;
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions { allow_dtd: false, nodes_limit: MAX_XML_NODES, ..ParsingOptions::default() },
    )
    .map_err(|_| AuthError::InvalidCredentials)?;
    let root = doc.root_element();
    if root.tag_name().namespace() != Some(SAMLP_NS) || root.tag_name().name() != "Response" {
        return Err(AuthError::InvalidCredentials);
    }
    let in_response_to = root
        .attribute("InResponseTo")
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
        .ok_or(AuthError::InvalidCredentials)?;
    Ok(in_response_to.to_owned())
}

// SAML 2.0 & XMLDSig standard URIs
const SAMLP_NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const SAML_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const MD_NS: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const XMLDSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const EXC_C14N_NS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const INC_C14N_10_URI: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const ENVELOPED_SIG_TRANSFORM: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const CM_BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
const BINDING_HTTP_REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
const BINDING_HTTP_POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

// XMLDSig algorithm URIs
const DIGEST_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
const DIGEST_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const DIGEST_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
const DIGEST_SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";

const SIG_RSA_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
const SIG_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SIG_RSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
const SIG_RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
const SIG_ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const SIG_ECDSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";

// ASN.1 DER tags & OIDs for X.509 SPKI parsing
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_PRIME256V1: &str = "1.2.840.10045.3.1.7";
const OID_SECP384R1: &str = "1.3.132.0.34";

/// SAML 2.0 `AuthnRequest` transport binding.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SamlBinding {
    #[default]
    HttpRedirect,
    HttpPost,
}

impl SamlBinding {
    /// Returns the canonical OASIS SAML 2.0 binding URI.
    #[must_use]
    pub fn as_uri(self) -> &'static str {
        match self {
            Self::HttpRedirect => BINDING_HTTP_REDIRECT,
            Self::HttpPost => BINDING_HTTP_POST,
        }
    }
}

impl fmt::Display for SamlBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_uri())
    }
}

/// Configuration for a SAML 2.0 Service Provider (`SP`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "SAML SP security configuration exposes independent opt-in policy flags"
)]
pub struct SamlProviderConfig {
    /// Logical provider slug (default `"saml"`).
    pub name: String,
    /// Service Provider Entity ID (audience value expected in `<saml:Audience>`).
    pub entity_id: String,
    /// Assertion Consumer Service URL (`https://`, or localhost `http://` only with `allow_insecure_localhost`).
    pub acs_url: String,
    /// Identity Provider Entity ID expected in `<saml:Issuer>`.
    pub idp_entity_id: String,
    /// Identity Provider Single Sign-On URL (`https://`, or localhost `http://` only with `allow_insecure_localhost`).
    pub idp_sso_url: String,
    /// Pinned `IdP` signing X.509 certificates (PEM or base64 DER). Validated on provider construction.
    pub idp_certificates_pem_or_der: Vec<String>,
    /// Preferred binding for outgoing `AuthnRequest`s (default [`SamlBinding::HttpRedirect`]).
    pub binding: SamlBinding,
    /// Require `<saml:Assertion>` itself to carry a valid `<ds:Signature>` (default `true`).
    /// When `false`, a `<ds:Signature>` on `<samlp:Response>` covering the single `<saml:Assertion>`
    /// also satisfies signature verification; completely unsigned responses are ALWAYS rejected.
    pub want_assertions_signed: bool,
    /// Opt-in legacy SHA-1 digest/signature support (default `false` — SHA-256/384/512 only).
    pub allow_sha1: bool,
    /// Allowed clock skew in seconds for `NotBefore` / `NotOnOrAfter` checks (default `60`).
    pub clock_skew_secs: i64,
    /// Lifetime in seconds for outgoing `AuthnRequest` challenges (default `300`).
    pub request_ttl_secs: i64,
    /// Optional SAML `<Attribute Name="...">` mapped to `Principal::groups`.
    pub group_attribute: Option<String>,
    /// Optional SAML `<Attribute Name="...">` mapped to `Principal::email`.
    pub email_attribute: Option<String>,
    /// Optional SAML `<Attribute Name="...">` mapped to `Principal::display_name`.
    pub display_name_attribute: Option<String>,
    /// Optional SAML `<Attribute Name="...">` mapped to `Principal::username` (defaults to `NameID`).
    pub username_attribute: Option<String>,
    /// Generic mapping from target `Principal::attributes` key -> SAML attribute `Name`.
    pub attribute_map: BTreeMap<String, String>,
    /// Optional required `NameID/@Format` URI (e.g. `urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress`).
    pub name_id_format: Option<String>,
    /// Allow `http://localhost` / `http://127.0.0.1` / `http://[::1]` for local tests (default `false`).
    pub allow_insecure_localhost: bool,
    /// Allow just-in-time provisioning of new users on first SAML login (default `true`).
    pub allow_jit_provisioning: bool,
}

impl SamlProviderConfig {
    /// Creates a hardened SAML 2.0 SP configuration with secure defaults.
    #[must_use]
    pub fn new(
        entity_id: impl Into<String>,
        acs_url: impl Into<String>,
        idp_entity_id: impl Into<String>,
        idp_sso_url: impl Into<String>,
        idp_certificates_pem_or_der: Vec<String>,
    ) -> Self {
        Self {
            name: "saml".to_owned(),
            entity_id: entity_id.into(),
            acs_url: acs_url.into(),
            idp_entity_id: idp_entity_id.into(),
            idp_sso_url: idp_sso_url.into(),
            idp_certificates_pem_or_der,
            binding: SamlBinding::HttpRedirect,
            want_assertions_signed: true,
            allow_sha1: false,
            clock_skew_secs: 60,
            request_ttl_secs: 300,
            group_attribute: None,
            email_attribute: None,
            display_name_attribute: None,
            username_attribute: None,
            attribute_map: BTreeMap::new(),
            name_id_format: None,
            allow_insecure_localhost: false,
            allow_jit_provisioning: true,
        }
    }

    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    #[must_use]
    pub fn with_binding(mut self, binding: SamlBinding) -> Self {
        self.binding = binding;
        self
    }

    #[must_use]
    pub fn with_want_assertions_signed(mut self, want: bool) -> Self {
        self.want_assertions_signed = want;
        self
    }

    #[must_use]
    pub fn with_allow_sha1(mut self, allow: bool) -> Self {
        self.allow_sha1 = allow;
        self
    }

    #[must_use]
    pub fn with_clock_skew_secs(mut self, secs: i64) -> Self {
        self.clock_skew_secs = secs;
        self
    }

    #[must_use]
    pub fn with_request_ttl_secs(mut self, secs: i64) -> Self {
        self.request_ttl_secs = secs;
        self
    }

    #[must_use]
    pub fn with_group_attribute(mut self, attr: impl Into<String>) -> Self {
        self.group_attribute = Some(attr.into());
        self
    }

    #[must_use]
    pub fn with_email_attribute(mut self, attr: impl Into<String>) -> Self {
        self.email_attribute = Some(attr.into());
        self
    }

    #[must_use]
    pub fn with_display_name_attribute(mut self, attr: impl Into<String>) -> Self {
        self.display_name_attribute = Some(attr.into());
        self
    }

    #[must_use]
    pub fn with_username_attribute(mut self, attr: impl Into<String>) -> Self {
        self.username_attribute = Some(attr.into());
        self
    }

    #[must_use]
    pub fn with_attribute_map(mut self, map: BTreeMap<String, String>) -> Self {
        self.attribute_map = map;
        self
    }

    #[must_use]
    pub fn with_name_id_format(mut self, format_uri: impl Into<String>) -> Self {
        self.name_id_format = Some(format_uri.into());
        self
    }

    #[must_use]
    pub fn with_allow_insecure_localhost(mut self, allow: bool) -> Self {
        self.allow_insecure_localhost = allow;
        self
    }

    #[must_use]
    pub fn with_allow_jit_provisioning(mut self, allow: bool) -> Self {
        self.allow_jit_provisioning = allow;
        self
    }

    /// Parses an offline SAML 2.0 `IdP` metadata XML document (`<EntityDescriptor>` ->
    /// `<IDPSSODescriptor>` -> `<KeyDescriptor use="signing">` and `<SingleSignOnService>`).
    ///
    /// Enforces strict size limits (`<= 1 MiB`), disables DTD/XXE (`allow_dtd: false`), and
    /// validates every extracted signing certificate's ASN.1 X.509 `SubjectPublicKeyInfo`.
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if the metadata XML is oversized, contains a DTD, is missing
    /// required descriptors/endpoints/certificates, or contains invalid certificates.
    pub fn from_idp_metadata_xml(
        xml: &str,
        sp_entity_id: impl Into<String>,
        acs_url: impl Into<String>,
    ) -> Result<Self, AuthError> {
        if xml.is_empty() || xml.len() > MAX_IDP_METADATA_BYTES {
            return Err(AuthError::config("SAML IdP metadata XML is empty or exceeds 1 MiB limit"));
        }
        let doc = Document::parse_with_options(
            xml,
            ParsingOptions { allow_dtd: false, nodes_limit: MAX_XML_NODES, ..ParsingOptions::default() },
        )
        .map_err(|e| AuthError::config_with_source("invalid SAML IdP metadata XML", e))?;

        let root = doc.root_element();
        if root.tag_name().namespace() != Some(MD_NS) || root.tag_name().name() != "EntityDescriptor" {
            return Err(AuthError::config("SAML IdP metadata root must be md:EntityDescriptor"));
        }
        let idp_entity_id = root
            .attribute("entityID")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AuthError::config("SAML IdP metadata missing entityID attribute"))?
            .to_owned();

        let idp_desc = root
            .children()
            .find(|n| {
                n.is_element() && n.tag_name().namespace() == Some(MD_NS) && n.tag_name().name() == "IDPSSODescriptor"
            })
            .ok_or_else(|| AuthError::config("SAML IdP metadata missing md:IDPSSODescriptor"))?;

        let mut certs = Vec::new();
        for kd in idp_desc.children().filter(|n| {
            n.is_element() && n.tag_name().namespace() == Some(MD_NS) && n.tag_name().name() == "KeyDescriptor"
        }) {
            if let Some(usage) = kd.attribute("use")
                && usage != "signing"
            {
                continue;
            }
            for ki in kd.children().filter(|n| {
                n.is_element() && n.tag_name().namespace() == Some(XMLDSIG_NS) && n.tag_name().name() == "KeyInfo"
            }) {
                for x509_data in ki.children().filter(|n| {
                    n.is_element() && n.tag_name().namespace() == Some(XMLDSIG_NS) && n.tag_name().name() == "X509Data"
                }) {
                    for cert_node in x509_data.children().filter(|n| {
                        n.is_element()
                            && n.tag_name().namespace() == Some(XMLDSIG_NS)
                            && n.tag_name().name() == "X509Certificate"
                    }) {
                        let cleaned = collect_element_text(cert_node)
                            .chars()
                            .filter(|c| !c.is_ascii_whitespace())
                            .collect::<String>();
                        if !cleaned.is_empty() {
                            // Validate immediately so corrupt metadata fails fast.
                            let _ = parse_pinned_cert_key(&cleaned)?;
                            certs.push(cleaned);
                        }
                    }
                }
            }
        }
        if certs.is_empty() {
            return Err(AuthError::config("SAML IdP metadata contains no valid signing X509Certificate"));
        }

        let mut redirect_loc: Option<String> = None;
        let mut post_loc: Option<String> = None;
        for sso in idp_desc.children().filter(|n| {
            n.is_element() && n.tag_name().namespace() == Some(MD_NS) && n.tag_name().name() == "SingleSignOnService"
        }) {
            let Some(binding) = sso.attribute("Binding") else {
                continue;
            };
            let Some(loc) = sso.attribute("Location").map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            if binding == BINDING_HTTP_REDIRECT && redirect_loc.is_none() {
                redirect_loc = Some(loc.to_owned());
            } else if binding == BINDING_HTTP_POST && post_loc.is_none() {
                post_loc = Some(loc.to_owned());
            }
        }

        let (binding, idp_sso_url) = match (redirect_loc, post_loc) {
            (Some(url), _) => (SamlBinding::HttpRedirect, url),
            (None, Some(url)) => (SamlBinding::HttpPost, url),
            (None, None) => {
                return Err(AuthError::config(
                    "SAML IdP metadata missing SingleSignOnService for HTTP-Redirect or HTTP-POST",
                ));
            }
        };

        let mut cfg = Self::new(sp_entity_id, acs_url, idp_entity_id, idp_sso_url, certs);
        cfg.binding = binding;
        Ok(cfg)
    }

    /// Validates configuration invariants (entity IDs, HTTPS URLs, pinned certificates, bounds).
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if any field violates security invariants.
    pub fn validate(&self) -> Result<(), AuthError> {
        let _ = normalize_provider_slug(&self.name)?;
        if self.entity_id.trim().is_empty() || self.entity_id.chars().any(char::is_control) {
            return Err(AuthError::config("SAML entity_id must be non-empty without control characters"));
        }
        if self.idp_entity_id.trim().is_empty() || self.idp_entity_id.chars().any(char::is_control) {
            return Err(AuthError::config("SAML idp_entity_id must be non-empty without control characters"));
        }
        validate_saml_url(&self.acs_url, self.allow_insecure_localhost, "acs_url")?;
        validate_saml_url(&self.idp_sso_url, self.allow_insecure_localhost, "idp_sso_url")?;
        if self.idp_certificates_pem_or_der.is_empty() {
            return Err(AuthError::config("SAML requires at least one pinned IdP signing certificate"));
        }
        if self.clock_skew_secs < 0 || self.clock_skew_secs > 600 {
            return Err(AuthError::config("SAML clock_skew_secs must be in 0..=600"));
        }
        if self.request_ttl_secs < 30 || self.request_ttl_secs > 3600 {
            return Err(AuthError::config("SAML request_ttl_secs must be in 30..=3600"));
        }
        if let Some(fmt_uri) = &self.name_id_format
            && (fmt_uri.trim().is_empty() || fmt_uri.chars().any(char::is_control))
        {
            return Err(AuthError::config("SAML name_id_format must be non-empty without control characters"));
        }
        for cert in &self.idp_certificates_pem_or_der {
            let _ = parse_pinned_cert_key(cert)?;
        }
        Ok(())
    }
}

/// Generated SAML 2.0 `AuthnRequest` ready for HTTP-Redirect or HTTP-POST transport.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlAuthnRequest {
    /// Cryptographically random XML `ID` (`_<hex>`), stored for `InResponseTo` verification.
    pub id: String,
    /// RFC 3339 UTC `IssueInstant`.
    pub issue_instant: String,
    /// Raw XML `<samlp:AuthnRequest>` document.
    pub xml: String,
    /// Configured transport binding.
    pub binding: SamlBinding,
    /// Full `IdP` SSO URL with DEFLATE + base64 + URL-encoded `SAMLRequest` (and optional `RelayState`).
    pub redirect_url: String,
    /// Standard base64 encoding of `xml` for HTTP-POST form submission.
    pub post_saml_request_b64: String,
    /// Target `IdP` SSO endpoint URL for HTTP-POST form `action`.
    pub post_action_url: String,
    /// Optional opaque `RelayState`.
    pub relay_state: Option<String>,
    /// Unix timestamp (seconds) when this request expires.
    pub expires_at: i64,
}

/// Output of starting a stateful SP-initiated SAML 2.0 login flow via [`crate::AuthService::start_saml_login`].
///
/// `Debug` redacts `relay_state` and `redirect_url` so browser state tokens never leak into logs.
#[non_exhaustive]
#[derive(Clone)]
pub struct SamlStartResult {
    pub request_id: String,
    pub binding: SamlBinding,
    pub redirect_url: String,
    pub post_action_url: String,
    pub post_saml_request_b64: String,
    pub relay_state: SecretString,
    pub expires_at: i64,
}

impl fmt::Debug for SamlStartResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SamlStartResult")
            .field("request_id", &self.request_id)
            .field("binding", &self.binding)
            .field("redirect_url", &"[REDACTED]")
            .field("post_action_url", &self.post_action_url)
            .field("relay_state", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Verified SAML 2.0 identity extracted from a cryptographically verified `<samlp:Response>`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlVerifiedIdentity {
    pub provider: String,
    pub idp_entity_id: String,
    /// Unique `<saml:Assertion ID="...">` — callers MUST record this in a replay cache until expiry.
    pub assertion_id: String,
    pub in_response_to: Option<String>,
    pub name_id: String,
    pub name_id_format: Option<String>,
    pub session_index: Option<String>,
    pub session_not_on_or_after: Option<i64>,
    /// Verified `<saml:Conditions NotOnOrAfter="...">` Unix timestamp (seconds), used for replay cache TTL.
    #[serde(default)]
    pub not_on_or_after: Option<i64>,
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub groups: BTreeSet<String>,
    pub attributes: BTreeMap<String, String>,
    pub raw_attributes: BTreeMap<String, Vec<String>>,
}

/// Dynamic runtime resolver for SAML 2.0 providers (mirrors [`crate::providers::OidcProviderResolver`]).
#[async_trait]
pub trait SamlProviderResolver: Send + Sync {
    /// Resolves an enabled SAML provider by logical `name` / slug, returning `Ok(None)` if not found or disabled.
    async fn resolve_saml_provider(&self, name: &str) -> Result<Option<Arc<SamlProvider>>, AuthError>;

    /// Lists logical names/slugs of all currently enabled SAML providers.
    async fn list_saml_provider_names(&self) -> Result<Vec<String>, AuthError>;
}

/// Parsed pinned public key extracted from a trusted `IdP` X.509 certificate.
#[derive(Clone)]
enum PinnedPublicKey {
    /// PKCS#1 `RSAPublicKey` DER bytes (`SEQUENCE { n, e }`), modulus >= 2048 bits.
    RsaPkcs1(Vec<u8>),
    /// Uncompressed SEC1 EC point (`0x04 || X(32) || Y(32)`).
    EcdsaP256(Vec<u8>),
    /// Uncompressed SEC1 EC point (`0x04 || X(48) || Y(48)`).
    EcdsaP384(Vec<u8>),
}

impl fmt::Debug for PinnedPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RsaPkcs1(k) => f.debug_tuple("RsaPkcs1").field(&k.len()).finish(),
            Self::EcdsaP256(_) => f.write_str("EcdsaP256"),
            Self::EcdsaP384(_) => f.write_str("EcdsaP384"),
        }
    }
}

/// SAML 2.0 Service Provider holding validated configuration and pinned `IdP` signing public keys.
pub struct SamlProvider {
    config: SamlProviderConfig,
    pinned_keys: Vec<PinnedPublicKey>,
}

impl fmt::Debug for SamlProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SamlProvider")
            .field("config", &self.config)
            .field("pinned_keys_count", &self.pinned_keys.len())
            .finish_non_exhaustive()
    }
}

impl SamlProvider {
    /// Validates `config`, parses and pins all `IdP` X.509 certificates, and constructs a [`SamlProvider`].
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if configuration or any `IdP` certificate is invalid.
    pub fn new(mut config: SamlProviderConfig) -> Result<Self, AuthError> {
        config.name = normalize_provider_slug(&config.name)?;
        config.validate()?;
        let mut pinned_keys = Vec::with_capacity(config.idp_certificates_pem_or_der.len());
        for cert in &config.idp_certificates_pem_or_der {
            pinned_keys.push(parse_pinned_cert_key(cert)?);
        }
        Ok(Self { config, pinned_keys })
    }

    #[must_use]
    pub fn config(&self) -> &SamlProviderConfig {
        &self.config
    }

    /// Generates a standards-compliant, XML-escaped SAML 2.0 Service Provider Metadata document.
    #[must_use]
    pub fn sp_metadata_xml(&self) -> String {
        let entity_id = escape_xml_attr(&self.config.entity_id);
        let acs_url = escape_xml_attr(&self.config.acs_url);
        let want_signed = if self.config.want_assertions_signed { "true" } else { "false" };
        let name_id_block = self.config.name_id_format.as_deref().map_or_else(String::new, |fmt_uri| {
            format!("    <md:NameIDFormat>{}</md:NameIDFormat>\n", escape_xml_text(fmt_uri))
        });
        format!(
            concat!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
                "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"{entity_id}\">\n",
                "  <md:SPSSODescriptor AuthnRequestsSigned=\"false\" WantAssertionsSigned=\"{want_signed}\" ",
                "protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">\n",
                "{name_id_block}",
                "    <md:AssertionConsumerService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" ",
                "Location=\"{acs_url}\" index=\"1\" isDefault=\"true\"/>\n",
                "  </md:SPSSODescriptor>\n",
                "</md:EntityDescriptor>\n"
            ),
            entity_id = entity_id,
            want_signed = want_signed,
            name_id_block = name_id_block,
            acs_url = acs_url,
        )
    }

    /// Builds a fresh `<samlp:AuthnRequest>` with cryptographically random `ID` (`_<hex>`),
    /// HTTP-Redirect DEFLATE URL, and HTTP-POST base64 payload.
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if `relay_state` is invalid/oversized or URL construction fails.
    pub fn build_authn_request(&self, relay_state: Option<&str>, now_unix: i64) -> Result<SamlAuthnRequest, AuthError> {
        let relay = match relay_state {
            Some(rs) => {
                if rs.len() > MAX_RELAY_STATE_BYTES || rs.chars().any(char::is_control) {
                    return Err(AuthError::config("SAML RelayState exceeds limit or contains control characters"));
                }
                Some(rs.to_owned())
            }
            None => None,
        };

        let id = format!("_{}", generate_random_hex(16));
        let issue_instant = format_unix_rfc3339_utc(now_unix)?;
        let destination = escape_xml_attr(&self.config.idp_sso_url);
        let acs_url = escape_xml_attr(&self.config.acs_url);
        let entity_id = escape_xml_text(&self.config.entity_id);
        let name_id_policy = self.config.name_id_format.as_deref().map_or_else(String::new, |fmt_uri| {
            format!("<samlp:NameIDPolicy Format=\"{}\" AllowCreate=\"true\"/>", escape_xml_attr(fmt_uri))
        });

        let xml = format!(
            concat!(
                "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ",
                "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ",
                "ID=\"{id}\" Version=\"2.0\" IssueInstant=\"{issue_instant}\" ",
                "Destination=\"{destination}\" ",
                "ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" ",
                "AssertionConsumerServiceURL=\"{acs_url}\">",
                "<saml:Issuer>{entity_id}</saml:Issuer>",
                "{name_id_policy}",
                "</samlp:AuthnRequest>"
            ),
            id = id,
            issue_instant = issue_instant,
            destination = destination,
            acs_url = acs_url,
            entity_id = entity_id,
            name_id_policy = name_id_policy,
        );

        // Raw DEFLATE (RFC 1951, no zlib header) + Base64 + URL query parameter for HTTP-Redirect binding.
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(xml.as_bytes())
            .map_err(|e| AuthError::config_with_source("SAML AuthnRequest DEFLATE write failed", e))?;
        let deflated = encoder
            .finish()
            .map_err(|e| AuthError::config_with_source("SAML AuthnRequest DEFLATE finish failed", e))?;
        let deflated_b64 = BASE64_STD.encode(&deflated);

        let mut url = Url::parse(&self.config.idp_sso_url)
            .map_err(|e| AuthError::config_with_source("invalid SAML idp_sso_url", e))?;
        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("SAMLRequest", &deflated_b64);
            if let Some(rs) = &relay {
                qp.append_pair("RelayState", rs);
            }
        }
        let redirect_url: String = url.into();
        if redirect_url.len() > MAX_REDIRECT_URL_BYTES {
            return Err(AuthError::config("SAML HTTP-Redirect URL exceeds safe length bound"));
        }

        let post_saml_request_b64 = BASE64_STD.encode(xml.as_bytes());
        let expires_at = now_unix.saturating_add(self.config.request_ttl_secs);

        Ok(SamlAuthnRequest {
            id,
            issue_instant,
            xml,
            binding: self.config.binding,
            redirect_url,
            post_saml_request_b64,
            post_action_url: self.config.idp_sso_url.clone(),
            relay_state: relay,
            expires_at,
        })
    }

    /// Cryptographically verifies a Base64-encoded SAML 2.0 `<samlp:Response>` against pinned
    /// `IdP` certificates and enforces full anti-XSW, protocol, condition, and audience invariants.
    ///
    /// # Errors
    /// Returns [`AuthError::InvalidCredentials`] if XML parsing, `XMLDSig` verification,
    /// anti-XSW structural checks, timestamps, `Destination`, `InResponseTo`, `Issuer`,
    /// `AudienceRestriction`, or `NameID` validation fails.
    #[expect(clippy::too_many_lines, reason = "end-to-end SAML Response verification keeps security checks linear")]
    pub fn verify_saml_response(
        &self,
        saml_response_b64: &str,
        expected_request_id: Option<&str>,
        now_unix: i64,
    ) -> Result<SamlVerifiedIdentity, AuthError> {
        let reject = |reason: &str| -> AuthError {
            tracing::warn!(provider = %self.config.name, reason, "SAML response rejected");
            AuthError::InvalidCredentials
        };

        if saml_response_b64.is_empty() || saml_response_b64.len() > MAX_SAML_RESPONSE_B64_BYTES {
            return Err(reject("SAMLResponse base64 empty or exceeds size limit"));
        }
        let cleaned_b64: String = saml_response_b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if cleaned_b64.is_empty() {
            return Err(reject("SAMLResponse base64 empty after whitespace strip"));
        }
        let decoded = BASE64_STD.decode(cleaned_b64.as_bytes()).map_err(|_| reject("SAMLResponse invalid base64"))?;
        if decoded.is_empty() || decoded.len() > MAX_SAML_RESPONSE_BYTES {
            return Err(reject("decoded SAMLResponse XML empty or exceeds 512 KiB limit"));
        }
        let xml = std::str::from_utf8(&decoded).map_err(|_| reject("SAMLResponse is not valid UTF-8"))?;

        let doc = Document::parse_with_options(
            xml,
            ParsingOptions { allow_dtd: false, nodes_limit: MAX_XML_NODES, ..ParsingOptions::default() },
        )
        .map_err(|_| reject("SAMLResponse XML parse failed or DTD/XXE rejected"))?;

        // 1. Anti-XSW: verify document-wide uniqueness of ALL ID/Id/id attributes.
        let mut seen_ids: HashSet<&str> = HashSet::new();
        let mut assertion_nodes: Vec<Node<'_, '_>> = Vec::new();
        for node in doc.descendants() {
            if !node.is_element() {
                continue;
            }
            for attr in node.attributes() {
                if attr.name().eq_ignore_ascii_case("id") {
                    let val = attr.value();
                    if val.is_empty() || !seen_ids.insert(val) {
                        return Err(reject("duplicate or empty XML ID attribute (anti-XSW)"));
                    }
                }
            }
            let tag = node.tag_name();
            if tag.namespace() == Some(SAML_NS) && tag.name() == "Assertion" {
                assertion_nodes.push(node);
            } else if tag.namespace() == Some(SAML_NS) && tag.name() == "EncryptedAssertion" {
                return Err(reject("encrypted SAML assertions are not supported"));
            }
        }

        // 2. Anti-XSW: root MUST be <samlp:Response> with exactly ONE <saml:Assertion> direct child.
        let root = doc.root_element();
        if root.tag_name().namespace() != Some(SAMLP_NS) || root.tag_name().name() != "Response" {
            return Err(reject("root element is not samlp:Response"));
        }
        if root.attribute("Version") != Some("2.0") {
            return Err(reject("SAML Response Version must be 2.0"));
        }
        let response_id = root
            .attribute("ID")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| reject("samlp:Response missing ID attribute"))?;

        if assertion_nodes.len() != 1 {
            return Err(reject("SAML Response must contain exactly one saml:Assertion (anti-XSW)"));
        }
        let assertion = assertion_nodes[0];
        if assertion.parent() != Some(root) {
            return Err(reject("saml:Assertion must be a direct child of samlp:Response (anti-XSW)"));
        }
        let assertion_id = assertion
            .attribute("ID")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| reject("saml:Assertion missing ID attribute"))?;
        if assertion.attribute("Version") != Some("2.0") {
            return Err(reject("saml:Assertion Version must be 2.0"));
        }

        // 3. Anti-XSW: discover <ds:Signature> ONLY as direct child of Response or that single Assertion.
        let response_sigs: Vec<Node<'_, '_>> = direct_children(root, XMLDSIG_NS, "Signature").collect();
        let assertion_sigs: Vec<Node<'_, '_>> = direct_children(assertion, XMLDSIG_NS, "Signature").collect();
        if response_sigs.len() > 1 || assertion_sigs.len() > 1 {
            return Err(reject("multiple XMLDSig Signature elements on Response or Assertion"));
        }
        let response_sig = response_sigs.first().copied();
        let assertion_sig = assertion_sigs.first().copied();

        // Ensure no stray <ds:Signature> exists anywhere else in the document.
        let total_sigs = doc
            .descendants()
            .filter(|n| {
                n.is_element() && n.tag_name().namespace() == Some(XMLDSIG_NS) && n.tag_name().name() == "Signature"
            })
            .count();
        let expected_sigs = usize::from(response_sig.is_some()) + usize::from(assertion_sig.is_some());
        if total_sigs != expected_sigs {
            return Err(reject("unexpected XMLDSig Signature outside Response/Assertion direct children"));
        }

        if response_sig.is_none() && assertion_sig.is_none() {
            return Err(reject("SAML Response has no XMLDSig Signature"));
        }
        if self.config.want_assertions_signed && assertion_sig.is_none() {
            return Err(reject("saml:Assertion must be directly signed (want_assertions_signed=true)"));
        }

        // 4. Cryptographically verify every present signature BEFORE trusting any claim.
        if let Some(sig_node) = response_sig {
            self.verify_xmldsig(&doc, root, response_id, sig_node).map_err(&reject)?;
        }
        if let Some(sig_node) = assertion_sig {
            self.verify_xmldsig(&doc, assertion, assertion_id, sig_node).map_err(&reject)?;
        }

        // 5. Verify Response-level status, Destination, InResponseTo, Issuer.
        let status_elem =
            direct_children(root, SAMLP_NS, "Status").next().ok_or_else(|| reject("missing samlp:Status"))?;
        let status_code = direct_children(status_elem, SAMLP_NS, "StatusCode")
            .next()
            .and_then(|n| n.attribute("Value"))
            .ok_or_else(|| reject("missing samlp:StatusCode Value"))?;
        if status_code != STATUS_SUCCESS {
            return Err(reject("SAML StatusCode is not Success"));
        }

        let destination = root.attribute("Destination").ok_or_else(|| reject("samlp:Response missing Destination"))?;
        if destination != self.config.acs_url {
            return Err(reject("samlp:Response Destination mismatch"));
        }

        let resp_in_response_to = root.attribute("InResponseTo").map(str::to_owned);
        if let Some(expected_id) = expected_request_id
            && resp_in_response_to.as_deref() != Some(expected_id)
        {
            return Err(reject("samlp:Response InResponseTo mismatch"));
        }

        if let Some(resp_issuer) = direct_children(root, SAML_NS, "Issuer").next()
            && collect_element_text(resp_issuer).trim() != self.config.idp_entity_id
        {
            return Err(reject("samlp:Response Issuer mismatch"));
        }

        // 6. Verify Assertion Issuer.
        let assertion_issuer = direct_children(assertion, SAML_NS, "Issuer")
            .next()
            .map(|n| collect_element_text(n).trim().to_owned())
            .ok_or_else(|| reject("saml:Assertion missing Issuer"))?;
        if assertion_issuer != self.config.idp_entity_id {
            return Err(reject("saml:Assertion Issuer mismatch"));
        }

        // 7. Verify Subject, NameID, and bearer SubjectConfirmationData.
        let subject = direct_children(assertion, SAML_NS, "Subject")
            .next()
            .ok_or_else(|| reject("saml:Assertion missing Subject"))?;
        let name_id_node =
            direct_children(subject, SAML_NS, "NameID").next().ok_or_else(|| reject("saml:Subject missing NameID"))?;
        let name_id = collect_element_text(name_id_node).trim().to_owned();
        if name_id.is_empty() {
            return Err(reject("saml:NameID is empty"));
        }
        let name_id_format = name_id_node.attribute("Format").map(str::to_owned);
        if let Some(expected_fmt) = &self.config.name_id_format
            && name_id_format.as_deref() != Some(expected_fmt.as_str())
        {
            return Err(reject("saml:NameID Format mismatch"));
        }

        let mut bearer_confirmed = false;
        let mut verified_in_response_to: Option<String> = None;
        for sc in direct_children(subject, SAML_NS, "SubjectConfirmation") {
            if sc.attribute("Method") != Some(CM_BEARER) {
                continue;
            }
            let Some(scd) = direct_children(sc, SAML_NS, "SubjectConfirmationData").next() else {
                continue;
            };
            if scd.attribute("Recipient") != Some(self.config.acs_url.as_str()) {
                return Err(reject("SubjectConfirmationData Recipient mismatch"));
            }
            let not_on_or_after_str =
                scd.attribute("NotOnOrAfter").ok_or_else(|| reject("SubjectConfirmationData missing NotOnOrAfter"))?;
            let not_on_or_after = parse_xs_datetime_utc(not_on_or_after_str)
                .map_err(|_| reject("invalid SubjectConfirmationData NotOnOrAfter"))?;
            if now_unix >= not_on_or_after.saturating_add(self.config.clock_skew_secs) {
                return Err(reject("SubjectConfirmationData expired"));
            }
            let max_allowed_nooa =
                now_unix.saturating_add(MAX_SAML_ASSERTION_LIFETIME_SECS).saturating_add(self.config.clock_skew_secs);
            if not_on_or_after > max_allowed_nooa {
                return Err(reject("SubjectConfirmationData NotOnOrAfter exceeds maximum assertion lifetime"));
            }
            if let Some(not_before_str) = scd.attribute("NotBefore") {
                let not_before = parse_xs_datetime_utc(not_before_str)
                    .map_err(|_| reject("invalid SubjectConfirmationData NotBefore"))?;
                if now_unix.saturating_add(self.config.clock_skew_secs) < not_before {
                    return Err(reject("SubjectConfirmationData NotBefore not yet reached"));
                }
            }
            let scd_in_response_to = scd.attribute("InResponseTo").map(str::to_owned);
            if resp_in_response_to != scd_in_response_to {
                return Err(reject("Response InResponseTo does not match SubjectConfirmationData InResponseTo"));
            }
            if let Some(expected_id) = expected_request_id
                && scd_in_response_to.as_deref() != Some(expected_id)
            {
                return Err(reject("SubjectConfirmationData InResponseTo mismatch"));
            }
            verified_in_response_to = scd_in_response_to;
            bearer_confirmed = true;
            break;
        }
        if !bearer_confirmed {
            return Err(reject("missing valid bearer SubjectConfirmationData"));
        }

        // 8. Verify Conditions (NotBefore, NotOnOrAfter, AudienceRestriction).
        let conditions = direct_children(assertion, SAML_NS, "Conditions")
            .next()
            .ok_or_else(|| reject("saml:Assertion missing Conditions"))?;
        if let Some(nb_str) = conditions.attribute("NotBefore") {
            let not_before = parse_xs_datetime_utc(nb_str).map_err(|_| reject("invalid Conditions NotBefore"))?;
            if now_unix.saturating_add(self.config.clock_skew_secs) < not_before {
                return Err(reject("Assertion Conditions NotBefore not yet valid"));
            }
        }
        let nooa_str =
            conditions.attribute("NotOnOrAfter").ok_or_else(|| reject("Assertion Conditions missing NotOnOrAfter"))?;
        let cond_not_on_or_after =
            parse_xs_datetime_utc(nooa_str).map_err(|_| reject("invalid Conditions NotOnOrAfter"))?;
        if now_unix >= cond_not_on_or_after.saturating_add(self.config.clock_skew_secs) {
            return Err(reject("Assertion Conditions NotOnOrAfter expired"));
        }
        let max_allowed_cond_nooa =
            now_unix.saturating_add(MAX_SAML_ASSERTION_LIFETIME_SECS).saturating_add(self.config.clock_skew_secs);
        if cond_not_on_or_after > max_allowed_cond_nooa {
            return Err(reject("Assertion Conditions NotOnOrAfter exceeds maximum assertion lifetime"));
        }

        // OASIS SAML 2.0 Core §2.5.1.4: EVERY <AudienceRestriction> must be satisfied (AND across
        // AudienceRestriction elements, OR across <Audience> children within each restriction).
        let mut saw_audience_restriction = false;
        for ar in direct_children(conditions, SAML_NS, "AudienceRestriction") {
            saw_audience_restriction = true;
            let matches_this_ar = direct_children(ar, SAML_NS, "Audience")
                .any(|aud| collect_element_text(aud).trim() == self.config.entity_id);
            if !matches_this_ar {
                return Err(reject("Assertion AudienceRestriction does not include SP entity_id"));
            }
        }
        if !saw_audience_restriction {
            return Err(reject("Assertion Conditions missing AudienceRestriction"));
        }

        // 9. Extract optional AuthnStatement metadata.
        let mut session_index = None;
        let mut session_not_on_or_after = None;
        if let Some(authn_stmt) = direct_children(assertion, SAML_NS, "AuthnStatement").next() {
            session_index = authn_stmt.attribute("SessionIndex").map(str::to_owned);
            if let Some(sn_str) = authn_stmt.attribute("SessionNotOnOrAfter") {
                let sn = parse_xs_datetime_utc(sn_str).map_err(|_| reject("invalid SessionNotOnOrAfter"))?;
                if now_unix >= sn.saturating_add(self.config.clock_skew_secs) {
                    return Err(reject("AuthnStatement SessionNotOnOrAfter expired"));
                }
                session_not_on_or_after = Some(sn);
            }
        }

        // 10. Extract AttributeStatement claims.
        let mut raw_attributes: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for attr_stmt in direct_children(assertion, SAML_NS, "AttributeStatement") {
            for attr in direct_children(attr_stmt, SAML_NS, "Attribute") {
                let Some(attr_name) = attr.attribute("Name").map(str::trim).filter(|s| !s.is_empty()) else {
                    continue;
                };
                let entry = raw_attributes.entry(attr_name.to_owned()).or_default();
                for val_node in direct_children(attr, SAML_NS, "AttributeValue") {
                    let val = collect_element_text(val_node).trim().to_owned();
                    if !val.is_empty() {
                        entry.push(val);
                    }
                }
            }
        }

        let first_attr = |opt_name: &Option<String>| -> Option<String> {
            opt_name.as_deref().and_then(|k| raw_attributes.get(k)).and_then(|vals| vals.first()).cloned()
        };

        let username = first_attr(&self.config.username_attribute).unwrap_or_else(|| name_id.clone());
        let email = first_attr(&self.config.email_attribute);
        let display_name = first_attr(&self.config.display_name_attribute);
        let groups: BTreeSet<String> = self
            .config
            .group_attribute
            .as_deref()
            .and_then(|k| raw_attributes.get(k))
            .map_or_default(|vals| vals.iter().cloned().collect());

        let mut attributes = BTreeMap::new();
        for (target_key, saml_attr_name) in &self.config.attribute_map {
            if let Some(val) = raw_attributes.get(saml_attr_name).and_then(|v| v.first()) {
                attributes.insert(target_key.clone(), val.clone());
            }
        }

        Ok(SamlVerifiedIdentity {
            provider: self.config.name.clone(),
            idp_entity_id: assertion_issuer,
            assertion_id: assertion_id.to_owned(),
            in_response_to: verified_in_response_to,
            name_id,
            name_id_format,
            session_index,
            session_not_on_or_after,
            not_on_or_after: Some(cond_not_on_or_after),
            username,
            email,
            display_name,
            groups,
            attributes,
            raw_attributes,
        })
    }

    fn verify_xmldsig(
        &self,
        doc: &Document<'_>,
        target_node: Node<'_, '_>,
        expected_target_id: &str,
        sig_node: Node<'_, '_>,
    ) -> Result<(), &'static str> {
        let signed_info = single_direct_child(
            sig_node,
            XMLDSIG_NS,
            "SignedInfo",
            "ds:Signature must have exactly one ds:SignedInfo",
        )?;
        let sig_value_node = single_direct_child(
            sig_node,
            XMLDSIG_NS,
            "SignatureValue",
            "ds:Signature must have exactly one ds:SignatureValue",
        )?;

        // CanonicalizationMethod for SignedInfo
        let c14n_method = single_direct_child(
            signed_info,
            XMLDSIG_NS,
            "CanonicalizationMethod",
            "ds:SignedInfo must have exactly one ds:CanonicalizationMethod",
        )?;
        let c14n_alg = c14n_method.attribute("Algorithm").ok_or("ds:CanonicalizationMethod missing Algorithm")?;
        let (signed_info_exc, signed_info_prefixes) = parse_c14n_spec(c14n_method, c14n_alg)?;

        // SignatureMethod
        let sig_method_node = single_direct_child(
            signed_info,
            XMLDSIG_NS,
            "SignatureMethod",
            "ds:SignedInfo must have exactly one ds:SignatureMethod",
        )?;
        let sig_method_alg =
            sig_method_node.attribute("Algorithm").ok_or("ds:SignedInfo missing ds:SignatureMethod Algorithm")?;
        let sig_alg = parse_signature_algorithm(sig_method_alg, self.config.allow_sha1)?;

        // Exactly ONE Reference pointing to `#<expected_target_id>`
        let reference = single_direct_child(
            signed_info,
            XMLDSIG_NS,
            "Reference",
            "ds:SignedInfo must contain exactly one ds:Reference",
        )?;
        let expected_uri = format!("#{expected_target_id}");
        if reference.attribute("URI") != Some(expected_uri.as_str()) {
            return Err("ds:Reference URI does not match signed target ID");
        }

        // Strict Transform allowlist
        let transforms_node = single_direct_child(
            reference,
            XMLDSIG_NS,
            "Transforms",
            "ds:Reference must have exactly one ds:Transforms",
        )?;
        let mut saw_enveloped = false;
        let mut ref_c14n: Option<(bool, BTreeSet<String>)> = None;
        for transform in direct_children(transforms_node, XMLDSIG_NS, "Transform") {
            let alg = transform.attribute("Algorithm").ok_or("ds:Transform missing Algorithm")?;
            if alg == ENVELOPED_SIG_TRANSFORM {
                if saw_enveloped {
                    return Err("duplicate enveloped-signature transform");
                }
                saw_enveloped = true;
            } else if alg == EXC_C14N_NS || alg == INC_C14N_10_URI {
                if ref_c14n.is_some() {
                    return Err("multiple canonicalization transforms in ds:Reference");
                }
                ref_c14n = Some(parse_c14n_spec(transform, alg)?);
            } else {
                return Err("disallowed XMLDSig Transform algorithm");
            }
        }
        if !saw_enveloped {
            return Err("ds:Reference missing required enveloped-signature transform");
        }
        let (ref_is_exc, ref_prefixes) = ref_c14n.unwrap_or_else(|| (false, BTreeSet::new()));

        // DigestMethod & DigestValue
        let digest_method_node = single_direct_child(
            reference,
            XMLDSIG_NS,
            "DigestMethod",
            "ds:Reference must have exactly one ds:DigestMethod",
        )?;
        let digest_alg_uri =
            digest_method_node.attribute("Algorithm").ok_or("ds:Reference missing ds:DigestMethod Algorithm")?;
        let digest_alg = parse_digest_algorithm(digest_alg_uri, self.config.allow_sha1)?;
        let digest_value_node = single_direct_child(
            reference,
            XMLDSIG_NS,
            "DigestValue",
            "ds:Reference must have exactly one ds:DigestValue",
        )?;
        let digest_b64: String =
            collect_element_text(digest_value_node).chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let expected_digest = BASE64_STD.decode(digest_b64.as_bytes()).map_err(|_| "invalid DigestValue base64")?;

        // Canonicalize target node (stripping the enveloped ds:Signature subtree) and verify digest in CT.
        let target_c14n = canonicalize_element(doc, target_node, Some(sig_node.id()), ref_is_exc, &ref_prefixes)?;
        let actual_digest = digest::digest(digest_alg, &target_c14n);
        if !ct_eq(actual_digest.as_ref(), &expected_digest) {
            return Err("XMLDSig Reference DigestValue mismatch");
        }

        // Canonicalize ds:SignedInfo and verify ds:SignatureValue strictly against pinned IdP keys.
        let signed_info_c14n = canonicalize_element(doc, signed_info, None, signed_info_exc, &signed_info_prefixes)?;
        let sig_b64: String =
            collect_element_text(sig_value_node).chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let sig_bytes = BASE64_STD.decode(sig_b64.as_bytes()).map_err(|_| "invalid SignatureValue base64")?;

        for key in &self.pinned_keys {
            if verify_with_pinned_key(key, sig_alg, &signed_info_c14n, &sig_bytes) {
                return Ok(());
            }
        }
        Err("XMLDSig SignatureValue verification failed against all pinned IdP certificates")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XmlSigAlg {
    RsaSha1,
    RsaSha256,
    RsaSha384,
    RsaSha512,
    EcdsaSha256,
    EcdsaSha384,
}

fn parse_digest_algorithm(uri: &str, allow_sha1: bool) -> Result<&'static digest::Algorithm, &'static str> {
    match uri {
        DIGEST_SHA256 => Ok(&digest::SHA256),
        DIGEST_SHA384 => Ok(&digest::SHA384),
        DIGEST_SHA512 => Ok(&digest::SHA512),
        DIGEST_SHA1 if allow_sha1 => Ok(&digest::SHA1_FOR_LEGACY_USE_ONLY),
        DIGEST_SHA1 => Err("SHA-1 digest algorithm rejected (allow_sha1=false)"),
        _ => Err("unsupported XMLDSig DigestMethod"),
    }
}

fn parse_signature_algorithm(uri: &str, allow_sha1: bool) -> Result<XmlSigAlg, &'static str> {
    match uri {
        SIG_RSA_SHA256 => Ok(XmlSigAlg::RsaSha256),
        SIG_RSA_SHA384 => Ok(XmlSigAlg::RsaSha384),
        SIG_RSA_SHA512 => Ok(XmlSigAlg::RsaSha512),
        SIG_ECDSA_SHA256 => Ok(XmlSigAlg::EcdsaSha256),
        SIG_ECDSA_SHA384 => Ok(XmlSigAlg::EcdsaSha384),
        SIG_RSA_SHA1 if allow_sha1 => Ok(XmlSigAlg::RsaSha1),
        SIG_RSA_SHA1 => Err("SHA-1 signature algorithm rejected (allow_sha1=false)"),
        _ => Err("unsupported XMLDSig SignatureMethod"),
    }
}

fn verify_with_pinned_key(key: &PinnedPublicKey, alg: XmlSigAlg, message: &[u8], sig: &[u8]) -> bool {
    let verifier: Option<(&'static dyn signature::VerificationAlgorithm, &[u8])> = match (key, alg) {
        (PinnedPublicKey::RsaPkcs1(k), XmlSigAlg::RsaSha256) => Some((&RSA_PKCS1_2048_8192_SHA256, k.as_slice())),
        (PinnedPublicKey::RsaPkcs1(k), XmlSigAlg::RsaSha384) => Some((&RSA_PKCS1_2048_8192_SHA384, k.as_slice())),
        (PinnedPublicKey::RsaPkcs1(k), XmlSigAlg::RsaSha512) => Some((&RSA_PKCS1_2048_8192_SHA512, k.as_slice())),
        (PinnedPublicKey::RsaPkcs1(k), XmlSigAlg::RsaSha1) => {
            Some((&RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY, k.as_slice()))
        }
        (PinnedPublicKey::EcdsaP256(k), XmlSigAlg::EcdsaSha256) => Some((&ECDSA_P256_SHA256_FIXED, k.as_slice())),
        (PinnedPublicKey::EcdsaP384(k), XmlSigAlg::EcdsaSha384) => Some((&ECDSA_P384_SHA384_FIXED, k.as_slice())),
        _ => None,
    };
    let Some((ring_alg, pub_bytes)) = verifier else {
        return false;
    };
    UnparsedPublicKey::new(ring_alg, pub_bytes).verify(message, sig).is_ok()
}

fn parse_c14n_spec(node: Node<'_, '_>, alg: &str) -> Result<(bool, BTreeSet<String>), &'static str> {
    match alg {
        EXC_C14N_NS => {
            let mut prefixes = BTreeSet::new();
            let mut inc_iter = direct_children(node, EXC_C14N_NS, "InclusiveNamespaces");
            if let Some(inc) = inc_iter.next() {
                if inc_iter.next().is_some() {
                    return Err("duplicate ec:InclusiveNamespaces element");
                }
                if let Some(list) = inc.attribute("PrefixList") {
                    for tok in list.split_ascii_whitespace() {
                        if tok == "#default" {
                            prefixes.insert(String::new());
                        } else if !tok.is_empty() {
                            prefixes.insert(tok.to_owned());
                        }
                    }
                }
            }
            Ok((true, prefixes))
        }
        INC_C14N_10_URI => Ok((false, BTreeSet::new())),
        _ => Err("unsupported XML canonicalization algorithm"),
    }
}

fn single_direct_child<'a, 'input>(
    parent: Node<'a, 'input>,
    ns: &'static str,
    local_name: &'static str,
    err: &'static str,
) -> Result<Node<'a, 'input>, &'static str> {
    let mut iter = direct_children(parent, ns, local_name);
    let first = iter.next().ok_or(err)?;
    if iter.next().is_some() {
        return Err(err);
    }
    Ok(first)
}

fn direct_children<'a, 'input>(
    parent: Node<'a, 'input>,
    ns: &'static str,
    local_name: &'static str,
) -> impl Iterator<Item = Node<'a, 'input>> {
    parent
        .children()
        .filter(move |n| n.is_element() && n.tag_name().namespace() == Some(ns) && n.tag_name().name() == local_name)
}

fn collect_element_text(node: Node<'_, '_>) -> String {
    let mut out = String::new();
    for child in node.children() {
        if child.node_type() == NodeType::Text
            && let Some(t) = child.text()
        {
            out.push_str(t);
        }
    }
    out
}

// ============================================================================
// Pure-Rust Exclusive & Inclusive XML Canonicalization (W3C Exc-C14N 1.0)
// ============================================================================

/// Canonicalizes `target` according to W3C Exclusive C14N 1.0 (`is_exclusive = true`) or
/// Inclusive C14N 1.0 (`is_exclusive = false`), optionally omitting `skip_node` (the enveloped
/// `<ds:Signature>` subtree).
pub(crate) fn canonicalize_element(
    doc: &Document<'_>,
    target: Node<'_, '_>,
    skip_node: Option<NodeId>,
    is_exclusive: bool,
    inclusive_prefixes: &BTreeSet<String>,
) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::with_capacity(4096);
    let rendered_ns: BTreeMap<String, String> = BTreeMap::new();
    c14n_write_element(doc, target, skip_node, is_exclusive, inclusive_prefixes, &rendered_ns, 0, &mut out)?;
    Ok(out)
}

#[expect(clippy::too_many_arguments, reason = "recursive C14N element writer tracks namespace context and depth")]
#[expect(clippy::too_many_lines, reason = "W3C Exclusive/Inclusive C14N attribute and namespace serialization rules")]
fn c14n_write_element(
    doc: &Document<'_>,
    elem: Node<'_, '_>,
    skip_node: Option<NodeId>,
    is_exclusive: bool,
    inclusive_prefixes: &BTreeSet<String>,
    rendered_ns: &BTreeMap<String, String>,
    depth: usize,
    out: &mut Vec<u8>,
) -> Result<(), &'static str> {
    if depth > MAX_XML_DEPTH {
        return Err("XML nesting depth exceeds maximum C14N limit");
    }
    if out.len() > MAX_SAML_RESPONSE_BYTES.saturating_mul(2) {
        return Err("canonicalized XML exceeds output size bound");
    }

    let raw_input = doc.input_text();
    let elem_prefix = extract_element_prefix(raw_input, elem);
    let qname = if elem_prefix.is_empty() {
        elem.tag_name().name().to_owned()
    } else {
        format!("{elem_prefix}:{}", elem.tag_name().name())
    };

    // Collect authoritative in-scope namespaces for this element using roxmltree's lookup.
    let mut in_scope: BTreeMap<String, String> = BTreeMap::new();
    if let Some(default_uri) = elem.lookup_namespace_uri(None)
        && !default_uri.is_empty()
    {
        in_scope.insert(String::new(), default_uri.to_owned());
    }
    for ns in elem.namespaces() {
        let prefix_str = ns.name().unwrap_or("");
        if prefix_str == "xml" {
            continue;
        }
        let active_uri = elem.lookup_namespace_uri(ns.name()).unwrap_or("");
        if active_uri.is_empty() {
            in_scope.remove(prefix_str);
        } else {
            in_scope.insert(prefix_str.to_owned(), active_uri.to_owned());
        }
    }

    // Collect non-xmlns attributes with their exact QName prefix.
    let mut attrs: Vec<(&str, &str, String, &str)> = Vec::new();
    for attr in elem.attributes() {
        let attr_prefix = extract_attr_prefix(raw_input, &attr);
        let attr_qname =
            if attr_prefix.is_empty() { attr.name().to_owned() } else { format!("{attr_prefix}:{}", attr.name()) };
        let ns_uri = attr.namespace().unwrap_or("");
        attrs.push((ns_uri, attr.name(), attr_qname, attr.value()));
    }

    // Determine candidate namespace prefixes to consider rendering on this element.
    let mut consider_prefixes: BTreeSet<String> = BTreeSet::new();
    if is_exclusive {
        // Element's own prefix (including "" for default namespace).
        consider_prefixes.insert(elem_prefix.to_owned());
        // Prefixes of namespace-qualified attributes (unprefixed attributes never utilize default ns).
        for attr in elem.attributes() {
            let p = extract_attr_prefix(raw_input, &attr);
            if !p.is_empty() && p != "xml" {
                consider_prefixes.insert(p.to_owned());
            }
        }
        // InclusiveNamespaces PrefixList entries that are currently in scope (or undeclaring default).
        for p in inclusive_prefixes {
            if p != "xml" && (in_scope.contains_key(p) || (p.is_empty() && rendered_ns.contains_key(""))) {
                consider_prefixes.insert(p.clone());
            }
        }
    } else {
        for p in in_scope.keys() {
            consider_prefixes.insert(p.clone());
        }
        if rendered_ns.contains_key("") {
            consider_prefixes.insert(String::new());
        }
    }

    // Emit namespace declarations in lexicographical prefix order ("" default xmlns sorts first).
    let mut ns_to_emit: BTreeMap<String, String> = BTreeMap::new();
    for prefix in consider_prefixes {
        if prefix == "xml" {
            continue;
        }
        let current_uri = in_scope.get(&prefix).map_or("", String::as_str);
        let prev_uri = rendered_ns.get(&prefix).map_or("", String::as_str);
        if prefix.is_empty() {
            if current_uri.is_empty() {
                if !prev_uri.is_empty() {
                    ns_to_emit.insert(String::new(), String::new());
                }
            } else if current_uri != prev_uri {
                ns_to_emit.insert(String::new(), current_uri.to_owned());
            }
        } else if !current_uri.is_empty() && current_uri != prev_uri {
            ns_to_emit.insert(prefix, current_uri.to_owned());
        }
    }

    let mut next_rendered = rendered_ns.clone();
    for (p, u) in &ns_to_emit {
        if u.is_empty() {
            next_rendered.remove(p);
        } else {
            next_rendered.insert(p.clone(), u.clone());
        }
    }

    // Sort attributes strictly by (namespace_uri, local_name) per W3C C14N §2.2.
    attrs.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));

    // Write opening tag
    out.push(b'<');
    out.extend_from_slice(qname.as_bytes());
    for (prefix, uri) in &ns_to_emit {
        if prefix.is_empty() {
            out.extend_from_slice(b" xmlns=\"");
        } else {
            out.extend_from_slice(b" xmlns:");
            out.extend_from_slice(prefix.as_bytes());
            out.extend_from_slice(b"=\"");
        }
        write_c14n_attr_value(uri, out);
        out.push(b'"');
    }
    for (_, _, attr_qname, attr_val) in attrs {
        out.push(b' ');
        out.extend_from_slice(attr_qname.as_bytes());
        out.extend_from_slice(b"=\"");
        write_c14n_attr_value(attr_val, out);
        out.push(b'"');
    }
    out.push(b'>');

    // Write children (omitting comments and the enveloped Signature subtree)
    for child in elem.children() {
        if Some(child.id()) == skip_node {
            continue;
        }
        match child.node_type() {
            NodeType::Element => {
                c14n_write_element(
                    doc,
                    child,
                    skip_node,
                    is_exclusive,
                    inclusive_prefixes,
                    &next_rendered,
                    depth + 1,
                    out,
                )?;
            }
            NodeType::Text => {
                if let Some(text) = child.text() {
                    write_c14n_text(text, out);
                }
            }
            NodeType::PI => {
                if let Some(pi) = child.pi() {
                    out.extend_from_slice(b"<?");
                    out.extend_from_slice(pi.target.as_bytes());
                    if let Some(val) = pi.value
                        && !val.is_empty()
                    {
                        out.push(b' ');
                        out.extend_from_slice(val.as_bytes());
                    }
                    out.extend_from_slice(b"?>");
                }
            }
            NodeType::Comment | NodeType::Root => {}
        }
    }

    // Write explicit closing tag (C14N never self-closes empty elements)
    out.extend_from_slice(b"</");
    out.extend_from_slice(qname.as_bytes());
    out.push(b'>');
    Ok(())
}

fn extract_element_prefix<'a>(raw_input: &'a str, elem: Node<'_, '_>) -> &'a str {
    let Some(slice) = raw_input.get(elem.range()) else {
        return "";
    };
    let Some(after_lt) = slice.strip_prefix('<') else {
        return "";
    };
    let name_end = after_lt.find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/').unwrap_or(after_lt.len());
    let raw_qname = &after_lt[..name_end];
    raw_qname.split_once(':').map_or("", |(prefix, _)| prefix)
}

fn extract_attr_prefix<'a>(raw_input: &'a str, attr: &roxmltree::Attribute<'_, '_>) -> &'a str {
    let Some(slice) = raw_input.get(attr.range_qname()) else {
        return "";
    };
    slice.split_once(':').map_or("", |(prefix, _)| prefix)
}

fn write_c14n_text(text: &str, out: &mut Vec<u8>) {
    for ch in text.chars() {
        match ch {
            '&' => out.extend_from_slice(b"&amp;"),
            '<' => out.extend_from_slice(b"&lt;"),
            '>' => out.extend_from_slice(b"&gt;"),
            '\r' => out.extend_from_slice(b"&#xD;"),
            _ => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
}

fn write_c14n_attr_value(val: &str, out: &mut Vec<u8>) {
    for ch in val.chars() {
        match ch {
            '&' => out.extend_from_slice(b"&amp;"),
            '<' => out.extend_from_slice(b"&lt;"),
            '"' => out.extend_from_slice(b"&quot;"),
            '\t' => out.extend_from_slice(b"&#x9;"),
            '\n' => out.extend_from_slice(b"&#xA;"),
            '\r' => out.extend_from_slice(b"&#xD;"),
            _ => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
}

// ============================================================================
// Pure-Rust Bounded ASN.1 X.509 SPKI Parser (zero unsafe, zero panics)
// ============================================================================

#[derive(Debug, Clone, Copy)]
struct DerTlv<'a> {
    tag: u8,
    value: &'a [u8],
    rest: &'a [u8],
}

fn read_der_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    if tag == 0x00 || (tag & 0x1F) == 0x1F || len_byte == 0x80 {
        return None;
    }
    let (len, header_len) = if (len_byte & 0x80) == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        if num_octets == 0 || num_octets > 4 {
            return None;
        }
        let len_bytes = input.get(2..2 + num_octets)?;
        if len_bytes[0] == 0x00 {
            return None;
        }
        let mut len = 0usize;
        for &b in len_bytes {
            len = (len << 8) | usize::from(b);
        }
        if len < 0x80 {
            return None;
        }
        (len, 2 + num_octets)
    };
    let end = header_len.checked_add(len)?;
    let value = input.get(header_len..end)?;
    let rest = input.get(end..)?;
    Some(DerTlv { tag, value, rest })
}

fn decode_der_oid(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let mut idx = 0usize;
    let read_vlq = |idx: &mut usize| -> Option<u64> {
        let &first = bytes.get(*idx)?;
        if first == 0x80 {
            return None;
        }
        let mut val = 0u64;
        let mut steps = 0usize;
        loop {
            let &b = bytes.get(*idx)?;
            *idx += 1;
            steps += 1;
            if steps > 9 {
                return None;
            }
            val = (val << 7) | u64::from(b & 0x7f);
            if (b & 0x80) == 0 {
                return Some(val);
            }
        }
    };
    let first_subid = read_vlq(&mut idx)?;
    let (arc0, arc1) = if first_subid < 40 {
        (0u64, first_subid)
    } else if first_subid < 80 {
        (1u64, first_subid - 40)
    } else {
        (2u64, first_subid - 80)
    };
    let mut out = format!("{arc0}.{arc1}");
    while idx < bytes.len() {
        let subid = read_vlq(&mut idx)?;
        out.push('.');
        out.push_str(&subid.to_string());
    }
    Some(out)
}

fn decode_cert_pem_or_der(input: &str) -> Result<Vec<u8>, AuthError> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CERT_DER_BYTES * 2 {
        return Err(AuthError::config("IdP certificate is empty or exceeds size limit"));
    }
    let b64: String = if trimmed.contains("-----BEGIN CERTIFICATE-----") {
        let mut collected = String::new();
        let mut in_block = false;
        for line in trimmed.lines() {
            let l = line.trim();
            if l == "-----BEGIN CERTIFICATE-----" {
                in_block = true;
                continue;
            }
            if l == "-----END CERTIFICATE-----" {
                break;
            }
            if in_block {
                for c in l.chars() {
                    if !c.is_ascii_whitespace() {
                        collected.push(c);
                    }
                }
            }
        }
        collected
    } else {
        trimmed.chars().filter(|c| !c.is_ascii_whitespace()).collect()
    };
    if b64.is_empty() {
        return Err(AuthError::config("IdP certificate contains no base64 payload"));
    }
    let der =
        BASE64_STD.decode(b64.as_bytes()).map_err(|_| AuthError::config("IdP certificate is not valid base64/PEM"))?;
    if der.is_empty() || der.len() > MAX_CERT_DER_BYTES {
        return Err(AuthError::config("decoded IdP certificate exceeds 64 KiB limit"));
    }
    Ok(der)
}

fn parse_pinned_cert_key(cert_pem_or_der: &str) -> Result<PinnedPublicKey, AuthError> {
    let der = decode_cert_pem_or_der(cert_pem_or_der)?;
    extract_spki_from_x509_der(&der).map_err(AuthError::config)
}

#[expect(clippy::too_many_lines, reason = "linear ASN.1 DER X.509 SPKI extraction with strict RSA/EC validation")]
fn extract_spki_from_x509_der(der: &[u8]) -> Result<PinnedPublicKey, &'static str> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let cert = read_der_tlv(der).ok_or("invalid X.509 certificate DER")?;
    if cert.tag != TAG_SEQUENCE || !cert.rest.is_empty() {
        return Err("X.509 certificate must be a single DER SEQUENCE");
    }
    let tbs = read_der_tlv(cert.value).ok_or("invalid TBSCertificate")?;
    if tbs.tag != TAG_SEQUENCE {
        return Err("TBSCertificate must be a DER SEQUENCE");
    }

    // Walk TBSCertificate: [0] version OPTIONAL, serialNumber, signature, issuer, validity, subject, spki
    let first = read_der_tlv(tbs.value).ok_or("truncated TBSCertificate")?;
    let serial =
        if first.tag == 0xA0 { read_der_tlv(first.rest).ok_or("missing certificate serialNumber")? } else { first };
    if serial.tag != TAG_INTEGER {
        return Err("invalid certificate serialNumber");
    }
    let sig_alg = read_der_tlv(serial.rest).ok_or("missing certificate signature AlgorithmIdentifier")?;
    if sig_alg.tag != TAG_SEQUENCE {
        return Err("certificate signature AlgorithmIdentifier must be SEQUENCE");
    }
    let issuer = read_der_tlv(sig_alg.rest).ok_or("missing certificate issuer")?;
    if issuer.tag != TAG_SEQUENCE {
        return Err("certificate issuer must be SEQUENCE");
    }
    let validity = read_der_tlv(issuer.rest).ok_or("missing certificate validity")?;
    if validity.tag != TAG_SEQUENCE {
        return Err("certificate validity must be SEQUENCE");
    }
    let subject = read_der_tlv(validity.rest).ok_or("missing certificate subject")?;
    if subject.tag != TAG_SEQUENCE {
        return Err("certificate subject must be SEQUENCE");
    }
    let spki = read_der_tlv(subject.rest).ok_or("missing SubjectPublicKeyInfo")?;
    if spki.tag != TAG_SEQUENCE {
        return Err("SubjectPublicKeyInfo must be SEQUENCE");
    }

    // SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
    let alg_seq = read_der_tlv(spki.value).ok_or("SPKI missing AlgorithmIdentifier")?;
    if alg_seq.tag != TAG_SEQUENCE {
        return Err("SPKI AlgorithmIdentifier must be SEQUENCE");
    }
    let alg_oid_tlv = read_der_tlv(alg_seq.value).ok_or("SPKI AlgorithmIdentifier missing OID")?;
    if alg_oid_tlv.tag != TAG_OID {
        return Err("SPKI AlgorithmIdentifier algorithm must be OID");
    }
    let alg_oid = decode_der_oid(alg_oid_tlv.value).ok_or("invalid SPKI algorithm OID")?;

    let pub_key_bs = read_der_tlv(alg_seq.rest).ok_or("SPKI missing subjectPublicKey BIT STRING")?;
    if pub_key_bs.tag != TAG_BIT_STRING || !pub_key_bs.rest.is_empty() {
        return Err("SPKI subjectPublicKey must be a single BIT STRING");
    }
    let (&unused_bits, key_bytes) = pub_key_bs.value.split_first().ok_or("empty SPKI subjectPublicKey BIT STRING")?;
    if unused_bits != 0 {
        return Err("SPKI subjectPublicKey BIT STRING has non-zero unused bits");
    }

    match alg_oid.as_str() {
        OID_RSA_ENCRYPTION => {
            // Validate RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
            // with strict canonical positive DER INTEGER encoding and exact bit length in 2048..=8192.
            let rsa_seq = read_der_tlv(key_bytes).ok_or("invalid RSAPublicKey DER")?;
            if rsa_seq.tag != TAG_SEQUENCE || !rsa_seq.rest.is_empty() {
                return Err("RSAPublicKey must be a single DER SEQUENCE");
            }
            let modulus = read_der_tlv(rsa_seq.value).ok_or("RSAPublicKey missing modulus")?;
            let exponent = read_der_tlv(modulus.rest).ok_or("RSAPublicKey missing exponent")?;
            if modulus.tag != TAG_INTEGER || exponent.tag != TAG_INTEGER || !exponent.rest.is_empty() {
                return Err("RSAPublicKey fields must be INTEGERs");
            }
            let mod_mag = parse_canonical_positive_der_int(modulus.value)
                .ok_or("RSA modulus must be a canonical positive DER INTEGER")?;
            let bits = (mod_mag.len() - 1).saturating_mul(8).saturating_add(8 - (mod_mag[0].leading_zeros() as usize));
            if !(2048..=8192).contains(&bits) {
                return Err("RSA public key modulus must be between 2048 and 8192 bits");
            }
            let exp_mag = parse_canonical_positive_der_int(exponent.value)
                .ok_or("RSA exponent must be a canonical positive DER INTEGER")?;
            if exp_mag.len() > 8 {
                return Err("RSA public exponent exceeds supported range");
            }
            let mut exp_u64 = 0u64;
            for &b in exp_mag {
                exp_u64 = (exp_u64 << 8) | u64::from(b);
            }
            if exp_u64 < 3 || (exp_u64 & 1) == 0 || exp_u64 > (1u64 << 33) - 1 {
                return Err("RSA public exponent must be an odd integer in 3..=2^33-1");
            }
            Ok(PinnedPublicKey::RsaPkcs1(key_bytes.to_vec()))
        }
        OID_EC_PUBLIC_KEY => {
            let curve_tlv = read_der_tlv(alg_oid_tlv.rest).ok_or("EC SPKI missing namedCurve OID")?;
            if curve_tlv.tag != TAG_OID || !curve_tlv.rest.is_empty() {
                return Err("EC SPKI parameters must be a namedCurve OID");
            }
            let curve_oid = decode_der_oid(curve_tlv.value).ok_or("invalid EC namedCurve OID")?;
            match curve_oid.as_str() {
                OID_PRIME256V1 => {
                    if key_bytes.len() != 65 || key_bytes[0] != 0x04 {
                        return Err("EC P-256 public key must be a 65-byte uncompressed SEC1 point");
                    }
                    Ok(PinnedPublicKey::EcdsaP256(key_bytes.to_vec()))
                }
                OID_SECP384R1 => {
                    if key_bytes.len() != 97 || key_bytes[0] != 0x04 {
                        return Err("EC P-384 public key must be a 97-byte uncompressed SEC1 point");
                    }
                    Ok(PinnedPublicKey::EcdsaP384(key_bytes.to_vec()))
                }
                _ => Err("unsupported EC curve in X.509 certificate (only P-256 and P-384 supported)"),
            }
        }
        _ => Err("unsupported public key algorithm in X.509 certificate (only RSA and ECDSA P-256/P-384 supported)"),
    }
}

// ============================================================================
// URL Validation, XML Escaping & Pure-Rust RFC 3339 / xs:dateTime Helpers
// ============================================================================

fn validate_saml_url(raw: &str, allow_insecure_localhost: bool, field: &str) -> Result<Url, AuthError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(AuthError::config(format!("SAML {field} must be non-empty without control characters")));
    }
    let url = Url::parse(trimmed).map_err(|e| AuthError::config_with_source(format!("invalid SAML {field}"), e))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AuthError::config(format!("SAML {field} must not contain userinfo credentials")));
    }
    if url.fragment().is_some() {
        return Err(AuthError::config(format!("SAML {field} must not contain a URL fragment")));
    }
    match url.scheme() {
        "https" => {}
        "http" if allow_insecure_localhost && is_loopback_host(url.host_str()) => {}
        "http" => {
            return Err(AuthError::config(format!(
                "SAML {field} must use https:// (plain http:// is rejected except explicit localhost opt-in)"
            )));
        }
        _ => {
            return Err(AuthError::config(format!("SAML {field} must use https://")));
        }
    }
    if url.host_str().is_none() {
        return Err(AuthError::config(format!("SAML {field} must include a host")));
    }
    Ok(url)
}

fn is_loopback_host(host: Option<&str>) -> bool {
    matches!(host, Some("localhost" | "127.0.0.1" | "[::1]" | "::1"))
}

fn escape_xml_attr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_xml_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Formats a Unix epoch timestamp (seconds) as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub(crate) fn format_unix_rfc3339_utc(unix_secs: i64) -> Result<String, AuthError> {
    if !(0..=253_402_300_799).contains(&unix_secs) {
        return Err(AuthError::config("timestamp out of RFC 3339 UTC range"));
    }
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    Ok(format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"))
}

fn parse_canonical_positive_der_int(bytes: &[u8]) -> Option<&[u8]> {
    let &first = bytes.first()?;
    if first == 0x00 {
        let rest = &bytes[1..];
        let &second = rest.first()?;
        if (second & 0x80) == 0 {
            return None;
        }
        Some(rest)
    } else if (first & 0x80) == 0 {
        Some(bytes)
    } else {
        None
    }
}

/// Parses an RFC 3339 / XML Schema `xs:dateTime` UTC or offset timestamp into Unix epoch seconds.
pub(crate) fn parse_xs_datetime_utc(raw: &str) -> Result<i64, &'static str> {
    let s = raw.trim();
    if !s.is_ascii() {
        return Err("timestamp must be ASCII");
    }
    let bytes = s.as_bytes();
    if bytes.len() < 20 {
        return Err("timestamp too short");
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || (bytes[10] != b'T' && bytes[10] != b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err("invalid xs:dateTime separators");
    }
    let year: i64 = parse_ascii_digits(&s[0..4], "invalid year")?;
    let month: u32 = parse_ascii_digits(&s[5..7], "invalid month")?;
    let day: u32 = parse_ascii_digits(&s[8..10], "invalid day")?;
    let hour: u32 = parse_ascii_digits(&s[11..13], "invalid hour")?;
    let minute: u32 = parse_ascii_digits(&s[14..16], "invalid minute")?;
    let second: u32 = parse_ascii_digits(&s[17..19], "invalid second")?;

    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return Err("date/time component out of range");
    }
    let max_day = days_in_month(year, month);
    if day > max_day {
        return Err("day exceeds days in month");
    }

    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if digits_len == 0 || digits_len > 9 {
            return Err("invalid fractional seconds");
        }
        rest = &after_dot[digits_len..];
    }

    let offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6 && (rest.starts_with('+') || rest.starts_with('-')) && rest.as_bytes()[3] == b':' {
        let sign: i64 = if rest.starts_with('+') { 1 } else { -1 };
        let oh: i64 = parse_ascii_digits(&rest[1..3], "invalid tz hour")?;
        let om: i64 = parse_ascii_digits(&rest[4..6], "invalid tz minute")?;
        if oh > 23 || om > 59 {
            return Err("tz offset out of range");
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return Err("missing or invalid timezone specifier");
    };

    let days = days_from_civil(year, month, day);
    let local_secs = days
        .checked_mul(86_400)
        .and_then(|d| d.checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second)))
        .ok_or("timestamp overflow")?;
    local_secs.checked_sub(offset_secs).ok_or("timestamp offset overflow")
}

fn parse_ascii_digits<T: std::str::FromStr>(slice: &str, err: &'static str) -> Result<T, &'static str> {
    if slice.is_empty() || !slice.bytes().all(|b| b.is_ascii_digit()) {
        return Err(err);
    }
    slice.parse::<T>().map_err(|_| err)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant's civil-from-days algorithm (exact Gregorian calendar conversion).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097).cast_unsigned(); // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe.cast_signed() + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    let month = u32::try_from(m).unwrap_or(1);
    let day = u32::try_from(d).unwrap_or(1);
    (year, month, day)
}

/// Howard Hinnant's days-from-civil algorithm.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400).cast_unsigned();
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe.cast_signed() - 719_468
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_roundtrip_and_timezone_offsets() {
        assert_eq!(format_unix_rfc3339_utc(0).unwrap(), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_rfc3339_utc(1_709_208_000).unwrap(), "2024-02-29T12:00:00Z"); // leap day
        assert_eq!(parse_xs_datetime_utc("2024-02-29T12:00:00Z").unwrap(), 1_709_208_000);
        assert_eq!(parse_xs_datetime_utc("2024-02-29T12:00:00.123456Z").unwrap(), 1_709_208_000);
        assert_eq!(parse_xs_datetime_utc("2024-02-29T17:00:00+05:00").unwrap(), 1_709_208_000);
        assert_eq!(parse_xs_datetime_utc("2024-02-29T07:00:00-05:00").unwrap(), 1_709_208_000);
        assert!(parse_xs_datetime_utc("2023-02-29T12:00:00Z").is_err()); // non-leap year
        assert!(parse_xs_datetime_utc("2024-02-29T12:00:00").is_err()); // missing tz
        // Regression MEDIUM-1: multi-byte UTF-8 and +/- sign digits must never panic or parse.
        assert!(parse_xs_datetime_utc("2025-06-15T15:00:\u{20AC}Z").is_err());
        assert!(parse_xs_datetime_utc("+999-06-15T15:00:00Z").is_err());
        assert!(parse_xs_datetime_utc("2025-+6-15T15:00:00Z").is_err());
        assert!(parse_xs_datetime_utc("2025-06-15T15:00:00+-1:00").is_err());
    }

    #[test]
    fn canonical_positive_der_int_and_rsa_bit_length_checks() {
        assert_eq!(parse_canonical_positive_der_int(&[0x00, 0x80, 0x01]), Some(&[0x80, 0x01][..]));
        assert_eq!(parse_canonical_positive_der_int(&[0x7F, 0xFF]), Some(&[0x7F, 0xFF][..]));
        // Non-canonical extra leading zero (next byte MSB is 0)
        assert_eq!(parse_canonical_positive_der_int(&[0x00, 0x7F]), None);
        assert_eq!(parse_canonical_positive_der_int(&[0x00, 0x00, 0x80]), None);
        // Zero and negative two's complement
        assert_eq!(parse_canonical_positive_der_int(&[0x00]), None);
        assert_eq!(parse_canonical_positive_der_int(&[0x80]), None);
        assert_eq!(parse_canonical_positive_der_int(&[]), None);
    }

    #[test]
    fn exc_c14n_sorts_attributes_namespaces_strips_comments_and_handles_prefix_list() {
        let xml = concat!(
            "<root xmlns:unused=\"urn:unused\" xmlns:b=\"urn:b\" xmlns:a=\"urn:a\" xmlns=\"urn:def\">",
            "<!-- comment stripped -->",
            "<a:child z=\"1\" b:k=\"2\" a:k=\"3\" a=\"4\"><empty/></a:child>",
            "</root>"
        );
        let doc = Document::parse(xml).unwrap();
        let child = doc.root_element().children().find(Node::is_element).unwrap();

        // Exclusive C14N without InclusiveNamespaces omits `unused` and default `urn:def`,
        // emits `xmlns:a` and `xmlns:b` in prefix order, sorts attributes by (ns_uri, local_name),
        // expands <empty/> to <empty xmlns="urn:def"></empty>.
        let c14n = String::from_utf8(canonicalize_element(&doc, child, None, true, &BTreeSet::new()).unwrap()).unwrap();
        assert_eq!(
            c14n,
            "<a:child xmlns:a=\"urn:a\" xmlns:b=\"urn:b\" a=\"4\" z=\"1\" a:k=\"3\" b:k=\"2\"><empty xmlns=\"urn:def\"></empty></a:child>"
        );

        // Exclusive C14N with InclusiveNamespaces PrefixList="unused" forces `xmlns:unused` on apex.
        let mut inc = BTreeSet::new();
        inc.insert("unused".to_owned());
        let c14n_inc = String::from_utf8(canonicalize_element(&doc, child, None, true, &inc).unwrap()).unwrap();
        assert_eq!(
            c14n_inc,
            "<a:child xmlns:a=\"urn:a\" xmlns:b=\"urn:b\" xmlns:unused=\"urn:unused\" a=\"4\" z=\"1\" a:k=\"3\" b:k=\"2\"><empty xmlns=\"urn:def\"></empty></a:child>"
        );
    }

    #[test]
    fn saml_url_validation_rejects_non_localhost_http() {
        assert!(validate_saml_url("https://sp.example.com/acs", false, "acs_url").is_ok());
        assert!(validate_saml_url("http://localhost:8080/acs", false, "acs_url").is_err());
        assert!(validate_saml_url("http://localhost:8080/acs", true, "acs_url").is_ok());
        assert!(validate_saml_url("http://evil.example.com/acs", true, "acs_url").is_err());
        assert!(validate_saml_url("https://user:pass@sp.example.com/acs", false, "acs_url").is_err());
    }
}
