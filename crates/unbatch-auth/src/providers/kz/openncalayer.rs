use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::error::{AuthError, KzRejectCode};
use crate::principal::SecretString;
use crate::providers::kz::cms_der::{
    ParsedX509Cert, canonicalize_and_parse_cms_signed_data, decode_cms_base64, extract_x509_from_xml,
    parse_x509_certificate, select_signer_cert, validate_enveloped_xml_structure,
};
use crate::providers::kz::{KzCertUsage, KzEdsVerifier, KzKeyUsagePolicy, KzVerifiedCert, KzVerifyOptions};
use crate::tls::build_reqwest_client;

/// Maximum HTTP response body accepted from `oncl-server` (2 MiB).
const MAX_ONCL_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Configuration for [`OpenNcaLayerHttpVerifier`], a pure-Rust HTTP adapter to
/// `oncl-server` from [OpenNCALayer](https://github.com/arynyklas/OpenNCALayer).
///
/// Compared to `KalkanWorkerVerifier` (`libkalkancryptwr-64.so`), `OpenNCALayer` is:
/// - 100% pure Rust, Apache-2.0 licensed, zero proprietary `.so` / C FFI dependencies.
/// - Cross-platform (Linux, Windows, macOS).
/// - Note: `OpenNCALayer` is an independent project and is NOT a certified СКЗИ in Kazakhstan;
///   use `KalkanWorkerVerifier` when B2G regulations explicitly mandate certified `KalkanCrypt`.
#[non_exhaustive]
#[derive(Clone)]
pub struct OpenNcaLayerConfig {
    /// Base URL of `oncl-server` (e.g. `http://127.0.0.1:13579` or `https://oncl.internal:13579`).
    /// Non-loopback plain `http://` URLs are rejected unless `allow_insecure_http` is `true`.
    pub base_url: String,
    /// Operator-provisioned Bearer token with `verify` permission.
    pub bearer_token: SecretString,
    /// Optional explicit `Host` header authority if required by `oncl-server`'s `hosts` allowlist.
    pub host_header: Option<String>,
    /// Optional inline PEM CA certificates (combined with `SSL_CERT_FILE`).
    pub extra_ca_pem: Option<String>,
    /// Request timeout in seconds (default 5s).
    pub timeout_secs: u64,
    /// Optional XML verification profile (`"xml_kalkan"` by default; `"xml"` for standard `XMLDSig`).
    pub xml_profile: String,
    /// Permit non-loopback plain `http://` connections (default `false`; loopback `127.0.0.1`/`::1`/`localhost` is always permitted).
    pub allow_insecure_http: bool,
}

impl fmt::Debug for OpenNcaLayerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenNcaLayerConfig")
            .field("base_url", &self.base_url)
            .field("bearer_token", &"[REDACTED]")
            .field("host_header", &self.host_header)
            .field("timeout_secs", &self.timeout_secs)
            .field("xml_profile", &self.xml_profile)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish_non_exhaustive()
    }
}

impl OpenNcaLayerConfig {
    #[must_use]
    pub fn new(base_url: impl Into<String>, bearer_token: SecretString) -> Self {
        Self {
            base_url: base_url.into(),
            bearer_token,
            host_header: None,
            extra_ca_pem: None,
            timeout_secs: 5,
            xml_profile: "xml_kalkan".into(),
            allow_insecure_http: false,
        }
    }

    #[must_use]
    pub fn with_host_header(mut self, host: impl Into<String>) -> Self {
        self.host_header = Some(host.into());
        self
    }

    #[must_use]
    pub fn with_allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }
}

/// Validates that a backend HTTP URL uses `https://` or loopback `http://` unless `allow_insecure_http` is set.
pub(crate) fn validate_backend_base_url(
    raw: &str,
    allow_insecure_http: bool,
    service_name: &str,
) -> Result<String, AuthError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AuthError::config(format!("{service_name} base_url cannot be empty")));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| AuthError::config_with_source(format!("invalid {service_name} base_url '{trimmed}'"), e))?;
    match parsed.scheme() {
        "https" => {}
        "http" => {
            let is_loopback = match parsed.host() {
                Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                None => false,
            };
            if !is_loopback && !allow_insecure_http {
                return Err(AuthError::config(format!(
                    "{service_name} refuses non-loopback plain http:// URL '{trimmed}'; use https:// or set allow_insecure_http = true"
                )));
            }
        }
        other => {
            return Err(AuthError::config(format!(
                "{service_name} base_url must use https:// or http://, got scheme '{other}'"
            )));
        }
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(AuthError::config(format!("{service_name} base_url must not contain query or fragment")));
    }
    Ok(trimmed.trim_end_matches('/').to_owned())
}

/// Reads an HTTP response body up to `max_bytes`, returning `ProviderUnavailable` on overflow.
pub(crate) async fn read_capped_reqwest_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
    service_name: &str,
) -> Result<Vec<u8>, AuthError> {
    if let Some(cl) = resp.content_length()
        && cl > u64::try_from(max_bytes).unwrap_or(u64::MAX)
    {
        return Err(AuthError::provider_unavailable(format!(
            "{service_name} response Content-Length {cl} exceeds {max_bytes} byte limit"
        )));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| AuthError::provider_unavailable_with_source(format!("{service_name} body read failed"), e))?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(AuthError::provider_unavailable(format!(
                "{service_name} response body exceeded {max_bytes} byte limit"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// [`KzEdsVerifier`] backend speaking the `POST /v1/operations` multipart wire protocol
/// of [OpenNCALayer](https://github.com/arynyklas/OpenNCALayer) (`oncl-server`).
pub struct OpenNcaLayerHttpVerifier {
    config: OpenNcaLayerConfig,
    base_url: String,
    http: reqwest::Client,
}

impl fmt::Debug for OpenNcaLayerHttpVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenNcaLayerHttpVerifier").field("config", &self.config).finish_non_exhaustive()
    }
}

impl OpenNcaLayerHttpVerifier {
    /// Creates a new `OpenNCALayer` (`oncl-server`) HTTP verifier after validating `config`.
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if `base_url`, `bearer_token`, or optional custom CA PEM is invalid.
    pub fn new(config: OpenNcaLayerConfig) -> Result<Self, AuthError> {
        let base_url = validate_backend_base_url(&config.base_url, config.allow_insecure_http, "OpenNCALayer")?;
        if config.bearer_token.is_empty() {
            return Err(AuthError::config("OpenNCALayer bearer_token cannot be empty"));
        }
        let http =
            build_reqwest_client(config.extra_ca_pem.as_deref(), Duration::from_secs(config.timeout_secs.max(1)))?;
        Ok(Self { config, base_url, http })
    }

    async fn send_multipart_operation(
        &self,
        metadata_json: &str,
        parts: &[(&str, &str, &[u8])],
    ) -> Result<OnclFinalResponse, AuthError> {
        let boundary = format!("unbatch-oncl-{}", uuid::Uuid::new_v4().simple());
        let mut body = Vec::with_capacity(metadata_json.len() + 1024);

        // First part MUST be `name="metadata"` without a filename per oncl-server contract.
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Disposition: form-data; name=\"metadata\"\r\n");
        body.extend_from_slice(b"Content-Type: application/json\r\n\r\n");
        body.extend_from_slice(metadata_json.as_bytes());
        body.extend_from_slice(b"\r\n");

        for (name, filename, bytes) in parts {
            body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            body.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\n").as_bytes(),
            );
            body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
            body.extend_from_slice(bytes);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());

        let url = format!("{}/v1/operations", self.base_url);
        let auth_header = Zeroizing::new(format!("Bearer {}", self.config.bearer_token.expose()));
        let mut req = self
            .http
            .post(&url)
            .header(reqwest::header::AUTHORIZATION, auth_header.as_str())
            .header(reqwest::header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
            .body(body);
        drop(auth_header);

        if let Some(host) = &self.config.host_header {
            req = req.header(reqwest::header::HOST, host.as_str());
        }

        let resp = req
            .send()
            .await
            .map_err(|e| AuthError::provider_unavailable_with_source("oncl-server request failed", e))?;

        let status = resp.status();
        let raw_bytes = read_capped_reqwest_body(resp, MAX_ONCL_RESPONSE_BYTES, "oncl-server").await?;

        if !status.is_success() {
            let detail = extract_error_summary(&raw_bytes);
            return match status {
                reqwest::StatusCode::BAD_REQUEST | reqwest::StatusCode::PAYLOAD_TOO_LARGE => {
                    Err(AuthError::KzEdsRejected {
                        code: KzRejectCode::MalformedInput,
                        reason: format!("oncl-server rejected input (HTTP {status}): {detail}"),
                    })
                }
                reqwest::StatusCode::UNPROCESSABLE_ENTITY => Err(AuthError::KzEdsRejected {
                    code: KzRejectCode::InvalidSignature,
                    reason: format!("oncl-server rejected signature (HTTP {status}): {detail}"),
                }),
                _ => Err(AuthError::provider_unavailable(format!("oncl-server returned HTTP {status}"))),
            };
        }

        parse_oncl_final_response(&raw_bytes)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "validates full oncl-server verification response and certificate policy"
    )]
    fn evaluate_response(
        resp: OnclFinalResponse,
        verified_payload: Vec<u8>,
        x509: &ParsedX509Cert,
        policy: KzKeyUsagePolicy,
        require_revocation: bool,
    ) -> Result<KzVerifiedCert, AuthError> {
        if resp.status != "completed" {
            let reason = resp.error.map_or_else(|| "oncl-server operation did not complete".into(), |e| e.describe());
            return Err(AuthError::KzEdsRejected { code: KzRejectCode::InvalidSignature, reason });
        }

        let mut verification_res: Option<OnclVerificationResult> = None;

        for item in resp.results {
            if let OnclOperationResult::Verification(v) = item.result {
                if item.item_id != "verify" {
                    return Err(AuthError::provider_unavailable(format!(
                        "oncl-server returned verification result for unexpected item_id '{}'",
                        item.item_id
                    )));
                }
                if verification_res.is_some() {
                    return Err(AuthError::provider_unavailable(
                        "oncl-server returned duplicate verification results for item_id 'verify'",
                    ));
                }
                verification_res = Some(v);
            }
        }

        let ver = verification_res
            .ok_or_else(|| AuthError::provider_unavailable("oncl-server response missing verification result"))?;

        if ver.signers.len() != 1 {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::InvalidSignature,
                reason: format!("expected exactly 1 verified signer, got {}", ver.signers.len()),
            });
        }

        let signer = &ver.signers[0];

        // When `require_revocation == false`, upstream `oncl-server` returns `verdict == "Indeterminate"`
        // if signature/chain/validity/key_usage all passed and only revocation was `"Unavailable"`.
        let verdict_acceptable = ver.verdict == "Valid"
            || (!require_revocation
                && ver.verdict == "Indeterminate"
                && signer.signature == "Passed"
                && signer.chain == "Passed"
                && signer.validity == "Passed"
                && signer.key_usage != "Failed"
                && signer.revocation == "Unavailable");

        if !verdict_acceptable {
            let code = classify_oncl_rejection(Some(signer));
            let reasons =
                if signer.reasons.is_empty() { format!("verdict={}", ver.verdict) } else { signer.reasons.join("; ") };
            return Err(AuthError::KzEdsRejected { code, reason: reasons });
        }

        if signer.signature != "Passed" {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::InvalidSignature,
                reason: format!("signature check: {}", signer.signature),
            });
        }
        if signer.chain != "Passed" {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::UntrustedChain,
                reason: format!("chain check: {}", signer.chain),
            });
        }
        if signer.validity != "Passed" {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::CertificateExpired,
                reason: format!("validity check: {}", signer.validity),
            });
        }
        if signer.key_usage == "Failed" {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::InvalidKeyUsage,
                reason: "oncl-server key_usage check failed".into(),
            });
        }
        if signer.revocation == "Failed" {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::CertificateRevoked,
                reason: "certificate is revoked".into(),
            });
        }
        let revocation_checked = signer.revocation == "Passed";
        if require_revocation && !revocation_checked {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::RevocationCheckFailed,
                reason: format!("revocation check status: {}", signer.revocation),
            });
        }

        if x509.is_ca {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::InvalidKeyUsage,
                reason: "CA certificate cannot be used as end-entity signer".into(),
            });
        }

        let iin = x509.subject.iin.clone().ok_or_else(|| AuthError::KzEdsRejected {
            code: KzRejectCode::InvalidIinBin,
            reason: "signer X.509 certificate Subject DN does not contain SERIALNUMBER=IIN...".into(),
        })?;

        // Fail-closed key usage: always derived strictly from the SignerInfo-bound X.509 certificate's
        // KeyUsage (`digitalSignature` / `nonRepudiation`) and ExtendedKeyUsage (`clientAuth`),
        // including universal GOST 2022 (`AuthAndSign`) certificates.
        let key_usage: KzCertUsage = x509.key_usage.into();
        if !key_usage.satisfies(policy) {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::InvalidKeyUsage,
                reason: format!("signer certificate key usage {key_usage:?} rejected by policy {policy:?}"),
            });
        }

        let not_before = x509.not_before.ok_or_else(|| AuthError::KzEdsRejected {
            code: KzRejectCode::CertificateExpired,
            reason: "signer certificate missing valid notBefore timestamp".into(),
        })?;
        let not_after = x509.not_after.ok_or_else(|| AuthError::KzEdsRejected {
            code: KzRejectCode::CertificateExpired,
            reason: "signer certificate missing valid notAfter timestamp".into(),
        })?;
        if not_before > not_after {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::CertificateExpired,
                reason: "signer certificate has inverted validity interval (notBefore > notAfter)".into(),
            });
        }

        Ok(KzVerifiedCert {
            iin,
            bin: x509.subject.bin.clone(),
            full_name: x509.subject.full_name(),
            org_name: x509.subject.organization.clone(),
            cert_serial: x509.serial_hex.clone(),
            issuer_cn: x509.issuer_cn.clone().unwrap_or_else(|| "NCA RK".to_owned()),
            not_before,
            not_after,
            key_usage,
            revocation_checked,
            payload_bytes: verified_payload,
        })
    }
    async fn verify_cms_inner(
        &self,
        cms_base64: &str,
        expected_payload: &[u8],
        policy: KzKeyUsagePolicy,
        require_revocation: bool,
    ) -> Result<KzVerifiedCert, AuthError> {
        // Decode line-wrapped/PEM base64 with strict 3 MiB / 2 MiB caps.
        let raw_cms = decode_cms_base64(cms_base64)?;

        // Canonicalize BER -> strict DER locally AND forward those exact canonical DER bytes
        // to `oncl-server`, eliminating BER-vs-DER parser differentials (C-2).
        let (canonical_der, parsed_cms) = canonicalize_and_parse_cms_signed_data(&raw_cms)?;
        let signer_cert = select_signer_cert(&parsed_cms.certificates, &parsed_cms.signer_infos).ok_or_else(|| {
            AuthError::KzEdsRejected {
                code: KzRejectCode::MalformedInput,
                reason:
                    "CMS SignerInfo missing, ambiguous, CA, or does not uniquely match an embedded X.509 certificate"
                        .into(),
            }
        })?;
        let is_attached = parsed_cms.encapsulated_content.is_some();

        // Build least-privilege `verify`-only OperationMetadata conforming strictly to upstream
        // `arynyklas/OpenNCALayer` `oncl-api::dto::OperationMetadata` (no unused `inspect` item).
        let (verify_op, parts_meta, wire_parts) = if is_attached {
            (
                serde_json::json!({
                    "kind": "verify",
                    "profile": "cms",
                    "input": "signature"
                }),
                vec![serde_json::json!({ "name": "signature", "item_id": "verify", "role": "document" })],
                vec![("signature", "signature.p7s", canonical_der.as_slice())],
            )
        } else {
            (
                serde_json::json!({
                    "kind": "verify",
                    "profile": "cms",
                    "input": "signature",
                    "detached": "payload"
                }),
                vec![
                    serde_json::json!({ "name": "signature", "item_id": "verify", "role": "document" }),
                    serde_json::json!({ "name": "payload", "item_id": "verify", "role": "document" }),
                ],
                vec![
                    ("signature", "signature.p7s", canonical_der.as_slice()),
                    ("payload", "challenge.json", expected_payload),
                ],
            )
        };

        let metadata = serde_json::json!({
            "items": [
                {
                    "id": "verify",
                    "operation": verify_op
                }
            ],
            "parts": parts_meta
        });
        let metadata_json = serde_json::to_string(&metadata)
            .map_err(|e| AuthError::storage_with_source("failed to serialize oncl metadata", e))?;

        let resp = self.send_multipart_operation(&metadata_json, &wire_parts).await?;

        // For attached CMS, pass the ACTUAL encapsulated bytes extracted from the canonicalized CMS;
        // for detached CMS, oncl-server verified the signature directly over `expected_payload`.
        let verified_payload = parsed_cms.encapsulated_content.unwrap_or_else(|| expected_payload.to_vec());
        Self::evaluate_response(resp, verified_payload, signer_cert, policy, require_revocation)
    }

    async fn verify_xml_inner(
        &self,
        signed_xml: &str,
        policy: KzKeyUsagePolicy,
        require_revocation: bool,
    ) -> Result<KzVerifiedCert, AuthError> {
        validate_enveloped_xml_structure(signed_xml)?;
        let cert_der = extract_x509_from_xml(signed_xml).ok_or_else(|| AuthError::KzEdsRejected {
            code: KzRejectCode::MalformedInput,
            reason: "signed XML missing unique valid XMLDSig end-entity <X509Certificate>".into(),
        })?;
        let parsed_cert = parse_x509_certificate(&cert_der)?;

        let metadata = serde_json::json!({
            "items": [
                {
                    "id": "verify",
                    "operation": {
                        "kind": "verify",
                        "profile": self.config.xml_profile,
                        "input": "document"
                    }
                }
            ],
            "parts": [
                { "name": "document", "item_id": "verify", "role": "document" }
            ]
        });
        let metadata_json = serde_json::to_string(&metadata)
            .map_err(|e| AuthError::storage_with_source("failed to serialize oncl xml metadata", e))?;

        let xml_bytes = signed_xml.as_bytes();
        let resp = self.send_multipart_operation(&metadata_json, &[("document", "signed.xml", xml_bytes)]).await?;

        Self::evaluate_response(resp, xml_bytes.to_vec(), &parsed_cert, policy, require_revocation)
    }
}

#[async_trait]
impl KzEdsVerifier for OpenNcaLayerHttpVerifier {
    async fn verify_cms(
        &self,
        cms_base64: &str,
        expected_payload: &[u8],
        options: KzVerifyOptions,
    ) -> Result<KzVerifiedCert, AuthError> {
        self.verify_cms_inner(cms_base64, expected_payload, options.policy, options.revocation_required()).await
    }

    async fn verify_xml(&self, signed_xml: &str, options: KzVerifyOptions) -> Result<KzVerifiedCert, AuthError> {
        self.verify_xml_inner(signed_xml, options.policy, options.revocation_required()).await
    }
}

/// Wire mirror of `oncl_api::client::wire::FinalRecord::Final`.
#[derive(Debug, Deserialize)]
struct OnclFinalResponse {
    #[serde(rename = "type", default)]
    record_type: Option<String>,
    status: String,
    #[serde(default)]
    results: Vec<OnclItemResult>,
    #[serde(default)]
    error: Option<OnclApiError>,
}

/// Wire mirror of upstream `oncl-api` error object (`code`, `applied`, `subcode`, optional `message`).
#[derive(Debug, Deserialize)]
struct OnclApiError {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    applied: Option<String>,
    #[serde(default)]
    subcode: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

impl OnclApiError {
    fn has_any_field(&self) -> bool {
        self.message.as_deref().is_some_and(|s| !s.trim().is_empty())
            || self.code.is_some()
            || self.subcode.is_some()
            || self.applied.is_some()
    }

    fn describe(&self) -> String {
        if let Some(msg) = &self.message
            && !msg.trim().is_empty()
        {
            return msg.clone();
        }
        let mut parts = Vec::new();
        if let Some(code) = &self.code {
            parts.push(code.as_str());
        }
        if let Some(sub) = &self.subcode {
            parts.push(sub.as_str());
        }
        if let Some(app) = &self.applied {
            parts.push(app.as_str());
        }
        if parts.is_empty() { "operation failed".to_owned() } else { parts.join(": ") }
    }
}

#[derive(Debug, Deserialize)]
struct OnclItemResult {
    item_id: String,
    result: OnclOperationResult,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum OnclOperationResult {
    Verification(OnclVerificationResult),
    #[serde(other)]
    Other,
}

#[derive(Debug, Deserialize)]
struct OnclVerificationResult {
    verdict: String,
    #[serde(default)]
    signers: Vec<OnclSignerChecks>,
}

#[derive(Debug, Deserialize)]
struct OnclSignerChecks {
    signature: String,
    chain: String,
    validity: String,
    revocation: String,
    key_usage: String,
    #[serde(default)]
    reasons: Vec<String>,
}

fn extract_error_summary(raw: &[u8]) -> String {
    if let Ok(err) = serde_json::from_slice::<OnclApiError>(raw)
        && err.has_any_field()
    {
        return err.describe();
    }
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(raw)
        && let Some(err_obj) = v.get("error")
        && let Ok(err) = serde_json::from_value::<OnclApiError>(err_obj.clone())
        && err.has_any_field()
    {
        return err.describe();
    }
    String::from_utf8_lossy(&raw[..raw.len().min(256)]).trim().to_owned()
}

fn parse_oncl_final_response(raw: &[u8]) -> Result<OnclFinalResponse, AuthError> {
    if let Ok(parsed) = serde_json::from_slice::<OnclFinalResponse>(raw)
        && parsed.record_type.as_deref().is_none_or(|t| t == "final")
    {
        return Ok(parsed);
    }
    let text =
        std::str::from_utf8(raw).map_err(|_| AuthError::provider_unavailable("oncl-server returned non-UTF-8 body"))?;
    for line in text.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<OnclFinalResponse>(trimmed)
            && parsed.record_type.as_deref() == Some("final")
        {
            return Ok(parsed);
        }
    }
    Err(AuthError::provider_unavailable("failed to parse oncl-server final JSON response"))
}

fn classify_oncl_rejection(signer: Option<&OnclSignerChecks>) -> KzRejectCode {
    let Some(s) = signer else {
        return KzRejectCode::InvalidSignature;
    };
    if s.revocation == "Failed" {
        return KzRejectCode::CertificateRevoked;
    }
    if s.validity == "Failed" {
        return KzRejectCode::CertificateExpired;
    }
    if s.chain == "Failed" {
        return KzRejectCode::UntrustedChain;
    }
    if s.key_usage == "Failed" {
        return KzRejectCode::InvalidKeyUsage;
    }
    if s.signature == "Failed" {
        return KzRejectCode::InvalidSignature;
    }
    if s.revocation == "Unavailable" {
        return KzRejectCode::RevocationCheckFailed;
    }
    KzRejectCode::InvalidSignature
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use super::*;

    #[test]
    fn refuses_non_loopback_plain_http_unless_explicitly_allowed() {
        let cfg = OpenNcaLayerConfig::new("http://oncl.internal:13579", SecretString::new("tok"));
        assert!(OpenNcaLayerHttpVerifier::new(cfg).is_err());

        let mut allowed = OpenNcaLayerConfig::new("http://oncl.internal:13579", SecretString::new("tok"));
        allowed.allow_insecure_http = true;
        assert!(OpenNcaLayerHttpVerifier::new(allowed).is_ok());

        let loopback = OpenNcaLayerConfig::new("http://127.0.0.1:13579", SecretString::new("tok"));
        assert!(OpenNcaLayerHttpVerifier::new(loopback).is_ok());
    }

    #[test]
    fn ndjson_parser_requires_final_record_type_and_parses_upstream_error() {
        let ndjson = concat!(
            "{\"type\":\"progress\",\"status\":\"running\"}\n",
            "{\"type\":\"final\",\"status\":\"failed\",\"error\":{\"code\":\"validation_error\",\"subcode\":\"bad_cms\",\"applied\":\"not_applied\"}}\n"
        );
        let parsed = parse_oncl_final_response(ndjson.as_bytes()).unwrap();
        assert_eq!(parsed.status, "failed");
        assert_eq!(parsed.error.as_ref().unwrap().describe(), "validation_error: bad_cms: not_applied");

        let only_progress = "{\"type\":\"progress\",\"status\":\"running\"}\n";
        assert!(parse_oncl_final_response(only_progress.as_bytes()).is_err());

        // Nested {"error": {...}} must NOT be masked by an all-None top-level OnclApiError!
        let nested_err = br#"{"error":{"code":"bad_request","subcode":"bad_cms","applied":"not_applied"}}"#;
        assert_eq!(extract_error_summary(nested_err), "bad_request: bad_cms: not_applied");
        let flat_err = br#"{"code":"unprocessable","subcode":"sig_invalid"}"#;
        assert_eq!(extract_error_summary(flat_err), "unprocessable: sig_invalid");
        assert_eq!(extract_error_summary(b"plain text error"), "plain text error");
    }

    #[test]
    fn evaluate_response_rejects_wrong_item_id_duplicate_verify_and_respects_revocation_flag() {
        let cfg = OpenNcaLayerConfig::new("http://127.0.0.1:13579", SecretString::new("tok"));
        let _verifier = OpenNcaLayerHttpVerifier::new(cfg).unwrap();
        let x509 = ParsedX509Cert {
            serial_hex: "aa11".into(),
            issuer_der: vec![],
            subject: crate::providers::kz::iin_bin::NcaSubjectDn {
                iin: Some("900101300123".into()),
                common_name: Some("TEST USER".into()),
                ..Default::default()
            },
            issuer_cn: Some("NCA RK".into()),
            subject_key_identifier: None,
            is_ca: false,
            not_before: Some(1_700_000_000),
            not_after: Some(2_000_000_000),
            key_usage: crate::providers::kz::cms_der::ParsedCertUsage::Auth,
        };

        let make_item = |id: &str, verdict: &str, rev: &str| OnclItemResult {
            item_id: id.into(),
            result: OnclOperationResult::Verification(OnclVerificationResult {
                verdict: verdict.into(),
                signers: vec![OnclSignerChecks {
                    signature: "Passed".into(),
                    chain: "Passed".into(),
                    validity: "Passed".into(),
                    revocation: rev.into(),
                    key_usage: "Passed".into(),
                    reasons: vec![],
                }],
            }),
        };

        // Unexpected item_id MUST fail closed.
        let wrong_id = OnclFinalResponse {
            record_type: Some("final".into()),
            status: "completed".into(),
            results: vec![make_item("other_item", "Valid", "Passed")],
            error: None,
        };
        assert!(matches!(
            OpenNcaLayerHttpVerifier::evaluate_response(wrong_id, vec![1], &x509, KzKeyUsagePolicy::AuthOnly, true),
            Err(AuthError::ProviderUnavailable { .. })
        ));

        // Duplicate verification items MUST fail closed instead of silently overwriting.
        let dup_items = OnclFinalResponse {
            record_type: Some("final".into()),
            status: "completed".into(),
            results: vec![make_item("verify", "Invalid", "Failed"), make_item("verify", "Valid", "Passed")],
            error: None,
        };
        assert!(matches!(
            OpenNcaLayerHttpVerifier::evaluate_response(dup_items, vec![1], &x509, KzKeyUsagePolicy::AuthOnly, true),
            Err(AuthError::ProviderUnavailable { .. })
        ));

        // Explicit require_revocation = true rejects Indeterminate/Unavailable even when config flag is false.
        let unavailable_rev = OnclFinalResponse {
            record_type: Some("final".into()),
            status: "completed".into(),
            results: vec![make_item("verify", "Indeterminate", "Unavailable")],
            error: None,
        };
        assert!(matches!(
            OpenNcaLayerHttpVerifier::evaluate_response(
                unavailable_rev,
                vec![1],
                &x509,
                KzKeyUsagePolicy::AuthOnly,
                true
            ),
            Err(AuthError::KzEdsRejected { code: KzRejectCode::RevocationCheckFailed, .. })
        ));

        // When require_revocation = false (DisabledForTests), Indeterminate/Unavailable is tolerated.
        let unavailable_ok = OnclFinalResponse {
            record_type: Some("final".into()),
            status: "completed".into(),
            results: vec![make_item("verify", "Indeterminate", "Unavailable")],
            error: None,
        };
        let cert = OpenNcaLayerHttpVerifier::evaluate_response(
            unavailable_ok,
            vec![1],
            &x509,
            KzKeyUsagePolicy::AuthOnly,
            false,
        )
        .unwrap();
        assert!(!cert.revocation_checked);
    }
}
