use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::error::{AuthError, KzRejectCode};
use crate::providers::kz::cms_der::{
    canonicalize_and_parse_cms_signed_data, decode_cms_base64, validate_enveloped_xml_structure,
};
use crate::providers::kz::iin_bin::parse_nca_subject_dn;
use crate::providers::kz::openncalayer::{read_capped_reqwest_body, validate_backend_base_url};
use crate::providers::kz::{
    KzCertUsage, KzEdsVerifier, KzKeyUsagePolicy, KzVerifiedCert, KzVerifyOptions, RevocationMode,
};
use crate::tls::build_reqwest_client;

/// Maximum HTTP response body accepted from `NCANode` (2 MiB).
const MAX_NCANODE_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Configuration for [`NcaNodeVerifier`], an HTTP adapter to a locally deployed `NCANode` v3 instance.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NcaNodeConfig {
    /// Base URL of the local `NCANode` service (e.g. `http://127.0.0.1:14579` or `https://ncanode.internal:14579`).
    pub base_url: String,
    pub extra_ca_pem: Option<String>,
    pub timeout_secs: u64,
    /// Permit non-loopback plain `http://` connections (default `false`; loopback is always allowed).
    pub allow_insecure_http: bool,
}

impl NcaNodeConfig {
    #[must_use]
    pub fn new(base_url: impl Into<String>) -> Self {
        Self { base_url: base_url.into(), extra_ca_pem: None, timeout_secs: 5, allow_insecure_http: false }
    }

    #[must_use]
    pub fn with_timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.timeout_secs = timeout_secs;
        self
    }

    #[must_use]
    pub fn with_allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }
}

/// [`KzEdsVerifier`] adapter targeting local `NCANode` v3 (`POST /cms/verify`, `POST /xml/verify`).
#[derive(Debug)]
pub struct NcaNodeVerifier {
    base_url: String,
    http: reqwest::Client,
}

impl NcaNodeVerifier {
    /// Creates a new `NCANode` v3 HTTP verifier after validating `config`.
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if `base_url` or optional custom CA PEM is invalid.
    #[expect(clippy::needless_pass_by_value, reason = "owned config parameter matches other verifier constructors")]
    pub fn new(config: NcaNodeConfig) -> Result<Self, AuthError> {
        let base_url = validate_backend_base_url(&config.base_url, config.allow_insecure_http, "NCANode")?;
        let http =
            build_reqwest_client(config.extra_ca_pem.as_deref(), Duration::from_secs(config.timeout_secs.max(1)))?;
        Ok(Self { base_url, http })
    }

    async fn post_json_capped<T: DeserializeOwned>(
        &self,
        endpoint: &str,
        body: &serde_json::Value,
    ) -> Result<T, AuthError> {
        let url = format!("{}{endpoint}", self.base_url);
        let resp = self.http.post(&url).json(body).send().await.map_err(|e| {
            AuthError::provider_unavailable_with_source(format!("NCANode {endpoint} request failed"), e)
        })?;

        let status = resp.status();
        let raw_bytes = read_capped_reqwest_body(resp, MAX_NCANODE_RESPONSE_BYTES, "NCANode").await?;

        if !status.is_success() {
            let detail = String::from_utf8_lossy(&raw_bytes[..raw_bytes.len().min(256)]).trim().to_owned();
            return match status {
                reqwest::StatusCode::BAD_REQUEST | reqwest::StatusCode::PAYLOAD_TOO_LARGE => {
                    Err(AuthError::KzEdsRejected {
                        code: KzRejectCode::MalformedInput,
                        reason: format!("NCANode {endpoint} rejected input (HTTP {status}): {detail}"),
                    })
                }
                reqwest::StatusCode::UNPROCESSABLE_ENTITY => Err(AuthError::KzEdsRejected {
                    code: KzRejectCode::InvalidSignature,
                    reason: format!("NCANode {endpoint} rejected signature (HTTP {status}): {detail}"),
                }),
                _ => Err(AuthError::provider_unavailable(format!("NCANode {endpoint} HTTP {status}"))),
            };
        }

        serde_json::from_slice(&raw_bytes)
            .map_err(|e| AuthError::provider_unavailable_with_source(format!("NCANode {endpoint} invalid JSON"), e))
    }

    fn map_cms_response(
        resp: NcaNodeCmsVerifyResponse,
        verified_payload: Vec<u8>,
        policy: KzKeyUsagePolicy,
        revocation_required: bool,
    ) -> Result<KzVerifiedCert, AuthError> {
        if resp.signers.len() != 1 {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::InvalidSignature,
                reason: resp.message.unwrap_or_else(|| {
                    format!("NCANode CMS response expected exactly 1 signer, got {}", resp.signers.len())
                }),
            });
        }
        let signer_entry = &resp.signers[0];
        if let Some(status) = &signer_entry.status
            && !status.eq_ignore_ascii_case("VALID")
        {
            let sub = signer_entry.sub_indication.as_deref().unwrap_or(status.as_str());
            let code = classify_ncanode_indication(sub);
            return Err(AuthError::KzEdsRejected {
                code,
                reason: format!("NCANode CMS signer status={status} subIndication={sub}"),
            });
        }
        if signer_entry.certificates.is_empty() {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::InvalidSignature,
                reason: resp.message.unwrap_or_else(|| "NCANode CMS response contained no signer certificate".into()),
            });
        }

        // Verify ALL certificates in the chain (leaf + intermediates + root), checking explicit revocations
        // BEFORE checking `cert.valid` / `resp.valid` so revoked/suspended certificates are never
        // misclassified as `InvalidSignature` or `UntrustedChain`.
        let mut leaf_revocation_checked = false;
        for (idx, cert) in signer_entry.certificates.iter().enumerate() {
            if let Some(revs) = &cert.revocations {
                for rev in revs {
                    if rev.revoked {
                        return Err(AuthError::KzEdsRejected {
                            code: KzRejectCode::CertificateRevoked,
                            reason: rev
                                .reason
                                .clone()
                                .unwrap_or_else(|| format!("certificate chain entry #{idx} is revoked")),
                        });
                    }
                    if idx == 0 {
                        leaf_revocation_checked = true;
                    }
                }
            }
            if !cert.valid {
                return Err(AuthError::KzEdsRejected {
                    code: KzRejectCode::UntrustedChain,
                    reason: format!("NCANode marked certificate chain entry #{idx} invalid"),
                });
            }
        }
        if !resp.valid {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::InvalidSignature,
                reason: resp.message.unwrap_or_else(|| "NCANode marked CMS signature invalid".into()),
            });
        }

        let leaf = &signer_entry.certificates[0];
        Self::map_leaf_cert(leaf, verified_payload, policy, leaf_revocation_checked, revocation_required)
    }

    fn map_xml_response(
        resp: NcaNodeXmlVerifyResponse,
        verified_payload: Vec<u8>,
        policy: KzKeyUsagePolicy,
        revocation_required: bool,
    ) -> Result<KzVerifiedCert, AuthError> {
        if resp.signers.len() != 1 {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::InvalidSignature,
                reason: resp.message.unwrap_or_else(|| {
                    format!("NCANode XML response expected exactly 1 signer, got {}", resp.signers.len())
                }),
            });
        }
        let leaf = &resp.signers[0];
        let mut revocation_checked = false;
        if let Some(revs) = &leaf.revocations {
            for rev in revs {
                if rev.revoked {
                    return Err(AuthError::KzEdsRejected {
                        code: KzRejectCode::CertificateRevoked,
                        reason: rev.reason.clone().unwrap_or_else(|| "certificate revoked".into()),
                    });
                }
                revocation_checked = true;
            }
        }
        if !leaf.valid {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::UntrustedChain,
                reason: "NCANode marked XML signer certificate invalid".into(),
            });
        }
        if !resp.valid {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::InvalidSignature,
                reason: resp.message.unwrap_or_else(|| "NCANode marked XML signature invalid".into()),
            });
        }
        Self::map_leaf_cert(leaf, verified_payload, policy, revocation_checked, revocation_required)
    }

    fn map_leaf_cert(
        signer: &NcaNodeCert,
        payload_bytes: Vec<u8>,
        policy: KzKeyUsagePolicy,
        revocation_checked: bool,
        revocation_required: bool,
    ) -> Result<KzVerifiedCert, AuthError> {
        if revocation_required && !revocation_checked {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::RevocationCheckFailed,
                reason: "NCANode response did not confirm revocation status".into(),
            });
        }

        let dn_parsed = signer.subject.dn.as_deref().map_or_else(Default::default, parse_nca_subject_dn);
        if dn_parsed.has_conflicting_id {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::InvalidIinBin,
                reason: "NCANode certificate Subject DN contains conflicting IIN/BIN".into(),
            });
        }

        let iin = non_empty_trimmed(signer.subject.iin.as_deref()).or(dn_parsed.iin.clone()).ok_or_else(|| {
            AuthError::KzEdsRejected {
                code: KzRejectCode::InvalidIinBin,
                reason: "NCANode certificate missing IIN".into(),
            }
        })?;
        let bin = non_empty_trimmed(signer.subject.bin.as_deref()).or(dn_parsed.bin.clone());

        // Real NCANode v3 OpenAPI schema exposes `keyUsage: "AUTH" | "SIGN"` (string),
        // NOT `keyUser` (which holds subject categories like ["INDIVIDUAL"]).
        let key_usage = match signer.key_usage.as_deref().map(str::trim) {
            Some(ku) if ku.eq_ignore_ascii_case("AUTH") => KzCertUsage::Auth,
            Some(ku) if ku.eq_ignore_ascii_case("SIGN") => KzCertUsage::Sign,
            Some(ku)
                if ku.eq_ignore_ascii_case("AUTH_AND_SIGN")
                    || ku.eq_ignore_ascii_case("BOTH")
                    || ku.eq_ignore_ascii_case("AUTH_SIGN") =>
            {
                KzCertUsage::AuthAndSign
            }
            _ => KzCertUsage::Unknown,
        };
        if !key_usage.satisfies(policy) {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::InvalidKeyUsage,
                reason: format!("NCANode certificate key usage {key_usage:?} rejected by policy {policy:?}"),
            });
        }

        let not_before =
            signer.not_before.as_ref().and_then(parse_ncanode_timestamp).ok_or_else(|| AuthError::KzEdsRejected {
                code: KzRejectCode::CertificateExpired,
                reason: "NCANode certificate missing or unparseable notBefore timestamp".into(),
            })?;
        let not_after =
            signer.not_after.as_ref().and_then(parse_ncanode_timestamp).ok_or_else(|| AuthError::KzEdsRejected {
                code: KzRejectCode::CertificateExpired,
                reason: "NCANode certificate missing or unparseable notAfter timestamp".into(),
            })?;
        if not_before > not_after {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::CertificateExpired,
                reason: "NCANode certificate has inverted validity interval (notBefore > notAfter)".into(),
            });
        }

        Ok(KzVerifiedCert {
            iin,
            bin,
            full_name: non_empty_trimmed(signer.subject.common_name.as_deref())
                .unwrap_or_else(|| dn_parsed.full_name()),
            org_name: non_empty_trimmed(signer.subject.organization.as_deref()).or(dn_parsed.organization),
            cert_serial: non_empty_trimmed(signer.serial_number.as_deref()).unwrap_or_default(),
            issuer_cn: signer
                .issuer
                .as_ref()
                .and_then(|i| non_empty_trimmed(i.common_name.as_deref()))
                .unwrap_or_else(|| "NCA RK".into()),
            not_before,
            not_after,
            key_usage,
            revocation_checked,
            payload_bytes,
        })
    }

    async fn verify_cms_single_pass(
        &self,
        canonical_cms_b64: &str,
        detached_data_b64: Option<&str>,
        verified_payload: Vec<u8>,
        options: KzVerifyOptions,
        check_ocsp: bool,
        check_crl: bool,
    ) -> Result<KzVerifiedCert, AuthError> {
        let mut body = serde_json::json!({
            "cms": canonical_cms_b64,
            "revocationCheck": revocation_check_array(check_ocsp, check_crl),
            "checkOcsp": check_ocsp,
            "checkCrl": check_crl,
        });
        if let Some(data_b64) = detached_data_b64 {
            body["data"] = serde_json::Value::String(data_b64.to_owned());
        }
        let resp: NcaNodeCmsVerifyResponse = self.post_json_capped("/cms/verify", &body).await?;
        Self::map_cms_response(resp, verified_payload, options.policy, options.revocation_required())
    }

    async fn verify_xml_single_pass(
        &self,
        signed_xml: &str,
        policy: KzKeyUsagePolicy,
        check_ocsp: bool,
        check_crl: bool,
        revocation_required: bool,
    ) -> Result<KzVerifiedCert, AuthError> {
        let body = serde_json::json!({
            "xml": signed_xml,
            "revocationCheck": revocation_check_array(check_ocsp, check_crl),
            "checkOcsp": check_ocsp,
            "checkCrl": check_crl,
        });
        let resp: NcaNodeXmlVerifyResponse = self.post_json_capped("/xml/verify", &body).await?;
        Self::map_xml_response(resp, signed_xml.as_bytes().to_vec(), policy, revocation_required)
    }
}

fn non_empty_trimmed(opt: Option<&str>) -> Option<String> {
    opt.map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned)
}

#[async_trait]
impl KzEdsVerifier for NcaNodeVerifier {
    async fn verify_cms(
        &self,
        cms_base64: &str,
        expected_payload: &[u8],
        options: KzVerifyOptions,
    ) -> Result<KzVerifiedCert, AuthError> {
        // [C-3] Parse and canonicalize CMS locally BEFORE calling NCANode:
        // NCANode v3 /cms/verify NEVER returns encapsulated `data` in its response, and ignores
        // request `"data"` on attached CMS. Extracting actual `eContent` locally prevents
        // complete challenge-response bypass & replay attacks.
        let raw_cms = decode_cms_base64(cms_base64)?;
        let (canonical_der, parsed_cms) = canonicalize_and_parse_cms_signed_data(&raw_cms)?;
        if parsed_cms.signer_infos.len() != 1 {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::InvalidSignature,
                reason: format!("CMS must contain exactly 1 SignerInfo, got {}", parsed_cms.signer_infos.len()),
            });
        }
        let canonical_cms_b64 = BASE64_STD.encode(&canonical_der);

        let (detached_data_b64, actual_payload) = match parsed_cms.encapsulated_content {
            Some(econtent) => (None, econtent),
            None => (Some(BASE64_STD.encode(expected_payload)), expected_payload.to_vec()),
        };

        match options.revocation_mode {
            RevocationMode::Ocsp => {
                self.verify_cms_single_pass(
                    &canonical_cms_b64,
                    detached_data_b64.as_deref(),
                    actual_payload,
                    options,
                    true,
                    false,
                )
                .await
            }
            RevocationMode::OfflineCrl => {
                self.verify_cms_single_pass(
                    &canonical_cms_b64,
                    detached_data_b64.as_deref(),
                    actual_payload,
                    options,
                    false,
                    true,
                )
                .await
            }
            RevocationMode::OcspWithCrlFallback => {
                // Try OCSP first; fall back to CRL strictly on transport/unavailable errors
                // (NEVER on CertificateRevoked, CertificateExpired, UntrustedChain, InvalidSignature!).
                match self
                    .verify_cms_single_pass(
                        &canonical_cms_b64,
                        detached_data_b64.as_deref(),
                        actual_payload.clone(),
                        options,
                        true,
                        false,
                    )
                    .await
                {
                    Ok(cert) => Ok(cert),
                    Err(err) if is_revocation_transport_error(&err) => {
                        self.verify_cms_single_pass(
                            &canonical_cms_b64,
                            detached_data_b64.as_deref(),
                            actual_payload,
                            options,
                            false,
                            true,
                        )
                        .await
                    }
                    Err(err) => Err(err),
                }
            }
            RevocationMode::DisabledForTests => {
                self.verify_cms_single_pass(
                    &canonical_cms_b64,
                    detached_data_b64.as_deref(),
                    actual_payload,
                    options,
                    false,
                    false,
                )
                .await
            }
        }
    }

    async fn verify_xml(&self, signed_xml: &str, options: KzVerifyOptions) -> Result<KzVerifiedCert, AuthError> {
        validate_enveloped_xml_structure(signed_xml)?;
        let rev_required = options.revocation_required();
        match options.revocation_mode {
            RevocationMode::Ocsp => {
                self.verify_xml_single_pass(signed_xml, options.policy, true, false, rev_required).await
            }
            RevocationMode::OfflineCrl => {
                self.verify_xml_single_pass(signed_xml, options.policy, false, true, rev_required).await
            }
            RevocationMode::OcspWithCrlFallback => {
                match self.verify_xml_single_pass(signed_xml, options.policy, true, false, rev_required).await {
                    Ok(cert) => Ok(cert),
                    Err(err) if is_revocation_transport_error(&err) => {
                        self.verify_xml_single_pass(signed_xml, options.policy, false, true, rev_required).await
                    }
                    Err(err) => Err(err),
                }
            }
            RevocationMode::DisabledForTests => {
                self.verify_xml_single_pass(signed_xml, options.policy, false, false, false).await
            }
        }
    }
}

fn is_revocation_transport_error(err: &AuthError) -> bool {
    matches!(
        err,
        AuthError::ProviderUnavailable { .. }
            | AuthError::KzEdsRejected { code: KzRejectCode::RevocationCheckFailed, .. }
    )
}

fn classify_ncanode_indication(indication: &str) -> KzRejectCode {
    let up = indication.to_ascii_uppercase();
    if up.contains("REVOK") || up.contains("SUSPEND") {
        KzRejectCode::CertificateRevoked
    } else if up.contains("EXPIR") || up.contains("OUT_OF_BOUNDS") || up.contains("NOT_YET_VALID") {
        KzRejectCode::CertificateExpired
    } else if up.contains("CHAIN") || up.contains("TRUST") || up.contains("ISSUER") {
        KzRejectCode::UntrustedChain
    } else if up.contains("OCSP") || up.contains("CRL") || up.contains("TRY_LATER") || up.contains("INDETERMINATE") {
        KzRejectCode::RevocationCheckFailed
    } else {
        KzRejectCode::InvalidSignature
    }
}

fn revocation_check_array(check_ocsp: bool, check_crl: bool) -> Vec<&'static str> {
    let mut v = Vec::new();
    if check_ocsp {
        v.push("OCSP");
    }
    if check_crl {
        v.push("CRL");
    }
    v
}

/// Wire mirror of `NCANode` v3 `POST /cms/verify` response (`openapi.yml` `CmsVerificationResponse`).
#[derive(Debug, Deserialize)]
struct NcaNodeCmsVerifyResponse {
    valid: bool,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    signers: Vec<NcaNodeCmsSigner>,
}

/// Wire mirror of `NCANode` v3 `POST /xml/verify` response (`openapi.yml` `XmlVerificationResponse`):
/// `signers` is directly `CertificateInfo[]` without a `certificates` wrapper.
#[derive(Debug, Deserialize)]
struct NcaNodeXmlVerifyResponse {
    valid: bool,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    signers: Vec<NcaNodeCert>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NcaNodeCmsSigner {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    sub_indication: Option<String>,
    #[serde(default)]
    certificates: Vec<NcaNodeCert>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NcaNodeCert {
    valid: bool,
    #[serde(default)]
    serial_number: Option<String>,
    #[serde(default)]
    not_before: Option<serde_json::Value>,
    #[serde(default)]
    not_after: Option<serde_json::Value>,
    /// Official `NCANode` v3 field: `"AUTH"` or `"SIGN"`.
    #[serde(default)]
    key_usage: Option<String>,
    subject: NcaNodeSubject,
    #[serde(default)]
    issuer: Option<NcaNodeIssuer>,
    #[serde(default)]
    revocations: Option<Vec<NcaNodeRevocation>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NcaNodeSubject {
    #[serde(default)]
    dn: Option<String>,
    #[serde(default)]
    common_name: Option<String>,
    #[serde(default)]
    organization: Option<String>,
    #[serde(default)]
    iin: Option<String>,
    #[serde(default)]
    bin: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NcaNodeIssuer {
    #[serde(default)]
    common_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NcaNodeRevocation {
    revoked: bool,
    #[serde(default)]
    reason: Option<String>,
}

fn parse_ascii_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn parse_ascii_i64(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Parses `NCANode` `notBefore`/`notAfter` values represented as Unix seconds, Unix milliseconds,
/// or ISO-8601 strings with explicit timezone (e.g. `"2025-01-15T10:30:00Z"` or `"2025-01-15T15:30:00+05:00"`).
fn parse_ncanode_timestamp(val: &serde_json::Value) -> Option<i64> {
    if let Some(n) = val.as_i64() {
        return Some(if n.unsigned_abs() > 100_000_000_000 { n / 1000 } else { n });
    }
    let s = val.as_str()?.trim();
    if !s.is_ascii() {
        return None;
    }
    if let Ok(n) = s.parse::<i64>() {
        return Some(if n.unsigned_abs() > 100_000_000_000 { n / 1000 } else { n });
    }
    let (date_part, time_tz) = s.split_once('T').or_else(|| s.split_once(' '))?;
    let ymd: Vec<&str> = date_part.split('-').collect();
    if ymd.len() != 3 {
        return None;
    }
    let year = parse_ascii_i64(ymd[0])?;
    let month = parse_ascii_u32(ymd[1])?;
    let day = parse_ascii_u32(ymd[2])?;

    let trimmed_tz = time_tz.trim();
    // Require explicit timezone (`Z`/`z` or `±HH:MM` or `±HHMM`) — fail closed on ambiguous local time.
    let (hms_part, offset_secs) = if let Some(stripped) = trimmed_tz.strip_suffix(['Z', 'z']) {
        (stripped, 0i64)
    } else if let Some(pos) = trimmed_tz.rfind(['+', '-'])
        && pos >= 8
    {
        let tz = trimmed_tz.get(pos..)?;
        let sign = if tz.starts_with('-') { -1i64 } else { 1i64 };
        let digits = tz.get(1..)?;
        let (hh, mm) = if let Some((h, m)) = digits.split_once(':') {
            (parse_ascii_i64(h)?, parse_ascii_i64(m)?)
        } else if digits.len() == 4 {
            (parse_ascii_i64(digits.get(0..2)?)?, parse_ascii_i64(digits.get(2..4)?)?)
        } else {
            return None;
        };
        if !(0..=23).contains(&hh) || !(0..=59).contains(&mm) {
            return None;
        }
        (trimmed_tz.get(..pos)?, sign.checked_mul(hh * 3600 + mm * 60)?)
    } else {
        return None;
    };

    let hms: Vec<&str> = hms_part.split(':').collect();
    if hms.len() != 3 {
        return None;
    }
    let hour = parse_ascii_i64(hms[0])?;
    let min = parse_ascii_i64(hms[1])?;
    let (sec_str, frac_opt) = match hms[2].split_once('.') {
        Some((s, f)) => (s, Some(f)),
        None => (hms[2], None),
    };
    if let Some(frac) = frac_opt
        && (frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let sec = parse_ascii_i64(sec_str)?;
    let utc = crate::providers::kz::cms_der::civil_to_unix_secs(year, month, day, hour, min, sec)?;
    utc.checked_sub(offset_secs)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use super::*;

    fn make_cms_response(
        not_before: Option<serde_json::Value>,
        not_after: Option<serde_json::Value>,
    ) -> NcaNodeCmsVerifyResponse {
        NcaNodeCmsVerifyResponse {
            valid: true,
            message: None,
            signers: vec![NcaNodeCmsSigner {
                status: Some("VALID".into()),
                sub_indication: None,
                certificates: vec![NcaNodeCert {
                    valid: true,
                    serial_number: Some("1234".into()),
                    not_before,
                    not_after,
                    key_usage: Some("AUTH".into()),
                    subject: NcaNodeSubject {
                        dn: None,
                        common_name: Some("TEST USER".into()),
                        organization: None,
                        iin: Some("900101300123".into()),
                        bin: None,
                    },
                    issuer: Some(NcaNodeIssuer { common_name: Some("NCA RK".into()) }),
                    revocations: Some(vec![NcaNodeRevocation { revoked: false, reason: None }]),
                }],
            }],
        }
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "comprehensive fail-closed test matrix for NCANode CMS responses")]
    fn ncanode_fails_closed_on_timestamps_status_chain_and_key_usage() {
        let _verifier = NcaNodeVerifier::new(NcaNodeConfig::new("http://127.0.0.1:14579")).unwrap();

        let valid = make_cms_response(
            Some(serde_json::json!("2025-01-15T10:30:00Z")),
            Some(serde_json::json!("2030-01-15T10:30:00Z")),
        );
        let cert =
            NcaNodeVerifier::map_cms_response(valid, b"challenge".to_vec(), KzKeyUsagePolicy::AuthOnly, true).unwrap();
        assert_eq!(cert.not_before, 1_736_937_000);
        assert_eq!(cert.not_after, 1_894_703_400);

        for (label, nb, na) in [
            ("missing_not_before", None, Some(serde_json::json!("2030-01-15T10:30:00Z"))),
            ("missing_not_after", Some(serde_json::json!("2025-01-15T10:30:00Z")), None),
            (
                "missing_explicit_tz",
                Some(serde_json::json!("2025-01-15T10:30:00")),
                Some(serde_json::json!("2030-01-15T10:30:00Z")),
            ),
            (
                "non_ascii_timestamp",
                Some(serde_json::json!("2025-01-15T10:30:00+05\u{0410}")),
                Some(serde_json::json!("2030-01-15T10:30:00Z")),
            ),
            (
                "invalid_tz_offset",
                Some(serde_json::json!("2025-01-15T10:30:00Z")),
                Some(serde_json::json!("2030-01-15T10:30:00+99:99")),
            ),
            (
                "impossible_calendar_date",
                Some(serde_json::json!("2025-01-15T10:30:00Z")),
                Some(serde_json::json!("2030-02-31T10:30:00Z")),
            ),
            (
                "inverted_validity",
                Some(serde_json::json!("2031-01-15T10:30:00Z")),
                Some(serde_json::json!("2030-01-15T10:30:00Z")),
            ),
            ("null_not_after", Some(serde_json::json!(1_736_937_000)), Some(serde_json::Value::Null)),
        ] {
            let err = NcaNodeVerifier::map_cms_response(
                make_cms_response(nb, na),
                b"challenge".to_vec(),
                KzKeyUsagePolicy::AuthOnly,
                true,
            )
            .unwrap_err();
            assert!(
                matches!(err, AuthError::KzEdsRejected { code: KzRejectCode::CertificateExpired, .. }),
                "case {label} must fail closed with CertificateExpired, got {err:?}"
            );
        }

        // i64::MIN must not panic via `.abs()`.
        assert!(parse_ncanode_timestamp(&serde_json::json!(i64::MIN)).is_some());

        // Non-VALID signer status MUST fail closed.
        let mut bad_status = make_cms_response(
            Some(serde_json::json!("2025-01-15T10:30:00Z")),
            Some(serde_json::json!("2030-01-15T10:30:00Z")),
        );
        bad_status.signers[0].status = Some("INVALID".into());
        bad_status.signers[0].sub_indication = Some("REVOKED".into());
        let st_err =
            NcaNodeVerifier::map_cms_response(bad_status, b"challenge".to_vec(), KzKeyUsagePolicy::AuthOnly, true)
                .unwrap_err();
        assert!(matches!(st_err, AuthError::KzEdsRejected { code: KzRejectCode::CertificateRevoked, .. }));

        // Invalid intermediate CA in chain (certificates[1].valid == false) MUST fail closed.
        let mut bad_chain = make_cms_response(
            Some(serde_json::json!("2025-01-15T10:30:00Z")),
            Some(serde_json::json!("2030-01-15T10:30:00Z")),
        );
        bad_chain.signers[0].certificates.push(NcaNodeCert {
            valid: false,
            serial_number: Some("9999".into()),
            not_before: Some(serde_json::json!("2025-01-15T10:30:00Z")),
            not_after: Some(serde_json::json!("2030-01-15T10:30:00Z")),
            key_usage: None,
            subject: NcaNodeSubject {
                dn: None,
                common_name: Some("INTERMEDIATE CA".into()),
                organization: None,
                iin: None,
                bin: None,
            },
            issuer: None,
            revocations: None,
        });
        let chain_err =
            NcaNodeVerifier::map_cms_response(bad_chain, b"challenge".to_vec(), KzKeyUsagePolicy::AuthOnly, true)
                .unwrap_err();
        assert!(matches!(chain_err, AuthError::KzEdsRejected { code: KzRejectCode::UntrustedChain, .. }));

        // Policy enforcement: AUTH cert rejected under SignOnly.
        let auth_as_sign = NcaNodeVerifier::map_cms_response(
            make_cms_response(
                Some(serde_json::json!("2025-01-15T10:30:00Z")),
                Some(serde_json::json!("2030-01-15T10:30:00Z")),
            ),
            b"challenge".to_vec(),
            KzKeyUsagePolicy::SignOnly,
            true,
        )
        .unwrap_err();
        assert!(matches!(auth_as_sign, AuthError::KzEdsRejected { code: KzRejectCode::InvalidKeyUsage, .. }));

        // Empty/whitespace strings ("") in iin/bin/commonName/organization MUST fall back to DN!
        let mut empty_fields = make_cms_response(
            Some(serde_json::json!("2025-01-15T10:30:00Z")),
            Some(serde_json::json!("2030-01-15T10:30:00Z")),
        );
        empty_fields.signers[0].certificates[0].subject = NcaNodeSubject {
            dn: Some("CN=ИВАНОВ ИВАН,SERIALNUMBER=IIN900101300123,OU=BIN240540001234,O=ACME LLP".into()),
            common_name: Some("   ".into()),
            organization: Some(String::new()),
            iin: Some(String::new()),
            bin: Some(" ".into()),
        };
        let fallback_cert =
            NcaNodeVerifier::map_cms_response(empty_fields, b"challenge".to_vec(), KzKeyUsagePolicy::AuthOnly, true)
                .unwrap();
        assert_eq!(fallback_cert.iin, "900101300123");
        assert_eq!(fallback_cert.bin.as_deref(), Some("240540001234"));
        assert_eq!(fallback_cert.full_name, "ИВАНОВ ИВАН");
        assert_eq!(fallback_cert.org_name.as_deref(), Some("ACME LLP"));

        // SUSPENDED subIndication MUST map to CertificateRevoked (never transport fallback)!
        assert_eq!(classify_ncanode_indication("CERTIFICATE_SUSPENDED"), KzRejectCode::CertificateRevoked);
    }
}
