#![forbid(unsafe_code)]
#![cfg_attr(not(unix), expect(dead_code, reason = "Unix-only UDS worker IPC protocol"))]

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Wire protocol version spoken by `unbatch-kalkan-worker`.
pub const IPC_PROTOCOL_VERSION: u8 = 1;
/// Hard wire limit on IPC request/response frames (2 MiB).
pub const MAX_IPC_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// Cap initial frame read pre-allocation to 64 KiB (prevents 4-byte -> 2 MiB RAM amplification `DoS`).
const INITIAL_READ_CAP_BYTES: usize = 64 * 1024;

fn default_wire_version() -> u8 {
    IPC_PROTOCOL_VERSION
}

mod base64_bytes {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&BASE64_STD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(deserializer)?;
        BASE64_STD.decode(s.as_bytes()).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KzKeyUsagePolicy {
    AuthOnly,
    SignOnly,
    Any,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationMode {
    Ocsp,
    OfflineCrl,
    OcspWithCrlFallback,
    DisabledForTests,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KzCertUsage {
    Auth,
    Sign,
    AuthAndSign,
    Unknown,
}

impl KzCertUsage {
    pub fn satisfies(self, policy: KzKeyUsagePolicy) -> bool {
        match policy {
            KzKeyUsagePolicy::AuthOnly => matches!(self, Self::Auth | Self::AuthAndSign),
            KzKeyUsagePolicy::SignOnly => matches!(self, Self::Sign | Self::AuthAndSign),
            KzKeyUsagePolicy::Any => true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KzRejectCode {
    InvalidIinBin,
    InvalidSignature,
    UntrustedChain,
    CertificateExpired,
    CertificateRevoked,
    RevocationCheckFailed,
    InvalidKeyUsage,
    PayloadMismatch,
    OriginMismatch,
    ChallengeExpiredOrReplayed,
    BinNotAllowed,
    AccountNotBound,
    AccountDisabled,
    MalformedInput,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KzVerifiedCert {
    pub iin: String,
    pub bin: Option<String>,
    pub full_name: String,
    pub org_name: Option<String>,
    pub cert_serial: String,
    pub issuer_cn: String,
    pub not_before: i64,
    pub not_after: i64,
    pub key_usage: KzCertUsage,
    pub revocation_checked: bool,
    #[serde(with = "base64_bytes")]
    pub payload_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum WorkerRequest {
    VerifyCms {
        #[serde(default = "default_wire_version")]
        v: u8,
        cms_base64: String,
        expected_payload_b64: String,
        policy: KzKeyUsagePolicy,
        revocation_mode: RevocationMode,
    },
    VerifyXml {
        #[serde(default = "default_wire_version")]
        v: u8,
        signed_xml: String,
        policy: KzKeyUsagePolicy,
        revocation_mode: RevocationMode,
    },
    SignCms {
        #[serde(default = "default_wire_version")]
        v: u8,
        payload_b64: String,
        detached: bool,
        with_timestamp: bool,
    },
    SignXml {
        #[serde(default = "default_wire_version")]
        v: u8,
        xml: String,
        #[serde(default)]
        sign_node_id: Option<String>,
        #[serde(default)]
        parent_sign_node: Option<String>,
        #[serde(default)]
        parent_namespace: Option<String>,
        with_timestamp: bool,
    },
    ReloadCrl {
        #[serde(default = "default_wire_version")]
        v: u8,
    },
    Health {
        #[serde(default = "default_wire_version")]
        v: u8,
    },
}

impl WorkerRequest {
    pub fn protocol_version(&self) -> u8 {
        match self {
            Self::VerifyCms { v, .. }
            | Self::VerifyXml { v, .. }
            | Self::SignCms { v, .. }
            | Self::SignXml { v, .. }
            | Self::ReloadCrl { v }
            | Self::Health { v } => *v,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum WorkerResponse {
    Ok {
        #[serde(default = "default_wire_version")]
        v: u8,
        cert: KzVerifiedCert,
    },
    Signed {
        #[serde(default = "default_wire_version")]
        v: u8,
        signature_b64: String,
        #[serde(default)]
        tsa_time_unix: Option<i64>,
    },
    CrlReloaded {
        #[serde(default = "default_wire_version")]
        v: u8,
        crl_count: usize,
    },
    Rejected {
        #[serde(default = "default_wire_version")]
        v: u8,
        code: KzRejectCode,
        reason: String,
    },
    Error {
        #[serde(default = "default_wire_version")]
        v: u8,
        message: String,
    },
    Healthy {
        #[serde(default = "default_wire_version")]
        v: u8,
        library_loaded: bool,
        crl_loaded: bool,
        #[serde(default)]
        crl_count: usize,
        #[serde(default)]
        signing_ready: bool,
        #[serde(default)]
        tsa_configured: bool,
    },
}

impl WorkerResponse {
    pub fn ok(cert: KzVerifiedCert) -> Self {
        Self::Ok { v: IPC_PROTOCOL_VERSION, cert }
    }

    pub fn signed(signature_b64: String, tsa_time_unix: Option<i64>) -> Self {
        Self::Signed { v: IPC_PROTOCOL_VERSION, signature_b64, tsa_time_unix }
    }

    pub fn crl_reloaded(crl_count: usize) -> Self {
        Self::CrlReloaded { v: IPC_PROTOCOL_VERSION, crl_count }
    }

    pub fn rejected(code: KzRejectCode, reason: String) -> Self {
        Self::Rejected { v: IPC_PROTOCOL_VERSION, code, reason }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self::Error { v: IPC_PROTOCOL_VERSION, message: message.into() }
    }

    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "wire health status carries independent worker readiness flags"
    )]
    pub fn healthy(
        library_loaded: bool,
        crl_loaded: bool,
        crl_count: usize,
        signing_ready: bool,
        tsa_configured: bool,
    ) -> Self {
        Self::Healthy { v: IPC_PROTOCOL_VERSION, library_loaded, crl_loaded, crl_count, signing_ready, tsa_configured }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("IPC I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("IPC frame size {0} exceeds limit {MAX_IPC_FRAME_BYTES}")]
    Oversized(usize),
    #[error("IPC frame is empty")]
    Empty,
    #[error("unsupported IPC protocol version {0} (expected {IPC_PROTOCOL_VERSION})")]
    UnsupportedVersion(u8),
    #[error("IPC JSON codec error: {0}")]
    Json(#[from] serde_json::Error),
}

pub async fn read_request<R: AsyncRead + Unpin>(reader: &mut R) -> Result<WorkerRequest, FrameError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(usize::MAX);
    if len == 0 {
        return Err(FrameError::Empty);
    }
    if len > MAX_IPC_FRAME_BYTES {
        return Err(FrameError::Oversized(len));
    }
    // Incremental read: never up-front allocate `len` bytes from an untrusted 4-byte header.
    let mut buf = Vec::with_capacity(len.min(INITIAL_READ_CAP_BYTES));
    let take_len = u64::try_from(len).unwrap_or(u64::MAX);
    reader.take(take_len).read_to_end(&mut buf).await?;
    if buf.len() != len {
        return Err(FrameError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "truncated IPC request frame",
        )));
    }
    let req: WorkerRequest = serde_json::from_slice(&buf)?;
    let version = req.protocol_version();
    if version != IPC_PROTOCOL_VERSION {
        return Err(FrameError::UnsupportedVersion(version));
    }
    Ok(req)
}

pub async fn write_response<W: AsyncWrite + Unpin>(writer: &mut W, resp: &WorkerResponse) -> Result<(), FrameError> {
    let payload = serde_json::to_vec(resp)?;
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(FrameError::Oversized(payload.len()));
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| FrameError::Oversized(payload.len()))?;
    writer.write_all(&len_u32.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frame_roundtrip_oversized_version_and_truncated_rejection() {
        let req = WorkerRequest::Health { v: IPC_PROTOCOL_VERSION };
        let bytes = serde_json::to_vec(&req).unwrap();
        let mut wire = Vec::new();
        wire.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
        wire.extend_from_slice(&bytes);

        let mut cursor = std::io::Cursor::new(wire);
        let decoded = read_request(&mut cursor).await.unwrap();
        assert!(matches!(decoded, WorkerRequest::Health { v: IPC_PROTOCOL_VERSION }));

        // Unsupported protocol version must fail closed.
        let bad_ver = serde_json::to_vec(&WorkerRequest::Health { v: 99 }).unwrap();
        let mut bad_ver_wire = Vec::new();
        bad_ver_wire.extend_from_slice(&u32::try_from(bad_ver.len()).unwrap().to_be_bytes());
        bad_ver_wire.extend_from_slice(&bad_ver);
        let mut bad_ver_cursor = std::io::Cursor::new(bad_ver_wire);
        assert!(matches!(read_request(&mut bad_ver_cursor).await, Err(FrameError::UnsupportedVersion(99))));

        // Response framing roundtrip with 700 KiB payload_bytes fits cleanly inside 2 MiB (base64)!
        let big_cert = KzVerifiedCert {
            iin: "900101300123".into(),
            bin: None,
            full_name: "TEST".into(),
            org_name: None,
            cert_serial: "1234".into(),
            issuer_cn: "NCA RK".into(),
            not_before: 1,
            not_after: 2,
            key_usage: KzCertUsage::Auth,
            revocation_checked: true,
            payload_bytes: vec![0x55; 700 * 1024],
        };
        let mut resp_buf = Vec::new();
        write_response(&mut resp_buf, &WorkerResponse::ok(big_cert)).await.unwrap();
        let resp_len = usize::try_from(u32::from_be_bytes(resp_buf[..4].try_into().unwrap())).unwrap();
        assert_eq!(resp_len, resp_buf.len() - 4);
        assert!(resp_len < MAX_IPC_FRAME_BYTES);

        // Oversized header must be rejected before allocating buffer!
        let bad_len = u32::try_from(MAX_IPC_FRAME_BYTES + 1).unwrap().to_be_bytes();
        let mut bad_cursor = std::io::Cursor::new(bad_len.to_vec());
        let err = read_request(&mut bad_cursor).await.unwrap_err();
        assert!(matches!(err, FrameError::Oversized(_)));

        // Truncated 2 MiB header with only 4 bytes body must fail with UnexpectedEof without allocating 2 MiB.
        let mut trunc = u32::try_from(MAX_IPC_FRAME_BYTES).unwrap().to_be_bytes().to_vec();
        trunc.extend_from_slice(b"{}  ");
        let mut trunc_cursor = std::io::Cursor::new(trunc);
        let err = read_request(&mut trunc_cursor).await.unwrap_err();
        assert!(matches!(err, FrameError::Io(_)));
    }

    #[test]
    fn golden_wire_contract_matches_unbatch_auth_kalkan_ipc() {
        // Canonical JSON payloads matching `unbatch_auth::providers::kz::kalkan_ipc` wire schema.
        let verify_cms_json = r#"{"op":"verify_cms","v":1,"cms_base64":"Y21z","expected_payload_b64":"cGF5bG9hZA==","policy":"auth_only","revocation_mode":"ocsp_with_crl_fallback"}"#;
        let req_cms: WorkerRequest = serde_json::from_str(verify_cms_json).unwrap();
        assert!(matches!(
            req_cms,
            WorkerRequest::VerifyCms {
                v: 1,
                policy: KzKeyUsagePolicy::AuthOnly,
                revocation_mode: RevocationMode::OcspWithCrlFallback,
                ..
            }
        ));

        let verify_xml_json =
            r#"{"op":"verify_xml","v":1,"signed_xml":"<doc/>","policy":"sign_only","revocation_mode":"offline_crl"}"#;
        let req_xml: WorkerRequest = serde_json::from_str(verify_xml_json).unwrap();
        assert!(matches!(
            req_xml,
            WorkerRequest::VerifyXml {
                v: 1,
                policy: KzKeyUsagePolicy::SignOnly,
                revocation_mode: RevocationMode::OfflineCrl,
                ..
            }
        ));

        let ok_json = r#"{"status":"ok","v":1,"cert":{"iin":"900101300123","bin":"240540001234","full_name":"TEST","org_name":"ACME","cert_serial":"AB12","issuer_cn":"NCA RK","not_before":1,"not_after":2,"key_usage":"auth_and_sign","revocation_checked":true,"payload_bytes":"aGVsbG8="}}"#;
        let resp_ok: WorkerResponse = serde_json::from_str(ok_json).unwrap();
        assert!(matches!(
            resp_ok,
            WorkerResponse::Ok { v: 1, ref cert } if cert.payload_bytes == b"hello" && cert.key_usage == KzCertUsage::AuthAndSign
        ));

        let rej_json = r#"{"status":"rejected","v":1,"code":"certificate_revoked","reason":"revoked"}"#;
        let resp_rej: WorkerResponse = serde_json::from_str(rej_json).unwrap();
        assert!(matches!(resp_rej, WorkerResponse::Rejected { v: 1, code: KzRejectCode::CertificateRevoked, .. }));

        // Additive signing, TSA, CRL reload, and extended health wire contracts
        let sign_cms_json = r#"{"op":"sign_cms","v":1,"payload_b64":"aGVsbG8=","detached":true,"with_timestamp":true}"#;
        let req_sign_cms: WorkerRequest = serde_json::from_str(sign_cms_json).unwrap();
        assert!(matches!(req_sign_cms, WorkerRequest::SignCms { v: 1, detached: true, with_timestamp: true, .. }));

        let sign_xml_json = r#"{"op":"sign_xml","v":1,"xml":"<doc/>","sign_node_id":"id1","parent_sign_node":"doc","parent_namespace":null,"with_timestamp":false}"#;
        let req_sign_xml: WorkerRequest = serde_json::from_str(sign_xml_json).unwrap();
        assert!(matches!(
            req_sign_xml,
            WorkerRequest::SignXml {
                v: 1,
                sign_node_id: Some(ref node),
                parent_sign_node: Some(ref parent),
                parent_namespace: None,
                with_timestamp: false,
                ..
            } if node == "id1" && parent == "doc"
        ));

        let reload_json = r#"{"op":"reload_crl","v":1}"#;
        let req_reload: WorkerRequest = serde_json::from_str(reload_json).unwrap();
        assert!(matches!(req_reload, WorkerRequest::ReloadCrl { v: 1 }));

        let signed_json = r#"{"status":"signed","v":1,"signature_b64":"U0lH","tsa_time_unix":1760000123}"#;
        let resp_signed: WorkerResponse = serde_json::from_str(signed_json).unwrap();
        assert!(matches!(
            resp_signed,
            WorkerResponse::Signed { v: 1, ref signature_b64, tsa_time_unix: Some(1_760_000_123) } if signature_b64 == "U0lH"
        ));

        let crl_reloaded_json = r#"{"status":"crl_reloaded","v":1,"crl_count":2}"#;
        let resp_crl: WorkerResponse = serde_json::from_str(crl_reloaded_json).unwrap();
        assert!(matches!(resp_crl, WorkerResponse::CrlReloaded { v: 1, crl_count: 2 }));

        let healthy_legacy_json = r#"{"status":"healthy","v":1,"library_loaded":true,"crl_loaded":false}"#;
        let resp_h_legacy: WorkerResponse = serde_json::from_str(healthy_legacy_json).unwrap();
        assert!(matches!(
            resp_h_legacy,
            WorkerResponse::Healthy {
                v: 1,
                library_loaded: true,
                crl_loaded: false,
                crl_count: 0,
                signing_ready: false,
                tsa_configured: false,
            }
        ));
    }
}
