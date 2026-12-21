use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::error::{AuthError, KzRejectCode};
use crate::providers::kz::{KzEdsVerifier, KzKeyUsagePolicy, KzVerifiedCert, KzVerifyOptions, RevocationMode};

/// Wire protocol version spoken with `unbatch-kalkan-worker`.
pub const KALKAN_IPC_PROTOCOL_VERSION: u8 = 1;
/// Hard wire limit on IPC request/response frames (2 MiB).
pub const MAX_KALKAN_IPC_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// Maximum raw input size for `sign_cms` / `sign_xml` (1,408 KiB), guaranteeing headroom for
/// 4/3 Base64 expansion, CMS/XML signature envelope, TSA token, and JSON framing inside 2 MiB.
pub const MAX_KALKAN_SIGN_INPUT_BYTES: usize = 1_408 * 1024;
/// Maximum initial pre-allocation when reading a response frame incrementally (64 KiB).
#[cfg(unix)]
const INITIAL_READ_CAP_BYTES: usize = 64 * 1024;

fn default_wire_version() -> u8 {
    KALKAN_IPC_PROTOCOL_VERSION
}

/// Health status reported by `unbatch-kalkan-worker`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools, reason = "public worker health DTO exposes independent readiness flags")]
pub struct KalkanWorkerHealth {
    pub library_loaded: bool,
    pub crl_loaded: bool,
    pub crl_count: usize,
    pub signing_ready: bool,
    pub tsa_configured: bool,
}

/// Output returned by server-side signing operations ([`KalkanWorkerVerifier::sign_cms`]
/// and [`KalkanWorkerVerifier::sign_xml`]).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KalkanSignedOutput {
    /// Decoded signature bytes (DER-encoded CMS for `sign_cms`, UTF-8 signed XML bytes for `sign_xml`).
    pub signature: Vec<u8>,
    /// Standard Base64 encoding of `signature`.
    pub signature_b64: String,
    /// Optional Unix timestamp (seconds) extracted from an embedded TSA token when `with_timestamp` was requested.
    pub tsa_time_unix: Option<i64>,
}

impl KalkanSignedOutput {
    /// Interprets [`Self::signature`] as UTF-8 text (convenience helper for `sign_xml` outputs).
    ///
    /// # Errors
    /// Returns [`std::str::Utf8Error`] if the raw signature bytes are not valid UTF-8.
    pub fn as_utf8(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.signature)
    }
}

/// Wire request sent over Unix Domain Socket to `unbatch-kalkan-worker`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum KalkanWorkerRequest {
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

/// Wire response returned by `unbatch-kalkan-worker`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum KalkanWorkerResponse {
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

impl KalkanWorkerResponse {
    #[cfg(any(unix, test))]
    fn protocol_version(&self) -> u8 {
        match self {
            Self::Ok { v, .. }
            | Self::Signed { v, .. }
            | Self::CrlReloaded { v, .. }
            | Self::Rejected { v, .. }
            | Self::Error { v, .. }
            | Self::Healthy { v, .. } => *v,
        }
    }

    fn variant_name(&self) -> &'static str {
        match self {
            Self::Ok { .. } => "ok",
            Self::Signed { .. } => "signed",
            Self::CrlReloaded { .. } => "crl_reloaded",
            Self::Rejected { .. } => "rejected",
            Self::Error { .. } => "error",
            Self::Healthy { .. } => "healthy",
        }
    }
}

/// Configuration for [`KalkanWorkerVerifier`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KalkanWorkerConfig {
    /// Path to the Unix Domain Socket created by `unbatch-kalkan-worker` (e.g., `/run/unbatch/kalkan.sock`).
    pub socket_path: PathBuf,
    /// Per-request IPC timeout covering semaphore wait + socket I/O (default 3 seconds).
    pub timeout: Duration,
    /// Maximum concurrent in-flight IPC requests (default 16).
    pub max_concurrency: usize,
}

impl KalkanWorkerConfig {
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self { socket_path: socket_path.into(), timeout: Duration::from_secs(3), max_concurrency: 16 }
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    #[must_use]
    pub fn with_max_concurrency(mut self, max_concurrency: usize) -> Self {
        self.max_concurrency = max_concurrency;
        self
    }
}

/// [`KzEdsVerifier`] client that communicates with the isolated `unbatch-kalkan-worker`
/// process over a Unix Domain Socket using length-prefixed JSON framing (`u32 BE len || json`).
///
/// Process isolation guarantees that a crash or memory leak inside proprietary
/// `libkalkancryptwr-64.so` never brings down the host application server.
pub struct KalkanWorkerVerifier {
    config: KalkanWorkerConfig,
    semaphore: Arc<Semaphore>,
}

impl fmt::Debug for KalkanWorkerVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KalkanWorkerVerifier")
            .field("socket_path", &self.config.socket_path)
            .field("timeout", &self.config.timeout)
            .field("max_concurrency", &self.config.max_concurrency)
            .finish_non_exhaustive()
    }
}

impl KalkanWorkerVerifier {
    #[must_use]
    pub fn new(config: KalkanWorkerConfig) -> Self {
        let permits = config.max_concurrency.max(1);
        Self { config, semaphore: Arc::new(Semaphore::new(permits)) }
    }

    /// Queries the worker's lock-free health endpoint (`library_loaded`, `crl_loaded`, `crl_count`,
    /// `signing_ready`, `tsa_configured`).
    ///
    /// # Errors
    /// Returns [`AuthError::ProviderUnavailable`] if the worker is unreachable, times out, or reports an error.
    pub async fn health(&self) -> Result<KalkanWorkerHealth, AuthError> {
        match self.call_worker(&KalkanWorkerRequest::Health { v: KALKAN_IPC_PROTOCOL_VERSION }).await? {
            KalkanWorkerResponse::Healthy {
                library_loaded,
                crl_loaded,
                crl_count,
                signing_ready,
                tsa_configured,
                ..
            } => Ok(KalkanWorkerHealth { library_loaded, crl_loaded, crl_count, signing_ready, tsa_configured }),
            KalkanWorkerResponse::Error { message, .. } => Err(AuthError::provider_unavailable(message)),
            other => Err(AuthError::provider_unavailable(format!(
                "unexpected worker health response variant: {}",
                other.variant_name()
            ))),
        }
    }

    /// Requests server-side CMS signing using the keystore pre-loaded by `unbatch-kalkan-worker`.
    ///
    /// Private keys and key passwords are never transmitted over IPC; the worker must be started
    /// with `UNBATCH_KALKAN_SIGN_ENABLED=1` and worker-local key configuration.
    ///
    /// # Errors
    /// Returns [`AuthError::KzEdsRejected`] if `payload` is empty or exceeds [`MAX_KALKAN_SIGN_INPUT_BYTES`],
    /// or [`AuthError::ProviderUnavailable`] if the worker is unreachable, signing is disabled,
    /// or `KalkanCrypt` signing fails.
    pub async fn sign_cms(
        &self,
        payload: &[u8],
        detached: bool,
        with_timestamp: bool,
    ) -> Result<KalkanSignedOutput, AuthError> {
        if payload.is_empty() {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::MalformedInput,
                reason: "CMS signing payload cannot be empty".into(),
            });
        }
        if payload.len() > MAX_KALKAN_SIGN_INPUT_BYTES {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::MalformedInput,
                reason: format!("CMS signing payload exceeds {MAX_KALKAN_SIGN_INPUT_BYTES}-byte IPC signing limit"),
            });
        }
        let req = KalkanWorkerRequest::SignCms {
            v: KALKAN_IPC_PROTOCOL_VERSION,
            payload_b64: BASE64_STD.encode(payload),
            detached,
            with_timestamp,
        };
        let resp = self.call_worker(&req).await?;
        Self::unwrap_signed_response(resp, false)
    }

    /// Requests server-side `XMLDSig` signing using the keystore pre-loaded by `unbatch-kalkan-worker`.
    ///
    /// # Errors
    /// Returns [`AuthError::KzEdsRejected`] if `xml` is empty, contains interior NUL bytes, or
    /// exceeds [`MAX_KALKAN_SIGN_INPUT_BYTES`]; or [`AuthError::ProviderUnavailable`] if the worker is
    /// unreachable, signing is disabled, or `KalkanCrypt` XML signing fails.
    pub async fn sign_xml(
        &self,
        xml: &str,
        sign_node_id: Option<&str>,
        parent_sign_node: Option<&str>,
        parent_namespace: Option<&str>,
        with_timestamp: bool,
    ) -> Result<KalkanSignedOutput, AuthError> {
        if xml.is_empty() {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::MalformedInput,
                reason: "XML signing payload cannot be empty".into(),
            });
        }
        if xml.len() > MAX_KALKAN_SIGN_INPUT_BYTES {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::MalformedInput,
                reason: format!("XML signing payload exceeds {MAX_KALKAN_SIGN_INPUT_BYTES}-byte IPC signing limit"),
            });
        }
        if xml.contains('\0')
            || sign_node_id.is_some_and(|s| s.contains('\0'))
            || parent_sign_node.is_some_and(|s| s.contains('\0'))
            || parent_namespace.is_some_and(|s| s.contains('\0'))
        {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::MalformedInput,
                reason: "XML signing input contains interior NUL byte".into(),
            });
        }
        let req = KalkanWorkerRequest::SignXml {
            v: KALKAN_IPC_PROTOCOL_VERSION,
            xml: xml.to_owned(),
            sign_node_id: sign_node_id.map(str::to_owned),
            parent_sign_node: parent_sign_node.map(str::to_owned),
            parent_namespace: parent_namespace.map(str::to_owned),
            with_timestamp,
        };
        let resp = self.call_worker(&req).await?;
        Self::unwrap_signed_response(resp, true)
    }

    /// Atomically reloads offline `.crl` files from the worker's configured `UNBATCH_KALKAN_CRL_DIR`.
    /// Returns the number of indexed `.crl` files after reload.
    ///
    /// # Errors
    /// Returns [`AuthError::ProviderUnavailable`] if the worker is unreachable, times out, or
    /// fails to scan the CRL directory.
    pub async fn reload_crl(&self) -> Result<usize, AuthError> {
        let resp = self.call_worker(&KalkanWorkerRequest::ReloadCrl { v: KALKAN_IPC_PROTOCOL_VERSION }).await?;
        Self::unwrap_crl_reloaded_response(resp)
    }

    /// Encodes a request frame (`u32` big-endian length prefix + JSON payload), enforcing the 2 MiB cap.
    pub(crate) fn encode_frame(req: &KalkanWorkerRequest) -> Result<Vec<u8>, AuthError> {
        let json =
            serde_json::to_vec(req).map_err(|e| AuthError::storage_with_source("kalkan IPC serialize error", e))?;
        if json.len() > MAX_KALKAN_IPC_FRAME_BYTES {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::MalformedInput,
                reason: "CMS/XML payload exceeds 2 MiB IPC limit".into(),
            });
        }
        let len_u32 = u32::try_from(json.len()).map_err(|_| AuthError::KzEdsRejected {
            code: KzRejectCode::MalformedInput,
            reason: "CMS/XML payload exceeds u32 frame header".into(),
        })?;
        let mut frame = Vec::with_capacity(4 + json.len());
        frame.extend_from_slice(&len_u32.to_be_bytes());
        frame.extend_from_slice(&json);
        Ok(frame)
    }

    /// Decodes a JSON response payload into [`KalkanWorkerResponse`] and validates protocol version.
    #[cfg(any(unix, test))]
    pub(crate) fn decode_response(payload: &[u8]) -> Result<KalkanWorkerResponse, AuthError> {
        let resp: KalkanWorkerResponse = serde_json::from_slice(payload)
            .map_err(|e| AuthError::provider_unavailable_with_source("invalid kalkan worker response JSON", e))?;
        let version = resp.protocol_version();
        if version != KALKAN_IPC_PROTOCOL_VERSION {
            return Err(AuthError::provider_unavailable(format!(
                "unsupported kalkan worker protocol version {version} (expected {KALKAN_IPC_PROTOCOL_VERSION})"
            )));
        }
        Ok(resp)
    }

    #[cfg(unix)]
    async fn call_worker(&self, req: &KalkanWorkerRequest) -> Result<KalkanWorkerResponse, AuthError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixStream;

        // Encode & enforce frame limits BEFORE acquiring a concurrency permit so malformed
        // oversized inputs cannot consume worker slots.
        let frame = Self::encode_frame(req)?;
        let timeout = self.config.timeout;
        let path = self.config.socket_path.clone();
        let semaphore = Arc::clone(&self.semaphore);

        // Single shared deadline covering both semaphore acquisition and socket I/O.
        tokio::time::timeout(timeout, async move {
            let _permit = semaphore
                .acquire()
                .await
                .map_err(|e| AuthError::provider_unavailable_with_source("kalkan worker semaphore closed", e))?;

            let mut stream = UnixStream::connect(&path).await.map_err(|e| {
                AuthError::provider_unavailable_with_source(
                    format!("cannot connect to kalkan worker at {}", path.display()),
                    e,
                )
            })?;
            stream
                .write_all(&frame)
                .await
                .map_err(|e| AuthError::provider_unavailable_with_source("kalkan worker write failed", e))?;
            stream
                .flush()
                .await
                .map_err(|e| AuthError::provider_unavailable_with_source("kalkan worker flush failed", e))?;

            let mut len_buf = [0u8; 4];
            stream
                .read_exact(&mut len_buf)
                .await
                .map_err(|e| AuthError::provider_unavailable_with_source("kalkan worker response read failed", e))?;
            let resp_len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(usize::MAX);
            if resp_len == 0 || resp_len > MAX_KALKAN_IPC_FRAME_BYTES {
                return Err(AuthError::provider_unavailable(format!(
                    "kalkan worker returned invalid frame size: {resp_len}"
                )));
            }
            // Read incrementally (cap initial allocation at 64 KiB) to prevent memory amplification.
            let mut payload = Vec::with_capacity(resp_len.min(INITIAL_READ_CAP_BYTES));
            let take_len = u64::try_from(resp_len).unwrap_or(u64::MAX);
            let mut limited = (&mut stream).take(take_len);
            limited
                .read_to_end(&mut payload)
                .await
                .map_err(|e| AuthError::provider_unavailable_with_source("kalkan worker payload read failed", e))?;
            if payload.len() != resp_len {
                return Err(AuthError::provider_unavailable("kalkan worker closed stream mid-frame"));
            }
            Self::decode_response(&payload)
        })
        .await
        .map_err(|_| AuthError::provider_unavailable("kalkan worker IPC timed out"))?
    }

    #[cfg(not(unix))]
    fn call_worker(&self, req: &KalkanWorkerRequest) -> std::future::Ready<Result<KalkanWorkerResponse, AuthError>> {
        let _ = &self.semaphore;
        if let Err(err) = Self::encode_frame(req) {
            return std::future::ready(Err(err));
        }
        std::future::ready(Err(AuthError::provider_unavailable(
            "KalkanWorkerVerifier requires Unix Domain Sockets (Linux/macOS); on Windows use OpenNcaLayerHttpVerifier or NcaNodeVerifier",
        )))
    }

    fn unwrap_verify_response(resp: KalkanWorkerResponse) -> Result<KzVerifiedCert, AuthError> {
        match resp {
            KalkanWorkerResponse::Ok { cert, .. } => Ok(cert),
            KalkanWorkerResponse::Rejected { code, reason, .. } => Err(AuthError::KzEdsRejected { code, reason }),
            KalkanWorkerResponse::Error { message, .. } => Err(AuthError::provider_unavailable(message)),
            other @ (KalkanWorkerResponse::Healthy { .. }
            | KalkanWorkerResponse::Signed { .. }
            | KalkanWorkerResponse::CrlReloaded { .. }) => Err(AuthError::provider_unavailable(format!(
                "unexpected worker verification response variant: {}",
                other.variant_name()
            ))),
        }
    }

    fn unwrap_signed_response(resp: KalkanWorkerResponse, require_utf8: bool) -> Result<KalkanSignedOutput, AuthError> {
        match resp {
            KalkanWorkerResponse::Signed { signature_b64, tsa_time_unix, .. } => {
                let signature = BASE64_STD.decode(signature_b64.as_bytes()).map_err(|e| {
                    AuthError::provider_unavailable_with_source("kalkan worker returned invalid base64 signature", e)
                })?;
                if signature.is_empty() {
                    return Err(AuthError::provider_unavailable("kalkan worker returned empty signature"));
                }
                if require_utf8 && std::str::from_utf8(&signature).is_err() {
                    return Err(AuthError::provider_unavailable("kalkan worker returned non-UTF-8 signed XML"));
                }
                Ok(KalkanSignedOutput { signature, signature_b64, tsa_time_unix })
            }
            KalkanWorkerResponse::Rejected { code, reason, .. } => Err(AuthError::KzEdsRejected { code, reason }),
            KalkanWorkerResponse::Error { message, .. } => Err(AuthError::provider_unavailable(message)),
            other => Err(AuthError::provider_unavailable(format!(
                "unexpected worker signing response variant: {}",
                other.variant_name()
            ))),
        }
    }

    fn unwrap_crl_reloaded_response(resp: KalkanWorkerResponse) -> Result<usize, AuthError> {
        match resp {
            KalkanWorkerResponse::CrlReloaded { crl_count, .. } => Ok(crl_count),
            KalkanWorkerResponse::Error { message, .. } => Err(AuthError::provider_unavailable(message)),
            other => Err(AuthError::provider_unavailable(format!(
                "unexpected worker CRL reload response variant: {}",
                other.variant_name()
            ))),
        }
    }
}

#[async_trait]
impl KzEdsVerifier for KalkanWorkerVerifier {
    async fn verify_cms(
        &self,
        cms_base64: &str,
        expected_payload: &[u8],
        options: KzVerifyOptions,
    ) -> Result<KzVerifiedCert, AuthError> {
        if cms_base64.len() > MAX_KALKAN_IPC_FRAME_BYTES || expected_payload.len() > MAX_KALKAN_IPC_FRAME_BYTES {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::MalformedInput,
                reason: "CMS or expected payload exceeds 2 MiB IPC limit".into(),
            });
        }
        let req = KalkanWorkerRequest::VerifyCms {
            v: KALKAN_IPC_PROTOCOL_VERSION,
            cms_base64: cms_base64.to_owned(),
            expected_payload_b64: BASE64_STD.encode(expected_payload),
            policy: options.policy,
            revocation_mode: options.revocation_mode,
        };
        let resp = self.call_worker(&req).await?;
        Self::unwrap_verify_response(resp)
    }

    async fn verify_xml(&self, signed_xml: &str, options: KzVerifyOptions) -> Result<KzVerifiedCert, AuthError> {
        if signed_xml.len() > MAX_KALKAN_IPC_FRAME_BYTES {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::MalformedInput,
                reason: "signed XML exceeds 2 MiB IPC limit".into(),
            });
        }
        let req = KalkanWorkerRequest::VerifyXml {
            v: KALKAN_IPC_PROTOCOL_VERSION,
            signed_xml: signed_xml.to_owned(),
            policy: options.policy,
            revocation_mode: options.revocation_mode,
        };
        let resp = self.call_worker(&req).await?;
        Self::unwrap_verify_response(resp)
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use std::assert_matches;

    use super::*;
    use crate::providers::kz::KzCertUsage;

    #[test]
    fn ipc_frame_codec_enforces_2mib_limit_version_and_base64_payload_wire_format() {
        let small = KalkanWorkerRequest::Health { v: KALKAN_IPC_PROTOCOL_VERSION };
        let frame = KalkanWorkerVerifier::encode_frame(&small).unwrap();
        let len = usize::try_from(u32::from_be_bytes(frame[0..4].try_into().unwrap())).unwrap();
        assert_eq!(len, frame.len() - 4);

        let oversized = KalkanWorkerRequest::VerifyXml {
            v: KALKAN_IPC_PROTOCOL_VERSION,
            signed_xml: "X".repeat(MAX_KALKAN_IPC_FRAME_BYTES + 100),
            policy: KzKeyUsagePolicy::AuthOnly,
            revocation_mode: RevocationMode::OfflineCrl,
        };
        let err = KalkanWorkerVerifier::encode_frame(&oversized).unwrap_err();
        assert_matches!(err, AuthError::KzEdsRejected { code: KzRejectCode::MalformedInput, .. });

        // Verify payload_bytes on KzVerifiedCert itself is serialized as compact base64 string (not JSON byte array!).
        let cert = KzVerifiedCert {
            iin: "900101300123".into(),
            bin: None,
            full_name: "TEST".into(),
            org_name: None,
            cert_serial: "1234".into(),
            issuer_cn: "NCA RK".into(),
            not_before: 1,
            not_after: 2,
            key_usage: KzCertUsage::AuthAndSign,
            revocation_checked: true,
            payload_bytes: vec![0xAA; 1024],
        };
        let json_str =
            serde_json::to_string(&KalkanWorkerResponse::Ok { v: KALKAN_IPC_PROTOCOL_VERSION, cert }).unwrap();
        assert!(json_str.len() < 2000, "base64 wire format should stay compact, got {} bytes", json_str.len());
        let decoded = KalkanWorkerVerifier::decode_response(json_str.as_bytes()).unwrap();
        let cert = KalkanWorkerVerifier::unwrap_verify_response(decoded).unwrap();
        assert_eq!(cert.payload_bytes, vec![0xAA; 1024]);
        assert_eq!(cert.key_usage, KzCertUsage::AuthAndSign);

        // Unsupported wire version must be rejected.
        let bad_ver = br#"{"status":"healthy","v":99,"library_loaded":true,"crl_loaded":true}"#;
        assert_matches!(KalkanWorkerVerifier::decode_response(bad_ver), Err(AuthError::ProviderUnavailable { .. }));

        // Golden wire contract parity with `unbatch-kalkan-worker::protocol`.
        let ok_json = br#"{"status":"ok","v":1,"cert":{"iin":"900101300123","bin":"240540001234","full_name":"TEST","org_name":"ACME","cert_serial":"AB12","issuer_cn":"NCA RK","not_before":1,"not_after":2,"key_usage":"auth_and_sign","revocation_checked":true,"payload_bytes":"aGVsbG8="}}"#;
        let ok_resp = KalkanWorkerVerifier::decode_response(ok_json).unwrap();
        let ok_cert = KalkanWorkerVerifier::unwrap_verify_response(ok_resp).unwrap();
        assert_eq!(ok_cert.payload_bytes, b"hello");
        assert_eq!(ok_cert.key_usage, KzCertUsage::AuthAndSign);

        let rej_json = br#"{"status":"rejected","v":1,"code":"certificate_revoked","reason":"revoked"}"#;
        let rej_resp = KalkanWorkerVerifier::decode_response(rej_json).unwrap();
        assert_matches!(
            KalkanWorkerVerifier::unwrap_verify_response(rej_resp),
            Err(AuthError::KzEdsRejected { code: KzRejectCode::CertificateRevoked, .. })
        );

        let verify_cms_req = KalkanWorkerRequest::VerifyCms {
            v: KALKAN_IPC_PROTOCOL_VERSION,
            cms_base64: "Y21z".into(),
            expected_payload_b64: "cGF5bG9hZA==".into(),
            policy: KzKeyUsagePolicy::AuthOnly,
            revocation_mode: RevocationMode::OcspWithCrlFallback,
        };
        let verify_cms_val = serde_json::to_value(&verify_cms_req).unwrap();
        assert_eq!(verify_cms_val["op"], "verify_cms");
        assert_eq!(verify_cms_val["v"], 1);
        assert_eq!(verify_cms_val["policy"], "auth_only");
        assert_eq!(verify_cms_val["revocation_mode"], "ocsp_with_crl_fallback");
    }

    #[test]
    fn signing_tsa_crl_reload_and_extended_health_protocol_roundtrip() {
        // SignCms request serialization
        let sign_cms_req = KalkanWorkerRequest::SignCms {
            v: KALKAN_IPC_PROTOCOL_VERSION,
            payload_b64: BASE64_STD.encode(b"report-hash"),
            detached: true,
            with_timestamp: true,
        };
        let sign_cms_val = serde_json::to_value(&sign_cms_req).unwrap();
        assert_eq!(sign_cms_val["op"], "sign_cms");
        assert_eq!(sign_cms_val["v"], 1);
        assert_eq!(sign_cms_val["detached"], true);
        assert_eq!(sign_cms_val["with_timestamp"], true);
        let decoded_cms_req: KalkanWorkerRequest = serde_json::from_value(sign_cms_val).unwrap();
        assert_matches!(decoded_cms_req, KalkanWorkerRequest::SignCms { detached: true, with_timestamp: true, .. });

        // SignXml request serialization
        let sign_xml_req = KalkanWorkerRequest::SignXml {
            v: KALKAN_IPC_PROTOCOL_VERSION,
            xml: "<doc Id=\"n1\"/>".into(),
            sign_node_id: Some("n1".into()),
            parent_sign_node: Some("doc".into()),
            parent_namespace: None,
            with_timestamp: false,
        };
        let sign_xml_val = serde_json::to_value(&sign_xml_req).unwrap();
        assert_eq!(sign_xml_val["op"], "sign_xml");
        assert_eq!(sign_xml_val["sign_node_id"], "n1");
        assert_eq!(sign_xml_val["parent_sign_node"], "doc");
        let decoded_xml_req: KalkanWorkerRequest = serde_json::from_value(sign_xml_val).unwrap();
        assert_matches!(decoded_xml_req, KalkanWorkerRequest::SignXml { with_timestamp: false, .. });

        // ReloadCrl request serialization
        let reload_req = KalkanWorkerRequest::ReloadCrl { v: KALKAN_IPC_PROTOCOL_VERSION };
        let reload_val = serde_json::to_value(&reload_req).unwrap();
        assert_eq!(reload_val["op"], "reload_crl");
        assert_eq!(reload_val["v"], 1);

        // Signed response decoding (CMS + XML + invalid base64 + non-UTF-8 XML rejection)
        let signed_json = br#"{"status":"signed","v":1,"signature_b64":"PHNpZ25lZC8+","tsa_time_unix":1760000123}"#;
        let signed_resp = KalkanWorkerVerifier::decode_response(signed_json).unwrap();
        let out = KalkanWorkerVerifier::unwrap_signed_response(signed_resp, true).unwrap();
        assert_eq!(out.as_utf8().unwrap(), "<signed/>");
        assert_eq!(out.signature_b64, "PHNpZ25lZC8+");
        assert_eq!(out.tsa_time_unix, Some(1_760_000_123));

        let bad_b64 = br#"{"status":"signed","v":1,"signature_b64":"!!!not-base64!!!"}"#;
        let bad_b64_resp = KalkanWorkerVerifier::decode_response(bad_b64).unwrap();
        assert_matches!(
            KalkanWorkerVerifier::unwrap_signed_response(bad_b64_resp, false),
            Err(AuthError::ProviderUnavailable { .. })
        );

        let non_utf8_xml = br#"{"status":"signed","v":1,"signature_b64":"//8="}"#;
        let non_utf8_resp = KalkanWorkerVerifier::decode_response(non_utf8_xml).unwrap();
        assert_matches!(
            KalkanWorkerVerifier::unwrap_signed_response(non_utf8_resp, true),
            Err(AuthError::ProviderUnavailable { .. })
        );

        // CrlReloaded response decoding
        let crl_json = br#"{"status":"crl_reloaded","v":1,"crl_count":4}"#;
        let crl_resp = KalkanWorkerVerifier::decode_response(crl_json).unwrap();
        assert_eq!(KalkanWorkerVerifier::unwrap_crl_reloaded_response(crl_resp).unwrap(), 4);

        // Backwards-compatible legacy Healthy response without additive fields defaults to 0 / false
        let legacy_health = br#"{"status":"healthy","v":1,"library_loaded":true,"crl_loaded":false}"#;
        let legacy_resp = KalkanWorkerVerifier::decode_response(legacy_health).unwrap();
        assert_matches!(
            legacy_resp,
            KalkanWorkerResponse::Healthy {
                library_loaded: true,
                crl_loaded: false,
                crl_count: 0,
                signing_ready: false,
                tsa_configured: false,
                ..
            }
        );

        // Extended Healthy response with all additive fields
        let ext_health = br#"{"status":"healthy","v":1,"library_loaded":true,"crl_loaded":true,"crl_count":3,"signing_ready":true,"tsa_configured":true}"#;
        let ext_resp = KalkanWorkerVerifier::decode_response(ext_health).unwrap();
        assert_matches!(
            ext_resp,
            KalkanWorkerResponse::Healthy {
                library_loaded: true,
                crl_loaded: true,
                crl_count: 3,
                signing_ready: true,
                tsa_configured: true,
                ..
            }
        );

        // Oversized signing payloads fail closed before IPC
        let oversized_sign = KalkanWorkerRequest::SignCms {
            v: KALKAN_IPC_PROTOCOL_VERSION,
            payload_b64: "A".repeat(MAX_KALKAN_IPC_FRAME_BYTES + 1),
            detached: true,
            with_timestamp: false,
        };
        assert_matches!(
            KalkanWorkerVerifier::encode_frame(&oversized_sign),
            Err(AuthError::KzEdsRejected { code: KzRejectCode::MalformedInput, .. })
        );
    }

    #[tokio::test]
    async fn sign_methods_enforce_input_bounds_before_transport() {
        let verifier = KalkanWorkerVerifier::new(KalkanWorkerConfig::new("/nonexistent/kalkan.sock"));

        assert_matches!(
            verifier.sign_cms(&[], true, false).await,
            Err(AuthError::KzEdsRejected { code: KzRejectCode::MalformedInput, .. })
        );
        // Reject inputs exceeding MAX_KALKAN_SIGN_INPUT_BYTES before Base64 expansion pushes frame past 2 MiB
        assert_matches!(
            verifier.sign_cms(&vec![0x42; MAX_KALKAN_SIGN_INPUT_BYTES + 1], true, false).await,
            Err(AuthError::KzEdsRejected { code: KzRejectCode::MalformedInput, .. })
        );
        assert_matches!(
            verifier.sign_xml("", None, None, None, false).await,
            Err(AuthError::KzEdsRejected { code: KzRejectCode::MalformedInput, .. })
        );
        assert_matches!(
            verifier.sign_xml("<doc>\0</doc>", None, None, None, false).await,
            Err(AuthError::KzEdsRejected { code: KzRejectCode::MalformedInput, .. })
        );
        assert_matches!(
            verifier.sign_xml("<doc/>", Some("bad\0id"), None, None, false).await,
            Err(AuthError::KzEdsRejected { code: KzRejectCode::MalformedInput, .. })
        );
        assert_matches!(
            verifier.sign_xml(&"X".repeat(MAX_KALKAN_SIGN_INPUT_BYTES + 1), None, None, None, false).await,
            Err(AuthError::KzEdsRejected { code: KzRejectCode::MalformedInput, .. })
        );

        // Verify unexpected-variant errors stay compact (variant name only, never dumping large base64 payloads).
        let huge_signed = KalkanWorkerResponse::Signed {
            v: KALKAN_IPC_PROTOCOL_VERSION,
            signature_b64: "A".repeat(128 * 1024),
            tsa_time_unix: None,
        };
        let err = KalkanWorkerVerifier::unwrap_verify_response(huge_signed).unwrap_err();
        assert!(err.to_string().len() < 256, "unexpected variant error must not dump payload: {err}");
    }

    #[cfg(unix)]
    #[expect(clippy::too_many_lines, reason = "end-to-end mock UDS roundtrip covering all worker RPCs")]
    #[tokio::test]
    async fn unix_domain_socket_roundtrip_health_signing_reload_and_verify() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        struct RemoveOnDrop(PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }

        let id = uuid::Uuid::new_v4().simple().to_string();
        let sock_path = PathBuf::from(format!("/tmp/uk_{}.sock", &id[..12]));
        let _cleanup = RemoveOnDrop(sock_path.clone());
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..5 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut len_buf = [0u8; 4];
                stream.read_exact(&mut len_buf).await.unwrap();
                let len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap();
                let mut req_buf = vec![0u8; len];
                stream.read_exact(&mut req_buf).await.unwrap();
                let req: KalkanWorkerRequest = serde_json::from_slice(&req_buf).unwrap();
                let resp = match req {
                    KalkanWorkerRequest::VerifyCms { v, revocation_mode, .. } => {
                        assert_eq!(v, KALKAN_IPC_PROTOCOL_VERSION);
                        assert_eq!(revocation_mode, RevocationMode::OfflineCrl);
                        KalkanWorkerResponse::Rejected {
                            v: KALKAN_IPC_PROTOCOL_VERSION,
                            code: KzRejectCode::CertificateRevoked,
                            reason: "mock worker revoked".into(),
                        }
                    }
                    KalkanWorkerRequest::Health { v } => {
                        assert_eq!(v, KALKAN_IPC_PROTOCOL_VERSION);
                        KalkanWorkerResponse::Healthy {
                            v: KALKAN_IPC_PROTOCOL_VERSION,
                            library_loaded: true,
                            crl_loaded: true,
                            crl_count: 2,
                            signing_ready: true,
                            tsa_configured: true,
                        }
                    }
                    KalkanWorkerRequest::SignCms { v, payload_b64, detached, with_timestamp } => {
                        assert_eq!(v, KALKAN_IPC_PROTOCOL_VERSION);
                        assert_eq!(BASE64_STD.decode(payload_b64.as_bytes()).unwrap(), b"hello-pdf");
                        assert!(detached);
                        assert!(with_timestamp);
                        KalkanWorkerResponse::Signed {
                            v: KALKAN_IPC_PROTOCOL_VERSION,
                            signature_b64: BASE64_STD.encode(b"MOCK-DER-CMS"),
                            tsa_time_unix: Some(1_760_000_555),
                        }
                    }
                    KalkanWorkerRequest::SignXml {
                        v,
                        xml,
                        sign_node_id,
                        parent_sign_node,
                        parent_namespace,
                        with_timestamp,
                    } => {
                        assert_eq!(v, KALKAN_IPC_PROTOCOL_VERSION);
                        assert_eq!(xml, "<doc Id=\"r1\"/>");
                        assert_eq!(sign_node_id.as_deref(), Some("r1"));
                        assert_eq!(parent_sign_node.as_deref(), Some("doc"));
                        assert_eq!(parent_namespace, None);
                        assert!(!with_timestamp);
                        KalkanWorkerResponse::Signed {
                            v: KALKAN_IPC_PROTOCOL_VERSION,
                            signature_b64: BASE64_STD.encode(b"<doc Id=\"r1\"><ds:Signature/></doc>"),
                            tsa_time_unix: None,
                        }
                    }
                    KalkanWorkerRequest::ReloadCrl { v } => {
                        assert_eq!(v, KALKAN_IPC_PROTOCOL_VERSION);
                        KalkanWorkerResponse::CrlReloaded { v: KALKAN_IPC_PROTOCOL_VERSION, crl_count: 3 }
                    }
                    KalkanWorkerRequest::VerifyXml { .. } => {
                        KalkanWorkerResponse::Error { v: KALKAN_IPC_PROTOCOL_VERSION, message: "unexpected".into() }
                    }
                };
                let payload = serde_json::to_vec(&resp).unwrap();
                let payload_len = u32::try_from(payload.len()).unwrap();
                stream.write_all(&payload_len.to_be_bytes()).await.unwrap();
                stream.write_all(&payload).await.unwrap();
                stream.flush().await.unwrap();
            }
        });

        let verifier = KalkanWorkerVerifier::new(KalkanWorkerConfig::new(&sock_path));
        let health = verifier.health().await.unwrap();
        assert_eq!(
            health,
            KalkanWorkerHealth {
                library_loaded: true,
                crl_loaded: true,
                crl_count: 2,
                signing_ready: true,
                tsa_configured: true,
            }
        );

        let cms_out = verifier.sign_cms(b"hello-pdf", true, true).await.unwrap();
        assert_eq!(cms_out.signature, b"MOCK-DER-CMS");
        assert_eq!(cms_out.tsa_time_unix, Some(1_760_000_555));

        let xml_out = verifier.sign_xml("<doc Id=\"r1\"/>", Some("r1"), Some("doc"), None, false).await.unwrap();
        assert_eq!(xml_out.as_utf8().unwrap(), "<doc Id=\"r1\"><ds:Signature/></doc>");
        assert_eq!(xml_out.tsa_time_unix, None);

        let crl_count = verifier.reload_crl().await.unwrap();
        assert_eq!(crl_count, 3);

        let err = verifier
            .verify_cms(
                "Y21z",
                b"payload",
                KzVerifyOptions::new(KzKeyUsagePolicy::AuthOnly, RevocationMode::OfflineCrl),
            )
            .await
            .unwrap_err();
        assert_matches!(err, AuthError::KzEdsRejected { code: KzRejectCode::CertificateRevoked, .. });

        server.await.unwrap();
    }
}
