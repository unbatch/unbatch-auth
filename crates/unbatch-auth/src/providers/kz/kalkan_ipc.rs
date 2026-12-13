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
/// Maximum initial pre-allocation when reading a response frame incrementally (64 KiB).
#[cfg(unix)]
const INITIAL_READ_CAP_BYTES: usize = 64 * 1024;

fn default_wire_version() -> u8 {
    KALKAN_IPC_PROTOCOL_VERSION
}

/// Health status reported by `unbatch-kalkan-worker`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KalkanWorkerHealth {
    pub library_loaded: bool,
    pub crl_loaded: bool,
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
    },
}

impl KalkanWorkerResponse {
    #[cfg(any(unix, test))]
    fn protocol_version(&self) -> u8 {
        match self {
            Self::Ok { v, .. } | Self::Rejected { v, .. } | Self::Error { v, .. } | Self::Healthy { v, .. } => *v,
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

    /// Queries the worker's lock-free health endpoint (`library_loaded`, `crl_loaded`).
    ///
    /// # Errors
    /// Returns [`AuthError::ProviderUnavailable`] if the worker is unreachable, times out, or reports an error.
    pub async fn health(&self) -> Result<KalkanWorkerHealth, AuthError> {
        match self.call_worker(&KalkanWorkerRequest::Health { v: KALKAN_IPC_PROTOCOL_VERSION }).await? {
            KalkanWorkerResponse::Healthy { library_loaded, crl_loaded, .. } => {
                Ok(KalkanWorkerHealth { library_loaded, crl_loaded })
            }
            KalkanWorkerResponse::Error { message, .. } => Err(AuthError::provider_unavailable(message)),
            other => Err(AuthError::provider_unavailable(format!("unexpected worker health response: {other:?}"))),
        }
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
            KalkanWorkerResponse::Healthy { .. } => {
                Err(AuthError::provider_unavailable("unexpected Health response from worker"))
            }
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

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_domain_socket_roundtrip_health_and_revocation_mode_forwarding() {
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
            for _ in 0..2 {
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
                        }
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
        assert_eq!(health, KalkanWorkerHealth { library_loaded: true, crl_loaded: true });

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
