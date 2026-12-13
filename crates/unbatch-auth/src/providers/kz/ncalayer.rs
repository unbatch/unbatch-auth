use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::audit::{AuditEvent, AuditEventType, AuditOutcome, AuditSink};
use crate::crypto::{generate_random_hex, now_unix_secs};
use crate::error::{AuthError, KzRejectCode};
use crate::principal::{Amr, AuthMethod, RequestContext, UserRecord};
use crate::providers::kz::{
    KzChallengePayload, KzConfig, KzEdsVerifier, KzVerifiedCert, emit_kz_audit, validate_verified_cert_and_bind,
};
use crate::store::{ChallengeStore, UserStore};

pub const NCALAYER_CHALLENGE_KIND: &str = "kz_ncalayer_login";

/// Challenge returned to the browser for signing via local `NCALayer` (`wss://127.0.0.1:13579`,
/// compatible with both original `NCALayer` and `OpenNCALayer` desktop).
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NcaLayerChallengeResponse {
    pub challenge_id: String,
    /// Base64-encoded canonical UTF-8 JSON challenge to pass to `basics.signCMS` / `createCMSSignatureFromBase64`.
    pub payload_b64: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredNcaLayerChallenge {
    challenge: KzChallengePayload,
    payload_bytes_b64: String,
}

/// Issues a single-use structured v1 login challenge for `NCALayer` / `OpenNCALayer` desktop.
///
/// # Errors
/// Returns [`AuthError::Config`] if `challenge_ttl_secs < 1`, or [`AuthError::Storage`] if persisting the challenge fails.
pub async fn create_ncalayer_challenge(
    config: &KzConfig,
    challenges: &dyn ChallengeStore,
) -> Result<NcaLayerChallengeResponse, AuthError> {
    if config.challenge_ttl_secs < 1 {
        return Err(AuthError::config("KZ challenge_ttl_secs must be >= 1"));
    }
    let now = now_unix_secs();
    let challenge_id = Uuid::new_v4().to_string();
    let expires_at = now.saturating_add(config.challenge_ttl_secs);

    let challenge = KzChallengePayload {
        v: 1,
        action: "login".to_owned(),
        product: config.product.clone(),
        origin: config.origin.clone(),
        challenge_id: challenge_id.clone(),
        nonce: generate_random_hex(32),
        issued_at: now,
        expires_at,
    };

    let payload_bytes = serde_json::to_vec(&challenge)
        .map_err(|e| AuthError::storage_with_source("failed to serialize NCALayer challenge", e))?;
    let payload_b64 = BASE64_STD.encode(&payload_bytes);

    let stored = StoredNcaLayerChallenge { challenge, payload_bytes_b64: payload_b64.clone() };
    let stored_val = serde_json::to_value(&stored)
        .map_err(|e| AuthError::storage_with_source("failed to encode stored challenge", e))?;
    challenges.put_challenge(&challenge_id, NCALAYER_CHALLENGE_KIND, "", stored_val, expires_at).await?;

    Ok(NcaLayerChallengeResponse { challenge_id, payload_b64, expires_at })
}

/// Atomically consumes `challenge_id`, verifies `cms_b64` via `verifier`, enforces all
/// KZ EDS security checks, and binds the certificate to a `UserRecord`.
///
/// # Errors
/// Returns [`AuthError::InvalidChallenge`] if the challenge is missing/expired, [`AuthError::KzEdsRejected`]
/// if verification or policy checks fail, or [`AuthError::ProviderUnavailable`] / [`AuthError::Storage`] on backend error.
#[expect(clippy::too_many_arguments, reason = "NCALayer CMS verification boundary")]
pub async fn verify_ncalayer_cms(
    config: &KzConfig,
    verifier: &dyn KzEdsVerifier,
    challenges: &dyn ChallengeStore,
    users: &dyn UserStore,
    audit: &dyn AuditSink,
    require_durable_audit: bool,
    challenge_id: &str,
    cms_b64: &str,
    ctx: &RequestContext,
) -> Result<(UserRecord, KzVerifiedCert, std::collections::BTreeMap<String, String>), AuthError> {
    // 1. Atomically consume challenge (prevents replay & race conditions).
    let Some(raw) = challenges.consume_challenge_once(challenge_id, NCALAYER_CHALLENGE_KIND).await? else {
        emit_kz_audit(
            audit,
            require_durable_audit,
            AuditEvent::new(AuditEventType::AuthKzEdsFail, AuditOutcome::Failure)
                .with_method(AuthMethod::KzEds)
                .with_ip(ctx.ip_addr.clone())
                .with_reason("challenge_expired_or_replayed: NCALayer challenge missing, expired, or already consumed"),
        )
        .await?;
        return Err(AuthError::KzEdsRejected {
            code: KzRejectCode::ChallengeExpiredOrReplayed,
            reason: "challenge is invalid, expired, or already used".into(),
        });
    };

    let stored: StoredNcaLayerChallenge = serde_json::from_value(raw).map_err(|_| AuthError::InvalidChallenge)?;
    let expected_payload = BASE64_STD.decode(&stored.payload_bytes_b64).map_err(|_| AuthError::InvalidChallenge)?;

    // 2. Cryptographic verification via configured backend (OpenNCALayer / KalkanWorker / NCANode / Mock).
    let cert = match verifier.verify_cms(cms_b64, &expected_payload, config.login_verify_options()).await {
        Ok(c) => c,
        Err(err) => {
            let reason = match &err {
                AuthError::KzEdsRejected { code, reason } => format!("{}: {reason}", code.as_str()),
                other => format!("verifier_error: {other}"),
            };
            emit_kz_audit(
                audit,
                require_durable_audit,
                AuditEvent::new(AuditEventType::AuthKzEdsFail, AuditOutcome::Failure)
                    .with_method(AuthMethod::KzEds)
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason(reason),
            )
            .await?;
            return Err(err);
        }
    };

    // 3. Enforce origin, expiry, payload match, key usage, revocation, IIN/BIN mod-11, BIN allowlist, account binding.
    let (user, cert, extra_attrs, _) = validate_verified_cert_and_bind(
        config,
        users,
        audit,
        require_durable_audit,
        &stored.challenge,
        &expected_payload,
        cert,
        Amr::KzEdsNcalayer,
        ctx,
    )
    .await?;

    Ok((user, cert, extra_attrs))
}
