use std::collections::BTreeMap;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

use crate::audit::{AuditEvent, AuditEventType, AuditOutcome, AuditSink};
use crate::crypto::{ct_eq, generate_opaque_token, generate_random_hex, now_unix_secs, sha256_hex};
use crate::error::{AuthError, KzRejectCode};
use crate::principal::{Amr, AuthMethod, RequestContext, SecretString, UserRecord};
use crate::providers::kz::{
    KzChallengePayload, KzConfig, KzEdsVerifier, KzVerifiedCert, emit_kz_audit, validate_verified_cert_and_bind,
};
use crate::store::{ChallengeStore, UserStore};

pub const EGOV_QR_CHALLENGE_KIND: &str = "kz_egov_qr_login";
const STATUS_PENDING: &str = "pending";
const STATUS_VERIFYING_PREFIX: &str = "verifying:";
const STATUS_VERIFIED: &str = "verified";
const STATUS_REJECTED: &str = "rejected";
/// Seconds after which a stuck `verifying:<claim>` state (e.g., from a cancelled HTTP PUT)
/// may be atomically reclaimed by a retry from eGov Mobile.
const VERIFYING_RECLAIM_SECS: i64 = 15;

mod secret_string_serde {
    use super::{Deserialize, Deserializer, SecretString, Serializer};

    pub fn serialize<S: Serializer>(val: &SecretString, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(val.expose())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<SecretString, D::Error> {
        String::deserialize(deserializer).map(SecretString::new)
    }
}

/// Result of initiating an eGov Mobile QR login session (`POST /auth/kz/egov-qr/init`).
#[non_exhaustive]
#[derive(Clone, Serialize, Deserialize)]
pub struct EgovQrInitResponse {
    pub session_id: String,
    /// Deep-link URI to render as QR code (`mobileSign:<meta_url>`).
    pub qr_uri: String,
    pub expires_at: i64,
    /// Browser-bound secret required by `POST /auth/kz/egov-qr/{id}/exchange` to prevent session hijacking.
    #[serde(with = "secret_string_serde")]
    pub exchange_token: SecretString,
}

impl fmt::Debug for EgovQrInitResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EgovQrInitResponse")
            .field("session_id", &self.session_id)
            .field("qr_uri", &self.qr_uri)
            .field("expires_at", &self.expires_at)
            .field("exchange_token", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Metadata JSON returned to eGov Mobile on `GET /auth/kz/egov-qr/{id}/meta`.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EgovQrMetaResponse {
    pub description: String,
    pub expiry_date: String,
    pub organisation: EgovQrOrganisation,
    pub document: EgovQrDocumentMeta,
}

#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EgovQrOrganisation {
    pub name_ru: String,
    pub name_kz: String,
    pub name_en: String,
    pub bin: String,
}

#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EgovQrDocumentMeta {
    pub uri: String,
    pub auth_type: String,
}

/// Payload returned to eGov Mobile on `GET /auth/kz/egov-qr/{id}/data`.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EgovQrDataResponse {
    pub sign_method: String,
    pub version: u8,
    pub documents_to_sign: Vec<EgovQrDocumentToSign>,
}

#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EgovQrDocumentToSign {
    pub id: u32,
    pub name_ru: String,
    pub name_kz: String,
    pub name_en: String,
    pub meta: Vec<EgovQrMetaKv>,
    pub document: EgovQrDocumentPayload,
}

#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgovQrMetaKv {
    pub name: String,
    pub value: String,
}

#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgovQrDocumentPayload {
    pub file: EgovQrFilePayload,
}

impl EgovQrDocumentPayload {
    #[must_use]
    pub fn new(mime: impl Into<String>, data: impl Into<String>) -> Self {
        Self { file: EgovQrFilePayload { mime: mime.into(), data: data.into() } }
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgovQrFilePayload {
    pub mime: String,
    pub data: String,
}

/// Signed payload submitted by eGov Mobile on `PUT /auth/kz/egov-qr/{id}/data`.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EgovQrPutDataRequest {
    pub documents_to_sign: Vec<EgovQrSignedDocument>,
}

impl EgovQrPutDataRequest {
    #[must_use]
    pub fn new(documents_to_sign: Vec<EgovQrSignedDocument>) -> Self {
        Self { documents_to_sign }
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgovQrSignedDocument {
    #[serde(deserialize_with = "deserialize_string_or_u32")]
    pub id: u32,
    pub document: EgovQrDocumentPayload,
}

impl EgovQrSignedDocument {
    #[must_use]
    pub fn new(id: u32, document: EgovQrDocumentPayload) -> Self {
        Self { id, document }
    }
}

fn deserialize_string_or_u32<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrU32 {
        Num(u32),
        Str(String),
    }
    match StringOrU32::deserialize(deserializer)? {
        StringOrU32::Num(n) => Ok(n),
        StringOrU32::Str(s) => s.trim().parse::<u32>().map_err(serde::de::Error::custom),
    }
}

/// Current status of an eGov Mobile QR session returned to the polling browser.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgovQrStatus {
    Pending,
    Verified,
    Rejected,
}

impl fmt::Display for EgovQrStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pending => f.write_str("pending"),
            Self::Verified => f.write_str("verified"),
            Self::Rejected => f.write_str("rejected"),
        }
    }
}

fn public_status_from_str(status: &str) -> EgovQrStatus {
    match status {
        STATUS_VERIFIED => EgovQrStatus::Verified,
        STATUS_REJECTED => EgovQrStatus::Rejected,
        _ => EgovQrStatus::Pending,
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgovQrStatusResponse {
    pub session_id: String,
    pub status: EgovQrStatus,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredEgovQrSession {
    challenge: KzChallengePayload,
    payload_bytes_b64: String,
    /// SHA-256 hash of the browser-held `exchange_token`.
    exchange_token_hash: String,
    /// Timestamp when the current verification attempt started (enables stale reclaim on cancelled PUT).
    #[serde(default)]
    verifying_since: Option<i64>,
    verified_user_id: Option<String>,
    verified_cert: Option<KzVerifiedCert>,
    verified_extra_attrs: BTreeMap<String, String>,
}

fn is_pending_or_reclaimable(status: &str, stored: &StoredEgovQrSession, now: i64) -> bool {
    status == STATUS_PENDING
        || (status.starts_with(STATUS_VERIFYING_PREFIX)
            && stored.verifying_since.is_some_and(|since| now.saturating_sub(since) >= VERIFYING_RECLAIM_SECS))
}

/// Initiates an eGov Mobile QR login flow (`POST /auth/kz/egov-qr/init`).
///
/// # Errors
/// Returns [`AuthError::Config`] if `challenge_ttl_secs < 1`, or [`AuthError::Storage`] if persisting the challenge fails.
pub async fn init_egov_qr(
    config: &KzConfig,
    challenges: &dyn ChallengeStore,
    mount_prefix: &str,
) -> Result<EgovQrInitResponse, AuthError> {
    if config.challenge_ttl_secs < 1 {
        return Err(AuthError::config("KZ challenge_ttl_secs must be >= 1"));
    }
    let now = now_unix_secs();
    let session_id = Uuid::new_v4().to_string();
    let expires_at = now.saturating_add(config.challenge_ttl_secs);
    let exchange_token: SecretString = generate_opaque_token();
    let exchange_token_hash = sha256_hex(exchange_token.expose().as_bytes());

    let challenge = KzChallengePayload {
        v: 1,
        action: "login".to_owned(),
        product: config.product.clone(),
        origin: config.origin.clone(),
        challenge_id: session_id.clone(),
        nonce: generate_random_hex(32),
        issued_at: now,
        expires_at,
    };
    let payload_bytes = serde_json::to_vec(&challenge)
        .map_err(|e| AuthError::storage_with_source("failed to serialize eGov QR challenge", e))?;
    let payload_bytes_b64 = BASE64_STD.encode(&payload_bytes);

    let stored = StoredEgovQrSession {
        challenge,
        payload_bytes_b64,
        exchange_token_hash,
        verifying_since: None,
        verified_user_id: None,
        verified_cert: None,
        verified_extra_attrs: BTreeMap::new(),
    };
    let val = serde_json::to_value(&stored)
        .map_err(|e| AuthError::storage_with_source("failed to serialize eGov QR session", e))?;
    challenges.put_challenge(&session_id, EGOV_QR_CHALLENGE_KIND, STATUS_PENDING, val, expires_at).await?;

    let base = config.public_base_url.as_deref().unwrap_or(&config.origin).trim_end_matches('/');
    let prefix = crate::normalize_mount_prefix(mount_prefix);
    let meta_url = format!("{base}{prefix}/kz/egov-qr/{session_id}/meta");
    let qr_uri = format!("mobileSign:{meta_url}");

    Ok(EgovQrInitResponse { session_id, qr_uri, expires_at, exchange_token })
}

/// Returns eGov Mobile metadata (`GET /auth/kz/egov-qr/{id}/meta`).
///
/// # Errors
/// Returns [`AuthError::InvalidChallenge`] if `session_id` is missing, expired, or no longer pending,
/// or [`AuthError::Storage`] on store failure.
pub async fn get_egov_qr_meta(
    config: &KzConfig,
    challenges: &dyn ChallengeStore,
    session_id: &str,
    mount_prefix: &str,
) -> Result<EgovQrMetaResponse, AuthError> {
    let record =
        challenges.get_challenge(session_id, EGOV_QR_CHALLENGE_KIND).await?.ok_or(AuthError::InvalidChallenge)?;
    let stored: StoredEgovQrSession =
        serde_json::from_value(record.payload).map_err(|_| AuthError::InvalidChallenge)?;
    if !is_pending_or_reclaimable(&record.status, &stored, now_unix_secs()) {
        return Err(AuthError::InvalidChallenge);
    }

    let base = config.public_base_url.as_deref().unwrap_or(&config.origin).trim_end_matches('/');
    let prefix = crate::normalize_mount_prefix(mount_prefix);

    Ok(EgovQrMetaResponse {
        description: format!("Authentication to {}", config.product),
        expiry_date: format_iso8601_utc(record.expires_at),
        organisation: EgovQrOrganisation {
            name_ru: config.org_name_ru.clone().unwrap_or_else(|| config.product.clone()),
            name_kz: config.org_name_kz.clone().unwrap_or_else(|| config.product.clone()),
            name_en: config.org_name_en.clone().unwrap_or_else(|| config.product.clone()),
            bin: config.org_bin.clone().unwrap_or_default(),
        },
        document: EgovQrDocumentMeta {
            uri: format!("{base}{prefix}/kz/egov-qr/{session_id}/data"),
            auth_type: "None".to_owned(),
        },
    })
}

/// Returns the challenge document in eGov Mobile `documentsToSign` format (`GET /auth/kz/egov-qr/{id}/data`).
///
/// # Errors
/// Returns [`AuthError::InvalidChallenge`] if `session_id` is missing, expired, or no longer pending,
/// or [`AuthError::Storage`] on store failure.
pub async fn get_egov_qr_data(
    config: &KzConfig,
    challenges: &dyn ChallengeStore,
    session_id: &str,
) -> Result<EgovQrDataResponse, AuthError> {
    let record =
        challenges.get_challenge(session_id, EGOV_QR_CHALLENGE_KIND).await?.ok_or(AuthError::InvalidChallenge)?;
    let stored: StoredEgovQrSession =
        serde_json::from_value(record.payload).map_err(|_| AuthError::InvalidChallenge)?;
    if !is_pending_or_reclaimable(&record.status, &stored, now_unix_secs()) {
        return Err(AuthError::InvalidChallenge);
    }

    Ok(EgovQrDataResponse {
        sign_method: "CMS_WITH_DATA".to_owned(),
        version: 1,
        documents_to_sign: vec![EgovQrDocumentToSign {
            id: 1,
            name_ru: format!("Вход в {}", config.product),
            name_kz: format!("{} жүйесіне кіру", config.product),
            name_en: format!("Sign in to {}", config.product),
            meta: vec![
                EgovQrMetaKv { name: "Origin".into(), value: config.origin.clone() },
                EgovQrMetaKv { name: "Challenge".into(), value: session_id.to_owned() },
            ],
            document: EgovQrDocumentPayload {
                file: EgovQrFilePayload { mime: "@file/json".to_owned(), data: stored.payload_bytes_b64 },
            },
        }],
    })
}

/// Receives signed CMS from eGov Mobile (`PUT /auth/kz/egov-qr/{id}/data`), atomically claims
/// `pending -> verifying:<claim_id>` via typed status CAS (also reclaiming stale `verifying:*`
/// claims after `VERIFYING_RECLAIM_SECS` if an earlier HTTP PUT was cancelled mid-flight),
/// verifies the CMS, and transitions to `verified` or `rejected` (restoring `pending` on
/// transient `ProviderUnavailable` errors).
///
/// # Errors
/// Returns [`AuthError::KzEdsRejected`] on malformed input or signature rejection, [`AuthError::InvalidChallenge`]
/// if the session cannot be claimed, or [`AuthError::ProviderUnavailable`] / [`AuthError::Storage`] on backend failure.
#[expect(clippy::too_many_arguments, reason = "eGov QR PUT /data verification boundary")]
#[expect(clippy::too_many_lines, reason = "atomic eGov QR claim, CMS verification, audit, and status transition flow")]
pub async fn put_egov_qr_data(
    config: &KzConfig,
    verifier: &dyn KzEdsVerifier,
    challenges: &dyn ChallengeStore,
    users: &dyn UserStore,
    audit: &dyn AuditSink,
    require_durable_audit: bool,
    session_id: &str,
    body: EgovQrPutDataRequest,
    ctx: &RequestContext,
) -> Result<EgovQrStatus, AuthError> {
    // 1. Validate request structure BEFORE transitioning challenge state so malformed probes
    //    cannot DoS an active pending session into `Rejected`.
    if body.documents_to_sign.len() != 1 {
        return Err(AuthError::KzEdsRejected {
            code: KzRejectCode::MalformedInput,
            reason: format!("expected exactly 1 document in documentsToSign, got {}", body.documents_to_sign.len()),
        });
    }
    let cms_b64 = body.documents_to_sign[0].document.file.data.trim();
    if cms_b64.is_empty() {
        return Err(AuthError::KzEdsRejected {
            code: KzRejectCode::MalformedInput,
            reason: "missing signed CMS in eGov Mobile documentsToSign".into(),
        });
    }

    // 2. Read current session and atomically claim `pending` (or stale `verifying:*`) -> `verifying:<claim_id>`.
    let record =
        challenges.get_challenge(session_id, EGOV_QR_CHALLENGE_KIND).await?.ok_or(AuthError::InvalidChallenge)?;
    let mut stored: StoredEgovQrSession =
        serde_json::from_value(record.payload).map_err(|_| AuthError::InvalidChallenge)?;

    let now = now_unix_secs();
    let expected_status = if is_pending_or_reclaimable(&record.status, &stored, now) {
        record.status
    } else {
        return Err(AuthError::InvalidChallenge);
    };

    let expected_payload = BASE64_STD.decode(&stored.payload_bytes_b64).map_err(|_| AuthError::InvalidChallenge)?;

    let claim_status = format!("{STATUS_VERIFYING_PREFIX}{}", generate_random_hex(8));
    stored.verifying_since = Some(now);
    let verifying_val = serde_json::to_value(&stored)
        .map_err(|e| AuthError::storage_with_source("failed to serialize QR verifying state", e))?;
    let claimed = challenges
        .transition_challenge_status(session_id, EGOV_QR_CHALLENGE_KIND, &expected_status, &claim_status, verifying_val)
        .await?;
    if !claimed {
        return Err(AuthError::InvalidChallenge);
    }

    // 3. Verify cryptographic signature & bind user.
    let verify_result = match verifier.verify_cms(cms_b64, &expected_payload, config.login_verify_options()).await {
        Ok(cert) => {
            validate_verified_cert_and_bind(
                config,
                users,
                audit,
                require_durable_audit,
                &stored.challenge,
                &expected_payload,
                cert,
                Amr::KzEdsEgovQr,
                ctx,
            )
            .await
        }
        Err(err) => {
            let reason = match &err {
                AuthError::KzEdsRejected { code, reason } => format!("{}: {reason}", code.as_str()),
                other => format!("verifier_error: {other}"),
            };
            if let Err(audit_err) = emit_kz_audit(
                audit,
                require_durable_audit,
                AuditEvent::new(AuditEventType::AuthKzEdsFail, AuditOutcome::Failure)
                    .with_method(AuthMethod::KzEds)
                    .with_ip(ctx.ip_addr.clone())
                    .with_reason(reason),
            )
            .await
            {
                Err(audit_err)
            } else {
                Err(err)
            }
        }
    };

    match verify_result {
        Ok((user, cert, extra_attrs, _)) => {
            stored.verifying_since = None;
            stored.verified_user_id = Some(user.id);
            stored.verified_cert = Some(cert);
            stored.verified_extra_attrs = extra_attrs;
            let val = serde_json::to_value(&stored)
                .map_err(|e| AuthError::storage_with_source("failed to update QR session", e))?;
            let updated = challenges
                .transition_challenge_status(session_id, EGOV_QR_CHALLENGE_KIND, &claim_status, STATUS_VERIFIED, val)
                .await?;
            if !updated {
                return Err(AuthError::InvalidChallenge);
            }
            Ok(EgovQrStatus::Verified)
        }
        Err(err) => {
            // Do NOT permanently reject a pending session on transient backend unavailability:
            // restore `pending` so eGov Mobile retries succeed once the verifier recovers.
            let next_status = match &err {
                AuthError::ProviderUnavailable { .. } | AuthError::Storage { .. } => STATUS_PENDING,
                _ => STATUS_REJECTED,
            };
            stored.verifying_since = None;
            if let Ok(val) = serde_json::to_value(&stored) {
                let _ = challenges
                    .transition_challenge_status(session_id, EGOV_QR_CHALLENGE_KIND, &claim_status, next_status, val)
                    .await;
            }
            Err(err)
        }
    }
}

/// Polls status of an eGov Mobile QR session (`GET /auth/kz/egov-qr/{id}/status`).
///
/// # Errors
/// Returns [`AuthError::InvalidChallenge`] if the session does not exist or expired, or [`AuthError::Storage`] on store error.
pub async fn get_egov_qr_status(
    challenges: &dyn ChallengeStore,
    session_id: &str,
) -> Result<EgovQrStatusResponse, AuthError> {
    let record =
        challenges.get_challenge(session_id, EGOV_QR_CHALLENGE_KIND).await?.ok_or(AuthError::InvalidChallenge)?;
    Ok(EgovQrStatusResponse {
        session_id: session_id.to_owned(),
        status: public_status_from_str(&record.status),
        expires_at: record.expires_at,
    })
}

/// Atomically exchanges a verified eGov Mobile QR session for a user + cert binding,
/// verifying the browser-bound `exchange_token` in constant time to prevent session hijacking
/// and emitting `AUTH_KZ_EDS_FAIL` on invalid token, disabled, or locked account attempts.
///
/// # Errors
/// Returns [`AuthError::InvalidChallenge`] if the session or `exchange_token` is invalid, [`AuthError::KzEdsRejected`]
/// if the bound user is disabled or locked, or [`AuthError::Storage`] on store/audit failure.
#[expect(clippy::too_many_arguments, reason = "eGov QR exchange boundary")]
pub async fn exchange_egov_qr(
    config: &KzConfig,
    challenges: &dyn ChallengeStore,
    users: &dyn UserStore,
    audit: &dyn AuditSink,
    require_durable_audit: bool,
    session_id: &str,
    exchange_token: &str,
    ctx: &RequestContext,
) -> Result<(UserRecord, KzVerifiedCert, BTreeMap<String, String>), AuthError> {
    // First peek & verify exchange_token before consuming so an attacker guessing session_id cannot DoS
    // the legitimate browser's session.
    let record =
        challenges.get_challenge(session_id, EGOV_QR_CHALLENGE_KIND).await?.ok_or(AuthError::InvalidChallenge)?;
    let peek: StoredEgovQrSession = serde_json::from_value(record.payload).map_err(|_| AuthError::InvalidChallenge)?;
    let provided_hash = sha256_hex(exchange_token.as_bytes());
    if !ct_eq(provided_hash.as_bytes(), peek.exchange_token_hash.as_bytes()) {
        emit_kz_audit(
            audit,
            require_durable_audit,
            AuditEvent::new(AuditEventType::AuthKzEdsFail, AuditOutcome::Failure)
                .with_method(AuthMethod::KzEds)
                .with_ip(ctx.ip_addr.clone())
                .with_reason("egov_qr_invalid_exchange_token"),
        )
        .await?;
        return Err(AuthError::InvalidChallenge);
    }
    if record.status != STATUS_VERIFIED {
        return Err(AuthError::InvalidChallenge);
    }

    // Atomically consume the challenge so it can only be exchanged once.
    let consumed = challenges
        .consume_challenge_once(session_id, EGOV_QR_CHALLENGE_KIND)
        .await?
        .ok_or(AuthError::InvalidChallenge)?;
    let stored: StoredEgovQrSession = serde_json::from_value(consumed).map_err(|_| AuthError::InvalidChallenge)?;

    let user_id = stored.verified_user_id.ok_or(AuthError::InvalidChallenge)?;
    let cert = stored.verified_cert.ok_or(AuthError::InvalidChallenge)?;
    let mut user = users.find_by_id(&user_id).await?.ok_or(AuthError::Unauthorized)?;
    if user.disabled {
        let mut ev = AuditEvent::new(AuditEventType::AuthKzEdsFail, AuditOutcome::Failure)
            .with_actor(Some(user.id), Some(user.username))
            .with_method(AuthMethod::KzEds)
            .with_ip(ctx.ip_addr.clone())
            .with_detail("cert_serial", cert.cert_serial)
            .with_reason("account_disabled");
        if let Some(iin_key) = &config.iin_attribute {
            ev = ev.with_actor_attribute(iin_key.clone(), cert.iin);
        }
        emit_kz_audit(audit, require_durable_audit, ev).await?;
        return Err(AuthError::Unauthorized);
    }
    let now = now_unix_secs();
    if let Some(until) = user.locked_until
        && now < until
    {
        let mut ev = AuditEvent::new(AuditEventType::AuthKzEdsFail, AuditOutcome::Failure)
            .with_actor(Some(user.id), Some(user.username))
            .with_method(AuthMethod::KzEds)
            .with_ip(ctx.ip_addr.clone())
            .with_detail("cert_serial", cert.cert_serial)
            .with_reason("account_locked");
        if let Some(iin_key) = &config.iin_attribute {
            ev = ev.with_actor_attribute(iin_key.clone(), cert.iin);
        }
        emit_kz_audit(audit, require_durable_audit, ev).await?;
        return Err(AuthError::AccountLocked { until_unix: until });
    }
    // Keep BIN strictly session-scoped: remove any stale persisted bin_attribute from UserRecord.
    if let Some(bin_key) = &config.bin_attribute {
        user.attributes.remove(bin_key);
    }
    Ok((user, cert, stored.verified_extra_attrs))
}

fn format_iso8601_utc(epoch_secs: i64) -> String {
    let days = epoch_secs.div_euclid(86_400);
    let sod = epoch_secs.rem_euclid(86_400);
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097).cast_unsigned();
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe.cast_signed() + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.000Z")
}
