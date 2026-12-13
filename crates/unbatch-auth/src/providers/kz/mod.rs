pub(crate) use crate::kz_parse::cms_der;
pub mod egov_qr;
/// Kazakhstan mod-11 IIN/BIN validation and NCA RK Subject DN parsing.
pub mod iin_bin {
    pub use crate::kz_parse::iin_bin::{
        NcaSubjectDn, compute_iin_bin_check_digit, is_valid_bin, is_valid_iin, parse_nca_subject_dn, validate_iin_bin,
    };
}
pub mod kalkan_ipc;
pub mod ncalayer;
pub mod ncanode;
pub mod openncalayer;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
#[cfg(any(test, feature = "test-utils"))]
use std::sync::Mutex;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::audit::{AuditEvent, AuditEventType, AuditOutcome, AuditSink};
use crate::crypto::{ct_eq, now_unix_secs};
use crate::error::{AuthError, KzRejectCode};
use crate::principal::{Amr, AuthMethod, RequestContext, UserRecord};
use crate::providers::kz::iin_bin::{is_valid_bin, is_valid_iin};
use crate::store::UserStore;

pub const KZ_EXTERNAL_PROVIDER: &str = "kz_eds";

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

/// Key usage policy enforced on the NCA RK certificate.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KzKeyUsagePolicy {
    /// Interactive login: strictly requires an authentication certificate (`AUTH`, EKU `clientAuth`).
    AuthOnly,
    /// Document/report signing: strictly requires a signature certificate (`SIGN`).
    SignOnly,
    /// Permits either `AUTH` or `SIGN` (testing / non-critical flows only).
    Any,
}

impl fmt::Display for KzKeyUsagePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthOnly => f.write_str("auth_only"),
            Self::SignOnly => f.write_str("sign_only"),
            Self::Any => f.write_str("any"),
        }
    }
}

/// Revocation checking mode for NCA RK certificates.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationMode {
    /// Online OCSP check (`ocsp.pki.gov.kz`).
    Ocsp,
    /// Air-gapped offline CRL directory verification.
    OfflineCrl,
    /// Online OCSP with fallback to local offline CRL on network error.
    OcspWithCrlFallback,
    /// ONLY for dev/unit tests! Rejected by `KzConfig::validate_production()`.
    DisabledForTests,
}

impl fmt::Display for RevocationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ocsp => f.write_str("ocsp"),
            Self::OfflineCrl => f.write_str("offline_crl"),
            Self::OcspWithCrlFallback => f.write_str("ocsp_with_crl_fallback"),
            Self::DisabledForTests => f.write_str("disabled_for_tests"),
        }
    }
}

/// Usage classification of a verified NCA RK certificate.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KzCertUsage {
    Auth,
    Sign,
    /// Universal GOST 2022 certificate carrying both `AUTH` (`digitalSignature` + `clientAuth` EKU)
    /// and `SIGN` (`nonRepudiation`) usages.
    AuthAndSign,
    Unknown,
}

impl KzCertUsage {
    /// Returns `true` when this certificate usage satisfies the requested `policy`.
    #[must_use]
    pub fn satisfies(self, policy: KzKeyUsagePolicy) -> bool {
        match policy {
            KzKeyUsagePolicy::AuthOnly => matches!(self, Self::Auth | Self::AuthAndSign),
            KzKeyUsagePolicy::SignOnly => matches!(self, Self::Sign | Self::AuthAndSign),
            KzKeyUsagePolicy::Any => true,
        }
    }
}

impl fmt::Display for KzCertUsage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auth => f.write_str("auth"),
            Self::Sign => f.write_str("sign"),
            Self::AuthAndSign => f.write_str("auth_and_sign"),
            Self::Unknown => f.write_str("unknown"),
        }
    }
}

/// Per-call verification policy passed to [`KzEdsVerifier`] backends (single source of truth
/// eliminating split-brain revocation flags across backend configs).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KzVerifyOptions {
    pub policy: KzKeyUsagePolicy,
    pub revocation_mode: RevocationMode,
    pub fail_closed_revocation: bool,
}

impl KzVerifyOptions {
    #[must_use]
    pub fn new(policy: KzKeyUsagePolicy, revocation_mode: RevocationMode) -> Self {
        Self { policy, revocation_mode, fail_closed_revocation: true }
    }

    #[must_use]
    pub fn with_fail_closed_revocation(mut self, fail_closed: bool) -> Self {
        self.fail_closed_revocation = fail_closed;
        self
    }

    /// Returns `true` when the backend MUST fail closed if revocation could not be verified.
    #[must_use]
    pub fn revocation_required(self) -> bool {
        self.revocation_mode != RevocationMode::DisabledForTests && self.fail_closed_revocation
    }
}

/// Verified certificate and payload extracted by a [`KzEdsVerifier`] backend.
///
/// `payload_bytes` is serialized as compact Base64 (avoiding 4× JSON integer-array blowup
/// in IPC frames and PostgreSQL JSONB challenge storage).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Exact signed payload bytes extracted from the CMS container for server-side challenge matching.
    #[serde(with = "base64_bytes")]
    pub payload_bytes: Vec<u8>,
}

impl KzVerifiedCert {
    /// Constructs a [`KzVerifiedCert`] (intended for custom [`KzEdsVerifier`] implementations).
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit verified certificate fields for custom KzEdsVerifier impls"
    )]
    pub fn new(
        iin: impl Into<String>,
        bin: Option<String>,
        full_name: impl Into<String>,
        org_name: Option<String>,
        cert_serial: impl Into<String>,
        issuer_cn: impl Into<String>,
        not_before: i64,
        not_after: i64,
        key_usage: KzCertUsage,
        revocation_checked: bool,
        payload_bytes: Vec<u8>,
    ) -> Self {
        Self {
            iin: iin.into(),
            bin,
            full_name: full_name.into(),
            org_name,
            cert_serial: cert_serial.into(),
            issuer_cn: issuer_cn.into(),
            not_before,
            not_after,
            key_usage,
            revocation_checked,
            payload_bytes,
        }
    }
}

/// Unified async backend trait for verifying Kazakhstan NCA RK CMS/XML digital signatures.
///
/// Built-in implementations:
/// - [`openncalayer::OpenNcaLayerHttpVerifier`] — pure-Rust `OpenNCALayer` (`oncl-server`, Apache-2.0, cross-platform, no proprietary `.so`)
/// - [`kalkan_ipc::KalkanWorkerVerifier`] — isolated `unbatch-kalkan-worker` over UDS wrapping official `libkalkancryptwr-64.so`
/// - [`ncanode::NcaNodeVerifier`] — HTTP adapter to an existing local `NCANode` instance
/// - `MockKzVerifier` (feature `test-utils` / `#[cfg(test)]`) — deterministic offline verifier for unit/E2E tests
#[async_trait]
pub trait KzEdsVerifier: Send + Sync {
    async fn verify_cms(
        &self,
        cms_base64: &str,
        expected_payload: &[u8],
        options: KzVerifyOptions,
    ) -> Result<KzVerifiedCert, AuthError>;

    async fn verify_xml(&self, signed_xml: &str, options: KzVerifyOptions) -> Result<KzVerifiedCert, AuthError>;
}

/// How a verified KZ NCA identity is mapped to an application user in [`UserStore`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum KzAccountBinding {
    /// Enterprise/B2G default: user MUST already exist and be active in `UserStore`
    /// (matched by `external_sub("kz_eds", "iin:<12>")` or optional `KzConfig::iin_attribute`).
    StrictExisting,
    /// Portal mode: auto-creates a user with `username = "iin_<12>"` and `default_role` if missing.
    AutoProvision { default_role: String },
}

/// Configuration for the KZ NCA EDS authentication flow.
///
/// Note on optional product attributes:
/// `unbatch-auth` NEVER hardcodes `iin`/`bin` columns or fields on `Principal`.
/// Products that want verified `iin` / `bin` exposed in `Principal::attributes`
/// explicitly configure `iin_attribute` and/or `bin_attribute`
/// (for example `Some("iin".into())` and `Some("bin".into())`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KzConfig {
    /// Product identifier embedded in the signed challenge JSON (e.g., `"acme-portal"`).
    pub product: String,
    /// Expected web origin embedded in the signed challenge JSON (e.g., `"https://app.example.kz"`).
    pub origin: String,
    /// Public base URL of this server for eGov Mobile QR callbacks (e.g., `"https://app.example.kz"`).
    pub public_base_url: Option<String>,
    /// Enable desktop `NCALayer` / `OpenNCALayer` login routes (default `true`).
    pub enable_ncalayer: bool,
    /// Enable eGov Mobile QR login routes (default `true`).
    pub enable_egov_qr: bool,
    /// Challenge TTL in seconds (default 120s).
    pub challenge_ttl_secs: i64,
    /// Key usage policy for interactive login (default `AuthOnly`).
    pub login_key_usage: KzKeyUsagePolicy,
    /// Revocation policy (default `OcspWithCrlFallback`).
    pub revocation_mode: RevocationMode,
    /// Fail closed if revocation could not be verified (default `true`).
    pub fail_closed_revocation: bool,
    /// Account binding strategy (default `StrictExisting`).
    pub account_binding: KzAccountBinding,
    /// Optional whitelist of allowed organization BINs (12 digits). Empty = allow any (including individuals).
    pub allowed_bins: BTreeSet<String>,
    /// Optional `Principal.attributes` / `UserRecord.attributes` key for storing and looking up IIN.
    /// Leave `None` if the host product does not want IIN exposed as a Principal attribute.
    pub iin_attribute: Option<String>,
    /// Optional `Principal.attributes` / `UserRecord.attributes` key for storing organization BIN.
    /// Leave `None` if the host product does not want BIN exposed as a Principal attribute.
    pub bin_attribute: Option<String>,
    /// Organization name shown in eGov Mobile QR metadata (optional).
    pub org_name_ru: Option<String>,
    pub org_name_kz: Option<String>,
    pub org_name_en: Option<String>,
    /// Organization BIN shown in eGov Mobile QR metadata (optional).
    pub org_bin: Option<String>,
}

impl KzConfig {
    #[must_use]
    pub fn new(product: impl Into<String>, origin: impl Into<String>) -> Self {
        Self {
            product: product.into(),
            origin: origin.into(),
            public_base_url: None,
            enable_ncalayer: true,
            enable_egov_qr: true,
            challenge_ttl_secs: 120,
            login_key_usage: KzKeyUsagePolicy::AuthOnly,
            revocation_mode: RevocationMode::OcspWithCrlFallback,
            fail_closed_revocation: true,
            account_binding: KzAccountBinding::StrictExisting,
            allowed_bins: BTreeSet::new(),
            iin_attribute: None,
            bin_attribute: None,
            org_name_ru: None,
            org_name_kz: None,
            org_name_en: None,
            org_bin: None,
        }
    }

    /// Opt-in helper for products that want verified `iin` and `bin`
    /// exposed in `Principal::attributes` and indexed via `UserStore::find_by_attribute`.
    #[must_use]
    pub fn with_iin_bin_attributes(mut self, iin_key: impl Into<String>, bin_key: impl Into<String>) -> Self {
        self.iin_attribute = Some(iin_key.into());
        self.bin_attribute = Some(bin_key.into());
        self
    }

    #[must_use]
    pub fn with_ncalayer_enabled(mut self, enabled: bool) -> Self {
        self.enable_ncalayer = enabled;
        self
    }

    #[must_use]
    pub fn with_egov_qr_enabled(mut self, enabled: bool) -> Self {
        self.enable_egov_qr = enabled;
        self
    }

    /// Builds [`KzVerifyOptions`] for interactive login using this configuration.
    #[must_use]
    pub fn login_verify_options(&self) -> KzVerifyOptions {
        KzVerifyOptions {
            policy: self.login_key_usage,
            revocation_mode: self.revocation_mode,
            fail_closed_revocation: self.fail_closed_revocation,
        }
    }

    /// Builds [`KzVerifyOptions`] for document signing (`SignOnly`) using this configuration.
    #[must_use]
    pub fn sign_verify_options(&self) -> KzVerifyOptions {
        KzVerifyOptions {
            policy: KzKeyUsagePolicy::SignOnly,
            revocation_mode: self.revocation_mode,
            fail_closed_revocation: self.fail_closed_revocation,
        }
    }

    /// Validates that configuration is safe for production (forbids `DisabledForTests`).
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if any production safety invariant or BIN format check fails.
    pub fn validate_production(&self) -> Result<(), AuthError> {
        if self.origin.trim().is_empty() || self.product.trim().is_empty() {
            return Err(AuthError::config("KZ config requires non-empty product and origin"));
        }
        if !(1..=3600).contains(&self.challenge_ttl_secs) {
            return Err(AuthError::config("KZ challenge_ttl_secs must be between 1 and 3600 seconds"));
        }
        if self.revocation_mode == RevocationMode::DisabledForTests {
            return Err(AuthError::config("RevocationMode::DisabledForTests is forbidden in production"));
        }
        if !self.fail_closed_revocation {
            return Err(AuthError::config("fail_closed_revocation must be true in production"));
        }
        for bin in &self.allowed_bins {
            if !is_valid_bin(bin) {
                return Err(AuthError::config(format!("invalid BIN in allowed_bins: {bin}")));
            }
        }
        if let Some(org_bin) = &self.org_bin
            && !org_bin.trim().is_empty()
            && !is_valid_bin(org_bin.trim())
        {
            return Err(AuthError::config(format!("invalid org_bin in KZ config: {org_bin}")));
        }
        Ok(())
    }
}

/// Structured v1 login challenge signed by the user's NCA RK key.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KzChallengePayload {
    pub v: u8,
    pub action: String,
    pub product: String,
    pub origin: String,
    pub challenge_id: String,
    pub nonce: String,
    pub issued_at: i64,
    pub expires_at: i64,
}

pub(crate) async fn emit_kz_audit(
    audit: &dyn AuditSink,
    require_durable_audit: bool,
    event: AuditEvent,
) -> Result<(), AuthError> {
    if let Err(err) = audit.emit(event).await {
        if require_durable_audit {
            return Err(err);
        }
        tracing::warn!(error = %err, "failed to emit KZ EDS audit event");
    }
    Ok(())
}

/// Enforces all server-side invariants on a [`KzVerifiedCert`] returned by any verifier backend,
/// binds it to a [`UserRecord`], and emits `AUTH_KZ_EDS_FAIL` to `audit` on rejection.
///
/// # Errors
/// Returns [`AuthError::KzEdsRejected`] if certificate, challenge, BIN, or account checks fail,
/// or [`AuthError::Storage`] if store or durable audit operations fail.
#[expect(clippy::too_many_arguments, reason = "KZ EDS certificate validation and user binding boundary")]
#[expect(clippy::too_many_lines, reason = "end-to-end KZ EDS certificate invariant checks, user binding, and audit")]
pub async fn validate_verified_cert_and_bind(
    config: &KzConfig,
    users: &dyn UserStore,
    audit: &dyn AuditSink,
    require_durable_audit: bool,
    expected_challenge: &KzChallengePayload,
    expected_payload_bytes: &[u8],
    cert: KzVerifiedCert,
    amr: Amr,
    ctx: &RequestContext,
) -> Result<(UserRecord, KzVerifiedCert, BTreeMap<String, String>, Amr), AuthError> {
    let now = now_unix_secs();

    // Helper to emit AUTH_KZ_EDS_FAIL with cert serial (never raw CMS) and return typed rejection.
    let emit_fail = |code: KzRejectCode, reason: String, iin_opt: Option<String>, serial: Option<String>| async move {
        let mut ev = AuditEvent::new(AuditEventType::AuthKzEdsFail, AuditOutcome::Failure)
            .with_method(AuthMethod::KzEds)
            .with_ip(ctx.ip_addr.clone())
            .with_reason(format!("{}: {reason}", code.as_str()));
        if let Some(s) = serial {
            ev = ev.with_detail("cert_serial", s);
        }
        if let Some(iin_key) = &config.iin_attribute
            && let Some(iin_val) = iin_opt
        {
            ev = ev.with_actor_attribute(iin_key.clone(), iin_val);
        }
        if let Err(audit_err) = emit_kz_audit(audit, require_durable_audit, ev).await {
            return audit_err;
        }
        AuthError::KzEdsRejected { code, reason }
    };

    // 1. Challenge origin & expiry check.
    if expected_challenge.origin != config.origin {
        return Err(emit_fail(
            KzRejectCode::OriginMismatch,
            "challenge origin does not match server origin".into(),
            Some(cert.iin),
            Some(cert.cert_serial),
        )
        .await);
    }
    if now >= expected_challenge.expires_at {
        return Err(emit_fail(
            KzRejectCode::ChallengeExpiredOrReplayed,
            "challenge expired".into(),
            Some(cert.iin),
            Some(cert.cert_serial),
        )
        .await);
    }

    // 2. Byte-for-byte signed payload verification.
    if !ct_eq(&cert.payload_bytes, expected_payload_bytes) {
        return Err(emit_fail(
            KzRejectCode::PayloadMismatch,
            "signed CMS payload does not match issued challenge".into(),
            Some(cert.iin),
            Some(cert.cert_serial),
        )
        .await);
    }

    // 3. Certificate validity window check (defense-in-depth independent of backend).
    if now < cert.not_before || now > cert.not_after {
        return Err(emit_fail(
            KzRejectCode::CertificateExpired,
            "certificate is expired or not yet valid".into(),
            Some(cert.iin),
            Some(cert.cert_serial),
        )
        .await);
    }

    // 4. Key usage enforcement (e.g. reject SIGN cert during interactive login).
    if !cert.key_usage.satisfies(config.login_key_usage) {
        return Err(emit_fail(
            KzRejectCode::InvalidKeyUsage,
            format!("certificate key usage {} rejected by policy {}", cert.key_usage, config.login_key_usage),
            Some(cert.iin),
            Some(cert.cert_serial),
        )
        .await);
    }

    // 5. Revocation check enforcement (fail-closed by default).
    if config.login_verify_options().revocation_required() && !cert.revocation_checked {
        return Err(emit_fail(
            KzRejectCode::RevocationCheckFailed,
            "certificate revocation status was not verified (fail-closed)".into(),
            Some(cert.iin),
            Some(cert.cert_serial),
        )
        .await);
    }

    // 6. Official mod-11 IIN & BIN validation.
    if !is_valid_iin(&cert.iin) {
        return Err(emit_fail(
            KzRejectCode::InvalidIinBin,
            "certificate IIN failed mod-11 validation".into(),
            Some(cert.iin),
            Some(cert.cert_serial),
        )
        .await);
    }
    if let Some(bin) = &cert.bin
        && !is_valid_bin(bin)
    {
        return Err(emit_fail(
            KzRejectCode::InvalidIinBin,
            "certificate BIN failed mod-11 validation".into(),
            Some(cert.iin),
            Some(cert.cert_serial),
        )
        .await);
    }

    // 7. Organization BIN whitelist enforcement.
    if !config.allowed_bins.is_empty() {
        let bin_allowed = cert.bin.as_ref().is_some_and(|b| config.allowed_bins.contains(b));
        if !bin_allowed {
            return Err(emit_fail(
                KzRejectCode::BinNotAllowed,
                "certificate organization BIN is not in allowed_bins".into(),
                Some(cert.iin),
                Some(cert.cert_serial),
            )
            .await);
        }
    }

    // 8. Bind verified KZ identity to a UserRecord.
    let ext_sub = format!("iin:{}", cert.iin);
    let mut found = users.find_by_external_sub(KZ_EXTERNAL_PROVIDER, &ext_sub).await?;
    if found.is_none()
        && let Some(iin_attr) = &config.iin_attribute
    {
        found = users.find_by_attribute(iin_attr, &cert.iin).await?;
    }

    let user = match found {
        Some(u) => {
            if u.disabled {
                return Err(emit_fail(
                    KzRejectCode::AccountDisabled,
                    "bound user account is disabled".into(),
                    Some(cert.iin),
                    Some(cert.cert_serial),
                )
                .await);
            }
            if let Some(until) = u.locked_until
                && now < until
            {
                let mut ev = AuditEvent::new(AuditEventType::AuthKzEdsFail, AuditOutcome::Failure)
                    .with_actor(Some(u.id), Some(u.username))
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
            u
        }
        None => match &config.account_binding {
            KzAccountBinding::StrictExisting => {
                return Err(emit_fail(
                    KzRejectCode::AccountNotBound,
                    "unknown_iin: no existing account bound to this certificate".into(),
                    Some(cert.iin),
                    Some(cert.cert_serial),
                )
                .await);
            }
            KzAccountBinding::AutoProvision { default_role } => {
                // Note: Do NOT persist ephemeral `bin_attribute` onto `UserRecord.attributes`!
                // A user's organization BIN belongs to the presented certificate for THIS session
                // only; persisting it would leak an employer BIN into future personal/local/OIDC sessions.
                let mut u = UserRecord::new(Uuid::new_v4().to_string(), format!("iin_{}", cert.iin), now);
                u.display_name = if cert.full_name.is_empty() { None } else { Some(cert.full_name.clone()) };
                u.external_provider = Some(KZ_EXTERNAL_PROVIDER.to_owned());
                u.external_sub = Some(ext_sub.clone());
                u.roles.insert(default_role.clone());
                if let Some(iin_key) = &config.iin_attribute {
                    u.attributes.insert(iin_key.clone(), cert.iin.clone());
                }
                match users.create_user(u.clone()).await {
                    Ok(()) => u,
                    Err(create_err) => {
                        let mut existing = users.find_by_external_sub(KZ_EXTERNAL_PROVIDER, &ext_sub).await?;
                        if existing.is_none()
                            && let Some(iin_attr) = &config.iin_attribute
                        {
                            existing = users.find_by_attribute(iin_attr, &cert.iin).await?;
                        }
                        if let Some(found_user) = existing {
                            if found_user.disabled {
                                return Err(emit_fail(
                                    KzRejectCode::AccountDisabled,
                                    "bound user account is disabled".into(),
                                    Some(cert.iin),
                                    Some(cert.cert_serial),
                                )
                                .await);
                            }
                            if let Some(until) = found_user.locked_until
                                && now < until
                            {
                                let mut ev = AuditEvent::new(AuditEventType::AuthKzEdsFail, AuditOutcome::Failure)
                                    .with_actor(Some(found_user.id), Some(found_user.username))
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
                            found_user
                        } else if users.find_by_username(&u.username).await?.is_some() {
                            let suffix = &Uuid::new_v4().simple().to_string()[..8];
                            u.id = Uuid::new_v4().to_string();
                            u.username = format!("iin_{}_{suffix}", cert.iin);
                            users.create_user(u.clone()).await?;
                            u
                        } else {
                            return Err(create_err);
                        }
                    }
                }
            }
        },
    };

    // Build optional extra Principal attributes ONLY if the product opted in via KzConfig.
    let mut extra_attrs = BTreeMap::new();
    if let Some(iin_key) = &config.iin_attribute {
        extra_attrs.insert(iin_key.clone(), cert.iin.clone());
    }
    // Session-scoped BIN: keep strictly tied to the presented certificate; never leak a stale
    // persisted `bin_attribute` from `UserRecord.attributes` onto a personal-cert session.
    let mut session_user = user;
    if let Some(bin_key) = &config.bin_attribute {
        session_user.attributes.remove(bin_key);
        if let Some(bin) = &cert.bin {
            extra_attrs.insert(bin_key.clone(), bin.clone());
        }
    }

    Ok((session_user, cert, extra_attrs, amr))
}

/// Deterministic offline mock verifier for **unit/integration tests ONLY** (gated behind
/// `#[cfg(any(test, feature = "test-utils"))]`) on Windows/macOS/Linux without needing
/// `libkalkancryptwr-64.so`, `oncl-server`, or `NCANode`.
///
/// **WARNING:** Performs ZERO cryptographic verification. NEVER enable `feature = "test-utils"`
/// or wire `MockKzVerifier` into a production `AuthService`.
#[cfg(any(test, feature = "test-utils"))]
pub struct MockKzVerifier {
    behavior: Mutex<MockKzBehavior>,
}

#[cfg(any(test, feature = "test-utils"))]
impl fmt::Debug for MockKzVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MockKzVerifier")
    }
}

#[cfg(any(test, feature = "test-utils"))]
#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum MockKzBehavior {
    Accept(KzVerifiedCert),
    Reject {
        code: KzRejectCode,
        reason: String,
    },
    /// Returns `Accept(cert)` with `payload_bytes` overridden to `expected_payload`.
    AcceptMatchingPayload(KzVerifiedCert),
}

#[cfg(any(test, feature = "test-utils"))]
impl MockKzVerifier {
    #[must_use]
    pub fn accepting(cert: KzVerifiedCert) -> Self {
        Self { behavior: Mutex::new(MockKzBehavior::AcceptMatchingPayload(cert)) }
    }

    #[must_use]
    pub fn accepting_exact(cert: KzVerifiedCert) -> Self {
        Self { behavior: Mutex::new(MockKzBehavior::Accept(cert)) }
    }

    #[must_use]
    pub fn rejecting(code: KzRejectCode, reason: impl Into<String>) -> Self {
        Self { behavior: Mutex::new(MockKzBehavior::Reject { code, reason: reason.into() }) }
    }

    pub fn set_behavior(&self, behavior: MockKzBehavior) {
        if let Ok(mut guard) = self.behavior.lock() {
            *guard = behavior;
        }
    }
}

#[cfg(any(test, feature = "test-utils"))]
#[async_trait]
impl KzEdsVerifier for MockKzVerifier {
    async fn verify_cms(
        &self,
        cms_base64: &str,
        expected_payload: &[u8],
        _options: KzVerifyOptions,
    ) -> Result<KzVerifiedCert, AuthError> {
        if cms_base64.trim().is_empty() {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::MalformedInput,
                reason: "empty CMS payload".into(),
            });
        }
        let behavior = self.behavior.lock().map_err(|_| AuthError::storage("mock verifier lock poisoned"))?.clone();
        match behavior {
            MockKzBehavior::Accept(cert) => Ok(cert),
            MockKzBehavior::AcceptMatchingPayload(mut cert) => {
                cert.payload_bytes = expected_payload.to_vec();
                Ok(cert)
            }
            MockKzBehavior::Reject { code, reason } => Err(AuthError::KzEdsRejected { code, reason }),
        }
    }

    async fn verify_xml(&self, signed_xml: &str, _options: KzVerifyOptions) -> Result<KzVerifiedCert, AuthError> {
        if signed_xml.trim().is_empty() {
            return Err(AuthError::KzEdsRejected {
                code: KzRejectCode::MalformedInput,
                reason: "empty XML payload".into(),
            });
        }
        let behavior = self.behavior.lock().map_err(|_| AuthError::storage("mock verifier lock poisoned"))?.clone();
        match behavior {
            MockKzBehavior::Accept(cert) | MockKzBehavior::AcceptMatchingPayload(cert) => Ok(cert),
            MockKzBehavior::Reject { code, reason } => Err(AuthError::KzEdsRejected { code, reason }),
        }
    }
}
