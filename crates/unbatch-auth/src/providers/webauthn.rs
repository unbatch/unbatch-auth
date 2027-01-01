//! Pure-Rust WebAuthn / Passkeys Level 2/3 verifier (`feature = "webauthn"`).
//!
//! Designed for 100% air-gapped operation (zero network calls, `attestation: "none"`, no FIDO MDS
//! dependency) using `ciborium` for CBOR decoding and `ring` for cryptographic signature
//! verification (`ES256`, `ES384`, `EdDSA`, `RS256`).

use std::collections::HashMap;
use std::fmt;
use std::sync::RwLock;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use ciborium::Value as CborValue;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::crypto::{ct_eq, generate_opaque_token};
use crate::error::AuthError;

/// Default WebAuthn ceremony challenge lifetime in seconds (5 minutes).
pub const DEFAULT_CHALLENGE_TTL_SECS: i64 = 300;
/// Minimum allowed WebAuthn challenge lifetime in seconds.
pub const MIN_CHALLENGE_TTL_SECS: i64 = 30;
/// Maximum allowed WebAuthn challenge lifetime in seconds (30 minutes).
pub const MAX_CHALLENGE_TTL_SECS: i64 = 1_800;
/// Default maximum number of credentials allowed per user.
pub const DEFAULT_MAX_CREDENTIALS_PER_USER: usize = 20;
/// Store-level hard anti-`DoS` cap on credentials persisted per user (matches [`WebAuthnConfig::validate`]).
pub const MAX_WEBAUTHN_CREDENTIALS_PER_USER_HARD: usize = 1_000;
/// Maximum permitted decoded binary/JSON payload size (64 KiB) to prevent `DoS` allocations.
pub const MAX_PAYLOAD_BYTES: usize = 65_536;
/// Maximum permitted WebAuthn credential ID length in bytes per W3C WebAuthn spec.
pub const MAX_CREDENTIAL_ID_BYTES: usize = 1_023;
/// Maximum canonical base64url encoded credential ID length (`ceil(1023 * 4 / 3) = 1364`, rounded safely to `1400`).
pub const MAX_CREDENTIAL_ID_B64_LEN: usize = 1_400;
/// `ChallengeStore` kind for single-use WebAuthn registration ceremonies.
pub const WEBAUTHN_REG_CHALLENGE_KIND: &str = "webauthn_registration";
/// `ChallengeStore` kind for single-use WebAuthn authentication ceremonies.
pub const WEBAUTHN_AUTH_CHALLENGE_KIND: &str = "webauthn_authentication";

const MAX_BASE64_INPUT_LEN: usize = 90_000;
const MIN_AUTH_DATA_LEN: usize = 37;
const MIN_ATTESTED_CRED_DATA_OFFSET: usize = 37;
const AAGUID_LEN: usize = 16;
const MAX_USER_ID_BYTES: usize = 64;
const MAX_LABEL_LEN: usize = 128;
const MAX_TRANSPORTS: usize = 16;
const MAX_TRANSPORT_LEN: usize = 32;
const MAX_CBOR_DEPTH: usize = 16;
const MAX_CBOR_ITEMS: usize = 512;
const MIN_RSA_MODULUS_BYTES: usize = 256; // 2048 bits
const MAX_RSA_MODULUS_BYTES: usize = 1_024; // 8192 bits
const MAX_RSA_EXPONENT_BYTES: usize = 5;
const MAX_RSA_EXPONENT_VALUE: u64 = (1u64 << 33) - 1;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;

const COSE_KTY_OKP: i64 = 1;
const COSE_KTY_EC2: i64 = 2;
const COSE_KTY_RSA: i64 = 3;

const COSE_CRV_P256: i64 = 1;
const COSE_CRV_P384: i64 = 2;
const COSE_CRV_ED25519: i64 = 6;

const COSE_LABEL_KTY: i64 = 1;
const COSE_LABEL_ALG: i64 = 3;
const COSE_LABEL_CRV_OR_N: i64 = -1;
const COSE_LABEL_X_OR_E: i64 = -2;
const COSE_LABEL_Y_OR_D: i64 = -3;
const COSE_LABEL_EC_D: i64 = -4;

fn default_public_key_type() -> String {
    "public-key".to_owned()
}

/// Supported COSE signature algorithms for WebAuthn credentials (RFC 8152 / RFC 9053).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CoseAlgorithm {
    /// ECDSA w/ SHA-256 on NIST P-256 (`-7`).
    Es256 = -7,
    /// ECDSA w/ SHA-384 on NIST P-384 (`-35`).
    Es384 = -35,
    /// `EdDSA` on Ed25519 (`-8`).
    EdDsa = -8,
    /// RSASSA-PKCS1-v1_5 w/ SHA-256 (`-257`).
    Rs256 = -257,
}

impl CoseAlgorithm {
    /// Returns the IANA COSE algorithm identifier.
    #[must_use]
    pub const fn cose_id(self) -> i64 {
        self as i64
    }

    /// Maps an IANA COSE algorithm identifier to a supported [`CoseAlgorithm`].
    #[must_use]
    pub const fn from_cose_id(id: i64) -> Option<Self> {
        match id {
            -7 => Some(Self::Es256),
            -35 => Some(Self::Es384),
            -8 => Some(Self::EdDsa),
            -257 => Some(Self::Rs256),
            _ => None,
        }
    }

    /// Returns the human-readable algorithm name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::EdDsa => "EdDSA",
            Self::Rs256 => "RS256",
        }
    }
}

impl fmt::Display for CoseAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Relying Party configuration for [`WebAuthnProvider`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnConfig {
    /// Relying Party effective domain identifier (e.g. `"example.com"` or `"localhost"`).
    /// Must not include scheme, port, slash, or whitespace.
    pub rp_id: String,
    /// Human-readable Relying Party display name.
    pub rp_name: String,
    /// Exact allowlist of permitted browser origins (e.g. `["https://app.example.com"]`).
    pub allowed_origins: Vec<String>,
    /// Permits `http://localhost`, `http://127.0.0.1`, or `http://[::1]` (with optional port)
    /// in `allowed_origins` for local development only (default `false`).
    #[serde(default)]
    pub allow_http_localhost: bool,
    /// Registration/authentication challenge TTL in seconds (default `300`, range `30..=1800`).
    pub challenge_ttl_secs: i64,
    /// Require authenticator User Verification (`UV` flag `0x04`) during ceremonies (default `false`).
    #[serde(default)]
    pub require_user_verification: bool,
    /// Allow discoverable / resident-key (usernameless) passkey login (default `true`).
    #[serde(default = "default_true")]
    pub allow_discoverable_login: bool,
    /// Maximum number of registered credentials permitted per user (default `20`).
    pub max_credentials_per_user: usize,
}

const fn default_true() -> bool {
    true
}

impl WebAuthnConfig {
    /// Creates a new [`WebAuthnConfig`] with safe defaults (`allow_http_localhost = false`,
    /// `challenge_ttl_secs = 300`, `require_user_verification = false`,
    /// `allow_discoverable_login = true`, `max_credentials_per_user = 20`).
    #[must_use]
    pub fn new(rp_id: impl Into<String>, rp_name: impl Into<String>, allowed_origins: Vec<String>) -> Self {
        Self {
            rp_id: rp_id.into(),
            rp_name: rp_name.into(),
            allowed_origins,
            allow_http_localhost: false,
            challenge_ttl_secs: DEFAULT_CHALLENGE_TTL_SECS,
            require_user_verification: false,
            allow_discoverable_login: true,
            max_credentials_per_user: DEFAULT_MAX_CREDENTIALS_PER_USER,
        }
    }

    #[must_use]
    pub const fn with_allow_http_localhost(mut self, allow: bool) -> Self {
        self.allow_http_localhost = allow;
        self
    }

    #[must_use]
    pub const fn with_challenge_ttl_secs(mut self, ttl_secs: i64) -> Self {
        self.challenge_ttl_secs = ttl_secs;
        self
    }

    #[must_use]
    pub const fn with_require_user_verification(mut self, require: bool) -> Self {
        self.require_user_verification = require;
        self
    }

    #[must_use]
    pub const fn with_allow_discoverable_login(mut self, allow: bool) -> Self {
        self.allow_discoverable_login = allow;
        self
    }

    #[must_use]
    pub const fn with_max_credentials_per_user(mut self, max_creds: usize) -> Self {
        self.max_credentials_per_user = max_creds;
        self
    }

    /// Validates all WebAuthn RP configuration invariants.
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if `rp_id`, `rp_name`, `allowed_origins`,
    /// `challenge_ttl_secs`, or `max_credentials_per_user` is invalid.
    pub fn validate(&self) -> Result<(), AuthError> {
        validate_rp_id(&self.rp_id)?;

        if self.rp_name.trim().is_empty() || self.rp_name.len() > 256 || self.rp_name.chars().any(char::is_control) {
            return Err(AuthError::config(
                "webauthn rp_name must be non-empty, <= 256 bytes, and free of control characters",
            ));
        }

        if self.allowed_origins.is_empty() {
            return Err(AuthError::config("webauthn allowed_origins cannot be empty"));
        }
        for origin in &self.allowed_origins {
            validate_origin(origin, self.allow_http_localhost)?;
        }

        if !(MIN_CHALLENGE_TTL_SECS..=MAX_CHALLENGE_TTL_SECS).contains(&self.challenge_ttl_secs) {
            return Err(AuthError::config(format!(
                "webauthn challenge_ttl_secs must be in {MIN_CHALLENGE_TTL_SECS}..={MAX_CHALLENGE_TTL_SECS}"
            )));
        }

        if self.max_credentials_per_user == 0 || self.max_credentials_per_user > 1_000 {
            return Err(AuthError::config("webauthn max_credentials_per_user must be in 1..=1000"));
        }

        Ok(())
    }
}

fn validate_rp_id(rp_id: &str) -> Result<(), AuthError> {
    if rp_id.is_empty() || rp_id.len() > 253 {
        return Err(AuthError::config("webauthn rp_id must be 1..=253 bytes"));
    }
    if rp_id.contains("://")
        || rp_id.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | ':' | '?' | '#' | '@'))
    {
        return Err(AuthError::config(
            "webauthn rp_id must be a bare domain/host without scheme, port, slash, or whitespace",
        ));
    }
    if rp_id.starts_with('.') || rp_id.ends_with('.') || rp_id.contains("..") {
        return Err(AuthError::config("webauthn rp_id contains invalid empty domain labels"));
    }
    match url::Host::parse(rp_id) {
        Ok(url::Host::Domain(canonical)) if canonical == rp_id => Ok(()),
        _ => Err(AuthError::config(
            "webauthn rp_id must be a canonical lowercase ASCII domain (IP addresses are not permitted)",
        )),
    }
}

fn validate_origin(origin: &str, allow_http_localhost: bool) -> Result<(), AuthError> {
    if origin.is_empty() || origin.trim() != origin || origin.chars().any(char::is_control) {
        return Err(AuthError::config("webauthn origin cannot be empty or contain whitespace/control characters"));
    }
    let parsed = Url::parse(origin)
        .map_err(|e| AuthError::config_with_source("webauthn allowed_origin is not a valid URL", e))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AuthError::config("webauthn allowed_origin cannot contain userinfo"));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(AuthError::config("webauthn allowed_origin cannot contain query or fragment"));
    }
    if parsed.path() != "/" || origin.ends_with('/') {
        return Err(AuthError::config("webauthn allowed_origin cannot contain a path or trailing slash"));
    }
    if parsed.origin().ascii_serialization() != origin {
        return Err(AuthError::config(
            "webauthn allowed_origin must be in canonical serialized origin form (scheme://host[:port])",
        ));
    }
    match parsed.scheme() {
        "https" => {
            if parsed.host_str().is_none() {
                return Err(AuthError::config("webauthn https origin must have a host"));
            }
        }
        "http" => {
            let is_localhost = matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
            if !allow_http_localhost || !is_localhost {
                return Err(AuthError::config(
                    "webauthn http origins require allow_http_localhost=true and localhost/127.0.0.1/[::1]",
                ));
            }
        }
        _ => {
            return Err(AuthError::config("webauthn allowed_origin must use https (or http for localhost dev)"));
        }
    }
    Ok(())
}

/// Persisted WebAuthn / Passkey credential record.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnCredentialRecord {
    /// Canonical base64url (no padding) encoded credential ID.
    pub credential_id_b64: String,
    /// Owning internal user ID (`UserRecord::id`).
    pub user_id: String,
    /// Optional user-assigned friendly name (e.g. `"YubiKey 5C"` or `"Work MacBook"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Raw CBOR-encoded `COSE_Key` public key extracted from `attestedCredentialData`.
    pub cose_public_key_cbor: Vec<u8>,
    /// Verified COSE signature algorithm.
    pub algorithm: CoseAlgorithm,
    /// Monotonic authenticator signature counter (`0` for counterless / synced passkeys).
    pub sign_count: u32,
    /// WebAuthn Level 3 Backup Eligibility (`BE`, `0x08`) flag observed at registration.
    pub backup_eligible: bool,
    /// WebAuthn Level 3 Backup State (`BS`, `0x10`) flag observed at registration / latest assertion.
    pub backup_state: bool,
    /// Optional authenticator transports reported at registration (e.g. `["internal", "hybrid"]`).
    #[serde(default)]
    pub transports: Vec<String>,
    /// Unix timestamp (seconds) when the credential was registered.
    pub created_at: i64,
    /// Unix timestamp (seconds) of the most recent verified assertion, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<i64>,
}

impl fmt::Debug for WebAuthnCredentialRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthnCredentialRecord")
            .field("credential_id_b64", &self.credential_id_b64)
            .field("user_id", &self.user_id)
            .field("label", &self.label)
            .field("algorithm", &self.algorithm)
            .field("cose_public_key_len", &self.cose_public_key_cbor.len())
            .field("sign_count", &self.sign_count)
            .field("backup_eligible", &self.backup_eligible)
            .field("backup_state", &self.backup_state)
            .field("transports", &self.transports)
            .field("created_at", &self.created_at)
            .field("last_used_at", &self.last_used_at)
            .finish_non_exhaustive()
    }
}

impl WebAuthnCredentialRecord {
    /// Constructs a [`WebAuthnCredentialRecord`] (useful for custom store implementations).
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit constructor for external WebAuthnCredentialStore implementations"
    )]
    pub fn new(
        credential_id_b64: impl Into<String>,
        user_id: impl Into<String>,
        label: Option<String>,
        cose_public_key_cbor: Vec<u8>,
        algorithm: CoseAlgorithm,
        sign_count: u32,
        backup_eligible: bool,
        backup_state: bool,
        transports: Vec<String>,
        created_at: i64,
        last_used_at: Option<i64>,
    ) -> Self {
        Self {
            credential_id_b64: credential_id_b64.into(),
            user_id: user_id.into(),
            label,
            cose_public_key_cbor,
            algorithm,
            sign_count,
            backup_eligible,
            backup_state,
            transports,
            created_at,
            last_used_at,
        }
    }

    /// Decodes `credential_id_b64` into raw credential ID bytes.
    ///
    /// # Errors
    /// Returns [`AuthError::Storage`] if `credential_id_b64` is not valid base64url.
    pub fn credential_id_bytes(&self) -> Result<Vec<u8>, AuthError> {
        decode_base64url(&self.credential_id_b64, MAX_CREDENTIAL_ID_BYTES)
            .map_err(|_| AuthError::storage("corrupt webauthn credential_id_b64"))
    }

    /// Returns `cose_public_key_cbor` encoded as base64url without padding.
    #[must_use]
    pub fn cose_public_key_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.cose_public_key_cbor)
    }

    /// Converts this persisted record into a safe public metadata projection suitable for HTTP APIs.
    #[must_use]
    pub fn to_summary(&self) -> WebAuthnCredentialSummary {
        WebAuthnCredentialSummary {
            credential_id: self.credential_id_b64.clone(),
            label: self.label.clone(),
            algorithm: self.algorithm,
            backup_eligible: self.backup_eligible,
            backup_state: self.backup_state,
            transports: self.transports.clone(),
            created_at: self.created_at,
            last_used_at: self.last_used_at,
        }
    }
}

/// Safe public projection of a registered WebAuthn credential returned by list/registration APIs.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnCredentialSummary {
    pub credential_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub algorithm: CoseAlgorithm,
    pub backup_eligible: bool,
    pub backup_state: bool,
    #[serde(default)]
    pub transports: Vec<String>,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<i64>,
}

/// Response returned when starting a WebAuthn credential registration ceremony (`POST /webauthn/register/begin`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnRegistrationStartResponse {
    pub challenge_id: String,
    pub options: PublicKeyCredentialCreationOptions,
}

/// Response returned when starting a WebAuthn authentication ceremony (`POST /webauthn/authenticate/begin`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnAuthenticationStartResponse {
    pub challenge_id: String,
    pub options: PublicKeyCredentialRequestOptions,
}

/// Validates and canonicalizes a base64url-encoded WebAuthn credential ID to unpadded base64url.
///
/// # Errors
/// Returns [`AuthError::InvalidCredentials`] if `raw` is empty, oversized, or not valid base64url.
pub fn canonicalize_credential_id_b64(raw: &str) -> Result<String, AuthError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CREDENTIAL_ID_B64_LEN {
        return Err(AuthError::InvalidCredentials);
    }
    let bytes = decode_base64url(trimmed, MAX_CREDENTIAL_ID_BYTES)?;
    if bytes.is_empty() {
        return Err(AuthError::InvalidCredentials);
    }
    Ok(URL_SAFE_NO_PAD.encode(&bytes))
}

/// Validates field bounds and anti-`DoS` invariants on a [`WebAuthnCredentialRecord`] before persistence.
pub(crate) fn validate_webauthn_credential_record(cred: &WebAuthnCredentialRecord) -> Result<(), AuthError> {
    if cred.credential_id_b64.is_empty()
        || cred.credential_id_b64.len() > MAX_CREDENTIAL_ID_B64_LEN
        || cred.credential_id_b64.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(AuthError::storage("webauthn credential_id_b64 must be a bounded non-empty base64url string"));
    }
    if cred.user_id.trim().is_empty() || cred.user_id.len() > 128 || cred.user_id.chars().any(char::is_control) {
        return Err(AuthError::storage("webauthn user_id must be 1..=128 printable bytes"));
    }
    if cred.cose_public_key_cbor.is_empty() || cred.cose_public_key_cbor.len() > MAX_PAYLOAD_BYTES {
        return Err(AuthError::storage("webauthn cose_public_key_cbor must be 1..=65536 bytes"));
    }
    if let Some(label) = &cred.label
        && (label.len() > MAX_LABEL_LEN || label.chars().any(char::is_control))
    {
        return Err(AuthError::storage("webauthn label exceeds length limit or contains control characters"));
    }
    if cred.transports.len() > MAX_TRANSPORTS {
        return Err(AuthError::storage("webauthn transports exceeds maximum count"));
    }
    Ok(())
}

/// Outcome of an atomic bounded WebAuthn credential insertion via
/// [`WebAuthnCredentialStore::create_credential_bounded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateCredentialOutcome {
    /// Credential was newly persisted within the configured per-user quota.
    Created,
    /// Another credential with the same `credential_id_b64` already exists globally.
    AlreadyExists,
    /// The owning user already holds at least the configured maximum number of credentials.
    QuotaExceeded,
}

/// Outcome of an atomic guarded WebAuthn credential deletion via
/// [`WebAuthnCredentialStore::delete_credential_if_above_min`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteCredentialOutcome {
    /// Credential was owned by `user_id` and deleted while keeping at least `min_remaining` keys.
    Deleted,
    /// Credential did not exist or belonged to a different user.
    NotFound,
    /// Deleting the credential would violate `min_remaining` (last-factor lockout protection).
    BelowMinimum,
}

/// Persistent credential store abstraction for WebAuthn / Passkey credentials.
#[async_trait]
pub trait WebAuthnCredentialStore: Send + Sync {
    /// Persists a newly registered credential.
    ///
    /// **Security invariant:** Implementations MUST enforce global uniqueness of
    /// `credential_id_b64` across all users and reject duplicate registrations.
    async fn create_credential(&self, cred: WebAuthnCredentialRecord) -> Result<(), AuthError>;

    /// Atomically checks global `credential_id_b64` uniqueness AND the per-user quota
    /// (`max_per_user`, further bounded by [`MAX_WEBAUTHN_CREDENTIALS_PER_USER_HARD`]) before
    /// persisting `cred` within a single transaction or write lock.
    ///
    /// The default implementation fails closed so custom stores cannot silently suffer from
    /// check-then-insert TOCTOU races.
    async fn create_credential_bounded(
        &self,
        _cred: WebAuthnCredentialRecord,
        _max_per_user: usize,
    ) -> Result<CreateCredentialOutcome, AuthError> {
        Err(AuthError::storage("WebAuthnCredentialStore::create_credential_bounded is not implemented by this store"))
    }

    /// Looks up a credential by its canonical base64url credential ID.
    async fn find_by_credential_id(
        &self,
        credential_id_b64: &str,
    ) -> Result<Option<WebAuthnCredentialRecord>, AuthError>;

    /// Lists all credentials registered to `user_id`, deterministically ordered by `(created_at, credential_id_b64)`.
    async fn list_for_user(&self, user_id: &str) -> Result<Vec<WebAuthnCredentialRecord>, AuthError>;

    /// Atomically updates `sign_count`, `backup_state`, and `last_used_at` ONLY IF the monotonic
    /// invariant holds: `(new_sign_count == 0 && old_sign_count == 0) || new_sign_count > old_sign_count`.
    ///
    /// Returns `Ok(true)` if updated, or `Ok(false)` if the credential does not exist or failed
    /// the monotonic check (e.g. concurrent replay or cloned authenticator).
    async fn update_sign_count(
        &self,
        credential_id_b64: &str,
        new_sign_count: u32,
        backup_state: bool,
        last_used_at: i64,
    ) -> Result<bool, AuthError>;

    /// Deletes a credential owned by `user_id`, returning `Ok(true)` if removed.
    /// Must never delete a credential owned by a different user.
    async fn delete_credential(&self, user_id: &str, credential_id_b64: &str) -> Result<bool, AuthError>;

    /// Atomically verifies ownership AND ensures the user will retain at least `min_remaining`
    /// credentials after deletion within a single transaction or write lock.
    ///
    /// The default implementation fails closed so concurrent `DELETE` requests cannot bypass
    /// last-factor lockout protection.
    async fn delete_credential_if_above_min(
        &self,
        _user_id: &str,
        _credential_id_b64: &str,
        _min_remaining: usize,
    ) -> Result<DeleteCredentialOutcome, AuthError> {
        Err(AuthError::storage(
            "WebAuthnCredentialStore::delete_credential_if_above_min is not implemented by this store",
        ))
    }
}

/// Thread-safe in-memory [`WebAuthnCredentialStore`] backed by `RwLock<HashMap<..>>`.
#[derive(Default)]
pub struct MemoryWebAuthnStore {
    credentials: RwLock<HashMap<String, WebAuthnCredentialRecord>>,
}

impl fmt::Debug for MemoryWebAuthnStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.credentials.read().map_or(0, |g| g.len());
        f.debug_struct("MemoryWebAuthnStore").field("credentials_count", &count).finish_non_exhaustive()
    }
}

impl MemoryWebAuthnStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl WebAuthnCredentialStore for MemoryWebAuthnStore {
    async fn create_credential(&self, cred: WebAuthnCredentialRecord) -> Result<(), AuthError> {
        match self.create_credential_bounded(cred, MAX_WEBAUTHN_CREDENTIALS_PER_USER_HARD).await? {
            CreateCredentialOutcome::Created => Ok(()),
            CreateCredentialOutcome::AlreadyExists => {
                Err(AuthError::storage("webauthn credential_id already registered"))
            }
            CreateCredentialOutcome::QuotaExceeded => {
                Err(AuthError::storage("maximum WebAuthn credentials per user exceeded"))
            }
        }
    }

    async fn create_credential_bounded(
        &self,
        cred: WebAuthnCredentialRecord,
        max_per_user: usize,
    ) -> Result<CreateCredentialOutcome, AuthError> {
        validate_webauthn_credential_record(&cred)?;
        let cap = max_per_user.min(MAX_WEBAUTHN_CREDENTIALS_PER_USER_HARD);
        let mut guard = self.credentials.write().map_err(|_| AuthError::storage("webauthn store lock poisoned"))?;
        if guard.contains_key(&cred.credential_id_b64) {
            return Ok(CreateCredentialOutcome::AlreadyExists);
        }
        let user_count = guard.values().filter(|c| c.user_id == cred.user_id).count();
        if user_count >= cap {
            return Ok(CreateCredentialOutcome::QuotaExceeded);
        }
        guard.insert(cred.credential_id_b64.clone(), cred);
        Ok(CreateCredentialOutcome::Created)
    }

    async fn find_by_credential_id(
        &self,
        credential_id_b64: &str,
    ) -> Result<Option<WebAuthnCredentialRecord>, AuthError> {
        let guard = self.credentials.read().map_err(|_| AuthError::storage("webauthn store lock poisoned"))?;
        Ok(guard.get(credential_id_b64).cloned())
    }

    async fn list_for_user(&self, user_id: &str) -> Result<Vec<WebAuthnCredentialRecord>, AuthError> {
        let guard = self.credentials.read().map_err(|_| AuthError::storage("webauthn store lock poisoned"))?;
        let mut out: Vec<WebAuthnCredentialRecord> = guard.values().filter(|c| c.user_id == user_id).cloned().collect();
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.credential_id_b64.cmp(&b.credential_id_b64)));
        Ok(out)
    }

    async fn update_sign_count(
        &self,
        credential_id_b64: &str,
        new_sign_count: u32,
        backup_state: bool,
        last_used_at: i64,
    ) -> Result<bool, AuthError> {
        let mut guard = self.credentials.write().map_err(|_| AuthError::storage("webauthn store lock poisoned"))?;
        let Some(cred) = guard.get_mut(credential_id_b64) else {
            return Ok(false);
        };
        let monotonic_ok = (new_sign_count == 0 && cred.sign_count == 0) || new_sign_count > cred.sign_count;
        if !monotonic_ok {
            return Ok(false);
        }
        cred.sign_count = new_sign_count;
        cred.backup_state = backup_state;
        cred.last_used_at = Some(last_used_at);
        Ok(true)
    }

    async fn delete_credential(&self, user_id: &str, credential_id_b64: &str) -> Result<bool, AuthError> {
        Ok(matches!(
            self.delete_credential_if_above_min(user_id, credential_id_b64, 0).await?,
            DeleteCredentialOutcome::Deleted
        ))
    }

    async fn delete_credential_if_above_min(
        &self,
        user_id: &str,
        credential_id_b64: &str,
        min_remaining: usize,
    ) -> Result<DeleteCredentialOutcome, AuthError> {
        let mut guard = self.credentials.write().map_err(|_| AuthError::storage("webauthn store lock poisoned"))?;
        if guard.get(credential_id_b64).is_none_or(|c| c.user_id != user_id) {
            return Ok(DeleteCredentialOutcome::NotFound);
        }
        if min_remaining > 0 {
            let owned_count = guard.values().filter(|c| c.user_id == user_id).count();
            if owned_count <= min_remaining {
                return Ok(DeleteCredentialOutcome::BelowMinimum);
            }
        }
        guard.remove(credential_id_b64);
        Ok(DeleteCredentialOutcome::Deleted)
    }
}

/// WebAuthn Relying Party entity (`PublicKeyCredentialRpEntity`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelyingPartyEntity {
    pub id: String,
    pub name: String,
}

/// WebAuthn user entity (`PublicKeyCredentialUserEntity`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserEntity {
    /// Base64url-encoded user handle (`1..=64` raw bytes).
    pub id: String,
    pub name: String,
    pub display_name: String,
}

/// WebAuthn credential algorithm parameter (`PublicKeyCredentialParameters`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PubKeyCredParam {
    #[serde(rename = "type")]
    pub cred_type: String,
    pub alg: i64,
}

/// WebAuthn credential descriptor (`PublicKeyCredentialDescriptor`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyCredentialDescriptor {
    #[serde(rename = "type")]
    pub cred_type: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transports: Vec<String>,
}

/// WebAuthn authenticator selection criteria (`AuthenticatorSelectionCriteria`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorSelectionCriteria {
    pub resident_key: String,
    pub require_resident_key: bool,
    pub user_verification: String,
}

/// Server-side single-use state for an in-flight WebAuthn registration ceremony.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationChallengeState {
    pub challenge_id: String,
    pub challenge_b64: String,
    pub user_id: String,
    pub created_at: i64,
    pub expires_at: i64,
}

/// Standard W3C WebAuthn JSON creation options returned to the browser for `navigator.credentials.create`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyCredentialCreationOptions {
    pub rp: RelyingPartyEntity,
    pub user: UserEntity,
    pub challenge: String,
    pub pub_key_cred_params: Vec<PubKeyCredParam>,
    pub timeout: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_credentials: Vec<PublicKeyCredentialDescriptor>,
    pub authenticator_selection: AuthenticatorSelectionCriteria,
    pub attestation: String,
}

/// Browser `AuthenticatorAttestationResponse` JSON fields (base64url-encoded).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorAttestationResponse {
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub attestation_object: String,
    #[serde(default)]
    pub transports: Vec<String>,
}

impl AuthenticatorAttestationResponse {
    #[must_use]
    pub fn new(
        client_data_json: impl Into<String>,
        attestation_object: impl Into<String>,
        transports: Vec<String>,
    ) -> Self {
        Self { client_data_json: client_data_json.into(), attestation_object: attestation_object.into(), transports }
    }
}

/// Browser credential JSON payload returned from `navigator.credentials.create`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationCredentialResponse {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_id: Option<String>,
    #[serde(rename = "type", default = "default_public_key_type")]
    pub cred_type: String,
    pub response: AuthenticatorAttestationResponse,
}

impl RegistrationCredentialResponse {
    #[must_use]
    pub fn new(id: impl Into<String>, response: AuthenticatorAttestationResponse) -> Self {
        Self { id: id.into(), raw_id: None, cred_type: default_public_key_type(), response }
    }

    #[must_use]
    pub fn with_raw_id(mut self, raw_id: impl Into<String>) -> Self {
        self.raw_id = Some(raw_id.into());
        self
    }

    #[must_use]
    pub fn with_cred_type(mut self, cred_type: impl Into<String>) -> Self {
        self.cred_type = cred_type.into();
        self
    }
}

/// Server-side single-use state for an in-flight WebAuthn authentication ceremony.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticationChallengeState {
    pub challenge_id: String,
    pub challenge_b64: String,
    /// `Some(user_id)` for username-first login; `None` for discoverable/resident passkey login.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    /// Allowed credential IDs when bound to a specific user (empty for discoverable login).
    #[serde(default)]
    pub allowed_credential_ids: Vec<String>,
    pub created_at: i64,
    pub expires_at: i64,
}

/// Standard W3C WebAuthn JSON request options returned to the browser for `navigator.credentials.get`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyCredentialRequestOptions {
    pub challenge: String,
    pub timeout: u64,
    pub rp_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_credentials: Vec<PublicKeyCredentialDescriptor>,
    pub user_verification: String,
}

/// Browser `AuthenticatorAssertionResponse` JSON fields (base64url-encoded).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorAssertionResponse {
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_handle: Option<String>,
}

impl AuthenticatorAssertionResponse {
    #[must_use]
    pub fn new(
        client_data_json: impl Into<String>,
        authenticator_data: impl Into<String>,
        signature: impl Into<String>,
        user_handle: Option<String>,
    ) -> Self {
        Self {
            client_data_json: client_data_json.into(),
            authenticator_data: authenticator_data.into(),
            signature: signature.into(),
            user_handle,
        }
    }
}

/// Browser credential JSON payload returned from `navigator.credentials.get`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationCredentialResponse {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_id: Option<String>,
    #[serde(rename = "type", default = "default_public_key_type")]
    pub cred_type: String,
    pub response: AuthenticatorAssertionResponse,
}

impl AuthenticationCredentialResponse {
    #[must_use]
    pub fn new(id: impl Into<String>, response: AuthenticatorAssertionResponse) -> Self {
        Self { id: id.into(), raw_id: None, cred_type: default_public_key_type(), response }
    }

    #[must_use]
    pub fn with_raw_id(mut self, raw_id: impl Into<String>) -> Self {
        self.raw_id = Some(raw_id.into());
        self
    }

    #[must_use]
    pub fn with_cred_type(mut self, cred_type: impl Into<String>) -> Self {
        self.cred_type = cred_type.into();
        self
    }
}

/// Verified WebAuthn assertion details returned on a clean, non-cloned login.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAssertion {
    pub credential_id_b64: String,
    pub user_id: String,
    pub new_sign_count: u32,
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backup_state: bool,
}

/// Outcome of [`WebAuthnProvider::finish_authentication`].
///
/// Explicitly distinguishes a suspected cloned authenticator (`signCount` regression or freeze
/// after a valid cryptographic signature) from a normal verified login so callers can emit
/// [`crate::AuditEventType::AuthWebAuthnCloneSuspected`] and refuse authentication.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssertionOutcome {
    /// Cryptographic assertion verified and `signCount` is valid.
    Verified(VerifiedAssertion),
    /// Cryptographic assertion signature was valid, but `signCount` failed monotonic progression
    /// (`presented_sign_count <= stored_sign_count` while non-zero), indicating a likely cloned key.
    ClonedAuthenticator {
        credential_id_b64: String,
        user_id: String,
        stored_sign_count: u32,
        presented_sign_count: u32,
    },
}

impl AssertionOutcome {
    /// Returns `true` if a cloned authenticator was detected.
    #[must_use]
    pub const fn is_cloned(&self) -> bool {
        matches!(self, Self::ClonedAuthenticator { .. })
    }

    /// Extracts [`VerifiedAssertion`], mapping [`Self::ClonedAuthenticator`] to [`AuthError::InvalidCredentials`].
    ///
    /// # Errors
    /// Returns [`AuthError::InvalidCredentials`] if the authenticator is suspected of being cloned.
    pub fn into_verified(self) -> Result<VerifiedAssertion, AuthError> {
        match self {
            Self::Verified(v) => Ok(v),
            Self::ClonedAuthenticator { .. } => Err(AuthError::InvalidCredentials),
        }
    }
}

/// Pure-Rust WebAuthn Level 2/3 verifier.
#[derive(Debug, Clone)]
pub struct WebAuthnProvider {
    config: WebAuthnConfig,
    rp_id_hash: [u8; 32],
}

impl WebAuthnProvider {
    /// Validates `config` and constructs a [`WebAuthnProvider`].
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if `config.validate()` fails.
    pub fn new(config: WebAuthnConfig) -> Result<Self, AuthError> {
        config.validate()?;
        let digest = Sha256::digest(config.rp_id.as_bytes());
        let mut rp_id_hash = [0u8; 32];
        rp_id_hash.copy_from_slice(&digest);
        Ok(Self { config, rp_id_hash })
    }

    #[must_use]
    pub const fn config(&self) -> &WebAuthnConfig {
        &self.config
    }

    #[must_use]
    pub const fn rp_id_hash(&self) -> &[u8; 32] {
        &self.rp_id_hash
    }

    /// Starts a WebAuthn credential registration ceremony.
    ///
    /// Generates a 256-bit CSPRNG challenge and returns both the server-side
    /// [`RegistrationChallengeState`] (to persist in [`crate::ChallengeStore`]) and standard
    /// browser [`PublicKeyCredentialCreationOptions`] with `attestation: "none"`.
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if `user_id` is empty or exceeds 64 bytes or `username` is
    /// empty, or [`AuthError::Forbidden`] if `existing_cred_ids` already reached
    /// `max_credentials_per_user`.
    pub fn start_registration(
        &self,
        user_id: &str,
        username: &str,
        display_name: &str,
        existing_cred_ids: &[String],
        now_unix: i64,
    ) -> Result<(RegistrationChallengeState, PublicKeyCredentialCreationOptions), AuthError> {
        if user_id.is_empty() || user_id.len() > MAX_USER_ID_BYTES {
            return Err(AuthError::config("webauthn user_id must be 1..=64 bytes"));
        }
        if username.trim().is_empty() {
            return Err(AuthError::config("webauthn username cannot be empty"));
        }
        if existing_cred_ids.len() >= self.config.max_credentials_per_user {
            return Err(AuthError::Forbidden("maximum number of WebAuthn credentials reached".to_owned()));
        }

        let challenge_id = generate_opaque_token().expose().to_owned();
        let challenge_b64 = generate_opaque_token().expose().to_owned();
        let expires_at = now_unix.saturating_add(self.config.challenge_ttl_secs);
        let timeout_ms = u64::try_from(self.config.challenge_ttl_secs).unwrap_or(300).saturating_mul(1_000);

        let effective_display = if display_name.trim().is_empty() { username } else { display_name };
        let exclude_credentials = existing_cred_ids
            .iter()
            .map(|id| PublicKeyCredentialDescriptor {
                cred_type: default_public_key_type(),
                id: id.clone(),
                transports: Vec::new(),
            })
            .collect();

        let state = RegistrationChallengeState {
            challenge_id,
            challenge_b64: challenge_b64.clone(),
            user_id: user_id.to_owned(),
            created_at: now_unix,
            expires_at,
        };

        let options = PublicKeyCredentialCreationOptions {
            rp: RelyingPartyEntity { id: self.config.rp_id.clone(), name: self.config.rp_name.clone() },
            user: UserEntity {
                id: URL_SAFE_NO_PAD.encode(user_id.as_bytes()),
                name: username.to_owned(),
                display_name: effective_display.to_owned(),
            },
            challenge: challenge_b64,
            pub_key_cred_params: vec![
                PubKeyCredParam { cred_type: default_public_key_type(), alg: CoseAlgorithm::Es256.cose_id() },
                PubKeyCredParam { cred_type: default_public_key_type(), alg: CoseAlgorithm::EdDsa.cose_id() },
                PubKeyCredParam { cred_type: default_public_key_type(), alg: CoseAlgorithm::Es384.cose_id() },
                PubKeyCredParam { cred_type: default_public_key_type(), alg: CoseAlgorithm::Rs256.cose_id() },
            ],
            timeout: timeout_ms,
            exclude_credentials,
            authenticator_selection: AuthenticatorSelectionCriteria {
                resident_key: if self.config.allow_discoverable_login {
                    "preferred".to_owned()
                } else {
                    "discouraged".to_owned()
                },
                require_resident_key: false,
                user_verification: if self.config.require_user_verification {
                    "required".to_owned()
                } else {
                    "preferred".to_owned()
                },
            },
            attestation: "none".to_owned(),
        };

        Ok((state, options))
    }

    /// Verifies a browser registration response against `state` and returns a ready-to-persist
    /// [`WebAuthnCredentialRecord`].
    ///
    /// # Errors
    /// Returns [`AuthError::InvalidChallenge`] if `state` is expired or the challenge mismatches,
    /// or [`AuthError::InvalidCredentials`] if origin, `rpIdHash`, flags, CBOR `attestationObject`,
    /// `authData`, credential ID binding, or `COSE_Key` validation fails.
    pub fn finish_registration(
        &self,
        state: &RegistrationChallengeState,
        response: &RegistrationCredentialResponse,
        label: Option<String>,
        now_unix: i64,
    ) -> Result<WebAuthnCredentialRecord, AuthError> {
        if now_unix >= state.expires_at {
            return Err(AuthError::InvalidChallenge);
        }
        if response.cred_type != "public-key" {
            return Err(AuthError::InvalidCredentials);
        }

        let client_data_bytes = decode_base64url(&response.response.client_data_json, MAX_PAYLOAD_BYTES)?;
        self.verify_client_data(&client_data_bytes, "webauthn.create", &state.challenge_b64)?;

        let att_obj_bytes = decode_base64url(&response.response.attestation_object, MAX_PAYLOAD_BYTES)?;
        let auth_data = parse_attestation_object_auth_data(&att_obj_bytes)?;
        let parsed = self.parse_registration_auth_data(&auth_data)?;

        let response_id_bytes = decode_base64url(&response.id, MAX_CREDENTIAL_ID_BYTES)?;
        if !ct_eq(&response_id_bytes, &parsed.credential_id) {
            return Err(AuthError::InvalidCredentials);
        }
        if let Some(raw_id) = &response.raw_id {
            let raw_id_bytes = decode_base64url(raw_id, MAX_CREDENTIAL_ID_BYTES)?;
            if !ct_eq(&raw_id_bytes, &parsed.credential_id) {
                return Err(AuthError::InvalidCredentials);
            }
        }

        let verified_key = parse_cose_public_key(&parsed.cose_public_key_cbor)?;
        let clean_label = sanitize_label(label)?;
        let clean_transports = sanitize_transports(&response.response.transports);

        Ok(WebAuthnCredentialRecord {
            credential_id_b64: URL_SAFE_NO_PAD.encode(&parsed.credential_id),
            user_id: state.user_id.clone(),
            label: clean_label,
            cose_public_key_cbor: parsed.cose_public_key_cbor,
            algorithm: verified_key.algorithm(),
            sign_count: parsed.sign_count,
            backup_eligible: parsed.backup_eligible,
            backup_state: parsed.backup_state,
            transports: clean_transports,
            created_at: now_unix,
            last_used_at: None,
        })
    }

    /// Starts a WebAuthn authentication / assertion ceremony.
    ///
    /// - Pass `user_id: Some(uid)` with the user's `allowed_credentials` for username-first login.
    /// - Pass `user_id: None` with `&[]` for discoverable / resident passkey login (requires
    ///   `allow_discoverable_login == true`).
    ///
    /// # Errors
    /// Returns [`AuthError::Forbidden`] if discoverable login is requested while disabled, or
    /// [`AuthError::InvalidCredentials`] if `user_id` is `Some` with no matching credentials.
    pub fn start_authentication(
        &self,
        user_id: Option<&str>,
        allowed_credentials: &[WebAuthnCredentialRecord],
        now_unix: i64,
    ) -> Result<(AuthenticationChallengeState, PublicKeyCredentialRequestOptions), AuthError> {
        let (bound_user_id, allow_creds, allowed_ids) = if let Some(uid) = user_id {
            if uid.is_empty() {
                return Err(AuthError::InvalidCredentials);
            }
            let mut descriptors = Vec::with_capacity(allowed_credentials.len());
            let mut ids = Vec::with_capacity(allowed_credentials.len());
            for cred in allowed_credentials {
                if cred.user_id != uid {
                    return Err(AuthError::InvalidCredentials);
                }
                descriptors.push(PublicKeyCredentialDescriptor {
                    cred_type: default_public_key_type(),
                    id: cred.credential_id_b64.clone(),
                    transports: cred.transports.clone(),
                });
                ids.push(cred.credential_id_b64.clone());
            }
            if descriptors.is_empty() {
                return Err(AuthError::InvalidCredentials);
            }
            (Some(uid.to_owned()), descriptors, ids)
        } else {
            if !self.config.allow_discoverable_login {
                return Err(AuthError::Forbidden("discoverable WebAuthn login is disabled".to_owned()));
            }
            (None, Vec::new(), Vec::new())
        };

        let challenge_id = generate_opaque_token().expose().to_owned();
        let challenge_b64 = generate_opaque_token().expose().to_owned();
        let expires_at = now_unix.saturating_add(self.config.challenge_ttl_secs);
        let timeout_ms = u64::try_from(self.config.challenge_ttl_secs).unwrap_or(300).saturating_mul(1_000);

        let state = AuthenticationChallengeState {
            challenge_id,
            challenge_b64: challenge_b64.clone(),
            user_id: bound_user_id,
            allowed_credential_ids: allowed_ids,
            created_at: now_unix,
            expires_at,
        };

        let options = PublicKeyCredentialRequestOptions {
            challenge: challenge_b64,
            timeout: timeout_ms,
            rp_id: self.config.rp_id.clone(),
            allow_credentials: allow_creds,
            user_verification: if self.config.require_user_verification {
                "required".to_owned()
            } else {
                "preferred".to_owned()
            },
        };

        Ok((state, options))
    }

    /// Verifies a browser assertion response against `state` and the persisted `credential`.
    ///
    /// Performs full `clientDataJSON`, `authenticatorData`, `userHandle`, and cryptographic
    /// signature verification before evaluating monotonic `signCount` clone detection.
    ///
    /// # Errors
    /// Returns [`AuthError::InvalidChallenge`] if `state` is expired or the challenge mismatches,
    /// [`AuthError::Forbidden`] if discoverable login is attempted while disabled, or
    /// [`AuthError::InvalidCredentials`] if any assertion check or cryptographic signature fails.
    pub fn finish_authentication(
        &self,
        state: &AuthenticationChallengeState,
        credential: &WebAuthnCredentialRecord,
        response: &AuthenticationCredentialResponse,
        now_unix: i64,
    ) -> Result<AssertionOutcome, AuthError> {
        if now_unix >= state.expires_at {
            return Err(AuthError::InvalidChallenge);
        }
        if response.cred_type != "public-key" {
            return Err(AuthError::InvalidCredentials);
        }

        if credential.user_id.is_empty() {
            return Err(AuthError::InvalidCredentials);
        }
        self.verify_assertion_binding(state, credential, response)?;

        // Verify clientDataJSON.
        let client_data_bytes = decode_base64url(&response.response.client_data_json, MAX_PAYLOAD_BYTES)?;
        self.verify_client_data(&client_data_bytes, "webauthn.get", &state.challenge_b64)?;

        // Parse & verify authenticatorData.
        let auth_data_bytes = decode_base64url(&response.response.authenticator_data, MAX_PAYLOAD_BYTES)?;
        let parsed_auth = self.parse_assertion_auth_data(&auth_data_bytes)?;

        // WebAuthn Level 3 §7.2: Backup Eligibility (BE) is immutable after registration.
        if parsed_auth.backup_eligible != credential.backup_eligible {
            return Err(AuthError::InvalidCredentials);
        }

        // Parse stored COSE public key and ensure algorithm consistency.
        let public_key = parse_cose_public_key(&credential.cose_public_key_cbor)?;
        if public_key.algorithm() != credential.algorithm {
            return Err(AuthError::InvalidCredentials);
        }

        // Verify cryptographic signature over `authenticatorData || SHA-256(clientDataJSON)`.
        let sig_bytes = decode_base64url(&response.response.signature, MAX_PAYLOAD_BYTES)?;
        if sig_bytes.is_empty() {
            return Err(AuthError::InvalidCredentials);
        }
        let client_data_hash = Sha256::digest(&client_data_bytes);
        let mut signed_data = Vec::with_capacity(auth_data_bytes.len() + 32);
        signed_data.extend_from_slice(&auth_data_bytes);
        signed_data.extend_from_slice(&client_data_hash);

        public_key.verify(&signed_data, &sig_bytes)?;

        // Clone detection (after cryptographic proof so unauthenticated junk cannot trigger clone alerts).
        let new_sign_count = parsed_auth.sign_count;
        if (credential.sign_count > 0 || new_sign_count > 0) && new_sign_count <= credential.sign_count {
            return Ok(AssertionOutcome::ClonedAuthenticator {
                credential_id_b64: credential.credential_id_b64.clone(),
                user_id: credential.user_id.clone(),
                stored_sign_count: credential.sign_count,
                presented_sign_count: new_sign_count,
            });
        }

        Ok(AssertionOutcome::Verified(VerifiedAssertion {
            credential_id_b64: credential.credential_id_b64.clone(),
            user_id: credential.user_id.clone(),
            new_sign_count,
            user_verified: parsed_auth.user_verified,
            backup_eligible: parsed_auth.backup_eligible,
            backup_state: parsed_auth.backup_state,
        }))
    }

    fn verify_assertion_binding(
        &self,
        state: &AuthenticationChallengeState,
        credential: &WebAuthnCredentialRecord,
        response: &AuthenticationCredentialResponse,
    ) -> Result<(), AuthError> {
        let stored_cred_id = decode_base64url(&credential.credential_id_b64, MAX_CREDENTIAL_ID_BYTES)?;
        if stored_cred_id.is_empty() {
            return Err(AuthError::InvalidCredentials);
        }
        let presented_id = decode_base64url(&response.id, MAX_CREDENTIAL_ID_BYTES)?;
        if !ct_eq(&presented_id, &stored_cred_id) {
            return Err(AuthError::InvalidCredentials);
        }
        if let Some(raw_id) = &response.raw_id {
            let raw_id_bytes = decode_base64url(raw_id, MAX_CREDENTIAL_ID_BYTES)?;
            if !ct_eq(&raw_id_bytes, &stored_cred_id) {
                return Err(AuthError::InvalidCredentials);
            }
        }

        // W3C WebAuthn L2/L3 §7.2 step 6: enforce user/credential binding and userHandle rules.
        if let Some(expected_uid) = &state.user_id {
            if credential.user_id != *expected_uid
                || state.allowed_credential_ids.is_empty()
                || !state.allowed_credential_ids.iter().any(|id| id == &credential.credential_id_b64)
            {
                return Err(AuthError::InvalidCredentials);
            }
            if let Some(uh) = &response.response.user_handle
                && !uh.is_empty()
            {
                let uh_bytes = decode_base64url(uh, MAX_USER_ID_BYTES)?;
                if !ct_eq(&uh_bytes, credential.user_id.as_bytes()) {
                    return Err(AuthError::InvalidCredentials);
                }
            }
        } else {
            if !self.config.allow_discoverable_login {
                return Err(AuthError::Forbidden("discoverable WebAuthn login is disabled".to_owned()));
            }
            if !state.allowed_credential_ids.is_empty() {
                return Err(AuthError::InvalidCredentials);
            }
            let Some(uh) = response.response.user_handle.as_deref() else {
                return Err(AuthError::InvalidCredentials);
            };
            if uh.is_empty() {
                return Err(AuthError::InvalidCredentials);
            }
            let uh_bytes = decode_base64url(uh, MAX_USER_ID_BYTES)?;
            if !ct_eq(&uh_bytes, credential.user_id.as_bytes()) {
                return Err(AuthError::InvalidCredentials);
            }
        }
        Ok(())
    }

    fn verify_client_data(
        &self,
        client_data_bytes: &[u8],
        expected_type: &str,
        expected_challenge_b64: &str,
    ) -> Result<(), AuthError> {
        if client_data_bytes.is_empty() || client_data_bytes.len() > MAX_PAYLOAD_BYTES {
            return Err(AuthError::InvalidCredentials);
        }
        let parsed: CollectedClientData =
            serde_json::from_slice(client_data_bytes).map_err(|_| AuthError::InvalidCredentials)?;

        if parsed.ceremony_type != expected_type {
            return Err(AuthError::InvalidCredentials);
        }
        if !ct_eq(parsed.challenge.as_bytes(), expected_challenge_b64.as_bytes()) {
            return Err(AuthError::InvalidChallenge);
        }
        if !self.config.allowed_origins.iter().any(|o| o == &parsed.origin) {
            return Err(AuthError::InvalidCredentials);
        }
        if parsed.cross_origin == Some(true) || parsed.top_origin.is_some() {
            return Err(AuthError::InvalidCredentials);
        }
        Ok(())
    }

    fn parse_registration_auth_data(&self, auth_data: &[u8]) -> Result<ParsedRegistrationAuthData, AuthError> {
        let header = self.parse_auth_data_header(auth_data)?;
        if (header.flags & FLAG_AT) == 0 {
            return Err(AuthError::InvalidCredentials);
        }
        let cred_len_offset = MIN_ATTESTED_CRED_DATA_OFFSET + AAGUID_LEN;
        let cred_id_offset = cred_len_offset + 2;
        if auth_data.len() < cred_id_offset {
            return Err(AuthError::InvalidCredentials);
        }
        let cred_id_len = usize::from(u16::from_be_bytes([auth_data[cred_len_offset], auth_data[cred_len_offset + 1]]));
        if cred_id_len == 0 || cred_id_len > MAX_CREDENTIAL_ID_BYTES {
            return Err(AuthError::InvalidCredentials);
        }
        let cose_offset = cred_id_offset.checked_add(cred_id_len).ok_or(AuthError::InvalidCredentials)?;
        if auth_data.len() <= cose_offset {
            return Err(AuthError::InvalidCredentials);
        }
        let credential_id = auth_data[cred_id_offset..cose_offset].to_vec();
        let remaining = &auth_data[cose_offset..];

        let cose_len = scan_cbor_item(remaining, MAX_CBOR_DEPTH, MAX_CBOR_ITEMS)?;
        let cose_public_key_cbor = remaining[..cose_len].to_vec();
        let trailing = &remaining[cose_len..];

        if (header.flags & FLAG_ED) != 0 {
            validate_cbor_extensions(trailing)?;
        } else if !trailing.is_empty() {
            return Err(AuthError::InvalidCredentials);
        }

        Ok(ParsedRegistrationAuthData {
            credential_id,
            cose_public_key_cbor,
            sign_count: header.sign_count,
            backup_eligible: header.backup_eligible,
            backup_state: header.backup_state,
        })
    }

    fn parse_assertion_auth_data(&self, auth_data: &[u8]) -> Result<ParsedAssertionAuthData, AuthError> {
        let header = self.parse_auth_data_header(auth_data)?;
        if (header.flags & FLAG_AT) != 0 {
            return Err(AuthError::InvalidCredentials);
        }
        let trailing = &auth_data[MIN_AUTH_DATA_LEN..];
        if (header.flags & FLAG_ED) != 0 {
            validate_cbor_extensions(trailing)?;
        } else if !trailing.is_empty() {
            return Err(AuthError::InvalidCredentials);
        }
        Ok(ParsedAssertionAuthData {
            sign_count: header.sign_count,
            user_verified: header.user_verified,
            backup_eligible: header.backup_eligible,
            backup_state: header.backup_state,
        })
    }

    fn parse_auth_data_header(&self, auth_data: &[u8]) -> Result<AuthDataHeader, AuthError> {
        if auth_data.len() < MIN_AUTH_DATA_LEN || auth_data.len() > MAX_PAYLOAD_BYTES {
            return Err(AuthError::InvalidCredentials);
        }
        if !ct_eq(&auth_data[0..32], &self.rp_id_hash) {
            return Err(AuthError::InvalidCredentials);
        }
        let flags = auth_data[32];
        if (flags & FLAG_UP) == 0 {
            return Err(AuthError::InvalidCredentials);
        }
        let user_verified = (flags & FLAG_UV) != 0;
        if self.config.require_user_verification && !user_verified {
            return Err(AuthError::InvalidCredentials);
        }
        let backup_eligible = (flags & FLAG_BE) != 0;
        let backup_state = (flags & FLAG_BS) != 0;
        // WebAuthn Level 3 invariant: BS cannot be set when BE is unset.
        if backup_state && !backup_eligible {
            return Err(AuthError::InvalidCredentials);
        }
        let sign_count = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
        Ok(AuthDataHeader { flags, sign_count, user_verified, backup_eligible, backup_state })
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CollectedClientData {
    #[serde(rename = "type")]
    ceremony_type: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    cross_origin: Option<bool>,
    #[serde(default)]
    top_origin: Option<String>,
}

struct AuthDataHeader {
    flags: u8,
    sign_count: u32,
    user_verified: bool,
    backup_eligible: bool,
    backup_state: bool,
}

struct ParsedRegistrationAuthData {
    credential_id: Vec<u8>,
    cose_public_key_cbor: Vec<u8>,
    sign_count: u32,
    backup_eligible: bool,
    backup_state: bool,
}

struct ParsedAssertionAuthData {
    sign_count: u32,
    user_verified: bool,
    backup_eligible: bool,
    backup_state: bool,
}

enum ValidatedPublicKey {
    Es256 { uncompressed: [u8; 65] },
    Es384 { uncompressed: [u8; 97] },
    EdDsa { pub_bytes: [u8; 32] },
    Rs256 { n: Vec<u8>, e: Vec<u8> },
}

impl ValidatedPublicKey {
    const fn algorithm(&self) -> CoseAlgorithm {
        match self {
            Self::Es256 { .. } => CoseAlgorithm::Es256,
            Self::Es384 { .. } => CoseAlgorithm::Es384,
            Self::EdDsa { .. } => CoseAlgorithm::EdDsa,
            Self::Rs256 { .. } => CoseAlgorithm::Rs256,
        }
    }

    fn verify(&self, message: &[u8], sig: &[u8]) -> Result<(), AuthError> {
        let res = match self {
            Self::Es256 { uncompressed } => {
                UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, uncompressed).verify(message, sig)
            }
            Self::Es384 { uncompressed } => {
                UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_ASN1, uncompressed).verify(message, sig)
            }
            Self::EdDsa { pub_bytes } => UnparsedPublicKey::new(&signature::ED25519, pub_bytes).verify(message, sig),
            Self::Rs256 { n, e } => RsaPublicKeyComponents { n: n.as_slice(), e: e.as_slice() }.verify(
                &signature::RSA_PKCS1_2048_8192_SHA256,
                message,
                sig,
            ),
        };
        res.map_err(|_| AuthError::InvalidCredentials)
    }
}

fn decode_base64url(encoded: &str, max_decoded_bytes: usize) -> Result<Vec<u8>, AuthError> {
    let max_encoded_len = max_decoded_bytes.div_ceil(3).saturating_mul(4).min(MAX_BASE64_INPUT_LEN);
    if encoded.len() > max_encoded_len {
        return Err(AuthError::InvalidCredentials);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .or_else(|_| URL_SAFE.decode(encoded))
        .map_err(|_| AuthError::InvalidCredentials)?;
    if decoded.len() > max_decoded_bytes {
        return Err(AuthError::InvalidCredentials);
    }
    Ok(decoded)
}

fn sanitize_label(label: Option<String>) -> Result<Option<String>, AuthError> {
    let Some(raw) = label else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_LABEL_LEN || trimmed.chars().any(char::is_control) {
        return Err(AuthError::InvalidCredentials);
    }
    Ok(Some(trimmed.to_owned()))
}

fn sanitize_transports(raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw.iter().take(MAX_TRANSPORTS) {
        let trimmed = item.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_TRANSPORT_LEN
            || !trimmed.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
        {
            continue;
        }
        if !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

fn parse_attestation_object_auth_data(bytes: &[u8]) -> Result<Vec<u8>, AuthError> {
    if bytes.is_empty() || bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(AuthError::InvalidCredentials);
    }
    let item_len = scan_cbor_item(bytes, MAX_CBOR_DEPTH, MAX_CBOR_ITEMS)?;
    if item_len != bytes.len() {
        return Err(AuthError::InvalidCredentials);
    }
    let mut cursor = bytes;
    let value: CborValue = ciborium::from_reader(&mut cursor).map_err(|_| AuthError::InvalidCredentials)?;
    if !cursor.is_empty() {
        return Err(AuthError::InvalidCredentials);
    }
    let CborValue::Map(entries) = value else {
        return Err(AuthError::InvalidCredentials);
    };

    let mut fmt_val: Option<String> = None;
    let mut auth_data_seen: Option<Vec<u8>> = None;
    let mut att_stmt_empty: Option<bool> = None;

    for (k, v) in entries {
        let CborValue::Text(key) = k else {
            return Err(AuthError::InvalidCredentials);
        };
        match key.as_str() {
            "fmt" => {
                if fmt_val.is_some() {
                    return Err(AuthError::InvalidCredentials);
                }
                let CborValue::Text(s) = v else {
                    return Err(AuthError::InvalidCredentials);
                };
                if s.is_empty() || s.len() > 64 {
                    return Err(AuthError::InvalidCredentials);
                }
                fmt_val = Some(s);
            }
            "authData" => {
                if auth_data_seen.is_some() {
                    return Err(AuthError::InvalidCredentials);
                }
                let CborValue::Bytes(b) = v else {
                    return Err(AuthError::InvalidCredentials);
                };
                auth_data_seen = Some(b);
            }
            "attStmt" => {
                if att_stmt_empty.is_some() {
                    return Err(AuthError::InvalidCredentials);
                }
                let CborValue::Map(stmt_entries) = v else {
                    return Err(AuthError::InvalidCredentials);
                };
                att_stmt_empty = Some(stmt_entries.is_empty());
            }
            _ => {
                return Err(AuthError::InvalidCredentials);
            }
        }
    }

    let Some(fmt) = fmt_val else {
        return Err(AuthError::InvalidCredentials);
    };
    let Some(is_empty_stmt) = att_stmt_empty else {
        return Err(AuthError::InvalidCredentials);
    };
    // W3C WebAuthn §8.7: `none` attestation format MUST carry an empty `attStmt` map `{}`.
    if fmt == "none" && !is_empty_stmt {
        return Err(AuthError::InvalidCredentials);
    }
    auth_data_seen.ok_or(AuthError::InvalidCredentials)
}

fn validate_cbor_extensions(bytes: &[u8]) -> Result<(), AuthError> {
    if bytes.is_empty() || bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(AuthError::InvalidCredentials);
    }
    let item_len = scan_cbor_item(bytes, MAX_CBOR_DEPTH, MAX_CBOR_ITEMS)?;
    if item_len != bytes.len() {
        return Err(AuthError::InvalidCredentials);
    }
    let mut cursor = bytes;
    let value: CborValue = ciborium::from_reader(&mut cursor).map_err(|_| AuthError::InvalidCredentials)?;
    if !cursor.is_empty() || !matches!(value, CborValue::Map(_)) {
        return Err(AuthError::InvalidCredentials);
    }
    Ok(())
}

fn parse_cose_public_key(cose_bytes: &[u8]) -> Result<ValidatedPublicKey, AuthError> {
    if cose_bytes.is_empty() || cose_bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(AuthError::InvalidCredentials);
    }
    let item_len = scan_cbor_item(cose_bytes, MAX_CBOR_DEPTH, MAX_CBOR_ITEMS)?;
    if item_len != cose_bytes.len() {
        return Err(AuthError::InvalidCredentials);
    }
    let mut cursor = cose_bytes;
    let value: CborValue = ciborium::from_reader(&mut cursor).map_err(|_| AuthError::InvalidCredentials)?;
    if !cursor.is_empty() {
        return Err(AuthError::InvalidCredentials);
    }
    let CborValue::Map(entries) = value else {
        return Err(AuthError::InvalidCredentials);
    };

    // Collect integer-keyed entries while rejecting duplicate keys (anti-smuggling).
    let mut map: HashMap<i64, CborValue> = HashMap::with_capacity(entries.len());
    for (k, v) in entries {
        let CborValue::Integer(int_key) = k else {
            return Err(AuthError::InvalidCredentials);
        };
        let label = i64::try_from(i128::from(int_key)).map_err(|_| AuthError::InvalidCredentials)?;
        if map.insert(label, v).is_some() {
            return Err(AuthError::InvalidCredentials);
        }
    }

    let kty = cose_get_i64(&map, COSE_LABEL_KTY)?;
    let alg_id = cose_get_i64(&map, COSE_LABEL_ALG)?;
    let alg = CoseAlgorithm::from_cose_id(alg_id).ok_or(AuthError::InvalidCredentials)?;

    match (kty, alg) {
        (COSE_KTY_EC2, CoseAlgorithm::Es256) => parse_ec2_p256(&map),
        (COSE_KTY_EC2, CoseAlgorithm::Es384) => parse_ec2_p384(&map),
        (COSE_KTY_OKP, CoseAlgorithm::EdDsa) => parse_okp_ed25519(&map),
        (COSE_KTY_RSA, CoseAlgorithm::Rs256) => parse_rsa_rs256(&map),
        _ => Err(AuthError::InvalidCredentials),
    }
}

fn parse_ec2_p256(map: &HashMap<i64, CborValue>) -> Result<ValidatedPublicKey, AuthError> {
    if map.contains_key(&COSE_LABEL_EC_D) {
        return Err(AuthError::InvalidCredentials);
    }
    if cose_get_i64(map, COSE_LABEL_CRV_OR_N)? != COSE_CRV_P256 {
        return Err(AuthError::InvalidCredentials);
    }
    let x = cose_get_bytes(map, COSE_LABEL_X_OR_E)?;
    let y = cose_get_bytes(map, COSE_LABEL_Y_OR_D)?;
    if x.len() != 32 || y.len() != 32 || (x.iter().all(|&b| b == 0) && y.iter().all(|&b| b == 0)) {
        return Err(AuthError::InvalidCredentials);
    }
    let mut uncompressed = [0u8; 65];
    uncompressed[0] = 0x04;
    uncompressed[1..33].copy_from_slice(x);
    uncompressed[33..65].copy_from_slice(y);
    Ok(ValidatedPublicKey::Es256 { uncompressed })
}

fn parse_ec2_p384(map: &HashMap<i64, CborValue>) -> Result<ValidatedPublicKey, AuthError> {
    if map.contains_key(&COSE_LABEL_EC_D) {
        return Err(AuthError::InvalidCredentials);
    }
    if cose_get_i64(map, COSE_LABEL_CRV_OR_N)? != COSE_CRV_P384 {
        return Err(AuthError::InvalidCredentials);
    }
    let x = cose_get_bytes(map, COSE_LABEL_X_OR_E)?;
    let y = cose_get_bytes(map, COSE_LABEL_Y_OR_D)?;
    if x.len() != 48 || y.len() != 48 || (x.iter().all(|&b| b == 0) && y.iter().all(|&b| b == 0)) {
        return Err(AuthError::InvalidCredentials);
    }
    let mut uncompressed = [0u8; 97];
    uncompressed[0] = 0x04;
    uncompressed[1..49].copy_from_slice(x);
    uncompressed[49..97].copy_from_slice(y);
    Ok(ValidatedPublicKey::Es384 { uncompressed })
}

fn parse_okp_ed25519(map: &HashMap<i64, CborValue>) -> Result<ValidatedPublicKey, AuthError> {
    if map.contains_key(&COSE_LABEL_Y_OR_D) || map.contains_key(&COSE_LABEL_EC_D) {
        return Err(AuthError::InvalidCredentials);
    }
    if cose_get_i64(map, COSE_LABEL_CRV_OR_N)? != COSE_CRV_ED25519 {
        return Err(AuthError::InvalidCredentials);
    }
    let x = cose_get_bytes(map, COSE_LABEL_X_OR_E)?;
    let pub_bytes: [u8; 32] = x.try_into().map_err(|_| AuthError::InvalidCredentials)?;
    if pub_bytes.iter().all(|&b| b == 0) {
        return Err(AuthError::InvalidCredentials);
    }
    Ok(ValidatedPublicKey::EdDsa { pub_bytes })
}

fn parse_rsa_rs256(map: &HashMap<i64, CborValue>) -> Result<ValidatedPublicKey, AuthError> {
    // Reject private RSA key components (-3 d, -4 p, -5 q, -6 dP, -7 dQ, -8 qInv, -9 other).
    for priv_label in -9..=-3 {
        if map.contains_key(&priv_label) {
            return Err(AuthError::InvalidCredentials);
        }
    }
    let raw_n = cose_get_bytes(map, COSE_LABEL_CRV_OR_N)?;
    let raw_e = cose_get_bytes(map, COSE_LABEL_X_OR_E)?;

    let n = strip_leading_zeros(raw_n);
    let e = strip_leading_zeros(raw_e);

    if n.len() < MIN_RSA_MODULUS_BYTES || n.len() > MAX_RSA_MODULUS_BYTES {
        return Err(AuthError::InvalidCredentials);
    }
    // RSA modulus is product of odd primes -> must be odd.
    if n.last().is_none_or(|&b| (b & 1) == 0) {
        return Err(AuthError::InvalidCredentials);
    }

    if e.is_empty() || e.len() > MAX_RSA_EXPONENT_BYTES {
        return Err(AuthError::InvalidCredentials);
    }
    let mut e_val: u64 = 0;
    for &byte in e {
        e_val = (e_val << 8) | u64::from(byte);
    }
    // Public exponent must be odd, >= 3, and <= 2^33 - 1 (matching ring 0.17 RSA verifier bounds).
    if !(3..=MAX_RSA_EXPONENT_VALUE).contains(&e_val) || (e_val & 1) == 0 {
        return Err(AuthError::InvalidCredentials);
    }

    Ok(ValidatedPublicKey::Rs256 { n: n.to_vec(), e: e.to_vec() })
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_non_zero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first_non_zero..]
}

fn cose_get_i64(map: &HashMap<i64, CborValue>, key: i64) -> Result<i64, AuthError> {
    let Some(CborValue::Integer(int_val)) = map.get(&key) else {
        return Err(AuthError::InvalidCredentials);
    };
    i64::try_from(i128::from(*int_val)).map_err(|_| AuthError::InvalidCredentials)
}

fn cose_get_bytes(map: &HashMap<i64, CborValue>, key: i64) -> Result<&[u8], AuthError> {
    let Some(CborValue::Bytes(bytes)) = map.get(&key) else {
        return Err(AuthError::InvalidCredentials);
    };
    Ok(bytes.as_slice())
}

#[derive(Debug, Clone, Copy)]
enum CborFrame {
    Definite(usize),
    IndefiniteArray,
    IndefiniteMap { awaiting_value: bool },
    IndefiniteString(u8),
}

/// Non-recursive RFC 8949 CBOR pre-validator that enforces maximum nesting depth and total item
/// count before invoking `ciborium::from_reader`, returning the exact byte length of the first
/// CBOR data item.
fn scan_cbor_item(bytes: &[u8], max_depth: usize, max_items: usize) -> Result<usize, AuthError> {
    if bytes.is_empty() {
        return Err(AuthError::InvalidCredentials);
    }
    let mut pos = 0usize;
    let mut items = 0usize;
    let mut stack: Vec<CborFrame> = Vec::new();

    loop {
        let initial = *bytes.get(pos).ok_or(AuthError::InvalidCredentials)?;
        pos += 1;
        let major = initial >> 5;
        let ai = initial & 0x1f;

        if let Some(done) = handle_cbor_break_or_indef_chunk(&mut stack, initial, major, ai)? {
            if done {
                return Ok(pos);
            }
            continue;
        }

        items = items.checked_add(1).ok_or(AuthError::InvalidCredentials)?;
        if items > max_items {
            return Err(AuthError::InvalidCredentials);
        }

        if ai == 31 {
            push_cbor_indefinite(&mut stack, major, max_depth)?;
            continue;
        }

        let arg = read_cbor_arg(bytes, &mut pos, ai)?;
        if advance_cbor_definite(bytes, &mut pos, &mut stack, major, arg, max_depth)? {
            return Ok(pos);
        }
    }
}

fn handle_cbor_break_or_indef_chunk(
    stack: &mut Vec<CborFrame>,
    initial: u8,
    major: u8,
    ai: u8,
) -> Result<Option<bool>, AuthError> {
    if let Some(CborFrame::IndefiniteString(expected_major)) = stack.last().copied() {
        if initial == 0xff {
            stack.pop();
            return Ok(Some(finish_cbor_item(stack)));
        }
        if major != expected_major || ai == 31 {
            return Err(AuthError::InvalidCredentials);
        }
        return Ok(None);
    }
    if initial == 0xff {
        return match stack.pop() {
            Some(CborFrame::IndefiniteArray | CborFrame::IndefiniteMap { awaiting_value: false }) => {
                Ok(Some(finish_cbor_item(stack)))
            }
            _ => Err(AuthError::InvalidCredentials),
        };
    }
    Ok(None)
}

fn push_cbor_indefinite(stack: &mut Vec<CborFrame>, major: u8, max_depth: usize) -> Result<(), AuthError> {
    if stack.len() >= max_depth {
        return Err(AuthError::InvalidCredentials);
    }
    match major {
        2 | 3 => stack.push(CborFrame::IndefiniteString(major)),
        4 => stack.push(CborFrame::IndefiniteArray),
        5 => stack.push(CborFrame::IndefiniteMap { awaiting_value: false }),
        _ => return Err(AuthError::InvalidCredentials),
    }
    Ok(())
}

fn advance_cbor_definite(
    bytes: &[u8],
    pos: &mut usize,
    stack: &mut Vec<CborFrame>,
    major: u8,
    arg: u64,
    max_depth: usize,
) -> Result<bool, AuthError> {
    match major {
        0 | 1 | 7 => Ok(finish_cbor_item(stack)),
        2 | 3 => {
            let len = usize::try_from(arg).map_err(|_| AuthError::InvalidCredentials)?;
            let end = pos.checked_add(len).ok_or(AuthError::InvalidCredentials)?;
            if end > bytes.len() {
                return Err(AuthError::InvalidCredentials);
            }
            *pos = end;
            Ok(!matches!(stack.last(), Some(CborFrame::IndefiniteString(_))) && finish_cbor_item(stack))
        }
        4 | 5 => {
            let raw_count = usize::try_from(arg).map_err(|_| AuthError::InvalidCredentials)?;
            let count =
                if major == 5 { raw_count.checked_mul(2).ok_or(AuthError::InvalidCredentials)? } else { raw_count };
            if count > bytes.len().saturating_sub(*pos) {
                return Err(AuthError::InvalidCredentials);
            }
            if count == 0 {
                return Ok(finish_cbor_item(stack));
            }
            if stack.len() >= max_depth {
                return Err(AuthError::InvalidCredentials);
            }
            stack.push(CborFrame::Definite(count));
            Ok(false)
        }
        6 => {
            if stack.len() >= max_depth {
                return Err(AuthError::InvalidCredentials);
            }
            stack.push(CborFrame::Definite(1));
            Ok(false)
        }
        _ => Err(AuthError::InvalidCredentials),
    }
}

fn finish_cbor_item(stack: &mut Vec<CborFrame>) -> bool {
    loop {
        match stack.last_mut() {
            None => return true,
            Some(CborFrame::Definite(rem)) => {
                *rem = rem.saturating_sub(1);
                if *rem == 0 {
                    stack.pop();
                } else {
                    return false;
                }
            }
            Some(CborFrame::IndefiniteMap { awaiting_value }) => {
                *awaiting_value = !*awaiting_value;
                return false;
            }
            Some(CborFrame::IndefiniteArray | CborFrame::IndefiniteString(_)) => return false,
        }
    }
}

fn read_cbor_arg(bytes: &[u8], pos: &mut usize, ai: u8) -> Result<u64, AuthError> {
    match ai {
        0..=23 => Ok(u64::from(ai)),
        24 => {
            let b = *bytes.get(*pos).ok_or(AuthError::InvalidCredentials)?;
            *pos += 1;
            Ok(u64::from(b))
        }
        25 => {
            let end = pos.checked_add(2).ok_or(AuthError::InvalidCredentials)?;
            let slice = bytes.get(*pos..end).ok_or(AuthError::InvalidCredentials)?;
            *pos = end;
            Ok(u64::from(u16::from_be_bytes([slice[0], slice[1]])))
        }
        26 => {
            let end = pos.checked_add(4).ok_or(AuthError::InvalidCredentials)?;
            let slice = bytes.get(*pos..end).ok_or(AuthError::InvalidCredentials)?;
            *pos = end;
            Ok(u64::from(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]])))
        }
        27 => {
            let end = pos.checked_add(8).ok_or(AuthError::InvalidCredentials)?;
            let slice = bytes.get(*pos..end).ok_or(AuthError::InvalidCredentials)?;
            *pos = end;
            Ok(u64::from_be_bytes([slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7]]))
        }
        _ => Err(AuthError::InvalidCredentials),
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use super::*;

    #[test]
    fn config_validation_rejects_bad_rp_id_origins_and_bounds() {
        let valid = WebAuthnConfig::new("example.com", "Example App", vec!["https://app.example.com".to_owned()]);
        assert!(valid.validate().is_ok());

        // Localhost HTTP requires explicit opt-in.
        let http_local = WebAuthnConfig::new("localhost", "Dev", vec!["http://localhost:3000".to_owned()]);
        assert!(http_local.validate().is_err());
        assert!(http_local.with_allow_http_localhost(true).validate().is_ok());

        // 127.0.0.1 HTTP allowed when allow_http_localhost=true, non-localhost HTTP always rejected.
        assert!(
            WebAuthnConfig::new("localhost", "Dev", vec!["http://127.0.0.1:8080".to_owned()])
                .with_allow_http_localhost(true)
                .validate()
                .is_ok()
        );
        assert!(
            WebAuthnConfig::new("example.com", "App", vec!["http://example.com".to_owned()])
                .with_allow_http_localhost(true)
                .validate()
                .is_err()
        );

        // Trailing slash, path, query, fragment, userinfo rejected.
        for bad_origin in [
            "https://app.example.com/",
            "https://app.example.com/login",
            "https://app.example.com?x=1",
            "https://app.example.com#frag",
            "https://user:pass@app.example.com",
            "https://app.example.com:443",
            "javascript:alert(1)",
        ] {
            let cfg = WebAuthnConfig::new("example.com", "App", vec![bad_origin.to_owned()]);
            assert!(cfg.validate().is_err(), "origin '{bad_origin}' must be rejected");
        }

        // Bad rp_id rejected (including uppercase, un-punycoded IDN, and IP addresses).
        for bad_rp in [
            "",
            "https://example.com",
            "example.com/path",
            "example.com:443",
            "bad rp",
            ".example.com",
            "Example.com",
            "bücher.example",
            "127.0.0.1",
            "192.168.1.1",
            "[::1]",
        ] {
            let cfg = WebAuthnConfig::new(bad_rp, "App", vec!["https://app.example.com".to_owned()]);
            assert!(cfg.validate().is_err(), "rp_id '{bad_rp}' must be rejected");
        }
        // Canonical punycode ASCII domain is accepted.
        assert!(
            WebAuthnConfig::new("xn--bcher-kva.example", "App", vec!["https://xn--bcher-kva.example".to_owned()])
                .validate()
                .is_ok()
        );

        // TTL bounds and max_credentials_per_user bounds.
        assert!(valid.clone().with_challenge_ttl_secs(29).validate().is_err());
        assert!(valid.clone().with_challenge_ttl_secs(1801).validate().is_err());
        assert!(valid.clone().with_max_credentials_per_user(0).validate().is_err());
    }

    #[test]
    fn cbor_scanner_handles_nested_and_rejects_depth_bombs() {
        // Simple map {1: 2} + trailing byte 0x99.
        let bytes = [0xa1u8, 0x01, 0x02, 0x99];
        assert_eq!(scan_cbor_item(&bytes, MAX_CBOR_DEPTH, MAX_CBOR_ITEMS).unwrap(), 3);

        // Deeply nested array bomb (depth > MAX_CBOR_DEPTH) rejected without recursion!
        let bomb = vec![0x81u8; 5_000];
        assert!(scan_cbor_item(&bomb, MAX_CBOR_DEPTH, MAX_CBOR_ITEMS).is_err());

        // Malformed indefinite map with odd number of items rejected.
        let odd_map = [0xbfu8, 0x01, 0xff];
        assert!(scan_cbor_item(&odd_map, MAX_CBOR_DEPTH, MAX_CBOR_ITEMS).is_err());
    }

    #[test]
    fn cose_rsa_key_validation_rules() {
        let mut n = vec![0x01u8; 256];
        n[255] |= 1; // odd 2048-bit modulus
        let e = vec![0x01, 0x00, 0x01]; // 65537

        let mut buf = Vec::new();
        let valid_map = CborValue::Map(vec![
            (CborValue::Integer(1.into()), CborValue::Integer(3.into())),
            (CborValue::Integer(3.into()), CborValue::Integer((-257).into())),
            (CborValue::Integer((-1).into()), CborValue::Bytes(n.clone())),
            (CborValue::Integer((-2).into()), CborValue::Bytes(e.clone())),
        ]);
        ciborium::into_writer(&valid_map, &mut buf).unwrap();
        let parsed = parse_cose_public_key(&buf).unwrap();
        assert_eq!(parsed.algorithm(), CoseAlgorithm::Rs256);

        // Short modulus (< 2048 bits) rejected.
        let mut short_buf = Vec::new();
        let short_map = CborValue::Map(vec![
            (CborValue::Integer(1.into()), CborValue::Integer(3.into())),
            (CborValue::Integer(3.into()), CborValue::Integer((-257).into())),
            (CborValue::Integer((-1).into()), CborValue::Bytes(vec![0xff; 128])),
            (CborValue::Integer((-2).into()), CborValue::Bytes(e.clone())),
        ]);
        ciborium::into_writer(&short_map, &mut short_buf).unwrap();
        assert!(parse_cose_public_key(&short_buf).is_err());

        // Leading-zero padded short modulus smuggling ([0x00; 256] || [0x01]) rejected.
        let mut smuggled_n = vec![0x00u8; 256];
        smuggled_n.push(0x01);
        let mut smuggle_buf = Vec::new();
        let smuggle_map = CborValue::Map(vec![
            (CborValue::Integer(1.into()), CborValue::Integer(3.into())),
            (CborValue::Integer(3.into()), CborValue::Integer((-257).into())),
            (CborValue::Integer((-1).into()), CborValue::Bytes(smuggled_n)),
            (CborValue::Integer((-2).into()), CborValue::Bytes(e.clone())),
        ]);
        ciborium::into_writer(&smuggle_map, &mut smuggle_buf).unwrap();
        assert!(parse_cose_public_key(&smuggle_buf).is_err());

        // Even exponent, e=1, e=0, and oversized exponent ((1u64 << 33) + 1) rejected.
        let oversized_e = ((1u64 << 33) + 1).to_be_bytes()[3..].to_vec();
        for bad_e in [vec![2u8], vec![1u8], vec![0u8], oversized_e] {
            let mut bad_buf = Vec::new();
            let bad_map = CborValue::Map(vec![
                (CborValue::Integer(1.into()), CborValue::Integer(3.into())),
                (CborValue::Integer(3.into()), CborValue::Integer((-257).into())),
                (CborValue::Integer((-1).into()), CborValue::Bytes(n.clone())),
                (CborValue::Integer((-2).into()), CborValue::Bytes(bad_e)),
            ]);
            ciborium::into_writer(&bad_map, &mut bad_buf).unwrap();
            assert!(parse_cose_public_key(&bad_buf).is_err());
        }
    }

    #[test]
    fn cose_duplicate_keys_and_private_key_params_rejected() {
        let mut buf = Vec::new();
        let dup_map = CborValue::Map(vec![
            (CborValue::Integer(1.into()), CborValue::Integer(1.into())),
            (CborValue::Integer(3.into()), CborValue::Integer((-8).into())),
            (CborValue::Integer((-1).into()), CborValue::Integer(6.into())),
            (CborValue::Integer((-2).into()), CborValue::Bytes(vec![0x11; 32])),
            (CborValue::Integer((-2).into()), CborValue::Bytes(vec![0x22; 32])),
        ]);
        ciborium::into_writer(&dup_map, &mut buf).unwrap();
        assert!(parse_cose_public_key(&buf).is_err());

        let mut priv_buf = Vec::new();
        let priv_map = CborValue::Map(vec![
            (CborValue::Integer(1.into()), CborValue::Integer(1.into())),
            (CborValue::Integer(3.into()), CborValue::Integer((-8).into())),
            (CborValue::Integer((-1).into()), CborValue::Integer(6.into())),
            (CborValue::Integer((-2).into()), CborValue::Bytes(vec![0x11; 32])),
            (CborValue::Integer((-4).into()), CborValue::Bytes(vec![0x33; 32])),
        ]);
        ciborium::into_writer(&priv_map, &mut priv_buf).unwrap();
        assert!(parse_cose_public_key(&priv_buf).is_err());
    }
}
