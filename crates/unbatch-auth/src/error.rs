use std::fmt;

use serde::{Deserialize, Serialize};

use crate::principal::SecretString;

/// Machine-readable rejection codes for Kazakhstan NCA EDS verification failures.
#[cfg(feature = "kz")]
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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

#[cfg(feature = "kz")]
impl KzRejectCode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidIinBin => "invalid_iin_bin",
            Self::InvalidSignature => "invalid_signature",
            Self::UntrustedChain => "untrusted_chain",
            Self::CertificateExpired => "certificate_expired",
            Self::CertificateRevoked => "certificate_revoked",
            Self::RevocationCheckFailed => "revocation_check_failed",
            Self::InvalidKeyUsage => "invalid_key_usage",
            Self::PayloadMismatch => "payload_mismatch",
            Self::OriginMismatch => "origin_mismatch",
            Self::ChallengeExpiredOrReplayed => "challenge_expired_or_replayed",
            Self::BinNotAllowed => "bin_not_allowed",
            Self::AccountNotBound => "account_not_bound",
            Self::AccountDisabled => "account_disabled",
            Self::MalformedInput => "malformed_input",
        }
    }
}

#[cfg(feature = "kz")]
impl fmt::Display for KzRejectCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Internal authentication error taxonomy.
///
/// Security invariant: when converting to an external HTTP response (`ProblemDetails`),
/// internal reasons that could enumerate accounts or leak cryptographic details are
/// collapsed into uniform public responses. Detailed reasons belong strictly in
/// `AuditEvent` and internal logs.
#[non_exhaustive]
#[derive(thiserror::Error)]
pub enum AuthError {
    #[error("invalid credentials")]
    InvalidCredentials,

    #[error("account temporarily locked until {until_unix}")]
    AccountLocked { until_unix: i64 },

    #[error("mfa required")]
    MfaRequired { challenge_token: SecretString },

    #[error("session expired or revoked")]
    Unauthorized,

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("invalid or expired challenge")]
    InvalidChallenge,

    #[error("rate limit exceeded")]
    RateLimited { retry_after_secs: u64 },

    #[error("password policy violation: {0}")]
    PasswordPolicyViolation(String),

    #[cfg(feature = "kz")]
    #[error("kz eds verification failed ({code}): {reason}")]
    KzEdsRejected { code: KzRejectCode, reason: String },

    #[error("upstream identity provider error: {message}")]
    ProviderUnavailable {
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },

    #[error("storage error: {message}")]
    Storage {
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },

    #[error("configuration error: {message}")]
    Config {
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
}

impl AuthError {
    /// Creates a [`Self::ProviderUnavailable`] error without an underlying source error.
    #[must_use]
    pub fn provider_unavailable(message: impl Into<String>) -> Self {
        Self::ProviderUnavailable { message: message.into(), source: None }
    }

    /// Creates a [`Self::ProviderUnavailable`] error preserving the underlying `source` error chain.
    #[must_use]
    pub fn provider_unavailable_with_source(
        message: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::ProviderUnavailable { message: message.into(), source: Some(Box::new(source)) }
    }

    /// Creates a [`Self::Storage`] error without an underlying source error.
    #[must_use]
    pub fn storage(message: impl Into<String>) -> Self {
        Self::Storage { message: message.into(), source: None }
    }

    /// Creates a [`Self::Storage`] error preserving the underlying `source` error chain.
    #[must_use]
    pub fn storage_with_source(
        message: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::Storage { message: message.into(), source: Some(Box::new(source)) }
    }

    /// Creates a [`Self::Config`] error without an underlying source error.
    #[must_use]
    pub fn config(message: impl Into<String>) -> Self {
        Self::Config { message: message.into(), source: None }
    }

    /// Creates a [`Self::Config`] error preserving the underlying `source` error chain.
    #[must_use]
    pub fn config_with_source(
        message: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::Config { message: message.into(), source: Some(Box::new(source)) }
    }
}

impl fmt::Debug for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCredentials => f.write_str("InvalidCredentials"),
            Self::AccountLocked { until_unix } => {
                f.debug_struct("AccountLocked").field("until_unix", until_unix).finish()
            }
            Self::MfaRequired { .. } => f.debug_struct("MfaRequired").field("challenge_token", &"[REDACTED]").finish(),
            Self::Unauthorized => f.write_str("Unauthorized"),
            Self::Forbidden(msg) => f.debug_tuple("Forbidden").field(msg).finish(),
            Self::InvalidChallenge => f.write_str("InvalidChallenge"),
            Self::RateLimited { retry_after_secs } => {
                f.debug_struct("RateLimited").field("retry_after_secs", retry_after_secs).finish()
            }
            Self::PasswordPolicyViolation(msg) => f.debug_tuple("PasswordPolicyViolation").field(msg).finish(),
            #[cfg(feature = "kz")]
            Self::KzEdsRejected { code, reason } => {
                f.debug_struct("KzEdsRejected").field("code", code).field("reason", reason).finish()
            }
            Self::ProviderUnavailable { message, source } => {
                f.debug_struct("ProviderUnavailable").field("message", message).field("source", source).finish()
            }
            Self::Storage { message, source } => {
                f.debug_struct("Storage").field("message", message).field("source", source).finish()
            }
            Self::Config { message, source } => {
                f.debug_struct("Config").field("message", message).field("source", source).finish()
            }
        }
    }
}

/// Public, non-enumerating error code mapped to `urn:unbatch:auth:*`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicErrorCode {
    InvalidCredentials,
    MfaRequired,
    Unauthorized,
    Forbidden,
    InvalidChallenge,
    RateLimited,
    PasswordPolicyViolation,
    BadRequest,
    PayloadTooLarge,
    #[cfg(feature = "kz")]
    KzEdsRejected,
    ProviderUnavailable,
    InternalError,
}

impl PublicErrorCode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidCredentials => "invalid_credentials",
            Self::MfaRequired => "mfa_required",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::InvalidChallenge => "invalid_challenge",
            Self::RateLimited => "rate_limited",
            Self::PasswordPolicyViolation => "password_policy_violation",
            Self::BadRequest => "bad_request",
            Self::PayloadTooLarge => "payload_too_large",
            #[cfg(feature = "kz")]
            Self::KzEdsRejected => "kz_eds_rejected",
            Self::ProviderUnavailable => "provider_unavailable",
            Self::InternalError => "internal_error",
        }
    }

    #[must_use]
    pub fn problem_type_urn(self) -> &'static str {
        match self {
            Self::InvalidCredentials => "urn:unbatch:auth:invalid-credentials",
            Self::MfaRequired => "urn:unbatch:auth:mfa-required",
            Self::Unauthorized => "urn:unbatch:auth:unauthorized",
            Self::Forbidden => "urn:unbatch:auth:forbidden",
            Self::InvalidChallenge => "urn:unbatch:auth:invalid-challenge",
            Self::RateLimited => "urn:unbatch:auth:rate-limited",
            Self::PasswordPolicyViolation => "urn:unbatch:auth:password-policy-violation",
            Self::BadRequest => "urn:unbatch:auth:bad-request",
            Self::PayloadTooLarge => "urn:unbatch:auth:payload-too-large",
            #[cfg(feature = "kz")]
            Self::KzEdsRejected => "urn:unbatch:auth:kz-eds-rejected",
            Self::ProviderUnavailable => "urn:unbatch:auth:provider-unavailable",
            Self::InternalError => "urn:unbatch:auth:internal-error",
        }
    }
}

impl fmt::Display for PublicErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// RFC 7807 Problem Details response body (`application/problem+json`).
///
/// `Debug` redacts `challenge_token` so secrets are never accidentally printed to logs.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemDetails {
    #[serde(rename = "type")]
    pub problem_type: String,
    pub title: String,
    pub status: u16,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<PublicErrorCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_token: Option<String>,
}

impl fmt::Debug for ProblemDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProblemDetails")
            .field("problem_type", &self.problem_type)
            .field("title", &self.title)
            .field("status", &self.status)
            .field("detail", &self.detail)
            .field("code", &self.code)
            .field("retry_after_secs", &self.retry_after_secs)
            .field("challenge_token", &self.challenge_token.as_ref().map(|_| "[REDACTED]"))
            .finish_non_exhaustive()
    }
}

impl AuthError {
    /// Converts an internal `AuthError` to a safe, non-enumerating RFC 7807 `ProblemDetails`.
    #[must_use]
    pub fn to_problem_details(&self) -> ProblemDetails {
        match self {
            // Both InvalidCredentials and AccountLocked intentionally map to the exact same
            // 401 InvalidCredentials response to prevent username/lockout enumeration.
            Self::InvalidCredentials => ProblemDetails {
                problem_type: PublicErrorCode::InvalidCredentials.problem_type_urn().to_owned(),
                title: "Invalid credentials".to_owned(),
                status: 401,
                detail: "Authentication failed".to_owned(),
                code: Some(PublicErrorCode::InvalidCredentials),
                retry_after_secs: None,
                challenge_token: None,
            },
            Self::AccountLocked { .. } => ProblemDetails {
                problem_type: PublicErrorCode::InvalidCredentials.problem_type_urn().to_owned(),
                title: "Invalid credentials".to_owned(),
                status: 401,
                // Intentionally identical public message to prevent user enumeration.
                detail: "Authentication failed".to_owned(),
                code: Some(PublicErrorCode::InvalidCredentials),
                retry_after_secs: None,
                challenge_token: None,
            },
            Self::MfaRequired { challenge_token } => ProblemDetails {
                problem_type: PublicErrorCode::MfaRequired.problem_type_urn().to_owned(),
                title: "Multi-factor authentication required".to_owned(),
                status: 202,
                detail: "Complete multi-factor verification to establish a session".to_owned(),
                code: Some(PublicErrorCode::MfaRequired),
                retry_after_secs: None,
                challenge_token: Some(challenge_token.expose().to_owned()),
            },
            Self::Unauthorized => ProblemDetails {
                problem_type: PublicErrorCode::Unauthorized.problem_type_urn().to_owned(),
                title: "Unauthorized".to_owned(),
                status: 401,
                detail: "Session is missing, expired, or revoked".to_owned(),
                code: Some(PublicErrorCode::Unauthorized),
                retry_after_secs: None,
                challenge_token: None,
            },
            Self::Forbidden(msg) => ProblemDetails {
                problem_type: PublicErrorCode::Forbidden.problem_type_urn().to_owned(),
                title: "Forbidden".to_owned(),
                status: 403,
                detail: msg.clone(),
                code: Some(PublicErrorCode::Forbidden),
                retry_after_secs: None,
                challenge_token: None,
            },
            Self::InvalidChallenge => ProblemDetails {
                problem_type: PublicErrorCode::InvalidChallenge.problem_type_urn().to_owned(),
                title: "Invalid challenge".to_owned(),
                status: 401,
                detail: "Authentication challenge is invalid or expired".to_owned(),
                code: Some(PublicErrorCode::InvalidChallenge),
                retry_after_secs: None,
                challenge_token: None,
            },
            Self::RateLimited { retry_after_secs } => ProblemDetails {
                problem_type: PublicErrorCode::RateLimited.problem_type_urn().to_owned(),
                title: "Too Many Requests".to_owned(),
                status: 429,
                detail: "Too many authentication attempts; please retry later".to_owned(),
                code: Some(PublicErrorCode::RateLimited),
                retry_after_secs: Some(*retry_after_secs),
                challenge_token: None,
            },
            Self::PasswordPolicyViolation(msg) => ProblemDetails {
                problem_type: PublicErrorCode::PasswordPolicyViolation.problem_type_urn().to_owned(),
                title: "Password policy violation".to_owned(),
                status: 422,
                detail: msg.clone(),
                code: Some(PublicErrorCode::PasswordPolicyViolation),
                retry_after_secs: None,
                challenge_token: None,
            },
            #[cfg(feature = "kz")]
            Self::KzEdsRejected { .. } => ProblemDetails {
                problem_type: PublicErrorCode::KzEdsRejected.problem_type_urn().to_owned(),
                title: "Digital signature verification failed".to_owned(),
                status: 401,
                // Do not expose internal account-binding state externally.
                detail: "Digital signature could not be verified or authorized".to_owned(),
                code: Some(PublicErrorCode::KzEdsRejected),
                retry_after_secs: None,
                challenge_token: None,
            },
            Self::ProviderUnavailable { .. } => ProblemDetails {
                problem_type: PublicErrorCode::ProviderUnavailable.problem_type_urn().to_owned(),
                title: "Identity provider unavailable".to_owned(),
                status: 503,
                detail: "Authentication backend is temporarily unavailable".to_owned(),
                code: Some(PublicErrorCode::ProviderUnavailable),
                retry_after_secs: None,
                challenge_token: None,
            },
            Self::Storage { .. } | Self::Config { .. } => ProblemDetails {
                problem_type: PublicErrorCode::InternalError.problem_type_urn().to_owned(),
                title: "Internal authentication error".to_owned(),
                status: 500,
                detail: "An internal error occurred while processing authentication".to_owned(),
                code: Some(PublicErrorCode::InternalError),
                retry_after_secs: None,
                challenge_token: None,
            },
        }
    }
}
