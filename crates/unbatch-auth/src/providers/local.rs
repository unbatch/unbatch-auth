use std::fmt;
use std::sync::LazyLock;

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use tokio::sync::Semaphore;

use crate::error::AuthError;
use crate::principal::SecretString;

/// OWASP 2024+ recommended Argon2id parameters: m = 19 MiB (19456 KiB), t = 2, p = 1.
pub const ARGON2_M_COST_KIB: u32 = 19_456;
pub const ARGON2_T_COST: u32 = 2;
pub const ARGON2_P_COST: u32 = 1;
/// Hard cap on password byte length before Argon2id hashing/verification (prevents CPU/memory `DoS`).
pub const MAX_PASSWORD_BYTES: usize = 4096;
/// Default minimum password length (characters) enforced by [`PasswordPolicy`].
pub const DEFAULT_MIN_PASSWORD_LEN: usize = 12;
/// Default maximum password length (characters) enforced by [`PasswordPolicy`].
pub const DEFAULT_MAX_PASSWORD_LEN: usize = 1024;
/// Maximum concurrent Argon2id operations (~152 MiB peak RAM instead of 9.7 GiB OOM under 512 blocking threads).
const MAX_CONCURRENT_ARGON2_OPS: usize = 8;

/// Configurable local password policy validated during password changes and admin bootstrap.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordPolicy {
    /// Minimum character count (default `12`).
    pub min_len: usize,
    /// Maximum character count (default `1024`; byte length is always capped at [`MAX_PASSWORD_BYTES`]).
    pub max_len: usize,
    /// Reject passwords consisting solely of whitespace characters (default `true`).
    pub forbid_whitespace_only: bool,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self { min_len: DEFAULT_MIN_PASSWORD_LEN, max_len: DEFAULT_MAX_PASSWORD_LEN, forbid_whitespace_only: true }
    }
}

impl PasswordPolicy {
    #[must_use]
    pub fn with_min_len(mut self, min_len: usize) -> Self {
        self.min_len = min_len;
        self
    }

    #[must_use]
    pub fn with_max_len(mut self, max_len: usize) -> Self {
        self.max_len = max_len;
        self
    }

    /// Validates `password` against this policy.
    ///
    /// # Errors
    /// Returns [`AuthError::PasswordPolicyViolation`] if `password` violates length or whitespace rules.
    pub fn validate(&self, password: &str) -> Result<(), AuthError> {
        let chars = password.chars().count();
        if chars < self.min_len {
            return Err(AuthError::PasswordPolicyViolation(format!(
                "password must be at least {} characters long",
                self.min_len
            )));
        }
        if chars > self.max_len || password.len() > MAX_PASSWORD_BYTES {
            return Err(AuthError::PasswordPolicyViolation(format!(
                "password must not exceed {} characters",
                self.max_len
            )));
        }
        if self.forbid_whitespace_only && password.trim().is_empty() {
            return Err(AuthError::PasswordPolicyViolation("password must not be whitespace only".into()));
        }
        Ok(())
    }
}

/// Configuration for idempotent initial administrator bootstrap ([`crate::AuthService::ensure_bootstrap_admin`]).
#[non_exhaustive]
#[derive(Clone)]
pub struct BootstrapAdminConfig {
    pub username: String,
    pub password: SecretString,
    /// Role checked for idempotency and assigned to the bootstrapped admin (default `"admin"`).
    pub role: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    /// Require the bootstrapped administrator to change their password on first login (default `true`).
    pub must_change_password: bool,
}

impl fmt::Debug for BootstrapAdminConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapAdminConfig")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("role", &self.role)
            .field("email", &self.email)
            .field("display_name", &self.display_name)
            .field("must_change_password", &self.must_change_password)
            .finish_non_exhaustive()
    }
}

impl BootstrapAdminConfig {
    #[must_use]
    pub fn new(username: impl Into<String>, password: SecretString) -> Self {
        Self {
            username: username.into(),
            password,
            role: "admin".to_owned(),
            email: None,
            display_name: None,
            must_change_password: true,
        }
    }

    #[must_use]
    pub fn with_role(mut self, role: impl Into<String>) -> Self {
        self.role = role.into();
        self
    }

    #[must_use]
    pub fn with_email(mut self, email: Option<String>) -> Self {
        self.email = email;
        self
    }

    #[must_use]
    pub fn with_display_name(mut self, display_name: Option<String>) -> Self {
        self.display_name = display_name;
        self
    }

    #[must_use]
    pub fn with_must_change_password(mut self, must_change: bool) -> Self {
        self.must_change_password = must_change;
        self
    }
}

static ARGON2_SEMAPHORE: Semaphore = Semaphore::const_new(MAX_CONCURRENT_ARGON2_OPS);

fn argon2_instance() -> Result<Argon2<'static>, AuthError> {
    let params = Params::new(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST, None)
        .map_err(|e| AuthError::config(format!("invalid argon2 params: {e}")))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Pre-generated valid Argon2id hash used to execute constant-work dummy verification
/// when a username does not exist, preventing timing-based account enumeration.
/// Always called inside `spawn_blocking` so cold-start initialization never blocks a Tokio worker thread.
fn dummy_argon2_hash() -> Option<&'static str> {
    static DUMMY: LazyLock<Option<String>> = LazyLock::new(|| {
        let salt = SaltString::generate(&mut OsRng);
        let a2 = argon2_instance().ok()?;
        a2.hash_password(b"unbatch-auth-dummy-timing-defense-secret", &salt).ok().map(|h| h.to_string())
    });
    DUMMY.as_deref()
}

/// Hashes a password with OWASP 2024+ Argon2id off the async runtime via cancel-safe bounded `spawn_blocking`.
///
/// The semaphore permit is moved *into* the blocking closure so cancelling the outer future
/// never releases the memory-budget permit while Argon2id is still executing.
///
/// # Errors
/// Returns [`AuthError::InvalidCredentials`] if `password` exceeds [`MAX_PASSWORD_BYTES`], or
/// [`AuthError::Storage`] / [`AuthError::Config`] if the hashing worker fails.
pub async fn hash_password(password: SecretString) -> Result<String, AuthError> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(AuthError::InvalidCredentials);
    }
    let permit =
        ARGON2_SEMAPHORE.acquire().await.map_err(|e| AuthError::storage_with_source("argon2 semaphore closed", e))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let salt = SaltString::generate(&mut OsRng);
        let a2 = argon2_instance()?;
        let hash = a2
            .hash_password(password.expose().as_bytes(), &salt)
            .map_err(|e| AuthError::storage(format!("password hashing failed: {e}")))?
            .to_string();
        Ok(hash)
    })
    .await
    .map_err(|e| AuthError::storage_with_source("password hashing task failed", e))?
}

/// Validates `password` against `policy` and hashes it with OWASP 2024+ Argon2id.
///
/// # Errors
/// Returns [`AuthError::PasswordPolicyViolation`] if `password` fails `policy`, or an error from [`hash_password`].
pub async fn hash_password_with_policy(password: SecretString, policy: &PasswordPolicy) -> Result<String, AuthError> {
    policy.validate(password.expose())?;
    hash_password(password).await
}

/// Verifies a password against an Argon2id PHC hash off the async runtime via cancel-safe bounded `spawn_blocking`.
///
/// # Errors
/// Returns [`AuthError::Storage`] or [`AuthError::Config`] if the Argon2 worker fails to execute.
pub async fn verify_password(password: SecretString, phc_hash: String) -> Result<bool, AuthError> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Ok(false);
    }
    let permit =
        ARGON2_SEMAPHORE.acquire().await.map_err(|e| AuthError::storage_with_source("argon2 semaphore closed", e))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let Ok(parsed) = PasswordHash::new(&phc_hash) else {
            return Ok(false);
        };
        let a2 = argon2_instance()?;
        Ok(a2.verify_password(password.expose().as_bytes(), &parsed).is_ok())
    })
    .await
    .map_err(|e| AuthError::storage_with_source("password verify task failed", e))?
}

/// Performs a dummy Argon2id verification inside cancel-safe bounded `spawn_blocking` so non-existent
/// usernames incur the same latency profile as existing accounts without blocking async worker threads.
pub async fn verify_dummy_password(password: SecretString) {
    if password.len() > MAX_PASSWORD_BYTES {
        return;
    }
    let Ok(permit) = ARGON2_SEMAPHORE.acquire().await else {
        return;
    };
    let _ = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if let Some(dummy) = dummy_argon2_hash()
            && let Ok(parsed) = PasswordHash::new(dummy)
            && let Ok(a2) = argon2_instance()
        {
            let _ = a2.verify_password(password.expose().as_bytes(), &parsed);
        }
    })
    .await;
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use std::assert_matches;

    use super::*;

    #[tokio::test]
    async fn argon2id_hash_and_verify_roundtrip() {
        let pw = SecretString::new("correct horse battery staple!");
        let hash = hash_password(pw.clone()).await.unwrap();
        assert!(hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(verify_password(pw, hash.clone()).await.unwrap());
        assert!(!verify_password(SecretString::new("wrong-password"), hash).await.unwrap());

        // Oversized password (> MAX_PASSWORD_BYTES) rejected immediately.
        let huge = SecretString::new("A".repeat(MAX_PASSWORD_BYTES + 1));
        assert_matches!(hash_password(huge.clone()).await, Err(AuthError::InvalidCredentials));
        assert!(!verify_password(huge, "$argon2id$v=19$m=19456,t=2,p=1$abc$def".into()).await.unwrap());

        // PasswordPolicy validation
        let policy = PasswordPolicy::default();
        assert_matches!(policy.validate("short"), Err(AuthError::PasswordPolicyViolation(_)));
        assert_matches!(policy.validate("            "), Err(AuthError::PasswordPolicyViolation(_)));
        assert!(policy.validate("Пароль123456").is_ok());
        assert!(hash_password_with_policy(SecretString::new("CorrectHorse!2026"), &policy).await.is_ok());
    }
}
