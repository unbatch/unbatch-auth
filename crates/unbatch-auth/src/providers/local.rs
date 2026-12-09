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
/// Hard cap on password byte length before Argon2id hashing/verification (prevents CPU/memory DoS).
pub const MAX_PASSWORD_BYTES: usize = 4096;
/// Maximum concurrent Argon2id operations (~152 MiB peak RAM instead of 9.7 GiB OOM under 512 blocking threads).
const MAX_CONCURRENT_ARGON2_OPS: usize = 8;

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

/// Verifies a password against an Argon2id PHC hash off the async runtime via cancel-safe bounded `spawn_blocking`.
pub async fn verify_password(password: SecretString, phc_hash: String) -> Result<bool, AuthError> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Ok(false);
    }
    let permit =
        ARGON2_SEMAPHORE.acquire().await.map_err(|e| AuthError::storage_with_source("argon2 semaphore closed", e))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let parsed = match PasswordHash::new(&phc_hash) {
            Ok(h) => h,
            Err(_) => return Ok(false),
        };
        let a2 = argon2_instance()?;
        Ok(a2.verify_password(password.expose().as_bytes(), &parsed).is_ok())
    })
    .await
    .map_err(|e| AuthError::storage_with_source("password verify task failed", e))?
}

/// Performs a dummy Argon2id verification inside cancel-safe bounded `spawn_blocking` so non-existent
/// usernames incur the same latency profile as existing accounts without blocking async worker threads.
pub(crate) async fn verify_dummy_password(password: SecretString) {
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
    }
}
