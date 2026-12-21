use std::fmt::{self, Write as _};

use hmac::{Hmac, KeyInit as _, Mac};
use rand::Rng as _;
use rand::TryRng as _;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use sha1::Sha1;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{MasterKey, ct_eq, generate_random_hex, sha256_hex};
use crate::error::AuthError;
use crate::principal::SecretString;

type HmacSha1 = Hmac<Sha1>;

/// RFC 6238 TOTP defaults: SHA-1, 6 digits, 30-second step, ±1 step clock-skew window.
pub const TOTP_PERIOD_SECS: i64 = 30;
pub const TOTP_DIGITS: u32 = 6;
pub const TOTP_SKEW_STEPS: i64 = 1;
pub const TOTP_DOMAIN_INFO: &[u8] = b"unbatch-auth:totp-secret:v1";
pub const RECOVERY_HMAC_DOMAIN_INFO: &[u8] = b"unbatch-auth:recovery-code-hmac:v1";
pub const RECOVERY_CODE_COUNT: usize = 8;

/// User-facing enrollment DTO returned once when setting up TOTP MFA.
///
/// Intentionally omits database persistence blobs (`encrypted_secret`, `recovery_hashes`) so
/// handlers can serialize or display the enrollment cleanly without leaking storage internals.
#[non_exhaustive]
pub struct TotpEnrollment {
    /// Base32-encoded shared secret (shown once to the user).
    pub secret_base32: SecretString,
    /// `otpauth://totp/...` provisioning URI for QR code rendering.
    pub otpauth_uri: SecretString,
    /// 8 plaintext one-time recovery codes (`XXXX-XXXX`), shown once to the user.
    pub recovery_codes: Vec<SecretString>,
}

impl fmt::Debug for TotpEnrollment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpEnrollment")
            .field("secret_base32", &"[REDACTED]")
            .field("otpauth_uri", &"[REDACTED]")
            .field("recovery_codes_count", &self.recovery_codes.len())
            .finish_non_exhaustive()
    }
}

/// Internal enrollment bundle pairing user-facing [`TotpEnrollment`] with encrypted storage blobs.
pub(crate) struct CreatedTotpEnrollment {
    pub(crate) enrollment: TotpEnrollment,
    pub(crate) encrypted_secret: String,
    pub(crate) recovery_hashes: Vec<String>,
}

pub(crate) fn create_enrollment_internal(
    master_key: &MasterKey,
    user_id: &str,
    issuer: &str,
    account_name: &str,
    recovery_code_count: usize,
) -> Result<CreatedTotpEnrollment, AuthError> {
    let mut secret = Zeroizing::new([0u8; 20]);
    SysRng
        .try_fill_bytes(&mut *secret)
        .map_err(|e| AuthError::storage_with_source("CSPRNG TOTP secret generation failed", e))?;

    let b32 = Zeroizing::new(base32_encode(&*secret));
    let encrypted_secret = master_key.encrypt_aead(TOTP_DOMAIN_INFO, user_id.as_bytes(), &*secret)?;
    let otpauth_uri = Zeroizing::new(format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={}&period={}",
        percent_encode_uri_component(issuer),
        percent_encode_uri_component(account_name),
        *b32,
        percent_encode_uri_component(issuer),
        TOTP_DIGITS,
        TOTP_PERIOD_SECS
    ));

    let (recovery_codes, recovery_hashes) = generate_recovery_codes_keyed(master_key, recovery_code_count)?;

    Ok(CreatedTotpEnrollment {
        enrollment: TotpEnrollment {
            secret_base32: SecretString::new(b32.as_str()),
            otpauth_uri: SecretString::new(otpauth_uri.as_str()),
            recovery_codes,
        },
        encrypted_secret,
        recovery_hashes,
    })
}

/// Generates a new 160-bit (20-byte) TOTP enrollment + 8 one-time recovery codes.
///
/// For end-to-end storage-backed enrollment, prefer [`crate::AuthService::begin_totp_enrollment`]
/// and [`crate::AuthService::confirm_totp_enrollment`].
///
/// # Errors
/// Returns [`AuthError`] if encrypting the TOTP secret or hashing recovery codes fails.
pub fn create_enrollment(
    master_key: &MasterKey,
    user_id: &str,
    issuer: &str,
    account_name: &str,
) -> Result<TotpEnrollment, AuthError> {
    create_enrollment_with_count(master_key, user_id, issuer, account_name, RECOVERY_CODE_COUNT)
}

/// Generates a new 160-bit (20-byte) TOTP enrollment + `recovery_code_count` one-time recovery codes.
///
/// # Errors
/// Returns [`AuthError`] if encrypting the TOTP secret or hashing recovery codes fails.
pub fn create_enrollment_with_count(
    master_key: &MasterKey,
    user_id: &str,
    issuer: &str,
    account_name: &str,
    recovery_code_count: usize,
) -> Result<TotpEnrollment, AuthError> {
    Ok(create_enrollment_internal(master_key, user_id, issuer, account_name, recovery_code_count)?.enrollment)
}

/// Computes the 6-digit RFC 6238 TOTP code for raw secret bytes at a given counter step.
///
/// # Examples
///
/// ```
/// use unbatch_auth::providers::totp::totp_at_time;
///
/// // RFC 6238 SHA-1 test vector (t = 59s)
/// let code = totp_at_time(b"12345678901234567890", 59)?;
/// assert_eq!(code, "287082");
/// # Ok::<(), unbatch_auth::AuthError>(())
/// ```
/// # Errors
/// Returns [`AuthError::Config`] if `secret` cannot initialize the HMAC-SHA1 state.
pub fn totp_at_step(secret: &[u8], step: u64) -> Result<String, AuthError> {
    let mut mac = HmacSha1::new_from_slice(secret).map_err(|_| AuthError::config("invalid TOTP HMAC key"))?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let modulus = 10u32.pow(TOTP_DIGITS);
    let width = usize::try_from(TOTP_DIGITS).unwrap_or(6);
    Ok(format!("{:0width$}", binary % modulus))
}

/// Computes the 6-digit RFC 6238 TOTP code for raw secret bytes at `unix_secs` (rejects negative timestamps).
///
/// # Errors
/// Returns [`AuthError::Config`] if `unix_secs` is negative or HMAC initialization fails.
pub fn totp_at_time(secret: &[u8], unix_secs: i64) -> Result<String, AuthError> {
    if unix_secs < 0 {
        return Err(AuthError::config("TOTP unix timestamp cannot be negative"));
    }
    let step = (unix_secs / TOTP_PERIOD_SECS).cast_unsigned();
    totp_at_step(secret, step)
}

/// Verifies a user-supplied 6-digit TOTP code against an AEAD-encrypted secret at `now_unix`.
///
/// Returns `Ok(Some(matched_step))` when valid within `±1` step and strictly greater than `last_used_step`,
/// or `Ok(None)` if invalid, negative timestamp, or replayed.
///
/// # Errors
/// Returns [`AuthError`] if decrypting `encrypted_secret` or computing the TOTP code fails.
pub fn verify_encrypted_totp(
    master_key: &MasterKey,
    user_id: &str,
    encrypted_secret: &str,
    code: &str,
    now_unix: i64,
    last_used_step: Option<i64>,
) -> Result<Option<i64>, AuthError> {
    if now_unix < 0 {
        return Ok(None);
    }
    let trimmed = code.trim();
    let digits = usize::try_from(TOTP_DIGITS).unwrap_or(6);
    if trimmed.len() != digits || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let secret = master_key.decrypt_aead(TOTP_DOMAIN_INFO, user_id.as_bytes(), encrypted_secret)?;
    let current_step = now_unix / TOTP_PERIOD_SECS;

    for delta in -TOTP_SKEW_STEPS..=TOTP_SKEW_STEPS {
        let Some(candidate_step) = current_step.checked_add(delta) else {
            continue;
        };
        if candidate_step < 0 {
            continue;
        }
        let expected = totp_at_step(&secret, candidate_step.cast_unsigned())?;
        if ct_eq(expected.as_bytes(), trimmed.as_bytes()) {
            // Replay defense: continue searching higher candidate steps in case an adjacent step
            // collides on the same 6-digit value and is strictly greater than `last_used_step`.
            if let Some(prev) = last_used_step
                && candidate_step <= prev
            {
                continue;
            }
            return Ok(Some(candidate_step));
        }
    }
    Ok(None)
}

fn generate_raw_recovery_codes(count: usize) -> Vec<SecretString> {
    const ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let mut codes = Vec::with_capacity(count);
    for _ in 0..count {
        let mut raw = [0u8; 8];
        UnwrapErr(SysRng).fill_bytes(&mut raw);
        let mut code = String::with_capacity(9);
        for (i, &b) in raw.iter().enumerate() {
            if i == 4 {
                code.push('-');
            }
            code.push(char::from(ALPHABET[usize::from(b) % ALPHABET.len()]));
        }
        raw.zeroize();
        codes.push(SecretString::new(code));
    }
    codes
}

/// Generates `count` recovery codes formatted `XXXX-XXXX` with `MasterKey`-keyed salted HMAC-SHA256
/// hashes (`hmac:<salt_hex>:<hmac_hex>`), defeating offline brute force from a database dump alone.
///
/// # Errors
/// Returns [`AuthError`] if keyed HMAC derivation fails.
pub fn generate_recovery_codes_keyed(
    master_key: &MasterKey,
    count: usize,
) -> Result<(Vec<SecretString>, Vec<String>), AuthError> {
    let codes = generate_raw_recovery_codes(count);
    let mut hashes = Vec::with_capacity(count);
    for code in &codes {
        hashes.push(hash_recovery_code_keyed(master_key, code.expose())?);
    }
    Ok((codes, hashes))
}

/// Normalizes a recovery code and computes a salted HMAC-SHA256 hash keyed by `master_key` (`hmac:<salt>:<mac>`).
///
/// # Errors
/// Returns [`AuthError`] if keyed HMAC derivation fails.
pub fn hash_recovery_code_keyed(master_key: &MasterKey, code: &str) -> Result<String, AuthError> {
    let norm = normalize_recovery_code(code);
    let salt_hex = generate_random_hex(16);
    let material = Zeroizing::new(format!("{salt_hex}:{}", *norm));
    let digest = master_key.hmac_sha256_hex(RECOVERY_HMAC_DOMAIN_INFO, material.as_bytes())?;
    Ok(format!("hmac:{salt_hex}:{digest}"))
}

/// Matches a recovery code against `stored_hashes`, supporting both `MasterKey`-keyed (`hmac:<salt>:<mac>`)
/// and legacy persisted salted SHA-256 (`<salt>:<sha256>`) entries in constant time.
///
/// # Errors
/// Returns [`AuthError`] if keyed HMAC verification fails.
pub fn match_recovery_code_keyed(
    master_key: &MasterKey,
    code: &str,
    stored_hashes: &[String],
) -> Result<Option<String>, AuthError> {
    let norm = normalize_recovery_code(code);
    if norm.len() != 8 {
        return Ok(None);
    }
    let mut matched = None;
    for entry in stored_hashes {
        if let Some(rest) = entry.strip_prefix("hmac:") {
            let Some((salt_hex, expected_mac)) = rest.split_once(':') else {
                continue;
            };
            let material = Zeroizing::new(format!("{salt_hex}:{}", *norm));
            let actual_mac = master_key.hmac_sha256_hex(RECOVERY_HMAC_DOMAIN_INFO, material.as_bytes())?;
            if ct_eq(actual_mac.as_bytes(), expected_mac.as_bytes()) {
                matched = Some(entry.clone());
            }
        } else if let Some((salt_hex, expected_digest)) = entry.split_once(':') {
            let material = Zeroizing::new(format!("{salt_hex}:{}", *norm));
            let actual_digest = sha256_hex(material.as_bytes());
            if ct_eq(actual_digest.as_bytes(), expected_digest.as_bytes()) {
                matched = Some(entry.clone());
            }
        }
    }
    Ok(matched)
}

fn normalize_recovery_code(code: &str) -> Zeroizing<String> {
    let s: String = code.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_uppercase()).collect();
    Zeroizing::new(s)
}

/// Standard RFC 4648 Base32 encoder without padding (used for TOTP secrets).
#[must_use]
pub fn base32_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(input.len().saturating_mul(8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;
    for &byte in input {
        buffer = (buffer << 8) | u32::from(byte);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = usize::try_from((buffer >> bits_left) & 0x1f).unwrap_or(0);
            out.push(char::from(TABLE[idx]));
        }
    }
    if bits_left > 0 {
        let idx = usize::try_from((buffer << (5 - bits_left)) & 0x1f).unwrap_or(0);
        out.push(char::from(TABLE[idx]));
    }
    out
}

/// Standard RFC 4648 Base32 decoder (case-insensitive, ignores spaces and `=` padding).
///
/// # Errors
/// Returns [`AuthError::Config`] if `input` contains non-Base32 characters.
pub fn base32_decode(input: &str) -> Result<Vec<u8>, AuthError> {
    let mut out = Vec::with_capacity(input.len().saturating_mul(5) / 8);
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;
    for ch in input.chars() {
        if ch == '=' || ch.is_whitespace() {
            continue;
        }
        let val = match ch.to_ascii_uppercase() {
            c @ 'A'..='Z' => u8::try_from(u32::from(c) - u32::from('A')).unwrap_or(0),
            c @ '2'..='7' => u8::try_from(u32::from(c) - u32::from('2') + 26).unwrap_or(0),
            _ => return Err(AuthError::config("invalid base32 character in TOTP secret")),
        };
        buffer = (buffer << 5) | u32::from(val);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            let byte = u8::try_from((buffer >> bits_left) & 0xff).unwrap_or(0);
            out.push(byte);
        }
    }
    Ok(out)
}

fn percent_encode_uri_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
#[expect(clippy::unwrap_used, clippy::expect_used, reason = "unit test assertions")]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_test_vectors() {
        let secret = b"12345678901234567890";
        assert_eq!(totp_at_time(secret, 59).unwrap(), "287082");
        assert_eq!(totp_at_time(secret, 1_111_111_109).unwrap(), "081804");
        assert_eq!(totp_at_time(secret, 1_234_567_890).unwrap(), "005924");
        assert!(totp_at_time(secret, -1).is_err());
    }

    #[test]
    fn base32_roundtrip() {
        let data = b"unbatch-auth-totp-seed";
        let enc = base32_encode(data);
        let dec = base32_decode(&enc).unwrap();
        assert_eq!(dec, data);
    }

    #[test]
    fn enrollment_verify_replay_and_keyed_recovery_codes() {
        let mk = MasterKey::generate();
        let created = create_enrollment_internal(&mk, "user-42", "Unbatch", "alice", RECOVERY_CODE_COUNT).unwrap();
        let enroll = created.enrollment;
        assert_eq!(enroll.recovery_codes.len(), 8);
        assert_eq!(created.recovery_hashes.len(), 8);
        assert!(created.recovery_hashes[0].starts_with("hmac:"));

        let raw_secret = base32_decode(enroll.secret_base32.expose()).unwrap();
        let now = 1_796_810_010;
        let code = totp_at_time(&raw_secret, now).unwrap();

        let step = verify_encrypted_totp(&mk, "user-42", &created.encrypted_secret, &code, now, None)
            .unwrap()
            .expect("first TOTP verify must succeed");

        let replayed =
            verify_encrypted_totp(&mk, "user-42", &created.encrypted_secret, &code, now + 5, Some(step)).unwrap();
        assert!(replayed.is_none(), "replayed TOTP code in same step must be rejected");
        assert!(verify_encrypted_totp(&mk, "user-42", &created.encrypted_secret, &code, -10, None).unwrap().is_none());
        assert!(verify_encrypted_totp(&mk, "other-user", &created.encrypted_secret, &code, now, None).is_err());

        // Keyed recovery code verification succeeds with matching MasterKey and fails with wrong MasterKey!
        let rc = enroll.recovery_codes[0].expose();
        assert!(match_recovery_code_keyed(&mk, rc, &created.recovery_hashes).unwrap().is_some());
        assert!(
            match_recovery_code_keyed(&mk, &rc.replace('-', "").to_lowercase(), &created.recovery_hashes)
                .unwrap()
                .is_some()
        );
        let other_mk = MasterKey::generate();
        assert!(match_recovery_code_keyed(&other_mk, rc, &created.recovery_hashes).unwrap().is_none());
        assert!(match_recovery_code_keyed(&mk, "ZZZZ-ZZZZ", &created.recovery_hashes).unwrap().is_none());
    }
}
