use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::{
    STANDARD as BASE64_STD, STANDARD_NO_PAD as BASE64_STD_NO_PAD, URL_SAFE as BASE64_URL, URL_SAFE_NO_PAD,
};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::Rng as _;
use rand::TryRng as _;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::AuthError;
use crate::principal::SecretString;

type HmacSha256 = Hmac<Sha256>;

/// 256-bit master key used to derive subkeys (via HKDF-SHA256) for encrypting secrets at rest.
///
/// # Examples
///
/// ```
/// use unbatch_auth::MasterKey;
///
/// let key = MasterKey::generate();
/// let ciphertext = key.encrypt_aead(b"totp:v1", b"user-1", b"secret-seed")?;
/// let plaintext = key.decrypt_aead(b"totp:v1", b"user-1", &ciphertext)?;
/// assert_eq!(plaintext.as_slice(), b"secret-seed");
/// # Ok::<(), unbatch_auth::AuthError>(())
/// ```
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl MasterKey {
    /// Creates a `MasterKey` from exactly 32 raw bytes, rejecting an all-zero key.
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if `bytes` is all zeros.
    pub fn try_from_bytes(mut bytes: [u8; 32]) -> Result<Self, AuthError> {
        if bytes.iter().all(|&b| b == 0) {
            bytes.zeroize();
            return Err(AuthError::config("master key cannot be all zeros"));
        }
        Ok(Self(bytes))
    }

    /// Parses a 64-character hex-encoded 32-byte key (e.g., from `UNBATCH_AUTH_MASTER_KEY`).
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if `hex_str` is not 64 hex characters or decodes to all zeros.
    pub fn from_hex(hex_str: &str) -> Result<Self, AuthError> {
        let trimmed = hex_str.trim();
        let mut bytes = Zeroizing::new(
            hex::decode(trimmed)
                .map_err(|e| AuthError::config_with_source("master key must be valid hex (64 chars / 32 bytes)", e))?,
        );
        if bytes.len() != 32 {
            return Err(AuthError::config("master key must be exactly 32 bytes"));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        bytes.zeroize();
        Self::try_from_bytes(arr)
    }

    /// Parses a 32-byte master key encoded as either 64 hex characters or standard/URL-safe base64
    /// (with or without `=` padding), rejecting empty or all-zero keys.
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if `raw` is empty, malformed, not 32 bytes, or all zeros.
    pub fn parse(raw: &str) -> Result<Self, AuthError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AuthError::config("master key cannot be empty (expected 64 hex chars or base64 of 32 bytes)"));
        }
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Self::from_hex(trimmed);
        }
        let mut bytes = Zeroizing::new(
            BASE64_STD
                .decode(trimmed)
                .or_else(|_| BASE64_STD_NO_PAD.decode(trimmed))
                .or_else(|_| BASE64_URL.decode(trimmed))
                .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
                .map_err(|_| {
                    AuthError::config("master key must be 64 hex chars or base64/base64url encoding of 32 bytes")
                })?,
        );
        if bytes.len() != 32 {
            return Err(AuthError::config("master key must be exactly 32 bytes"));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        bytes.zeroize();
        Self::try_from_bytes(arr)
    }

    /// Generates a fresh cryptographically secure random 32-byte master key.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        let mut rng = UnwrapErr(SysRng);
        loop {
            rng.fill_bytes(&mut bytes);
            if !bytes.iter().all(|&b| b == 0) {
                return Self(bytes);
            }
        }
    }

    /// Derives a domain-separated 32-byte subkey using HKDF-SHA256, wrapped in [`Zeroizing`].
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if HKDF expansion fails.
    pub fn derive_subkey(&self, info: &[u8]) -> Result<Zeroizing<[u8; 32]>, AuthError> {
        let hk = Hkdf::<Sha256>::new(Some(b"unbatch-auth:v1"), &self.0);
        let mut okm = Zeroizing::new([0u8; 32]);
        if hk.expand(info, &mut *okm).is_err() {
            return Err(AuthError::config("hkdf subkey expansion failed"));
        }
        Ok(okm)
    }

    /// Computes a domain-separated keyed HMAC-SHA256 hex digest using a derived subkey.
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if subkey derivation or HMAC initialization fails.
    pub fn hmac_sha256_hex(&self, domain_info: &[u8], data: &[u8]) -> Result<String, AuthError> {
        let subkey = self.derive_subkey(domain_info)?;
        let mut mac =
            <HmacSha256 as KeyInit>::new_from_slice(&*subkey).map_err(|_| AuthError::config("invalid HMAC subkey"))?;
        mac.update(data);
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    /// Computes a domain-separated keyed HMAC-SHA256 digest encoded as base64url (no padding).
    #[cfg(feature = "webauthn")]
    pub(crate) fn hmac_sha256_b64url(&self, domain_info: &[u8], data: &[u8]) -> Result<String, AuthError> {
        let subkey = self.derive_subkey(domain_info)?;
        let mut mac =
            <HmacSha256 as KeyInit>::new_from_slice(&*subkey).map_err(|_| AuthError::config("invalid HMAC subkey"))?;
        mac.update(data);
        Ok(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
    }

    /// Encrypts `plaintext` using XChaCha20-Poly1305 with a derived subkey and AAD.
    ///
    /// Output format: `base64(nonce_24 || ciphertext_and_tag)`.
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if subkey derivation fails or [`AuthError::Storage`] if AEAD encryption fails.
    pub fn encrypt_aead(&self, domain_info: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<String, AuthError> {
        let subkey = self.derive_subkey(domain_info)?;
        let cipher = XChaCha20Poly1305::new((&*subkey).into());

        let mut nonce_bytes = [0u8; 24];
        SysRng
            .try_fill_bytes(&mut nonce_bytes)
            .map_err(|e| AuthError::storage_with_source("CSPRNG nonce generation failed", e))?;
        let nonce = XNonce::from(nonce_bytes);

        let ciphertext = cipher
            .encrypt(&nonce, Payload { msg: plaintext, aad })
            .map_err(|_| AuthError::storage("AEAD encryption failed"))?;

        let mut combined = Vec::with_capacity(24 + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);
        Ok(BASE64_STD.encode(combined))
    }

    /// Decrypts a blob produced by [`Self::encrypt_aead`], authenticating `aad`.
    /// Returns plaintext wrapped in [`Zeroizing`] so decrypted secret bytes are scrubbed on drop.
    ///
    /// # Errors
    /// Returns [`AuthError::Storage`] if `encoded` is corrupt or fails AEAD authentication, or
    /// [`AuthError::Config`] if subkey derivation fails.
    pub fn decrypt_aead(&self, domain_info: &[u8], aad: &[u8], encoded: &str) -> Result<Zeroizing<Vec<u8>>, AuthError> {
        let raw = BASE64_STD
            .decode(encoded)
            .map_err(|e| AuthError::storage_with_source("corrupt AEAD ciphertext encoding", e))?;
        if raw.len() < 24 + 16 {
            return Err(AuthError::storage("corrupt AEAD ciphertext length"));
        }
        let (nonce_bytes, ciphertext) = raw.split_at(24);
        let subkey = self.derive_subkey(domain_info)?;
        let cipher = XChaCha20Poly1305::new((&*subkey).into());

        let nonce = XNonce::try_from(nonce_bytes).map_err(|_| AuthError::storage("corrupt AEAD nonce length"))?;
        cipher
            .decrypt(&nonce, Payload { msg: ciphertext, aad })
            .map(Zeroizing::new)
            .map_err(|_| AuthError::storage("AEAD authentication failed"))
    }
}

impl TryFrom<[u8; 32]> for MasterKey {
    type Error = AuthError;

    fn try_from(bytes: [u8; 32]) -> Result<Self, Self::Error> {
        Self::try_from_bytes(bytes)
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

/// Generates a 256-bit (32-byte) CSPRNG opaque token encoded as base64url without padding.
#[must_use]
pub fn generate_opaque_token() -> SecretString {
    let mut buf = Zeroizing::new([0u8; 32]);
    UnwrapErr(SysRng).fill_bytes(&mut *buf);
    SecretString::new(URL_SAFE_NO_PAD.encode(*buf))
}

/// Generates `n` random bytes encoded as lowercase hexadecimal.
#[must_use]
pub fn generate_random_hex(n: usize) -> String {
    let mut buf = Zeroizing::new(vec![0u8; n]);
    UnwrapErr(SysRng).fill_bytes(&mut buf);
    hex::encode(&*buf)
}

/// Computes lowercase hex-encoded SHA-256 of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Computes base64url-unpadded SHA-256 of `data` (used for PKCE S256 code challenges).
#[must_use]
pub fn pkce_s256_challenge(verifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

/// Constant-time equality comparison for byte slices.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Current Unix timestamp in whole seconds.
#[must_use]
pub fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

/// Current Unix timestamp in milliseconds.
#[must_use]
pub fn now_unix_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use super::*;

    #[test]
    fn aead_roundtrip_and_aad_binding() {
        let key = MasterKey::generate();
        let ct = key.encrypt_aead(b"totp", b"user-123", b"my-secret-seed").unwrap();
        let pt = key.decrypt_aead(b"totp", b"user-123", &ct).unwrap();
        assert_eq!(pt.as_slice(), b"my-secret-seed");

        // Wrong AAD must fail authentication.
        assert!(key.decrypt_aead(b"totp", b"user-999", &ct).is_err());
        // Wrong domain must fail authentication.
        assert!(key.decrypt_aead(b"other", b"user-123", &ct).is_err());
    }

    #[test]
    fn master_key_debug_is_redacted_and_rejects_all_zeros() {
        let key = MasterKey::generate();
        assert_eq!(format!("{key:?}"), "MasterKey([REDACTED])");
        assert!(MasterKey::try_from_bytes([0u8; 32]).is_err());
        assert!(MasterKey::try_from([0u8; 32]).is_err());
        assert!(MasterKey::try_from([7u8; 32]).is_ok());
        assert!(MasterKey::from_hex(&"00".repeat(32)).is_err());

        // MasterKey::parse accepts 64-char hex, standard base64, and base64url, rejecting bad/zero keys.
        let hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let parsed_hex = MasterKey::parse(hex64).unwrap();
        let b64_std = BASE64_STD.encode(parsed_hex.0);
        let b64_url = URL_SAFE_NO_PAD.encode(parsed_hex.0);
        assert_eq!(MasterKey::parse(&b64_std).unwrap().0, parsed_hex.0);
        assert_eq!(MasterKey::parse(&b64_url).unwrap().0, parsed_hex.0);
        assert!(MasterKey::parse("").is_err());
        assert!(MasterKey::parse(&BASE64_STD.encode([0u8; 32])).is_err());
        assert!(MasterKey::parse("short-key").is_err());
    }

    #[test]
    fn pkce_s256_rfc7636_vector() {
        // RFC 7636 Appendix B test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(pkce_s256_challenge(verifier), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }
}
