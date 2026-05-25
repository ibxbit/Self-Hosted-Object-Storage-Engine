//! AES-256-GCM at-rest encryption helpers.
//!
//! The wire format is `base64( nonce(12) || ciphertext_with_tag )`. The
//! 12-byte nonce is generated freshly per `encrypt` call; the 16-byte
//! GCM tag is appended by the underlying cipher.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use rand::RngCore;
use thiserror::Error;

use super::keystore::MasterKey;

/// 96-bit nonce length required by AES-GCM.
pub const NONCE_LEN: usize = 12;

#[derive(Debug, Error)]
pub enum AesError {
    #[error("AES-GCM encryption failed")]
    Encrypt,
    #[error("AES-GCM decryption failed")]
    Decrypt,
    #[error("ciphertext too short")]
    Truncated,
    #[error("base64 decode failed: {0}")]
    Base64(String),
}

fn cipher(key: &MasterKey) -> Aes256Gcm {
    Aes256Gcm::new_from_slice(key.as_bytes())
        .expect("MasterKey is fixed at 32 bytes")
}

/// Encrypt `plain` with the master key and return a base64 string
/// containing `nonce || ciphertext_with_tag`.
pub fn encrypt(key: &MasterKey, plain: &[u8]) -> Result<String, AesError> {
    let aead = cipher(key);
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ct = aead
        .encrypt(nonce, plain)
        .map_err(|_| AesError::Encrypt)?;

    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(B64.encode(out))
}

/// Decrypt a base64 string produced by [`encrypt`].
pub fn decrypt(key: &MasterKey, ciphertext_b64: &str) -> Result<Vec<u8>, AesError> {
    let raw = B64
        .decode(ciphertext_b64.as_bytes())
        .map_err(|e| AesError::Base64(e.to_string()))?;
    if raw.len() <= NONCE_LEN {
        return Err(AesError::Truncated);
    }
    let (nonce_bytes, ct) = raw.split_at(NONCE_LEN);
    let nonce = Nonce::from_slice(nonce_bytes);
    let aead = cipher(key);
    aead.decrypt(nonce, ct).map_err(|_| AesError::Decrypt)
}

/// Lower-level variant that returns the raw `(nonce, ciphertext)` pair —
/// useful when the column splits storage of the two values.
pub fn encrypt_split(
    key: &MasterKey,
    plain: &[u8],
) -> Result<([u8; NONCE_LEN], Vec<u8>), AesError> {
    let aead = cipher(key);
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = aead.encrypt(nonce, plain).map_err(|_| AesError::Encrypt)?;
    Ok((nonce_bytes, ct))
}

/// Lower-level decrypt mirroring [`encrypt_split`].
pub fn decrypt_split(
    key: &MasterKey,
    nonce_bytes: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, AesError> {
    if nonce_bytes.len() != NONCE_LEN {
        return Err(AesError::Truncated);
    }
    let nonce = Nonce::from_slice(nonce_bytes);
    let aead = cipher(key);
    aead.decrypt(nonce, ciphertext).map_err(|_| AesError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_key() -> MasterKey {
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = i as u8;
        }
        MasterKey::from_bytes(k)
    }

    #[test]
    fn round_trip_combined() {
        let k = fixed_key();
        let ct = encrypt(&k, b"hello vaultmesh").unwrap();
        let pt = decrypt(&k, &ct).unwrap();
        assert_eq!(pt, b"hello vaultmesh");
    }

    #[test]
    fn round_trip_split() {
        let k = fixed_key();
        let (nonce, ct) = encrypt_split(&k, b"split-mode").unwrap();
        let pt = decrypt_split(&k, &nonce, &ct).unwrap();
        assert_eq!(pt, b"split-mode");
    }

    #[test]
    fn nonces_are_unique_per_call() {
        let k = fixed_key();
        let a = encrypt(&k, b"x").unwrap();
        let b = encrypt(&k, b"x").unwrap();
        assert_ne!(a, b, "fresh nonce per call");
    }

    #[test]
    fn tamper_is_detected() {
        let k = fixed_key();
        let ct = encrypt(&k, b"abc").unwrap();
        let mut raw = B64.decode(ct.as_bytes()).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        let bad = B64.encode(raw);
        assert!(decrypt(&k, &bad).is_err());
    }

    #[test]
    fn decrypt_rejects_invalid_base64() {
        let k = fixed_key();
        let err = decrypt(&k, "@@@-not-base64-@@@").unwrap_err();
        assert!(matches!(err, AesError::Base64(_)));
    }

    #[test]
    fn decrypt_rejects_truncated_ciphertext() {
        let k = fixed_key();
        let too_short = B64.encode([0u8; NONCE_LEN]); // exactly nonce length, no ct
        let err = decrypt(&k, &too_short).unwrap_err();
        assert!(matches!(err, AesError::Truncated));
    }

    #[test]
    fn decrypt_split_rejects_wrong_nonce_length() {
        let k = fixed_key();
        let err = decrypt_split(&k, &[0u8; 8], &[0u8; 32]).unwrap_err();
        assert!(matches!(err, AesError::Truncated));
    }
}
