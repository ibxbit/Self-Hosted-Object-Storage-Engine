//! bcrypt-based password hashing and verification.

use bcrypt::{hash, verify, BcryptError, DEFAULT_COST};
use thiserror::Error;

/// Bcrypt's actual hard limit is 72 bytes; we expose a friendlier ceiling.
pub const MAX_PASSWORD_LEN: usize = 256;
/// Spec is silent on minimum password length; pick a sane local-only default.
pub const MIN_PASSWORD_LEN: usize = 8;

#[derive(Debug, Error)]
pub enum PasswordError {
    #[error("password is too short (minimum {0} characters)")]
    TooShort(usize),
    #[error("password is too long (maximum {0} characters)")]
    TooLong(usize),
    #[error("bcrypt error: {0}")]
    Bcrypt(#[from] BcryptError),
}

/// Hash a plaintext password with bcrypt at the default cost.
pub fn hash_password(plain: &str) -> Result<String, PasswordError> {
    if plain.len() < MIN_PASSWORD_LEN {
        return Err(PasswordError::TooShort(MIN_PASSWORD_LEN));
    }
    if plain.len() > MAX_PASSWORD_LEN {
        return Err(PasswordError::TooLong(MAX_PASSWORD_LEN));
    }
    Ok(hash(plain, DEFAULT_COST)?)
}

/// Constant-time-ish comparison of `plain` against an existing bcrypt hash.
pub fn verify_password(plain: &str, stored_hash: &str) -> Result<bool, PasswordError> {
    Ok(verify(plain, stored_hash)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let h = hash_password("correct horse battery staple").unwrap();
        assert!(verify_password("correct horse battery staple", &h).unwrap());
        assert!(!verify_password("wrong-password", &h).unwrap());
    }

    #[test]
    fn rejects_short_passwords() {
        let err = hash_password("abc").unwrap_err();
        matches!(err, PasswordError::TooShort(_));
    }
}
