//! HS256 JWT issuance and validation.
//!
//! Claims layout matches the spec: `sub`, `role`, `exp`, `jti` (plus
//! a standard `iat` for diagnostics).

use chrono::Utc;
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum JwtError {
    #[error("failed to encode JWT: {0}")]
    Encode(String),
    #[error("failed to decode JWT: {0}")]
    Decode(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// Subject — the user id (UUID, stringified).
    pub sub: String,
    /// Role string: `admin`, `operator`, or `reader`.
    pub role: String,
    /// Expiration (seconds since epoch).
    pub exp: i64,
    /// Issued-at (seconds since epoch).
    pub iat: i64,
    /// JWT id (UUID, stringified).
    pub jti: String,
}

impl Claims {
    pub fn user_id(&self) -> Option<Uuid> {
        Uuid::parse_str(&self.sub).ok()
    }

    pub fn jti_uuid(&self) -> Option<Uuid> {
        Uuid::parse_str(&self.jti).ok()
    }
}

/// Issue a fresh access token. Returns `(token_string, jti)`.
pub fn issue_access_token(
    secret: &str,
    user_id: Uuid,
    role: &str,
    ttl_seconds: u64,
) -> Result<(String, Uuid), JwtError> {
    let now = Utc::now().timestamp();
    let exp = now + ttl_seconds as i64;
    let jti = Uuid::new_v4();
    let claims = Claims {
        sub: user_id.to_string(),
        role: role.to_string(),
        exp,
        iat: now,
        jti: jti.to_string(),
    };
    let token = encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|e| JwtError::Encode(e.to_string()))?;
    Ok((token, jti))
}

/// Verify and decode an access token. Rejects expired or tampered tokens.
///
/// `jsonwebtoken::Validation` defaults to a 60-second `leeway` to absorb
/// client/server clock skew. We set it to **0** because:
///   * `iat` and `exp` are both stamped from the same server clock, so
///     there is no skew to absorb in our normal issuance path;
///   * a non-zero leeway means a freshly-expired token would still be
///     accepted for up to a minute past its `exp`, which violates the
///     spec's "60-min access tokens, no extension" requirement;
///   * the unit test `rejects_expired` depends on strict `exp`
///     enforcement to keep the regression visible.
pub fn decode_token(secret: &str, token: &str) -> Result<Claims, JwtError> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_exp = true;
    validation.leeway = 0;
    let data = decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )
    .map_err(|e| JwtError::Decode(e.to_string()))?;
    Ok(data.claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let uid = Uuid::new_v4();
        let (tok, jti) = issue_access_token("secret-secret", uid, "operator", 60).unwrap();
        let claims = decode_token("secret-secret", &tok).unwrap();
        assert_eq!(claims.sub, uid.to_string());
        assert_eq!(claims.role, "operator");
        assert_eq!(claims.jti_uuid().unwrap(), jti);
    }

    #[test]
    fn rejects_wrong_secret() {
        let (tok, _) =
            issue_access_token("secret-a", Uuid::new_v4(), "reader", 60).unwrap();
        assert!(decode_token("secret-b", &tok).is_err());
    }

    #[test]
    fn rejects_expired() {
        let (tok, _) =
            issue_access_token("s", Uuid::new_v4(), "reader", 0).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(1));
        assert!(decode_token("s", &tok).is_err());
    }
}
