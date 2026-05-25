//! Resolved caller identity, plus the `AuthIdentity` extractor and
//! supporting `Role` / `AuthError` types.
//!
//! `AuthIdentity` reads from per-request extensions populated by the
//! middleware in [`crate::middleware`]: either a verified JWT (set by
//! [`crate::middleware::auth`]) or a verified HMAC signature (set by
//! [`crate::middleware::signing`]). When neither is present, the
//! extractor fails with an `AuthError::Missing` (HTTP 401).

use std::fmt;

use actix_web::dev::Payload;
use actix_web::http::StatusCode;
use actix_web::{FromRequest, HttpMessage, HttpRequest, HttpResponse, ResponseError};
use futures::future::{ready, Ready};
use thiserror::Error;
use uuid::Uuid;

use crate::middleware::auth::VerifiedJwt;
use crate::middleware::signing::VerifiedSigning;

// ---------------------------------------------------------------------------
// Role enum
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    Admin,
    Operator,
    Reader,
}

impl Role {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "admin" => Some(Role::Admin),
            "operator" => Some(Role::Operator),
            "reader" => Some(Role::Reader),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Operator => "operator",
            Role::Reader => "reader",
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// AuthSource + AuthIdentity
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
pub enum AuthSource {
    Jwt { jti: Uuid },
    Hmac { token_id: Uuid },
}

#[derive(Debug, Clone)]
pub struct AuthIdentity {
    pub user_id: Uuid,
    pub role: Role,
    pub source: AuthSource,
}

impl AuthIdentity {
    /// Returns the API token id when the identity came from HMAC signing.
    pub fn token_id(&self) -> Option<Uuid> {
        match self.source {
            AuthSource::Hmac { token_id } => Some(token_id),
            AuthSource::Jwt { .. } => None,
        }
    }

    /// Returns the JWT id when the identity came from a Bearer JWT.
    pub fn jwt_id(&self) -> Option<Uuid> {
        match self.source {
            AuthSource::Jwt { jti } => Some(jti),
            AuthSource::Hmac { .. } => None,
        }
    }
}

// ---------------------------------------------------------------------------
// AuthError
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("authentication required")]
    Missing,
    #[error("forbidden: role '{0}' is not permitted for this operation")]
    Insufficient(Role),
}

impl ResponseError for AuthError {
    fn status_code(&self) -> StatusCode {
        match self {
            AuthError::Missing => StatusCode::UNAUTHORIZED,
            AuthError::Insufficient(_) => StatusCode::FORBIDDEN,
        }
    }

    fn error_response(&self) -> HttpResponse {
        let code = match self {
            AuthError::Missing => "unauthorized",
            AuthError::Insufficient(_) => "forbidden",
        };
        HttpResponse::build(self.status_code()).json(serde_json::json!({
            "error": code,
            "message": self.to_string(),
        }))
    }
}

// ---------------------------------------------------------------------------
// FromRequest
// ---------------------------------------------------------------------------

impl FromRequest for AuthIdentity {
    type Error = actix_web::Error;
    type Future = Ready<Result<Self, Self::Error>>;

    fn from_request(req: &HttpRequest, _payload: &mut Payload) -> Self::Future {
        let ext = req.extensions();
        if let Some(jwt) = ext.get::<VerifiedJwt>() {
            if let Some(role) = Role::from_str(&jwt.role) {
                return ready(Ok(AuthIdentity {
                    user_id: jwt.user_id,
                    role,
                    source: AuthSource::Jwt { jti: jwt.jti },
                }));
            }
        }
        if let Some(hmac) = ext.get::<VerifiedSigning>() {
            if let Some(role) = Role::from_str(&hmac.role) {
                return ready(Ok(AuthIdentity {
                    user_id: hmac.user_id,
                    role,
                    source: AuthSource::Hmac {
                        token_id: hmac.token_id,
                    },
                }));
            }
        }
        ready(Err(AuthError::Missing.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_round_trip() {
        for r in [Role::Admin, Role::Operator, Role::Reader] {
            assert_eq!(Role::from_str(r.as_str()), Some(r));
        }
        assert_eq!(Role::from_str("ghost"), None);
    }

    #[test]
    fn auth_error_status_codes() {
        assert_eq!(AuthError::Missing.status_code(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            AuthError::Insufficient(Role::Reader).status_code(),
            StatusCode::FORBIDDEN
        );
    }
}
