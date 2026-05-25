//! Uniform S3-style error envelope.
//!
//! Every error returned to the wire conforms to:
//!
//! ```json
//! {
//!   "Code":      "<machine-friendly identifier>",
//!   "Message":   "<human-readable detail>",
//!   "Resource":  "<request path that produced the error>",
//!   "RequestId": "<x-request-id>"
//! }
//! ```
//!
//! Per-service errors continue to live in their own modules; this type
//! is the *response shape* used at the HTTP boundary.

use std::fmt;

use actix_web::http::StatusCode;
use actix_web::{HttpMessage, HttpRequest, HttpResponse, ResponseError};

use crate::middleware::request_id::RequestId;

#[derive(Debug, Clone, Copy)]
pub enum ErrorCode {
    NotFound,
    Unauthorized,
    Forbidden,
    BadRequest,
    Conflict,
    PayloadTooLarge,
    PreconditionFailed,
    InsufficientStorage,
    ServiceUnavailable,
    TooManyRequests,
    InternalError,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::NotFound => "NoSuchResource",
            ErrorCode::Unauthorized => "Unauthorized",
            ErrorCode::Forbidden => "Forbidden",
            ErrorCode::BadRequest => "BadRequest",
            ErrorCode::Conflict => "Conflict",
            ErrorCode::PayloadTooLarge => "PayloadTooLarge",
            ErrorCode::PreconditionFailed => "PreconditionFailed",
            ErrorCode::InsufficientStorage => "InsufficientStorage",
            ErrorCode::ServiceUnavailable => "ServiceUnavailable",
            ErrorCode::TooManyRequests => "TooManyRequests",
            ErrorCode::InternalError => "InternalError",
        }
    }

    pub fn status(self) -> StatusCode {
        match self {
            ErrorCode::NotFound => StatusCode::NOT_FOUND,
            ErrorCode::Unauthorized => StatusCode::UNAUTHORIZED,
            ErrorCode::Forbidden => StatusCode::FORBIDDEN,
            ErrorCode::BadRequest => StatusCode::BAD_REQUEST,
            ErrorCode::Conflict => StatusCode::CONFLICT,
            ErrorCode::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            ErrorCode::PreconditionFailed => StatusCode::PRECONDITION_FAILED,
            ErrorCode::InsufficientStorage => StatusCode::INSUFFICIENT_STORAGE,
            ErrorCode::ServiceUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::InternalError => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AppError {
    pub code: ErrorCode,
    pub message: String,
    pub resource: Option<String>,
    pub request_id: Option<String>,
}

impl AppError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            resource: None,
            request_id: None,
        }
    }

    /// Augment the error with `Resource` and `RequestId` taken from the
    /// active request.
    pub fn with_request(mut self, req: &HttpRequest) -> Self {
        self.resource = Some(req.path().to_string());
        self.request_id = req.extensions().get::<RequestId>().map(|r| r.0.clone());
        self
    }

    pub fn not_found(resource: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, resource)
    }
    pub fn unauthorized() -> Self {
        Self::new(ErrorCode::Unauthorized, "authentication required")
    }
    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::Forbidden, msg)
    }
    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::BadRequest, msg)
    }
    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::Conflict, msg)
    }
    pub fn payload_too_large(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::PayloadTooLarge, msg)
    }
    pub fn precondition_failed(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::PreconditionFailed, msg)
    }
    pub fn insufficient_storage(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::InsufficientStorage, msg)
    }
    pub fn service_unavailable(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::ServiceUnavailable, msg)
    }
    pub fn too_many_requests(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::TooManyRequests, msg)
    }
    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::InternalError, msg)
    }

    pub fn envelope(&self) -> serde_json::Value {
        serde_json::json!({
            "Code": self.code.as_str(),
            "Message": self.message,
            "Resource": self.resource.clone().unwrap_or_default(),
            "RequestId": self.request_id.clone().unwrap_or_default(),
        })
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for AppError {}

impl ResponseError for AppError {
    fn status_code(&self) -> StatusCode {
        self.code.status()
    }

    fn error_response(&self) -> HttpResponse {
        HttpResponse::build(self.status_code()).json(self.envelope())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_has_required_fields() {
        let e = AppError::not_found("/v1/buckets/nope");
        let v = e.envelope();
        assert_eq!(v["Code"], "NoSuchResource");
        assert_eq!(v["Message"], "/v1/buckets/nope");
        assert_eq!(v["Resource"], "");
        assert_eq!(v["RequestId"], "");
    }

    #[test]
    fn status_codes_match_error_codes() {
        assert_eq!(
            AppError::unauthorized().status_code(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            AppError::forbidden("nope").status_code(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            AppError::insufficient_storage("over").status_code(),
            StatusCode::INSUFFICIENT_STORAGE
        );
        assert_eq!(
            AppError::too_many_requests("slow down").status_code(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }
}
