//! Request-id middleware.
//!
//! Reads `X-Request-Id` from the incoming headers, falling back to a
//! freshly generated UUIDv4. The id is:
//!   * stored in request extensions so handlers and the audit / error
//!     layers can read it via the [`RequestId`] extractor,
//!   * echoed back to the client in the response headers.

use std::rc::Rc;

use actix_web::dev::{
    forward_ready, Service, ServiceRequest, ServiceResponse, Transform,
};
use actix_web::http::header::{HeaderName, HeaderValue};
use actix_web::{Error, FromRequest, HttpMessage, HttpRequest};
use futures::future::{ok, ready, LocalBoxFuture, Ready};
use uuid::Uuid;

pub const HEADER_NAME: &str = "x-request-id";

#[derive(Debug, Clone)]
pub struct RequestId(pub String);

impl RequestId {
    pub fn new() -> Self {
        Self(Uuid::new_v4().to_string())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for RequestId {
    fn default() -> Self {
        Self::new()
    }
}

impl FromRequest for RequestId {
    type Error = Error;
    type Future = Ready<Result<Self, Self::Error>>;

    fn from_request(
        req: &HttpRequest,
        _payload: &mut actix_web::dev::Payload,
    ) -> Self::Future {
        let id = req
            .extensions()
            .get::<RequestId>()
            .cloned()
            .unwrap_or_default();
        ready(Ok(id))
    }
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

pub struct RequestIdLayer;

impl<S, B> Transform<S, ServiceRequest> for RequestIdLayer
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Transform = RequestIdMiddleware<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ok(RequestIdMiddleware {
            service: Rc::new(service),
        })
    }
}

pub struct RequestIdMiddleware<S> {
    service: Rc<S>,
}

impl<S, B> Service<ServiceRequest> for RequestIdMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let svc = self.service.clone();
        let id = req
            .headers()
            .get(HEADER_NAME)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        req.extensions_mut().insert(RequestId(id.clone()));

        Box::pin(async move {
            let mut res = svc.call(req).await?;
            if let Ok(value) = HeaderValue::from_str(&id) {
                res.headers_mut()
                    .insert(HeaderName::from_static(HEADER_NAME), value);
            }
            Ok(res)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_generates_a_new_uuid() {
        let r = RequestId::default();
        assert_eq!(r.0.len(), 36); // UUID v4 string length
        let parsed = Uuid::parse_str(&r.0).unwrap();
        assert_eq!(parsed.get_version_num(), 4);
    }

    #[test]
    fn each_default_is_unique() {
        let a = RequestId::default();
        let b = RequestId::default();
        assert_ne!(a.0, b.0, "fresh request ids must not collide");
    }

    #[test]
    fn as_str_returns_underlying_string() {
        let r = RequestId("fixed-id".into());
        assert_eq!(r.as_str(), "fixed-id");
    }

    #[test]
    fn header_name_is_lowercase_canonical() {
        // The constant feeds `HeaderName::from_static`, which only
        // accepts lowercase ASCII names — guard against accidental
        // mutation that would panic at runtime.
        assert_eq!(HEADER_NAME, "x-request-id");
        for ch in HEADER_NAME.chars() {
            assert!(ch.is_ascii_lowercase() || ch == '-');
        }
    }
}
