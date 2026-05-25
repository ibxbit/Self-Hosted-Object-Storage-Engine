//! JWT extraction middleware.
//!
//! Reads `Authorization: Bearer <jwt>` from the incoming request, decodes
//! it, and inserts a [`VerifiedJwt`] extension on success. The middleware
//! is intentionally permissive: a missing or invalid header is *not* a
//! rejection here — downstream handlers and the [`AuthIdentity`]
//! extractor decide whether the route requires authentication.
//!
//! [`AuthIdentity`]: crate::auth::identity::AuthIdentity

use std::rc::Rc;

use actix_web::dev::{forward_ready, Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::{Error, HttpMessage};
use futures::future::{ok, LocalBoxFuture, Ready};
use uuid::Uuid;

use crate::auth::jwt;

/// Extension marker stored on the request by [`JwtAuth`] when a Bearer
/// JWT verifies. `AuthIdentity` reads this back during extraction.
#[derive(Debug, Clone)]
pub struct VerifiedJwt {
    pub user_id: Uuid,
    pub role: String,
    pub jti: Uuid,
}

// ---------------------------------------------------------------------------
// Transform + Service
// ---------------------------------------------------------------------------

pub struct JwtAuth {
    secret: Rc<String>,
}

impl JwtAuth {
    pub fn new(secret: String) -> Self {
        Self {
            secret: Rc::new(secret),
        }
    }
}

impl<S, B> Transform<S, ServiceRequest> for JwtAuth
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Transform = JwtAuthMiddleware<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ok(JwtAuthMiddleware {
            service: Rc::new(service),
            secret: self.secret.clone(),
        })
    }
}

pub struct JwtAuthMiddleware<S> {
    service: Rc<S>,
    secret: Rc<String>,
}

impl<S, B> Service<ServiceRequest> for JwtAuthMiddleware<S>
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
        let secret = self.secret.clone();
        Box::pin(async move {
            try_extract_jwt(&req, &secret);
            svc.call(req).await
        })
    }
}

fn try_extract_jwt(req: &ServiceRequest, secret: &str) {
    let value = match req
        .headers()
        .get(actix_web::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        Some(v) => v,
        None => return,
    };
    let token = match value.strip_prefix("Bearer ") {
        Some(t) => t,
        None => return,
    };
    let claims = match jwt::decode_token(secret, token) {
        Ok(c) => c,
        Err(_) => return,
    };
    if let (Some(user_id), Some(jti)) = (claims.user_id(), claims.jti_uuid()) {
        req.extensions_mut().insert(VerifiedJwt {
            user_id,
            role: claims.role,
            jti,
        });
    }
}
