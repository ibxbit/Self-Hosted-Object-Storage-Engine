//! Actix middleware that verifies HMAC-SHA256 signed requests.
//!
//! Behavior:
//!   * If the `X-VaultMesh-AccessKey` header is absent → passthrough (the
//!     request will be authenticated by another mechanism, e.g. JWT).
//!   * If present, all signing headers must be present, the timestamp
//!     must fall within ±`skew_seconds` of the server clock, the nonce
//!     must not have been seen recently, the body SHA-256 must match the
//!     digest header, and the HMAC signature must verify against the
//!     access-token's secret (decrypted on demand).
//!
//! On success, a [`VerifiedSigning`] extension is inserted into the
//! request so downstream handlers / RBAC can read the resolved identity.

use std::collections::HashMap;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use actix_web::body::EitherBody;
use actix_web::dev::{
    forward_ready, Payload, Service, ServiceRequest, ServiceResponse, Transform,
};
use actix_web::error::PayloadError;
use actix_web::http::StatusCode;
use actix_web::web::Bytes;
use actix_web::{web, Error, HttpMessage, HttpResponse};
use futures::Stream;

/// Local alias for the payload-stream trait object that
/// `actix_web::dev::Payload::from(...)` accepts. Earlier crate
/// revisions exposed `BoxedPayloadStream` from `actix_web::dev`; the
/// modern surface keeps it inside `actix_http`, so we pin the concrete
/// trait-object shape locally and avoid the extra direct dependency.
type BoxedPayloadStream =
    Pin<Box<dyn Stream<Item = Result<Bytes, PayloadError>>>>;
use diesel::prelude::*;
use futures::future::{ok, LocalBoxFuture, Ready};
use futures::stream::{self, StreamExt};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::auth::hmac::{
    self as hmac_sig, HEADER_ACCESS_KEY, HEADER_CONTENT_SHA256, HEADER_NONCE,
    HEADER_SIGNATURE, HEADER_TIMESTAMP,
};
use crate::db::models::{ApiTokenRow, UserRow};
use crate::db::schema::{api_tokens, users};
use crate::db::DbPool;
use crate::security::{decrypt_split, MasterKey};

// ---------------------------------------------------------------------------
// Verified-identity marker stored on the request
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct VerifiedSigning {
    pub user_id: Uuid,
    pub token_id: Uuid,
    pub role: String,
}

// ---------------------------------------------------------------------------
// Replay-nonce cache
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct NonceCache {
    inner: Arc<Mutex<HashMap<String, Instant>>>,
    ttl: Duration,
}

impl NonceCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            ttl,
        }
    }

    /// Returns `true` if the nonce was fresh (now reserved); `false` if it
    /// has been seen within the TTL window.
    pub fn check_and_insert(&self, key: String) -> bool {
        let mut m = self
            .inner
            .lock()
            .expect("nonce cache poisoned");
        let now = Instant::now();
        m.retain(|_, exp| *exp > now);
        if m.contains_key(&key) {
            false
        } else {
            m.insert(key, now + self.ttl);
            true
        }
    }
}

// ---------------------------------------------------------------------------
// Shared state injected into the middleware
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct SigningState {
    pub pool: DbPool,
    pub master_key: Arc<MasterKey>,
    /// Maximum acceptable absolute clock skew, in seconds.
    pub skew_seconds: i64,
    pub nonces: NonceCache,
}

impl SigningState {
    pub fn new(pool: DbPool, master_key: Arc<MasterKey>) -> Self {
        Self {
            pool,
            master_key,
            skew_seconds: 300,
            nonces: NonceCache::new(Duration::from_secs(900)),
        }
    }
}

// ---------------------------------------------------------------------------
// Middleware: Transform + Service
// ---------------------------------------------------------------------------

pub struct Signing {
    state: Rc<SigningState>,
}

impl Signing {
    pub fn new(state: SigningState) -> Self {
        Self {
            state: Rc::new(state),
        }
    }
}

impl<S, B> Transform<S, ServiceRequest> for Signing
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Transform = SigningMiddleware<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ok(SigningMiddleware {
            service: Rc::new(service),
            state: self.state.clone(),
        })
    }
}

pub struct SigningMiddleware<S> {
    service: Rc<S>,
    state: Rc<SigningState>,
}

impl<S, B> Service<ServiceRequest> for SigningMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let svc = self.service.clone();
        let state = self.state.clone();
        Box::pin(async move {
            // 1) Passthrough when no signing header is present.
            if !req.headers().contains_key(HEADER_ACCESS_KEY) {
                let resp = svc.call(req).await?;
                return Ok(resp.map_into_left_body());
            }

            // 2) Buffer the body so we can verify its digest and forward.
            let (parts, mut payload) = req.into_parts();
            let mut buf: Vec<u8> = Vec::new();
            while let Some(chunk) = payload.next().await {
                match chunk {
                    Ok(c) => buf.extend_from_slice(&c),
                    Err(e) => return Err(e.into()),
                }
            }
            let body = Bytes::from(buf);

            // Rebuild a request that downstream handlers can read.
            let bytes_for_payload = body.clone();
            let s = stream::once(async move {
                Ok::<Bytes, PayloadError>(bytes_for_payload)
            });
            let boxed: BoxedPayloadStream = Box::pin(s);
            let new_payload = Payload::from(boxed);
            let req = ServiceRequest::from_parts(parts, new_payload);

            // 3) Run the verification dance.
            match verify(&req, &body, &state).await {
                Ok(verified) => {
                    req.extensions_mut().insert(verified);
                    let resp = svc.call(req).await?;
                    Ok(resp.map_into_left_body())
                }
                Err((status, msg)) => {
                    let body = serde_json::json!({
                        "error": "signing",
                        "message": msg,
                    });
                    let resp = HttpResponse::build(
                        StatusCode::from_u16(status).unwrap_or(StatusCode::UNAUTHORIZED),
                    )
                    .json(body);
                    Ok(req.into_response(resp).map_into_right_body())
                }
            }
        })
    }
}

// ---------------------------------------------------------------------------
// Verification helper
// ---------------------------------------------------------------------------

type RejectReason = (u16, &'static str);

async fn verify(
    req: &ServiceRequest,
    body: &Bytes,
    state: &SigningState,
) -> Result<VerifiedSigning, RejectReason> {
    let header = |name: &str| -> Option<String> {
        req.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
    };

    let access_key = header(HEADER_ACCESS_KEY).ok_or((401, "missing access key"))?;
    let timestamp_str = header(HEADER_TIMESTAMP).ok_or((401, "missing timestamp"))?;
    let nonce = header(HEADER_NONCE).ok_or((401, "missing nonce"))?;
    let signature_hex = header(HEADER_SIGNATURE).ok_or((401, "missing signature"))?;
    let content_sha256 = header(HEADER_CONTENT_SHA256)
        .ok_or((401, "missing content sha256"))?
        .to_ascii_lowercase();

    let timestamp: i64 = timestamp_str.parse().map_err(|_| (401, "bad timestamp"))?;
    let now = chrono::Utc::now().timestamp();
    if (now - timestamp).abs() > state.skew_seconds {
        return Err((401, "timestamp out of window"));
    }

    let nonce_key = format!("{}:{}", access_key, nonce);
    if !state.nonces.check_and_insert(nonce_key) {
        return Err((401, "nonce already used"));
    }

    // Verify body digest matches the value the client signed.
    let mut h = Sha256::new();
    h.update(body);
    let actual = hmac_sig::hex_encode(&h.finalize());
    if !ct_eq(actual.as_bytes(), content_sha256.as_bytes()) {
        return Err((401, "body digest mismatch"));
    }

    // Resolve the API token + user (and decrypt the secret) on a blocking
    // worker so we don't park the async runtime on Diesel.
    let pool = state.pool.clone();
    let key = state.master_key.clone();
    let access_key_lookup = access_key.clone();

    let lookup = web::block(move || -> Result<(String, Uuid, Uuid, String), String> {
        use api_tokens::dsl as t;
        use users::dsl as u;
        let mut conn = pool.get().map_err(|e| format!("pool: {e}"))?;
        let row: ApiTokenRow = t::api_tokens
            .filter(t::access_key.eq(&access_key_lookup))
            .filter(t::status.eq("active"))
            .select(ApiTokenRow::as_select())
            .first::<ApiTokenRow>(&mut conn)
            .map_err(|e| format!("db: {e}"))?;
        let user: UserRow = u::users
            .filter(u::id.eq(row.user_id))
            .select(UserRow::as_select())
            .first::<UserRow>(&mut conn)
            .map_err(|e| format!("db: {e}"))?;
        if user.disabled {
            return Err("user disabled".into());
        }
        let secret_bytes =
            decrypt_split(&key, &row.secret_nonce, &row.secret_ciphertext)
                .map_err(|e| format!("decrypt: {e}"))?;
        let secret = String::from_utf8(secret_bytes).map_err(|e| format!("utf8: {e}"))?;
        Ok((secret, row.id, user.id, user.role))
    })
    .await;

    let (secret, token_id, user_id, role) = match lookup {
        Ok(Ok(v)) => v,
        _ => return Err((401, "invalid credentials")),
    };

    // Build the canonical request the client signed and verify.
    let signed_headers = vec![
        (HEADER_ACCESS_KEY.to_string(), access_key.clone()),
        (HEADER_CONTENT_SHA256.to_string(), content_sha256),
        (HEADER_NONCE.to_string(), nonce.clone()),
        (HEADER_TIMESTAMP.to_string(), timestamp_str.clone()),
    ];
    let input = hmac_sig::SigningInput {
        method: req.method().as_str(),
        path: req.uri().path(),
        query: req.uri().query().unwrap_or(""),
        headers: signed_headers,
        body_sha256_hex: actual.as_str(),
        timestamp,
    };
    if !hmac_sig::verify_signature(&secret, &signature_hex, &input) {
        return Err((401, "signature mismatch"));
    }

    Ok(VerifiedSigning {
        user_id,
        token_id,
        role,
    })
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// Required so the type-checker can prove `Pin<Box<...>>` paths line up.
#[allow(dead_code)]
type _StreamItem = Result<Bytes, PayloadError>;
#[allow(dead_code)]
type _AnyStream = Pin<Box<dyn futures::Stream<Item = _StreamItem>>>;
