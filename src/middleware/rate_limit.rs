//! Per-token-bucket rate limiter.
//!
//! State lives entirely in-process (no Redis or other external store).
//! The bucket key is, in priority order:
//!   1. The verified API token id when the request was HMAC-signed.
//!   2. The verified user id when the request carries a Bearer JWT.
//!   3. The peer IP for unauthenticated traffic.
//!
//! Capacity equals `rate_limit.requests_per_minute` and refills smoothly
//! at `requests_per_minute / 60` tokens per second.

use std::collections::HashMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use actix_web::body::EitherBody;
use actix_web::dev::{
    forward_ready, Service, ServiceRequest, ServiceResponse, Transform,
};
use actix_web::{Error, HttpMessage, HttpResponse};
use futures::future::{ok, LocalBoxFuture, Ready};

use crate::config::AppConfig;
use crate::middleware::auth::VerifiedJwt;
use crate::middleware::signing::VerifiedSigning;

// ---------------------------------------------------------------------------
// Token bucket
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct TokenBucket {
    capacity: f64,
    refill_per_sec: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(capacity: f64, refill_per_sec: f64) -> Self {
        Self {
            capacity,
            refill_per_sec,
            tokens: capacity,
            last_refill: Instant::now(),
        }
    }

    /// Try to consume one token. Returns `Ok(())` on success or
    /// `Err(retry_after)` indicating the wait until enough tokens accrue.
    fn try_consume_one(&mut self) -> Result<(), Duration> {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        self.last_refill = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            let needed = 1.0 - self.tokens;
            let secs = if self.refill_per_sec > 0.0 {
                needed / self.refill_per_sec
            } else {
                60.0
            };
            Err(Duration::from_secs_f64(secs.max(1.0)))
        }
    }
}

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct LimiterState {
    capacity: f64,
    refill_per_sec: f64,
    buckets: Arc<Mutex<HashMap<String, TokenBucket>>>,
}

impl LimiterState {
    pub fn new(requests_per_minute: u32) -> Self {
        let rpm = requests_per_minute as f64;
        Self {
            capacity: rpm.max(1.0),
            refill_per_sec: (rpm / 60.0).max(1.0 / 60.0),
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn from_config(cfg: &AppConfig) -> Self {
        Self::new(cfg.rate_limit.requests_per_minute)
    }

    fn check(&self, key: &str) -> Result<(), Duration> {
        let mut map = self.buckets.lock().expect("limiter mutex poisoned");
        let bucket = map
            .entry(key.to_string())
            .or_insert_with(|| TokenBucket::new(self.capacity, self.refill_per_sec));
        bucket.try_consume_one()
    }
}

fn limit_key(req: &ServiceRequest) -> String {
    {
        let ext = req.extensions();
        if let Some(s) = ext.get::<VerifiedSigning>() {
            return format!("token:{}", s.token_id);
        }
        if let Some(j) = ext.get::<VerifiedJwt>() {
            return format!("user:{}", j.user_id);
        }
    }
    if let Some(addr) = req.peer_addr() {
        return format!("ip:{}", addr.ip());
    }
    "anon".to_string()
}

// ---------------------------------------------------------------------------
// Middleware: Transform + Service
// ---------------------------------------------------------------------------

pub struct RateLimit {
    state: Rc<LimiterState>,
}

impl RateLimit {
    pub fn new(state: LimiterState) -> Self {
        Self {
            state: Rc::new(state),
        }
    }
}

impl<S, B> Transform<S, ServiceRequest> for RateLimit
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Transform = RateLimitMiddleware<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ok(RateLimitMiddleware {
            service: Rc::new(service),
            state: self.state.clone(),
        })
    }
}

pub struct RateLimitMiddleware<S> {
    service: Rc<S>,
    state: Rc<LimiterState>,
}

impl<S, B> Service<ServiceRequest> for RateLimitMiddleware<S>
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
            let key = limit_key(&req);
            match state.check(&key) {
                Ok(()) => Ok(svc.call(req).await?.map_into_left_body()),
                Err(retry) => {
                    let secs = retry.as_secs().max(1);
                    let resp = HttpResponse::TooManyRequests()
                        .insert_header(("Retry-After", secs.to_string()))
                        .json(serde_json::json!({
                            "error": "rate_limited",
                            "message": "request quota exceeded",
                            "retry_after_secs": secs,
                        }));
                    Ok(req.into_response(resp).map_into_right_body())
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_refills_over_time() {
        let mut b = TokenBucket::new(2.0, 1.0);
        assert!(b.try_consume_one().is_ok());
        assert!(b.try_consume_one().is_ok());
        let err = b.try_consume_one().unwrap_err();
        assert!(err >= Duration::from_secs(1));
    }

    #[test]
    fn limiter_keys_isolate_buckets() {
        let s = LimiterState::new(2);
        // 2 rpm -> capacity 2; first two for key A succeed, third throttles.
        assert!(s.check("a").is_ok());
        assert!(s.check("a").is_ok());
        assert!(s.check("a").is_err());
        // Key B is independent.
        assert!(s.check("b").is_ok());
    }

    #[test]
    fn bucket_does_not_overfill_above_capacity() {
        let mut b = TokenBucket::new(2.0, 100.0);
        // Drain to 0.
        assert!(b.try_consume_one().is_ok());
        assert!(b.try_consume_one().is_ok());
        // Wait long enough for refill to vastly exceed capacity, then
        // confirm the bucket still tops out at 2.
        std::thread::sleep(Duration::from_millis(50));
        // After sleep, refill = ~5 tokens (50ms * 100/sec) but capped at 2.
        assert!(b.try_consume_one().is_ok());
        assert!(b.try_consume_one().is_ok());
        // Third consume must fail — capacity is 2, not "previous tokens
        // + idle accrual".
        assert!(b.try_consume_one().is_err());
    }

    #[test]
    fn retry_after_is_at_least_one_second_floor() {
        let mut b = TokenBucket::new(1.0, 1.0);
        b.try_consume_one().unwrap();
        let err = b.try_consume_one().unwrap_err();
        // The implementation enforces a 1-second floor on the
        // Retry-After value so clients always get a usable wait hint.
        assert!(err >= Duration::from_secs(1));
    }

    #[test]
    fn limiter_capacity_floor_is_one() {
        // requests_per_minute = 0 must NOT divide-by-zero or hand out
        // zero-capacity buckets. The constructor floors at 1.
        let s = LimiterState::new(0);
        assert!(s.check("anyone").is_ok());
    }

    #[test]
    fn limiter_distinct_keys_have_independent_capacity() {
        let s = LimiterState::new(1);
        assert!(s.check("a").is_ok());
        assert!(s.check("a").is_err());
        assert!(s.check("b").is_ok());
        assert!(s.check("b").is_err());
        assert!(s.check("c").is_ok());
    }
}
