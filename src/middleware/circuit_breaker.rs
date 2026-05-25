//! Per-route-group sliding-window circuit breaker.
//!
//! State machine:
//!   * **Closed**: requests pass through; outcomes feed a sliding window.
//!     When `failures / (successes + failures)` exceeds the configured
//!     `error_rate` (and the window contains at least `min_samples`
//!     observations), the breaker trips to **Open**.
//!   * **Open**: every request is rejected with `503` and a `Retry-After`
//!     header. After `cooldown` elapses, the breaker transitions to
//!     **HalfOpen**.
//!   * **HalfOpen**: a single probe request is admitted. Success closes
//!     the breaker (window cleared); failure re-opens it for another
//!     cooldown.

use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use actix_web::body::EitherBody;
use actix_web::dev::{
    forward_ready, Service, ServiceRequest, ServiceResponse, Transform,
};
use actix_web::{Error, HttpResponse};
use futures::future::{ok, LocalBoxFuture, Ready};

use crate::config::AppConfig;
use crate::middleware::rbac::RouteGroup;

// ---------------------------------------------------------------------------
// State machine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum BreakerStateEnum {
    Closed,
    Open { until: Instant },
    HalfOpen,
}

#[derive(Debug)]
struct GroupState {
    state: BreakerStateEnum,
    successes: VecDeque<Instant>,
    failures: VecDeque<Instant>,
    probe_in_flight: bool,
}

impl GroupState {
    fn fresh() -> Self {
        Self {
            state: BreakerStateEnum::Closed,
            successes: VecDeque::new(),
            failures: VecDeque::new(),
            probe_in_flight: false,
        }
    }
}

/// Result of `try_admit`.
#[derive(Debug, Clone, Copy)]
enum Admit {
    Allow { is_probe: bool },
    Reject { retry_after: Duration },
}

#[derive(Clone)]
pub struct BreakerState {
    inner: Arc<Mutex<HashMap<RouteGroup, GroupState>>>,
    threshold: f64,
    window: Duration,
    cooldown: Duration,
    min_samples: usize,
}

impl BreakerState {
    pub fn new(
        threshold: f64,
        window: Duration,
        cooldown: Duration,
        min_samples: usize,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            threshold,
            window,
            cooldown,
            min_samples: min_samples.max(1),
        }
    }

    pub fn from_config(cfg: &AppConfig) -> Self {
        Self::new(
            cfg.rate_limit.circuit_breaker_error_rate,
            Duration::from_secs(cfg.rate_limit.circuit_breaker_window_seconds),
            Duration::from_secs(cfg.rate_limit.circuit_breaker_cooldown_seconds),
            10,
        )
    }

    fn try_admit(&self, group: RouteGroup) -> Admit {
        let mut m = self.inner.lock().expect("breaker mutex poisoned");
        let now = Instant::now();
        let g = m.entry(group).or_insert_with(GroupState::fresh);
        match g.state {
            BreakerStateEnum::Closed => Admit::Allow { is_probe: false },
            BreakerStateEnum::Open { until } => {
                if now >= until {
                    g.state = BreakerStateEnum::HalfOpen;
                    g.probe_in_flight = true;
                    Admit::Allow { is_probe: true }
                } else {
                    Admit::Reject {
                        retry_after: until - now,
                    }
                }
            }
            BreakerStateEnum::HalfOpen => {
                if !g.probe_in_flight {
                    g.probe_in_flight = true;
                    Admit::Allow { is_probe: true }
                } else {
                    Admit::Reject {
                        retry_after: Duration::from_secs(1),
                    }
                }
            }
        }
    }

    fn record(&self, group: RouteGroup, was_probe: bool, success: bool) {
        let mut m = self.inner.lock().expect("breaker mutex poisoned");
        let now = Instant::now();
        let g = m.entry(group).or_insert_with(GroupState::fresh);

        // Trim outside-window observations.
        let cutoff = now.checked_sub(self.window).unwrap_or(now);
        while g.successes.front().map(|t| *t < cutoff).unwrap_or(false) {
            g.successes.pop_front();
        }
        while g.failures.front().map(|t| *t < cutoff).unwrap_or(false) {
            g.failures.pop_front();
        }

        if was_probe {
            g.probe_in_flight = false;
            if success {
                g.state = BreakerStateEnum::Closed;
                g.successes.clear();
                g.failures.clear();
            } else {
                g.state = BreakerStateEnum::Open {
                    until: now + self.cooldown,
                };
            }
            return;
        }

        if success {
            g.successes.push_back(now);
        } else {
            g.failures.push_back(now);
        }

        if matches!(g.state, BreakerStateEnum::Closed) {
            let total = g.successes.len() + g.failures.len();
            if total >= self.min_samples {
                let rate = g.failures.len() as f64 / total as f64;
                if rate >= self.threshold {
                    g.state = BreakerStateEnum::Open {
                        until: now + self.cooldown,
                    };
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Path → RouteGroup classifier
// ---------------------------------------------------------------------------

/// Best-effort classification of an incoming path into a [`RouteGroup`].
/// The breaker only needs coarse buckets, not exact route matches.
pub fn classify_path(path: &str) -> RouteGroup {
    if path == "/healthz" {
        return RouteGroup::Health;
    }
    if path == "/metrics" {
        return RouteGroup::Metrics;
    }
    if path.starts_with("/v1/auth") {
        return RouteGroup::Auth;
    }
    if path.starts_with("/v1/tokens") {
        return RouteGroup::Tokens;
    }
    if path.starts_with("/v1/admin/users") {
        return RouteGroup::AdminUsers;
    }
    if path.starts_with("/v1/admin/audit") {
        return RouteGroup::AuditLog;
    }
    if path.starts_with("/v1/admin") {
        return RouteGroup::AdminConfig;
    }
    if path.starts_with("/v1/buckets") {
        return RouteGroup::BucketsCrud;
    }
    RouteGroup::ObjectsCrud
}

// ---------------------------------------------------------------------------
// Middleware: Transform + Service
// ---------------------------------------------------------------------------

pub struct CircuitBreaker {
    state: Rc<BreakerState>,
}

impl CircuitBreaker {
    pub fn new(state: BreakerState) -> Self {
        Self {
            state: Rc::new(state),
        }
    }
}

impl<S, B> Transform<S, ServiceRequest> for CircuitBreaker
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Transform = CircuitBreakerMiddleware<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ok(CircuitBreakerMiddleware {
            service: Rc::new(service),
            state: self.state.clone(),
        })
    }
}

pub struct CircuitBreakerMiddleware<S> {
    service: Rc<S>,
    state: Rc<BreakerState>,
}

impl<S, B> Service<ServiceRequest> for CircuitBreakerMiddleware<S>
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
        let group = classify_path(req.path());
        Box::pin(async move {
            match state.try_admit(group) {
                Admit::Allow { is_probe } => {
                    let res = svc.call(req).await?;
                    let success = res.status().as_u16() < 500;
                    state.record(group, is_probe, success);
                    Ok(res.map_into_left_body())
                }
                Admit::Reject { retry_after } => {
                    let secs = retry_after.as_secs().max(1);
                    let resp = HttpResponse::ServiceUnavailable()
                        .insert_header(("Retry-After", secs.to_string()))
                        .json(serde_json::json!({
                            "error": "circuit_open",
                            "message": "circuit breaker is open for this route group",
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

    fn cfg(threshold: f64, min: usize) -> BreakerState {
        BreakerState::new(
            threshold,
            Duration::from_secs(60),
            Duration::from_millis(50),
            min,
        )
    }

    #[test]
    fn closed_when_under_threshold() {
        let b = cfg(0.5, 4);
        for _ in 0..3 {
            assert!(matches!(
                b.try_admit(RouteGroup::ObjectsCrud),
                Admit::Allow { .. }
            ));
            b.record(RouteGroup::ObjectsCrud, false, true);
        }
    }

    #[test]
    fn opens_after_threshold_then_recovers_via_probe() {
        let b = cfg(0.5, 4);
        // 4 failures -> rate = 1.0 -> open
        for _ in 0..4 {
            assert!(matches!(
                b.try_admit(RouteGroup::ObjectsCrud),
                Admit::Allow { .. }
            ));
            b.record(RouteGroup::ObjectsCrud, false, false);
        }
        assert!(matches!(
            b.try_admit(RouteGroup::ObjectsCrud),
            Admit::Reject { .. }
        ));
        // Wait for cooldown.
        std::thread::sleep(Duration::from_millis(75));
        // Probe is admitted.
        let admit = b.try_admit(RouteGroup::ObjectsCrud);
        assert!(matches!(admit, Admit::Allow { is_probe: true }));
        // Successful probe closes the breaker.
        b.record(RouteGroup::ObjectsCrud, true, true);
        assert!(matches!(
            b.try_admit(RouteGroup::ObjectsCrud),
            Admit::Allow { is_probe: false }
        ));
    }

    #[test]
    fn classify_path_buckets() {
        assert_eq!(classify_path("/v1/auth/login"), RouteGroup::Auth);
        assert_eq!(classify_path("/v1/tokens"), RouteGroup::Tokens);
        assert_eq!(classify_path("/v1/admin/users/x"), RouteGroup::AdminUsers);
        assert_eq!(classify_path("/v1/admin/config"), RouteGroup::AdminConfig);
        assert_eq!(classify_path("/v1/admin/audit"), RouteGroup::AuditLog);
        assert_eq!(classify_path("/v1/buckets/b"), RouteGroup::BucketsCrud);
        assert_eq!(classify_path("/v1/some/object/key"), RouteGroup::ObjectsCrud);
        assert_eq!(classify_path("/healthz"), RouteGroup::Health);
        assert_eq!(classify_path("/metrics"), RouteGroup::Metrics);
    }

    #[test]
    fn min_samples_prevents_premature_open() {
        let b = cfg(0.5, 10);
        // 4 failures with min_samples=10 must NOT open the breaker yet.
        for _ in 0..4 {
            assert!(matches!(
                b.try_admit(RouteGroup::ObjectsCrud),
                Admit::Allow { .. }
            ));
            b.record(RouteGroup::ObjectsCrud, false, false);
        }
        assert!(matches!(
            b.try_admit(RouteGroup::ObjectsCrud),
            Admit::Allow { .. }
        ));
    }

    #[test]
    fn route_groups_have_independent_state() {
        let b = cfg(0.5, 4);
        for _ in 0..4 {
            b.try_admit(RouteGroup::ObjectsCrud);
            b.record(RouteGroup::ObjectsCrud, false, false);
        }
        // ObjectsCrud is now Open.
        assert!(matches!(
            b.try_admit(RouteGroup::ObjectsCrud),
            Admit::Reject { .. }
        ));
        // BucketsCrud is independent — still Closed.
        assert!(matches!(
            b.try_admit(RouteGroup::BucketsCrud),
            Admit::Allow { is_probe: false }
        ));
    }

    #[test]
    fn failed_probe_re_opens_breaker() {
        let b = cfg(0.5, 4);
        // Drive open.
        for _ in 0..4 {
            b.try_admit(RouteGroup::ObjectsCrud);
            b.record(RouteGroup::ObjectsCrud, false, false);
        }
        std::thread::sleep(Duration::from_millis(75));
        // First post-cooldown probe is admitted.
        let admit = b.try_admit(RouteGroup::ObjectsCrud);
        assert!(matches!(admit, Admit::Allow { is_probe: true }));
        // Probe fails — breaker re-opens.
        b.record(RouteGroup::ObjectsCrud, true, false);
        assert!(matches!(
            b.try_admit(RouteGroup::ObjectsCrud),
            Admit::Reject { .. }
        ));
    }

    #[test]
    fn half_open_blocks_concurrent_probes() {
        let b = cfg(0.5, 4);
        for _ in 0..4 {
            b.try_admit(RouteGroup::ObjectsCrud);
            b.record(RouteGroup::ObjectsCrud, false, false);
        }
        std::thread::sleep(Duration::from_millis(75));
        // First probe is in flight.
        let _ = b.try_admit(RouteGroup::ObjectsCrud);
        // A second concurrent admission attempt is rejected — only one
        // probe at a time crosses HalfOpen.
        assert!(matches!(
            b.try_admit(RouteGroup::ObjectsCrud),
            Admit::Reject { .. }
        ));
    }

    #[test]
    fn min_samples_floor_is_one() {
        // BreakerState::new clamps min_samples to >=1 to avoid
        // divide-by-zero / always-open behavior.
        let b = BreakerState::new(0.5, Duration::from_secs(60), Duration::from_millis(10), 0);
        // After one failure (which now meets min_samples=1), rate=1.0 -> open.
        b.try_admit(RouteGroup::ObjectsCrud);
        b.record(RouteGroup::ObjectsCrud, false, false);
        assert!(matches!(
            b.try_admit(RouteGroup::ObjectsCrud),
            Admit::Reject { .. }
        ));
    }
}
