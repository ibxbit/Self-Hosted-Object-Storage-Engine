//! Per-request latency, request-count, and error-count instrumentation.
//!
//! Operates on the [`crate::observability::metrics::Metrics`] registry
//! shared with the `/metrics` exposition handler. The op-label is
//! derived from [`crate::observability::metrics::op_label`] so a busy
//! cluster doesn't blow up Prometheus cardinality.

use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

use actix_web::dev::{
    forward_ready, Service, ServiceRequest, ServiceResponse, Transform,
};
use actix_web::Error;
use futures::future::{ok, LocalBoxFuture, Ready};

use crate::observability::metrics::{op_label, Metrics};

pub struct Latency {
    metrics: Arc<Metrics>,
}

impl Latency {
    pub fn new(metrics: Arc<Metrics>) -> Self {
        Self { metrics }
    }
}

impl<S, B> Transform<S, ServiceRequest> for Latency
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Transform = LatencyMiddleware<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ok(LatencyMiddleware {
            service: Rc::new(service),
            metrics: self.metrics.clone(),
        })
    }
}

pub struct LatencyMiddleware<S> {
    service: Rc<S>,
    metrics: Arc<Metrics>,
}

impl<S, B> Service<ServiceRequest> for LatencyMiddleware<S>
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
        let metrics = self.metrics.clone();
        let op = op_label(req.path());
        let start = Instant::now();

        Box::pin(async move {
            let res = svc.call(req).await?;
            let elapsed = start.elapsed().as_secs_f64();
            metrics
                .request_latency_seconds
                .with_label_values(&[op.as_str()])
                .observe(elapsed);
            metrics
                .requests_total
                .with_label_values(&[op.as_str()])
                .inc();
            if res.status().as_u16() >= 400 {
                metrics
                    .errors_total
                    .with_label_values(&[op.as_str()])
                    .inc();
            }
            Ok(res)
        })
    }
}
