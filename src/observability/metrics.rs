//! Prometheus metrics surface.
//!
//! All collectors are owned by a single [`Metrics`] struct so the
//! latency middleware, the workers, and the `/metrics` handler can
//! share the same registry without each module redefining its own.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use actix_web::{web, HttpResponse, Responder};
use diesel::prelude::*;
use diesel::sql_types::BigInt;
use prometheus::{
    Encoder, HistogramOpts, HistogramVec, IntCounterVec, IntGauge, Opts, Registry,
    TextEncoder,
};

use crate::db::{DbConn, DbPool};
use crate::workers::WorkerMetrics;

// ---------------------------------------------------------------------------
// Metrics container
// ---------------------------------------------------------------------------

pub struct Metrics {
    pub registry: Registry,
    pub objects_total: IntGauge,
    pub bytes_stored: IntGauge,
    pub requests_total: IntCounterVec,
    pub errors_total: IntCounterVec,
    pub shard_repairs_total: IntGauge,
    pub request_latency_seconds: HistogramVec,
}

impl Metrics {
    pub fn new() -> prometheus::Result<Self> {
        let registry = Registry::new();

        let objects_total = IntGauge::with_opts(Opts::new(
            "vaultmesh_objects_total",
            "Active objects currently stored",
        ))?;
        registry.register(Box::new(objects_total.clone()))?;

        let bytes_stored = IntGauge::with_opts(Opts::new(
            "vaultmesh_bytes_stored",
            "Sum of stored bytes across all active objects",
        ))?;
        registry.register(Box::new(bytes_stored.clone()))?;

        let requests_total = IntCounterVec::new(
            Opts::new(
                "vaultmesh_requests_total",
                "Requests served, labelled by operation family",
            ),
            &["op"],
        )?;
        registry.register(Box::new(requests_total.clone()))?;

        let errors_total = IntCounterVec::new(
            Opts::new(
                "vaultmesh_errors_total",
                "Responses with status >= 400, labelled by operation family",
            ),
            &["op"],
        )?;
        registry.register(Box::new(errors_total.clone()))?;

        let shard_repairs_total = IntGauge::with_opts(Opts::new(
            "vaultmesh_shard_repairs_total",
            "Total shard repairs performed since process start",
        ))?;
        registry.register(Box::new(shard_repairs_total.clone()))?;

        let request_latency_seconds = HistogramVec::new(
            HistogramOpts::new(
                "vaultmesh_request_latency_seconds",
                "Request latency in seconds — query p95 via histogram_quantile",
            )
            .buckets(vec![
                0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
                30.0,
            ]),
            &["op"],
        )?;
        registry.register(Box::new(request_latency_seconds.clone()))?;

        Ok(Self {
            registry,
            objects_total,
            bytes_stored,
            requests_total,
            errors_total,
            shard_repairs_total,
            request_latency_seconds,
        })
    }

    /// Encode the current snapshot as a UTF-8 Prometheus exposition.
    pub fn gather(&self) -> String {
        let mfs = self.registry.gather();
        let encoder = TextEncoder::new();
        let mut buf = Vec::new();
        let _ = encoder.encode(&mfs, &mut buf);
        String::from_utf8(buf).unwrap_or_default()
    }

    /// Mirror the in-process worker counters into the prometheus
    /// gauges. Called immediately before each `/metrics` scrape.
    pub fn sync_from_workers(&self, wm: &WorkerMetrics) {
        self.shard_repairs_total
            .set(wm.shard_repair_total.load(Ordering::Relaxed) as i64);
    }

    /// Refresh the cluster-wide aggregates from PostgreSQL.
    pub fn refresh_from_db(&self, conn: &mut DbConn) -> QueryResult<()> {
        let row: AggregatesRow = diesel::sql_query(
            "SELECT \
              COUNT(*)::bigint               AS objects, \
              COALESCE(SUM(size_bytes), 0)::bigint AS bytes \
             FROM objects WHERE status = 'active'",
        )
        .get_result::<AggregatesRow>(conn)?;
        self.objects_total.set(row.objects);
        self.bytes_stored.set(row.bytes);
        Ok(())
    }
}

#[derive(diesel::QueryableByName)]
struct AggregatesRow {
    #[diesel(sql_type = BigInt)]
    objects: i64,
    #[diesel(sql_type = BigInt)]
    bytes: i64,
}

// ---------------------------------------------------------------------------
// Shared state for the metrics handler + middleware
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct MetricsState {
    pub metrics: Arc<Metrics>,
    pub worker_metrics: WorkerMetrics,
    pub pool: DbPool,
}

impl MetricsState {
    pub fn new(
        pool: DbPool,
        worker_metrics: WorkerMetrics,
    ) -> Result<Self, prometheus::Error> {
        Ok(Self {
            metrics: Arc::new(Metrics::new()?),
            worker_metrics,
            pool,
        })
    }
}

/// `GET /metrics` — Prometheus exposition.
pub async fn metrics_handler(state: web::Data<MetricsState>) -> impl Responder {
    let pool = state.pool.clone();
    let m = state.metrics.clone();
    let wm = state.worker_metrics.clone();

    let body = web::block(move || -> String {
        if let Ok(mut conn) = pool.get() {
            let _ = m.refresh_from_db(&mut conn);
        }
        m.sync_from_workers(&wm);
        m.gather()
    })
    .await
    .unwrap_or_default();

    HttpResponse::Ok()
        .content_type("text/plain; version=0.0.4")
        .body(body)
}

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.route("/metrics", web::get().to(metrics_handler));
}

// ---------------------------------------------------------------------------
// Helpers shared with the latency middleware
// ---------------------------------------------------------------------------

/// Coarse op label derived from the request path. Stable across all
/// per-bucket / per-key URLs so we don't explode label cardinality.
pub fn op_label(path: &str) -> String {
    if path == "/metrics" {
        return "metrics".into();
    }
    if path == "/healthz" {
        return "healthz".into();
    }
    let mut segs = path.split('/').filter(|s| !s.is_empty());
    let first = segs.next();
    if first == Some("v1") {
        segs.next().map(|s| s.to_string()).unwrap_or_else(|| "v1".into())
    } else {
        first.map(|s| s.to_string()).unwrap_or_else(|| "root".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn op_label_buckets_known_paths() {
        assert_eq!(op_label("/metrics"), "metrics");
        assert_eq!(op_label("/healthz"), "healthz");
        assert_eq!(op_label("/v1/buckets"), "buckets");
        assert_eq!(op_label("/v1/buckets/my-bucket"), "buckets");
        assert_eq!(op_label("/v1/objects/b/my/key"), "objects");
        assert_eq!(op_label("/v1/auth/login"), "auth");
        assert_eq!(op_label("/v1/admin/config"), "admin");
        assert_eq!(op_label("/"), "root");
    }

    #[test]
    fn metrics_round_trip_exposition() {
        let m = Metrics::new().unwrap();
        m.objects_total.set(7);
        m.bytes_stored.set(123);
        m.requests_total.with_label_values(&["objects"]).inc();
        m.errors_total.with_label_values(&["objects"]).inc();
        m.shard_repairs_total.set(2);
        // The prometheus crate only exports a `*Vec` metric family
        // once at least one labelled instance exists; observe a
        // sample on the histogram so it appears in the gather output.
        m.request_latency_seconds
            .with_label_values(&["objects"])
            .observe(0.001);
        let body = m.gather();
        assert!(body.contains("vaultmesh_objects_total 7"));
        assert!(body.contains("vaultmesh_bytes_stored 123"));
        assert!(body.contains("vaultmesh_requests_total"));
        assert!(body.contains("vaultmesh_errors_total"));
        assert!(body.contains("vaultmesh_shard_repairs_total 2"));
        assert!(body.contains("vaultmesh_request_latency_seconds"));
    }

    #[test]
    fn op_label_handles_unusual_paths() {
        // Empty / `/` => "root".
        assert_eq!(op_label(""), "root");
        assert_eq!(op_label("/"), "root");
        // Non-/v1 prefix => first segment.
        assert_eq!(op_label("/api/something"), "api");
        // /v1 alone => "v1" (no second segment).
        assert_eq!(op_label("/v1"), "v1");
        // Trailing-slash variants must produce the same label.
        assert_eq!(op_label("/v1/buckets/"), "buckets");
    }

    #[test]
    fn op_label_does_not_explode_cardinality_per_bucket() {
        // 1000 distinct bucket names must collapse to a single label.
        let mut labels = std::collections::HashSet::new();
        for i in 0..1000 {
            labels.insert(op_label(&format!("/v1/buckets/bkt-{i}")));
        }
        assert_eq!(labels.len(), 1);
    }

    #[test]
    fn metrics_help_lines_are_present() {
        let m = Metrics::new().unwrap();
        // Materialise every labelled metric family — the prometheus
        // crate withholds HELP/TYPE for a `*Vec` until it has at least
        // one labelled child. We touch them with an arbitrary "_init"
        // label so the exposition emits the documentation lines.
        m.requests_total.with_label_values(&["_init"]).inc_by(0);
        m.errors_total.with_label_values(&["_init"]).inc_by(0);
        m.request_latency_seconds
            .with_label_values(&["_init"])
            .observe(0.0);

        let body = m.gather();
        for series in [
            "vaultmesh_objects_total",
            "vaultmesh_bytes_stored",
            "vaultmesh_requests_total",
            "vaultmesh_errors_total",
            "vaultmesh_shard_repairs_total",
            "vaultmesh_request_latency_seconds",
        ] {
            assert!(
                body.contains(&format!("# HELP {series}")),
                "missing HELP for {series}"
            );
            assert!(
                body.contains(&format!("# TYPE {series}")),
                "missing TYPE for {series}"
            );
        }
    }
}
