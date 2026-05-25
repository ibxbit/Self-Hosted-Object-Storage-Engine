//! Observability surface: Prometheus metrics + cluster health probe.

pub mod health;
pub mod metrics;

pub use health::{classify_status, health_handler, HealthReport, HealthState};
pub use metrics::{metrics_handler, op_label, Metrics, MetricsState};
