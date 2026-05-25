//! `GET /healthz` cluster status probe.
//!
//! Status thresholds (per spec):
//!   * **healthy**  — shard availability ≥ 99 %
//!   * **degraded** — shard availability ≥ 90 %
//!   * **critical** — anything below
//!
//! `shard_availability_pct` is `healthy / total` across `object_shards`
//! rows. `zones_up` is the number of distinct zones that hold at least
//! one online `shard_nodes` row.

use std::collections::HashSet;

use actix_web::{http::StatusCode, web, HttpResponse, Responder};
use diesel::prelude::*;
use serde::Serialize;

use crate::config::topology::Topology;
use crate::db::DbPool;

#[derive(Debug, Clone, Serialize)]
pub struct HealthReport {
    pub status: String,
    pub shard_availability_pct: f64,
    pub zones_up: usize,
    pub total_zones: usize,
    pub total_shards: i64,
    pub healthy_shards: i64,
}

#[derive(Clone)]
pub struct HealthState {
    pub pool: DbPool,
    pub topology: Topology,
}

impl HealthState {
    pub fn new(pool: DbPool, topology: Topology) -> Self {
        Self { pool, topology }
    }
}

// ---------------------------------------------------------------------------
// Pure classifier
// ---------------------------------------------------------------------------

/// Decide a status string from the availability percentage.
pub fn classify_status(pct: f64) -> &'static str {
    if pct >= 99.0 {
        "healthy"
    } else if pct >= 90.0 {
        "degraded"
    } else {
        "critical"
    }
}

// ---------------------------------------------------------------------------
// DB-backed computation
// ---------------------------------------------------------------------------

fn compute(
    conn: &mut crate::db::DbConn,
    topology: &Topology,
) -> Result<HealthReport, diesel::result::Error> {
    use crate::db::schema::object_shards::dsl as os;
    use crate::db::schema::shard_nodes::dsl as sn;

    let total: i64 = os::object_shards.count().get_result(conn)?;
    let healthy: i64 = os::object_shards
        .filter(os::status.eq("healthy"))
        .count()
        .get_result(conn)?;

    let pct = if total == 0 {
        100.0
    } else {
        (healthy as f64 / total as f64) * 100.0
    };
    let pct = (pct * 100.0).round() / 100.0;

    let online_zones: Vec<String> = sn::shard_nodes
        .filter(sn::status.eq("online"))
        .select(sn::zone)
        .distinct()
        .load::<String>(conn)?;

    let total_zones = topology
        .zones
        .iter()
        .map(|z| z.name.as_str())
        .collect::<HashSet<_>>()
        .len();

    Ok(HealthReport {
        status: classify_status(pct).to_string(),
        shard_availability_pct: pct,
        zones_up: online_zones.len(),
        total_zones,
        total_shards: total,
        healthy_shards: healthy,
    })
}

// ---------------------------------------------------------------------------
// HTTP handler
// ---------------------------------------------------------------------------

pub async fn health_handler(state: web::Data<HealthState>) -> impl Responder {
    let pool = state.pool.clone();
    let topology = state.topology.clone();

    let result = web::block(move || -> Result<HealthReport, String> {
        let mut conn = pool.get().map_err(|e| e.to_string())?;
        compute(&mut conn, &topology).map_err(|e| e.to_string())
    })
    .await;

    let report = match result {
        Ok(Ok(r)) => r,
        _ => HealthReport {
            status: "critical".into(),
            shard_availability_pct: 0.0,
            zones_up: 0,
            total_zones: state.topology.zones.len(),
            total_shards: 0,
            healthy_shards: 0,
        },
    };

    let status_code = match report.status.as_str() {
        "healthy" | "degraded" => StatusCode::OK,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    };
    HttpResponse::build(status_code).json(report)
}

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.route("/healthz", web::get().to(health_handler));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_status_thresholds() {
        assert_eq!(classify_status(100.0), "healthy");
        assert_eq!(classify_status(99.0), "healthy");
        assert_eq!(classify_status(98.99), "degraded");
        assert_eq!(classify_status(90.0), "degraded");
        assert_eq!(classify_status(89.99), "critical");
        assert_eq!(classify_status(0.0), "critical");
    }

    #[test]
    fn classify_status_above_100_still_healthy() {
        // Defensive — a malformed counter should never demote.
        assert_eq!(classify_status(150.0), "healthy");
    }

    #[test]
    fn classify_status_negative_is_critical() {
        // Equally defensive — negative inputs go critical.
        assert_eq!(classify_status(-1.0), "critical");
    }

    #[test]
    fn classify_status_just_below_healthy_cutoff_is_degraded() {
        // 98.999... is below the 99.0 cutoff.
        let nearly = 99.0_f64.next_down();
        assert_eq!(classify_status(nearly), "degraded");
    }

    #[test]
    fn classify_status_just_below_degraded_cutoff_is_critical() {
        let nearly = 90.0_f64.next_down();
        assert_eq!(classify_status(nearly), "critical");
    }

    #[test]
    fn report_serialises_with_required_fields() {
        let r = HealthReport {
            status: "healthy".into(),
            shard_availability_pct: 99.5,
            zones_up: 2,
            total_zones: 2,
            total_shards: 12,
            healthy_shards: 12,
        };
        let v = serde_json::to_value(&r).unwrap();
        for f in [
            "status",
            "shard_availability_pct",
            "zones_up",
            "total_zones",
            "total_shards",
            "healthy_shards",
        ] {
            assert!(v.get(f).is_some(), "missing field {f}");
        }
        assert_eq!(v["status"], "healthy");
        assert_eq!(v["zones_up"], 2);
    }
}
