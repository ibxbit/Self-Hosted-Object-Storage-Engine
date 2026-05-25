//! Periodic hot/cold tier classifier worker. Delegates to
//! [`crate::services::tiering::apply_all`].

use std::sync::atomic::Ordering;

use crate::services::tiering::{self, TierReport};

use super::{WorkerError, WorkerState};

pub async fn run_once(state: &WorkerState) -> Result<TierReport, WorkerError> {
    let pool = state.pool.clone();
    let policy = state.tiering_policy;
    let metrics = state.metrics.clone();

    let report = tokio::task::spawn_blocking(move || -> Result<TierReport, WorkerError> {
        let mut conn = pool.get().map_err(|e| WorkerError::Pool(e.to_string()))?;
        tiering::apply_all(&mut conn, policy).map_err(|e| WorkerError::Tiering(e.to_string()))
    })
    .await
    .map_err(|e| WorkerError::Task(e.to_string()))??;

    let changed = (report.promoted_to_hot + report.demoted_to_cold) as u64;
    metrics.tier_changes_total.fetch_add(changed, Ordering::Relaxed);

    Ok(report)
}
