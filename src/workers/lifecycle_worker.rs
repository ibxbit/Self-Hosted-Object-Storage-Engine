//! Periodic lifecycle expiration worker. Delegates to
//! [`crate::services::lifecycle::apply_all`].

use std::sync::atomic::Ordering;

use crate::services::lifecycle::{self, LifecycleReport};

use super::{WorkerError, WorkerState};

pub async fn run_once(state: &WorkerState) -> Result<LifecycleReport, WorkerError> {
    let pool = state.pool.clone();
    let metrics = state.metrics.clone();

    let report = tokio::task::spawn_blocking(move || -> Result<LifecycleReport, WorkerError> {
        let mut conn = pool.get().map_err(|e| WorkerError::Pool(e.to_string()))?;
        lifecycle::apply_all(&mut conn).map_err(|e| WorkerError::Lifecycle(e.to_string()))
    })
    .await
    .map_err(|e| WorkerError::Task(e.to_string()))??;

    metrics
        .lifecycle_expirations_total
        .fetch_add(report.objects_expired as u64, Ordering::Relaxed);

    Ok(report)
}
