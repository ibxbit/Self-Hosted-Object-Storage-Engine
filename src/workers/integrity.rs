//! Integrity scanner: full SHA-256 audit of every shard. Bit-rot
//! shards are flagged via `object_shards.status` and rebuilt from
//! parity using the same routine the reconciliation worker uses.

use std::sync::atomic::Ordering;

use super::reconcile::{audit, AuditResult};
use super::{WorkerError, WorkerState};

pub async fn run_once(state: &WorkerState) -> Result<AuditResult, WorkerError> {
    let pool = state.pool.clone();
    let erasure_cfg = state.erasure.clone();
    let metrics = state.metrics.clone();
    let metrics_for_task = metrics.clone();

    let report = tokio::task::spawn_blocking(move || -> Result<AuditResult, WorkerError> {
        let mut conn = pool.get().map_err(|e| WorkerError::Pool(e.to_string()))?;
        // `mark_healthy_verified = true` so the scanner records that we
        // re-validated each healthy shard's checksum in this pass.
        audit(&mut conn, &erasure_cfg, &metrics_for_task, true)
    })
    .await
    .map_err(|e| WorkerError::Task(e.to_string()))??;

    metrics
        .integrity_corruption_total
        .fetch_add(report.detected as u64, Ordering::Relaxed);

    Ok(report)
}
