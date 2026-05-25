//! Tokio scheduler — one task per job, gated by a `pg_advisory_lock`.
//!
//! Each task wakes on its `tokio::time::interval` cadence, tries to
//! acquire the per-job advisory lock; on success runs the job and
//! releases the lock; otherwise skips this tick (another process is
//! already running this job).
//!
//! Shutdown is signalled by an `Arc<AtomicBool>`. Jobs check it at
//! every tick; in-flight blocking work runs to completion (the
//! `tokio::task::spawn_blocking` payload is not cancellable) — the loop
//! exits at the next checkpoint.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio::time::{interval, MissedTickBehavior};
use tracing::{error, info, warn};

use super::{
    integrity, lifecycle_worker, reconcile, release_advisory_lock, tier_worker,
    try_advisory_lock, WorkerError, WorkerState, LOCK_INTEGRITY, LOCK_LIFECYCLE,
    LOCK_RECONCILE, LOCK_TIER,
};

/// Spawn all four worker tasks. Returns the join handles.
pub fn spawn_jobs(
    state: WorkerState,
    shutdown: Arc<AtomicBool>,
) -> Vec<JoinHandle<()>> {
    let mut handles = Vec::with_capacity(4);

    handles.push(tokio::spawn(run_loop(
        "reconcile",
        LOCK_RECONCILE,
        state.intervals.reconcile,
        state.clone(),
        shutdown.clone(),
        |st| async move {
            reconcile::run_once(&st)
                .await
                .map(|r| format!("repaired {} shards", r.repaired))
        },
    )));
    handles.push(tokio::spawn(run_loop(
        "integrity",
        LOCK_INTEGRITY,
        state.intervals.integrity,
        state.clone(),
        shutdown.clone(),
        |st| async move {
            integrity::run_once(&st)
                .await
                .map(|r| format!("audited; {} corruptions detected, {} repaired", r.detected, r.repaired))
        },
    )));
    handles.push(tokio::spawn(run_loop(
        "lifecycle",
        LOCK_LIFECYCLE,
        state.intervals.lifecycle,
        state.clone(),
        shutdown.clone(),
        |st| async move {
            lifecycle_worker::run_once(&st)
                .await
                .map(|r| format!("expired {} objects across {} buckets", r.objects_expired, r.buckets_scanned))
        },
    )));
    handles.push(tokio::spawn(run_loop(
        "tier",
        LOCK_TIER,
        state.intervals.tier,
        state.clone(),
        shutdown.clone(),
        |st| async move {
            tier_worker::run_once(&st)
                .await
                .map(|r| format!("scanned {}; +{} hot, +{} cold", r.scanned, r.promoted_to_hot, r.demoted_to_cold))
        },
    )));

    handles
}

/// Generic interval-loop wrapper.
async fn run_loop<F, Fut>(
    name: &'static str,
    lock_key: i64,
    period: Duration,
    state: WorkerState,
    shutdown: Arc<AtomicBool>,
    mut runner: F,
) where
    F: FnMut(WorkerState) -> Fut + Send + 'static,
    Fut: Future<Output = Result<String, WorkerError>> + Send,
{
    let mut iv = interval(period);
    iv.set_missed_tick_behavior(MissedTickBehavior::Skip);
    // The first tick fires immediately; treat it as the warm-up tick so
    // we don't run all four jobs simultaneously on boot.
    iv.tick().await;
    info!(job = name, period_secs = period.as_secs(), "worker started");

    loop {
        tokio::select! {
            _ = iv.tick() => {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                match try_run_once(name, lock_key, state.clone(), &mut runner).await {
                    Ok(Some(summary)) => info!(job = name, %summary, "tick complete"),
                    Ok(None) => info!(job = name, "tick skipped — another process holds the lock"),
                    Err(e) => error!(job = name, error = %e, "tick failed"),
                }
            }
            _ = wait_shutdown(&shutdown) => {
                break;
            }
        }
    }
    info!(job = name, "worker exiting");
}

async fn try_run_once<F, Fut>(
    job: &str,
    lock_key: i64,
    state: WorkerState,
    runner: &mut F,
) -> Result<Option<String>, WorkerError>
where
    F: FnMut(WorkerState) -> Fut + Send,
    Fut: Future<Output = Result<String, WorkerError>> + Send,
{
    // Acquire the advisory lock on a borrowed connection.
    let pool = state.pool.clone();
    let acquired = tokio::task::spawn_blocking(move || -> Result<bool, WorkerError> {
        let mut conn = pool.get().map_err(|e| WorkerError::Pool(e.to_string()))?;
        try_advisory_lock(&mut conn, lock_key).map_err(WorkerError::from)
    })
    .await
    .map_err(|e| WorkerError::Task(e.to_string()))??;

    if !acquired {
        return Ok(None);
    }

    let job_state = state.clone();
    let outcome = runner(job_state).await;

    // Release the lock no matter what.
    let pool2 = state.pool.clone();
    if let Err(e) =
        tokio::task::spawn_blocking(move || -> Result<(), WorkerError> {
            let mut conn = pool2.get().map_err(|e| WorkerError::Pool(e.to_string()))?;
            release_advisory_lock(&mut conn, lock_key).map_err(WorkerError::from)
        })
        .await
        .map_err(|e| WorkerError::Task(e.to_string()))?
    {
        warn!(job, error = %e, "failed to release advisory lock");
    }

    outcome.map(Some)
}

async fn wait_shutdown(shutdown: &Arc<AtomicBool>) {
    while !shutdown.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
