//! In-process background workers driven by a tokio scheduler.
//!
//! Four jobs run on independent intervals:
//!   * **reconcile** — every 5 min, detect missing/corrupt shards and
//!     repair via Reed–Solomon parity.
//!   * **integrity** — every 24 h, full SHA-256 audit.
//!   * **lifecycle** — every 1 h, apply expiration rules.
//!   * **tier** — every 6 h, hot/cold reclassification.
//!
//! All four are gated by a PostgreSQL `pg_advisory_lock` keyed per
//! job, so multiple processes pointing at the same database
//! cooperate cleanly.

use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::Arc;
use std::time::Duration;

use diesel::prelude::*;
use thiserror::Error;
use tokio::task::JoinHandle;

use crate::config::topology::Topology;
use crate::config::{AppConfig, ErasureConfig, WorkersConfig};
use crate::db::DbPool;
use crate::services::tiering::TieringPolicy;

pub mod integrity;
pub mod lifecycle_worker;
pub mod reconcile;
pub mod scheduler;
pub mod tier_worker;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum WorkerError {
    #[error("connection pool: {0}")]
    Pool(String),
    #[error("blocking task: {0}")]
    Task(String),
    #[error("db: {0}")]
    Db(#[from] diesel::result::Error),
    #[error("lifecycle: {0}")]
    Lifecycle(String),
    #[error("tiering: {0}")]
    Tiering(String),
}

// ---------------------------------------------------------------------------
// Tunables
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
pub struct WorkerIntervals {
    pub reconcile: Duration,
    pub integrity: Duration,
    pub lifecycle: Duration,
    pub tier: Duration,
}

impl WorkerIntervals {
    pub fn from_config(cfg: &WorkersConfig) -> Self {
        Self {
            reconcile: Duration::from_secs(cfg.reconcile_interval_seconds),
            integrity: Duration::from_secs(cfg.integrity_scan_interval_seconds),
            lifecycle: Duration::from_secs(cfg.lifecycle_interval_seconds),
            tier: Duration::from_secs(cfg.tier_classifier_interval_seconds),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct WorkerMetrics {
    pub shard_repair_total: Arc<AtomicU64>,
    pub integrity_corruption_total: Arc<AtomicU64>,
    pub lifecycle_expirations_total: Arc<AtomicU64>,
    pub tier_changes_total: Arc<AtomicU64>,
}

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct WorkerState {
    pub pool: DbPool,
    pub topology: Topology,
    pub erasure: ErasureConfig,
    pub tiering_policy: TieringPolicy,
    pub intervals: WorkerIntervals,
    pub metrics: WorkerMetrics,
}

impl WorkerState {
    pub fn new(pool: DbPool, app: &AppConfig, topology: Topology) -> Self {
        Self {
            pool,
            topology,
            erasure: app.erasure.clone(),
            tiering_policy: TieringPolicy::from_config(app),
            intervals: WorkerIntervals::from_config(&app.workers),
            metrics: WorkerMetrics::default(),
        }
    }
}

// ---------------------------------------------------------------------------
// pg_advisory_lock helpers (session-level locks)
// ---------------------------------------------------------------------------

pub const LOCK_RECONCILE: i64 = 9_220_001;
pub const LOCK_INTEGRITY: i64 = 9_220_002;
pub const LOCK_LIFECYCLE: i64 = 9_220_003;
pub const LOCK_TIER: i64 = 9_220_004;

#[derive(diesel::QueryableByName)]
struct AdvisoryLockRow {
    #[diesel(sql_type = diesel::sql_types::Bool)]
    ok: bool,
}

pub fn try_advisory_lock(
    conn: &mut crate::db::DbConn,
    key: i64,
) -> Result<bool, diesel::result::Error> {
    use diesel::sql_types::BigInt;
    let row: AdvisoryLockRow =
        diesel::sql_query("SELECT pg_try_advisory_lock($1) as ok")
            .bind::<BigInt, _>(key)
            .get_result::<AdvisoryLockRow>(conn)?;
    Ok(row.ok)
}

pub fn release_advisory_lock(
    conn: &mut crate::db::DbConn,
    key: i64,
) -> Result<(), diesel::result::Error> {
    use diesel::sql_types::BigInt;
    diesel::sql_query("SELECT pg_advisory_unlock($1)")
        .bind::<BigInt, _>(key)
        .execute(conn)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// system_config interval overrides
// ---------------------------------------------------------------------------

/// Read the four worker-interval overrides out of `system_config`.
/// Missing or unparsable rows fall back to the values in `defaults`.
pub fn load_intervals_from_db(
    conn: &mut crate::db::DbConn,
    defaults: WorkerIntervals,
) -> WorkerIntervals {
    use crate::db::schema::system_config::dsl as sc;
    let mut read = |k: &str| -> Option<u64> {
        sc::system_config
            .filter(sc::key.eq(k))
            .select(sc::value)
            .first::<String>(conn)
            .ok()
            .and_then(|s| s.parse().ok())
    };
    WorkerIntervals {
        reconcile: read("worker.reconcile_interval_seconds")
            .map(Duration::from_secs)
            .unwrap_or(defaults.reconcile),
        integrity: read("worker.integrity_scan_interval_seconds")
            .map(Duration::from_secs)
            .unwrap_or(defaults.integrity),
        lifecycle: read("worker.lifecycle_interval_seconds")
            .map(Duration::from_secs)
            .unwrap_or(defaults.lifecycle),
        tier: read("worker.tier_classifier_interval_seconds")
            .map(Duration::from_secs)
            .unwrap_or(defaults.tier),
    }
}

// ---------------------------------------------------------------------------
// Lifecycle: start_all + handles + shutdown
// ---------------------------------------------------------------------------

pub struct WorkerHandles {
    handles: Vec<JoinHandle<()>>,
    shutdown: Arc<AtomicBool>,
}

impl WorkerHandles {
    /// Signal every running job to exit at its next safe checkpoint.
    pub fn shutdown(&self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Await until every job task has fully exited.
    pub async fn join(self) {
        for h in self.handles {
            let _ = h.await;
        }
    }
}

/// Spawn the four jobs and return a handle that the host can later
/// shut down + join. Honors `system_config` overrides at startup.
pub fn start_all(state: WorkerState) -> WorkerHandles {
    let shutdown = Arc::new(AtomicBool::new(false));

    // Apply DB-side interval overrides once at boot.
    let mut state = state;
    if let Ok(mut conn) = state.pool.get() {
        state.intervals = load_intervals_from_db(&mut conn, state.intervals);
    }

    let handles = scheduler::spawn_jobs(state, shutdown.clone());
    WorkerHandles { handles, shutdown }
}
