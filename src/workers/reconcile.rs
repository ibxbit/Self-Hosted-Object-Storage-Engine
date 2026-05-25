//! Reconciliation worker: detects missing or corrupt shards and
//! repairs them from healthy parity using the Reed–Solomon engine.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::Ordering;

use chrono::Utc;
use diesel::prelude::*;
use uuid::Uuid;

use crate::config::ErasureConfig;
use crate::db::models::{ObjectShardRow, ShardNodeRow};
use crate::db::schema::{object_shards, object_versions, shard_nodes};
use crate::db::DbConn;
use crate::storage::{erasure, shard_io};

use super::{WorkerError, WorkerMetrics, WorkerState};

#[derive(Debug, Clone, Copy, Default)]
pub struct AuditResult {
    pub versions_scanned: usize,
    pub detected: usize,
    pub repaired: usize,
}

/// Run the reconciliation pass once. Updates per-shard `status` and
/// bumps `metrics.shard_repair_total`.
pub async fn run_once(state: &WorkerState) -> Result<AuditResult, WorkerError> {
    let pool = state.pool.clone();
    let erasure_cfg = state.erasure.clone();
    let metrics = state.metrics.clone();

    tokio::task::spawn_blocking(move || -> Result<AuditResult, WorkerError> {
        let mut conn = pool.get().map_err(|e| WorkerError::Pool(e.to_string()))?;
        audit(&mut conn, &erasure_cfg, &metrics, false)
    })
    .await
    .map_err(|e| WorkerError::Task(e.to_string()))?
}

/// Core audit + repair routine. When `mark_healthy_verified == true`,
/// `last_verified_at` on all healthy shards is also bumped (used by the
/// integrity scanner). Caller bumps the appropriate counter on
/// `metrics`.
pub fn audit(
    conn: &mut DbConn,
    erasure_cfg: &ErasureConfig,
    metrics: &WorkerMetrics,
    mark_healthy_verified: bool,
) -> Result<AuditResult, WorkerError> {
    let nodes = load_nodes(conn)?;

    // Walk every active version's shard set in deterministic order.
    use object_versions::dsl as v;
    let version_ids: Vec<Uuid> = v::object_versions
        .filter(v::is_tombstone.eq(false))
        .order(v::created_at.asc())
        .select(v::id)
        .load::<Uuid>(conn)?;

    let mut report = AuditResult::default();
    let now = Utc::now();

    for version_id in version_ids {
        let shards: Vec<ObjectShardRow> = {
            use object_shards::dsl as os;
            os::object_shards
                .filter(os::version_id.eq(version_id))
                .order(os::shard_index.asc())
                .select(ObjectShardRow::as_select())
                .load::<ObjectShardRow>(conn)?
        };
        if shards.is_empty() {
            continue;
        }
        report.versions_scanned += 1;

        let mut healthy_bytes: HashMap<usize, Vec<u8>> = HashMap::new();
        let mut bad: Vec<(ObjectShardRow, &'static str)> = Vec::new();

        for shard in &shards {
            let Some(node) = nodes.get(&shard.node_id) else {
                bad.push((shard.clone(), "missing"));
                continue;
            };
            let mount = Path::new(&node.mount_path);
            let relative = Path::new(&shard.relative_path);
            match shard_io::read_shard(mount, relative) {
                Ok(bytes) => {
                    let actual = erasure::sha256_hex(&bytes);
                    if actual.eq_ignore_ascii_case(&shard.sha256) {
                        if mark_healthy_verified {
                            mark_status(conn, shard.id, "healthy", Some(now));
                        }
                        healthy_bytes.insert(shard.shard_index as usize, bytes);
                    } else {
                        bad.push((shard.clone(), "corrupt"));
                    }
                }
                Err(_) => bad.push((shard.clone(), "missing")),
            }
        }

        if bad.is_empty() {
            continue;
        }
        report.detected += bad.len();
        for (shard, reason) in &bad {
            mark_status(conn, shard.id, reason, Some(now));
        }

        // Try to reconstruct the full shard set from any data_shards
        // healthy survivors.
        if healthy_bytes.len() >= erasure_cfg.data_shards {
            let total = erasure_cfg.data_shards + erasure_cfg.parity_shards;
            let mut ordered: Vec<Option<Vec<u8>>> = vec![None; total];
            for (idx, bytes) in healthy_bytes {
                if idx < total {
                    ordered[idx] = Some(bytes);
                }
            }
            match erasure::repair(
                ordered,
                erasure_cfg.data_shards,
                erasure_cfg.parity_shards,
            ) {
                Ok(full) => {
                    for (shard, _reason) in bad {
                        let Some(node) = nodes.get(&shard.node_id) else {
                            continue;
                        };
                        let mount = Path::new(&node.mount_path);
                        let relative = Path::new(&shard.relative_path);
                        let idx = shard.shard_index as usize;
                        if idx >= full.len() {
                            continue;
                        }
                        if shard_io::write_shard(mount, relative, &full[idx]).is_ok() {
                            mark_status(conn, shard.id, "healthy", Some(now));
                            report.repaired += 1;
                            metrics.shard_repair_total.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                Err(_) => {
                    // Cannot repair right now (degraded beyond k surviving
                    // shards); leave the rows marked corrupt/missing.
                }
            }
        }
    }
    Ok(report)
}

fn mark_status(
    conn: &mut DbConn,
    shard_id: Uuid,
    status: &str,
    last_verified: Option<chrono::DateTime<chrono::Utc>>,
) {
    use object_shards::dsl as os;
    let _ = diesel::update(os::object_shards.filter(os::id.eq(shard_id)))
        .set((
            os::status.eq(status),
            os::last_verified_at.eq(last_verified),
        ))
        .execute(conn);
}

fn load_nodes(
    conn: &mut DbConn,
) -> Result<HashMap<Uuid, ShardNodeRow>, WorkerError> {
    use shard_nodes::dsl as sn;
    let rows: Vec<ShardNodeRow> = sn::shard_nodes
        .select(ShardNodeRow::as_select())
        .load::<ShardNodeRow>(conn)?;
    Ok(rows.into_iter().map(|n| (n.id, n)).collect())
}
