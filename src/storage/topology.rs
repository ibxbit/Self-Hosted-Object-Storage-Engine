//! Runtime view of the cluster topology: per-node health probing and
//! `shard_nodes` upserts.
//!
//! The static, file-loaded topology lives in
//! [`crate::config::topology`]. This module turns each declared node
//! into a live [`NodeHealth`] (writability + free-space check) and
//! mirrors that state into the `shard_nodes` table so other components
//! can query it via SQL.

use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use diesel::pg::upsert::excluded;
use diesel::prelude::*;
use serde::{Deserialize, Serialize};

use crate::config::topology::{Node, Topology};
use crate::db::schema::shard_nodes;
use crate::db::DbConn;

/// Threshold above which a still-writable node is reported as Degraded.
const DEGRADED_USED_RATIO: f64 = 0.90;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeStatus {
    Online,
    Degraded,
    Offline,
}

impl NodeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            NodeStatus::Online => "online",
            NodeStatus::Degraded => "degraded",
            NodeStatus::Offline => "offline",
        }
    }
}

#[derive(Debug, Clone)]
pub struct NodeHealth {
    pub node_id: String,
    pub zone: String,
    pub mount_path: PathBuf,
    pub capacity_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub status: NodeStatus,
    pub last_seen_at: DateTime<Utc>,
}

/// Probe a single node: ensure the mount path is writable, sum the bytes
/// used, and classify Online/Degraded/Offline.
pub fn probe_node(node: &Node) -> NodeHealth {
    let now = Utc::now();
    let writable = check_writable(&node.mount_path);
    let used = directory_size(&node.mount_path).unwrap_or(0);
    let free = node.capacity_bytes.saturating_sub(used);

    let status = if !writable {
        NodeStatus::Offline
    } else if node.capacity_bytes == 0
        || used as f64 / node.capacity_bytes as f64 >= DEGRADED_USED_RATIO
    {
        NodeStatus::Degraded
    } else {
        NodeStatus::Online
    };

    NodeHealth {
        node_id: node.id.clone(),
        zone: node.zone.clone(),
        mount_path: node.mount_path.clone(),
        capacity_bytes: node.capacity_bytes,
        used_bytes: used,
        free_bytes: free,
        status,
        last_seen_at: now,
    }
}

/// Probe every node in the topology.
pub fn probe_topology(topology: &Topology) -> Vec<NodeHealth> {
    topology.nodes.iter().map(probe_node).collect()
}

/// Upsert each [`NodeHealth`] into the `shard_nodes` table. Returns the
/// total number of rows touched.
pub fn persist_topology(
    conn: &mut DbConn,
    healths: &[NodeHealth],
) -> QueryResult<usize> {
    let mut total = 0;
    for h in healths {
        let mount_str = h.mount_path.to_string_lossy().to_string();
        let row = UpsertNodeRow {
            node_id: &h.node_id,
            zone: &h.zone,
            mount_path: &mount_str,
            capacity_bytes: h.capacity_bytes as i64,
            used_bytes: h.used_bytes as i64,
            status: h.status.as_str(),
            last_seen_at: h.last_seen_at,
        };
        let n = diesel::insert_into(shard_nodes::table)
            .values(&row)
            .on_conflict(shard_nodes::node_id)
            .do_update()
            .set((
                shard_nodes::zone.eq(excluded(shard_nodes::zone)),
                shard_nodes::mount_path.eq(excluded(shard_nodes::mount_path)),
                shard_nodes::capacity_bytes
                    .eq(excluded(shard_nodes::capacity_bytes)),
                shard_nodes::used_bytes.eq(excluded(shard_nodes::used_bytes)),
                shard_nodes::status.eq(excluded(shard_nodes::status)),
                shard_nodes::last_seen_at
                    .eq(excluded(shard_nodes::last_seen_at)),
            ))
            .execute(conn)?;
        total += n;
    }
    Ok(total)
}

#[derive(Insertable)]
#[diesel(table_name = shard_nodes)]
struct UpsertNodeRow<'a> {
    node_id: &'a str,
    zone: &'a str,
    mount_path: &'a str,
    capacity_bytes: i64,
    used_bytes: i64,
    status: &'a str,
    last_seen_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Filesystem helpers
// ---------------------------------------------------------------------------

fn check_writable(path: &Path) -> bool {
    if !path.exists() {
        if fs::create_dir_all(path).is_err() {
            return false;
        }
    }
    let probe = path.join(".vaultmesh-write-probe");
    let ok = fs::write(&probe, b"ok").is_ok();
    let _ = fs::remove_file(&probe);
    ok
}

/// Sum the bytes occupied by all regular files under `path`. Symlinks
/// and special files are ignored. Errors anywhere in the walk silently
/// stop that branch — health probing is best-effort.
pub fn directory_size(path: &Path) -> std::io::Result<u64> {
    if !path.exists() {
        return Ok(0);
    }
    let mut total: u64 = 0;
    let entries = match fs::read_dir(path) {
        Ok(it) => it,
        Err(_) => return Ok(0),
    };
    for entry in entries.flatten() {
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        } else if meta.is_dir() {
            total = total.saturating_add(directory_size(&entry.path()).unwrap_or(0));
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_node(dir: &Path, id: &str, zone: &str, capacity: u64) -> Node {
        Node {
            id: id.into(),
            zone: zone.into(),
            mount_path: dir.join(id),
            capacity_bytes: capacity,
        }
    }

    #[test]
    fn probe_classifies_online() {
        let dir = std::env::temp_dir().join("vaultmesh-probe-online");
        let _ = std::fs::create_dir_all(&dir);
        let node = fixture_node(&dir, "n-online", "z1", 1024 * 1024);
        let h = probe_node(&node);
        assert_eq!(h.status, NodeStatus::Online);
        assert_eq!(h.zone, "z1");
        assert!(h.last_seen_at <= Utc::now());
    }

    #[test]
    fn probe_classifies_degraded_when_over_threshold() {
        let dir = std::env::temp_dir().join("vaultmesh-probe-degraded");
        let _ = std::fs::create_dir_all(&dir);
        let node = fixture_node(&dir, "n-deg", "z1", 100);
        std::fs::create_dir_all(&node.mount_path).unwrap();
        std::fs::write(node.mount_path.join("blob"), vec![0u8; 95]).unwrap();
        let h = probe_node(&node);
        assert_eq!(h.status, NodeStatus::Degraded);
    }

    #[test]
    fn directory_size_returns_zero_for_missing_path() {
        let p = std::env::temp_dir().join("vaultmesh-no-such-dir-xyz");
        let _ = std::fs::remove_dir_all(&p);
        assert_eq!(directory_size(&p).unwrap(), 0);
    }
}
