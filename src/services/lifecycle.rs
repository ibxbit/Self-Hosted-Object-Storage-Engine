//! Lifecycle expiration evaluator + applier.
//!
//! For every bucket with a `lifecycle_expire_days >= 1` policy, finds
//! active objects whose `modified_at` falls before `now - N days` and:
//!   * If the bucket is versioned (enabled/suspended) → write a
//!     tombstone version (S3-compatible expiration delete marker).
//!   * If not versioned → hard-delete the object, release the dedup
//!     reference, and remove the physical shard files when the
//!     reference count drops to zero.
//!
//! Driven by the periodic lifecycle worker (Module 20). Per-object
//! failures are best-effort: they do not abort the whole pass.

use std::collections::HashMap;
use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use diesel::prelude::*;
use thiserror::Error;
use uuid::Uuid;

use crate::db::models::{
    BucketPolicyRow, BucketRow, NewObjectVersion, ObjectRow, ObjectShardRow,
    ObjectVersionRow, ShardNodeRow,
};
use crate::db::schema::{
    bucket_policies, buckets, object_shards, object_versions, objects, shard_nodes,
};
use crate::db::DbConn;
use crate::ingest::dedup;
use crate::storage::shard_io;

#[derive(Debug, Error)]
pub enum LifecycleError {
    #[error("connection pool: {0}")]
    Pool(String),
    #[error("db: {0}")]
    Db(#[from] diesel::result::Error),
}

/// Result of a single pass: how many objects expired, per bucket.
#[derive(Debug, Clone, Default)]
pub struct LifecycleReport {
    pub buckets_scanned: usize,
    pub objects_expired: usize,
}

// ---------------------------------------------------------------------------
// Pure evaluator
// ---------------------------------------------------------------------------

/// Returns `true` when `modified_at` is older than `expire_days` days
/// from `now`. Anything below the spec's minimum of 1 day is treated as
/// "no expiration".
pub fn is_expired(
    modified_at: DateTime<Utc>,
    expire_days: i32,
    now: DateTime<Utc>,
) -> bool {
    if expire_days < 1 {
        return false;
    }
    let cutoff = now - Duration::days(expire_days as i64);
    modified_at < cutoff
}

// ---------------------------------------------------------------------------
// Bucket / cluster passes
// ---------------------------------------------------------------------------

/// Apply lifecycle expiration to one bucket. Returns the number of
/// objects expired this pass.
pub fn apply_to_bucket(
    conn: &mut DbConn,
    bucket_id: Uuid,
) -> Result<usize, LifecycleError> {
    use bucket_policies::dsl as bp;
    let policy: Option<BucketPolicyRow> = bp::bucket_policies
        .filter(bp::bucket_id.eq(bucket_id))
        .select(BucketPolicyRow::as_select())
        .first::<BucketPolicyRow>(conn)
        .optional()?;
    let Some(policy) = policy else {
        return Ok(0);
    };
    let Some(expire_days) = policy.lifecycle_expire_days else {
        return Ok(0);
    };
    if expire_days < 1 {
        return Ok(0);
    }

    let now = Utc::now();
    let cutoff = now - Duration::days(expire_days as i64);

    use objects::dsl as o;
    let stale: Vec<ObjectRow> = o::objects
        .filter(o::bucket_id.eq(bucket_id))
        .filter(o::status.eq("active"))
        .filter(o::modified_at.lt(cutoff))
        .select(ObjectRow::as_select())
        .load::<ObjectRow>(conn)?;

    let versioning_state = policy.versioning_state.clone();
    let nodes = load_nodes(conn)?;

    let mut expired = 0;
    for obj in stale {
        if expire_object(conn, &nodes, &obj, &versioning_state).is_ok() {
            expired += 1;
        }
    }
    Ok(expired)
}

/// Apply lifecycle expiration to every bucket in the cluster.
pub fn apply_all(conn: &mut DbConn) -> Result<LifecycleReport, LifecycleError> {
    use buckets::dsl as b;
    let bucket_rows: Vec<BucketRow> = b::buckets
        .select(BucketRow::as_select())
        .load::<BucketRow>(conn)?;

    let mut report = LifecycleReport {
        buckets_scanned: bucket_rows.len(),
        objects_expired: 0,
    };
    for bucket in bucket_rows {
        report.objects_expired += apply_to_bucket(conn, bucket.id)?;
    }
    Ok(report)
}

// ---------------------------------------------------------------------------
// Per-object expiration
// ---------------------------------------------------------------------------

fn expire_object(
    conn: &mut DbConn,
    nodes: &HashMap<Uuid, ShardNodeRow>,
    obj: &ObjectRow,
    versioning_state: &str,
) -> Result<(), LifecycleError> {
    if versioning_state == "enabled" || versioning_state == "suspended" {
        let version_id_str = if versioning_state == "enabled" {
            Uuid::now_v7().to_string()
        } else {
            "null".to_string()
        };

        let new_version = NewObjectVersion {
            object_id: obj.id,
            version_id: &version_id_str,
            parent_version_id: obj.current_version_id,
            size_bytes: 0,
            sha256: "",
            etag: "",
            content_type: None,
            custom_metadata: serde_json::json!({}),
            is_tombstone: true,
            created_by: None,
        };
        let version_row: ObjectVersionRow = diesel::insert_into(object_versions::table)
            .values(&new_version)
            .get_result::<ObjectVersionRow>(conn)?;

        use objects::dsl as o;
        diesel::update(o::objects.filter(o::id.eq(obj.id)))
            .set((
                o::current_version_id.eq(Some(version_row.id)),
                o::status.eq("tombstone"),
                o::modified_at.eq(Utc::now()),
            ))
            .execute(conn)?;
    } else {
        // Hard delete (versioning disabled).
        let prev_size = obj.size_bytes;
        let prev_sha = obj.sha256.clone();

        let shard_rows: Vec<ObjectShardRow> = if let Some(vid) = obj.current_version_id
        {
            use object_shards::dsl as os;
            os::object_shards
                .filter(os::version_id.eq(vid))
                .select(ObjectShardRow::as_select())
                .load::<ObjectShardRow>(conn)?
        } else {
            Vec::new()
        };

        if let Some(sha) = prev_sha {
            let remaining = dedup::release(conn, &sha)?;
            if remaining == 0 {
                queue_shard_cleanup(nodes, &shard_rows);
            }
        }

        use objects::dsl as o;
        diesel::delete(o::objects.filter(o::id.eq(obj.id))).execute(conn)?;

        if prev_size != 0 {
            use bucket_policies::dsl as bp;
            diesel::update(bp::bucket_policies.filter(bp::bucket_id.eq(obj.bucket_id)))
                .set((
                    bp::used_bytes.eq(bp::used_bytes - prev_size),
                    bp::updated_at.eq(Utc::now()),
                ))
                .execute(conn)?;
        }
    }
    Ok(())
}

/// Remove physical shard files for the given rows. Errors are ignored —
/// the reconciliation worker (Module 20) will sweep up anything left
/// behind.
fn queue_shard_cleanup(
    nodes: &HashMap<Uuid, ShardNodeRow>,
    shards: &[ObjectShardRow],
) {
    for shard in shards {
        if let Some(node) = nodes.get(&shard.node_id) {
            let mount = Path::new(&node.mount_path);
            let relative = Path::new(&shard.relative_path);
            let _ = shard_io::delete_shard(mount, relative);
        }
    }
}

fn load_nodes(conn: &mut DbConn) -> QueryResult<HashMap<Uuid, ShardNodeRow>> {
    use shard_nodes::dsl as sn;
    let rows: Vec<ShardNodeRow> = sn::shard_nodes
        .select(ShardNodeRow::as_select())
        .load::<ShardNodeRow>(conn)?;
    Ok(rows.into_iter().map(|n| (n.id, n)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dt(secs_back: i64) -> DateTime<Utc> {
        Utc::now() - chrono::Duration::seconds(secs_back)
    }

    #[test]
    fn expired_when_older_than_threshold() {
        let now = Utc::now();
        let modified = now - Duration::days(8);
        assert!(is_expired(modified, 7, now));
    }

    #[test]
    fn not_expired_when_inside_threshold() {
        let now = Utc::now();
        let modified = now - Duration::days(3);
        assert!(!is_expired(modified, 7, now));
    }

    #[test]
    fn zero_or_negative_threshold_is_disabled() {
        let now = Utc::now();
        assert!(!is_expired(now - Duration::days(1000), 0, now));
        assert!(!is_expired(now - Duration::days(1000), -1, now));
    }

    #[test]
    fn freshly_modified_never_expires() {
        let now = Utc::now();
        assert!(!is_expired(dt(1), 1, now));
    }
}
