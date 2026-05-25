//! Per-object version history, retention pruning, and field-level
//! `change_history` tracking.
//!
//! UUIDv7 (time-ordered) is used for `version_id` so that listing
//! versions in `created_at` DESC order is consistent with the embedded
//! timestamp. Retention is capped at the value declared in
//! `limits.version_retention` (≤ 50 by config validation); the oldest
//! versions beyond the cap are deleted and any shards that fall below
//! the dedup reference count of 1 are physically removed.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use chrono::{DateTime, Utc};
use diesel::prelude::*;
use serde::Serialize;
use serde_json::Value as JsonValue;
use thiserror::Error;
use uuid::Uuid;

use crate::config::ErasureConfig;
use crate::db::models::{
    NewChangeHistory, ObjectRow, ObjectShardRow, ObjectVersionRow, ShardNodeRow,
};
use crate::db::schema::{
    change_history, object_shards, object_versions, objects, shard_nodes,
};
use crate::db::DbConn;
use crate::ingest::dedup;
use crate::services::bucket_service::{self, BucketServiceError};
use crate::storage::{erasure, shard_io};

// ---------------------------------------------------------------------------
// Errors (used by the listing/get-version API surface)
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum VersioningError {
    #[error("bucket: {0}")]
    Bucket(#[from] BucketServiceError),
    #[error("object not found")]
    ObjectNotFound,
    #[error("version not found")]
    VersionNotFound,
    #[error("erasure: {0}")]
    Erasure(#[from] erasure::ErasureError),
    #[error("shard io: {0}")]
    ShardIo(#[from] shard_io::ShardIoError),
    #[error("connection pool: {0}")]
    Pool(String),
    #[error("db: {0}")]
    Db(#[from] diesel::result::Error),
}

// ---------------------------------------------------------------------------
// Public views
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct VersionInfo {
    pub version_id: String,
    pub internal_id: Uuid,
    pub is_tombstone: bool,
    pub is_current: bool,
    pub size_bytes: i64,
    pub etag: String,
    pub sha256: String,
    pub content_type: Option<String>,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct VersionGetResult {
    pub bytes: Vec<u8>,
    pub etag: String,
    pub version_id: String,
    pub size_bytes: u64,
    pub content_type: Option<String>,
    pub custom_metadata: JsonValue,
    pub created_at: DateTime<Utc>,
    pub is_tombstone: bool,
}

// ---------------------------------------------------------------------------
// Version-id generation
// ---------------------------------------------------------------------------

/// Generate a fresh UUIDv7 version identifier.
pub fn generate_version_id() -> String {
    Uuid::now_v7().to_string()
}

// ---------------------------------------------------------------------------
// List / Get specific version
// ---------------------------------------------------------------------------

pub fn list_versions(
    conn: &mut DbConn,
    bucket_name: &str,
    object_key: &str,
) -> Result<Vec<VersionInfo>, VersioningError> {
    let bucket = bucket_service::lookup_by_name(conn, bucket_name)?;
    use objects::dsl as o;
    let object: ObjectRow = o::objects
        .filter(o::bucket_id.eq(bucket.id))
        .filter(o::object_key.eq(object_key))
        .select(ObjectRow::as_select())
        .first::<ObjectRow>(conn)
        .optional()?
        .ok_or(VersioningError::ObjectNotFound)?;

    use object_versions::dsl as v;
    let rows: Vec<ObjectVersionRow> = v::object_versions
        .filter(v::object_id.eq(object.id))
        .order(v::created_at.desc())
        .select(ObjectVersionRow::as_select())
        .load::<ObjectVersionRow>(conn)?;

    let current = object.current_version_id;
    Ok(rows
        .into_iter()
        .map(|r| VersionInfo {
            version_id: r.version_id,
            internal_id: r.id,
            is_tombstone: r.is_tombstone,
            is_current: Some(r.id) == current,
            size_bytes: r.size_bytes,
            etag: r.etag,
            sha256: r.sha256,
            content_type: r.content_type,
            created_by: r.created_by,
            created_at: r.created_at,
        })
        .collect())
}

pub fn get_version(
    conn: &mut DbConn,
    erasure_cfg: &ErasureConfig,
    bucket_name: &str,
    object_key: &str,
    version_id_text: &str,
) -> Result<VersionGetResult, VersioningError> {
    let bucket = bucket_service::lookup_by_name(conn, bucket_name)?;
    use objects::dsl as o;
    let object: ObjectRow = o::objects
        .filter(o::bucket_id.eq(bucket.id))
        .filter(o::object_key.eq(object_key))
        .select(ObjectRow::as_select())
        .first::<ObjectRow>(conn)
        .optional()?
        .ok_or(VersioningError::ObjectNotFound)?;

    use object_versions::dsl as v;
    let version: ObjectVersionRow = v::object_versions
        .filter(v::object_id.eq(object.id))
        .filter(v::version_id.eq(version_id_text))
        .select(ObjectVersionRow::as_select())
        .first::<ObjectVersionRow>(conn)
        .optional()?
        .ok_or(VersioningError::VersionNotFound)?;

    if version.is_tombstone {
        return Ok(VersionGetResult {
            bytes: Vec::new(),
            etag: version.etag,
            version_id: version.version_id,
            size_bytes: 0,
            content_type: None,
            custom_metadata: version.custom_metadata,
            created_at: version.created_at,
            is_tombstone: true,
        });
    }

    let shard_rows: Vec<ObjectShardRow> = {
        use object_shards::dsl as os;
        os::object_shards
            .filter(os::version_id.eq(version.id))
            .order(os::shard_index.asc())
            .select(ObjectShardRow::as_select())
            .load::<ObjectShardRow>(conn)?
    };
    let nodes = load_nodes(conn)?;

    let mut available: Vec<(usize, Vec<u8>)> = Vec::new();
    for shard in &shard_rows {
        if available.len() >= erasure_cfg.data_shards {
            break;
        }
        let Some(node) = nodes.get(&shard.node_id) else {
            continue;
        };
        let mount = Path::new(&node.mount_path);
        let relative = Path::new(&shard.relative_path);
        if let Ok(bytes) = shard_io::read_shard(mount, relative) {
            if erasure::sha256_hex(&bytes).eq_ignore_ascii_case(&shard.sha256) {
                available.push((shard.shard_index as usize, bytes));
            }
        }
    }

    let bytes = erasure::assemble_from_shards(
        available,
        erasure_cfg.data_shards,
        erasure_cfg.parity_shards,
        version.size_bytes as usize,
    )?;

    Ok(VersionGetResult {
        bytes,
        etag: version.etag,
        version_id: version.version_id,
        size_bytes: version.size_bytes as u64,
        content_type: version.content_type,
        custom_metadata: version.custom_metadata,
        created_at: version.created_at,
        is_tombstone: false,
    })
}

// ---------------------------------------------------------------------------
// Retention pruning
// ---------------------------------------------------------------------------

/// Prune the oldest versions of `object_id` until at most `max_versions`
/// remain. For each pruned version we release the dedup reference and
/// physically remove shard files when the reference count reaches zero.
pub fn enforce_retention(
    conn: &mut DbConn,
    object_id: Uuid,
    max_versions: usize,
) -> QueryResult<usize> {
    use object_versions::dsl as v;
    let count: i64 = v::object_versions
        .filter(v::object_id.eq(object_id))
        .count()
        .get_result(conn)?;

    if (count as usize) <= max_versions {
        return Ok(0);
    }
    let to_prune = (count as usize) - max_versions;

    // Skip the current version when picking what to drop.
    let current: Option<Uuid> = {
        use objects::dsl as o;
        o::objects
            .filter(o::id.eq(object_id))
            .select(o::current_version_id)
            .first::<Option<Uuid>>(conn)
            .optional()?
            .flatten()
    };

    let mut q = v::object_versions
        .filter(v::object_id.eq(object_id))
        .into_boxed();
    if let Some(curr) = current {
        q = q.filter(v::id.ne(curr));
    }
    let oldest: Vec<ObjectVersionRow> = q
        .order(v::created_at.asc())
        .limit(to_prune as i64)
        .select(ObjectVersionRow::as_select())
        .load::<ObjectVersionRow>(conn)?;

    let nodes = load_nodes(conn)?;
    let mut pruned = 0;

    for ver in oldest {
        let shard_rows: Vec<ObjectShardRow> = {
            use object_shards::dsl as os;
            os::object_shards
                .filter(os::version_id.eq(ver.id))
                .select(ObjectShardRow::as_select())
                .load::<ObjectShardRow>(conn)?
        };

        if !ver.is_tombstone && !ver.sha256.is_empty() {
            let remaining = dedup::release(conn, &ver.sha256)?;
            if remaining == 0 {
                for shard in &shard_rows {
                    if let Some(node) = nodes.get(&shard.node_id) {
                        let mount = Path::new(&node.mount_path);
                        let relative = Path::new(&shard.relative_path);
                        let _ = shard_io::delete_shard(mount, relative);
                    }
                }
            }
        }

        // Cascade: deleting the version row removes object_shards and
        // change_history rows that reference it (FK ON DELETE CASCADE).
        diesel::delete(v::object_versions.filter(v::id.eq(ver.id))).execute(conn)?;
        pruned += 1;
    }
    Ok(pruned)
}

// ---------------------------------------------------------------------------
// change_history field-level tracking
// ---------------------------------------------------------------------------

/// Compare `old_metadata` (custom-metadata JSON of the previous version)
/// against `new_metadata` and emit one `change_history` row per field
/// that changed. Returns the number of rows inserted.
pub fn record_metadata_changes(
    conn: &mut DbConn,
    object_id: Uuid,
    new_version_internal_id: Uuid,
    old_metadata: Option<&JsonValue>,
    new_metadata: &JsonValue,
    actor: Option<Uuid>,
) -> QueryResult<usize> {
    let empty = serde_json::Map::new();
    let old_obj = old_metadata
        .and_then(|v| v.as_object())
        .unwrap_or(&empty);
    let new_obj = new_metadata.as_object().unwrap_or(&empty);

    let mut keys: HashSet<&str> = HashSet::new();
    for k in old_obj.keys() {
        keys.insert(k.as_str());
    }
    for k in new_obj.keys() {
        keys.insert(k.as_str());
    }

    let mut count = 0;
    for k in keys {
        let old_val = old_obj.get(k).map(json_to_text);
        let new_val = new_obj.get(k).map(json_to_text);
        if old_val == new_val {
            continue;
        }
        let new_record = NewChangeHistory {
            object_id,
            version_id: Some(new_version_internal_id),
            field_name: k,
            old_value: old_val.as_deref(),
            new_value: new_val.as_deref(),
            changed_by: actor,
        };
        diesel::insert_into(change_history::table)
            .values(&new_record)
            .execute(conn)?;
        count += 1;
    }
    Ok(count)
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

fn load_nodes(conn: &mut DbConn) -> QueryResult<HashMap<Uuid, ShardNodeRow>> {
    use shard_nodes::dsl as sn;
    let rows: Vec<ShardNodeRow> = sn::shard_nodes
        .select(ShardNodeRow::as_select())
        .load::<ShardNodeRow>(conn)?;
    Ok(rows.into_iter().map(|n| (n.id, n)).collect())
}

fn json_to_text(v: &JsonValue) -> String {
    match v {
        JsonValue::String(s) => s.clone(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_id_is_v7_uuid() {
        let id = generate_version_id();
        let parsed = Uuid::parse_str(&id).unwrap();
        assert_eq!(parsed.get_version_num(), 7);
    }

    #[test]
    fn version_ids_are_time_ordered() {
        let a = generate_version_id();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let b = generate_version_id();
        let pa = Uuid::parse_str(&a).unwrap();
        let pb = Uuid::parse_str(&b).unwrap();
        // UUIDv7 stores a millisecond timestamp in the leading bytes.
        assert!(pa.as_bytes() < pb.as_bytes(), "{a} not < {b}");
    }

    #[test]
    fn json_to_text_preserves_strings() {
        assert_eq!(json_to_text(&serde_json::json!("alice")), "alice");
        assert_eq!(json_to_text(&serde_json::json!(42)), "42");
        assert_eq!(json_to_text(&serde_json::json!(true)), "true");
    }
}
