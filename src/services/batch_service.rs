//! Batch object operations: bulk delete (≤ 1000) and bulk HEAD (≤ 500).
//!
//! Both endpoints enforce their hard caps **before** any DB I/O so that
//! a misbehaving client cannot trigger a partial scan. Per-item failures
//! never abort the batch — each item's outcome is captured in the
//! returned `Vec<…Outcome>` and the HTTP handler returns 200 OK with a
//! structured per-item result list.

use std::collections::HashMap;
use std::path::Path;

use chrono::{DateTime, Utc};
use diesel::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use thiserror::Error;
use uuid::Uuid;

use crate::db::models::{ObjectRow, ObjectShardRow, ObjectVersionRow, ShardNodeRow};
use crate::db::schema::{object_shards, object_versions, objects, shard_nodes};
use crate::db::DbConn;
use crate::ingest::dedup;
use crate::services::bucket_service::{self, BucketServiceError};
use crate::services::object_service::{self, ObjectState};
use crate::storage::shard_io;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum BatchServiceError {
    #[error("empty items list")]
    EmptyList,
    #[error("too many items: {actual} > {limit}")]
    TooManyItems { actual: usize, limit: usize },
    #[error("bucket: {0}")]
    Bucket(#[from] BucketServiceError),
    #[error("connection pool: {0}")]
    Pool(String),
    #[error("db: {0}")]
    Db(#[from] diesel::result::Error),
}

// ---------------------------------------------------------------------------
// Request / response shapes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct DeleteItem {
    pub key: String,
    #[serde(default)]
    pub version_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeleteOutcome {
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_id: Option<String>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HeadOutcome {
    pub key: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_metadata: Option<JsonValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

// ---------------------------------------------------------------------------
// Batch delete
// ---------------------------------------------------------------------------

pub fn batch_delete(
    state: &ObjectState,
    conn: &mut DbConn,
    bucket_name: &str,
    items: Vec<DeleteItem>,
    actor: Option<Uuid>,
) -> Result<Vec<DeleteOutcome>, BatchServiceError> {
    let limit = state.limits.batch_delete_max;
    enforce_cap(items.len(), limit)?;

    let bucket = bucket_service::lookup_by_name(conn, bucket_name)?;

    let mut results = Vec::with_capacity(items.len());
    for item in items {
        let outcome = match item.version_id.as_deref() {
            Some(vid) => match delete_specific_version(conn, bucket.id, &item.key, vid) {
                Ok(()) => DeleteOutcome {
                    key: item.key,
                    version_id: item.version_id,
                    status: "deleted".into(),
                    error: None,
                },
                Err(msg) => DeleteOutcome {
                    key: item.key,
                    version_id: item.version_id,
                    status: "error".into(),
                    error: Some(msg),
                },
            },
            None => match object_service::delete_object(
                state,
                conn,
                bucket_name,
                &item.key,
                actor,
            ) {
                Ok(()) => DeleteOutcome {
                    key: item.key,
                    version_id: None,
                    status: "deleted".into(),
                    error: None,
                },
                Err(e) => DeleteOutcome {
                    key: item.key,
                    version_id: None,
                    status: "error".into(),
                    error: Some(e.to_string()),
                },
            },
        };
        results.push(outcome);
    }
    Ok(results)
}

// ---------------------------------------------------------------------------
// Batch head
// ---------------------------------------------------------------------------

pub fn batch_head(
    state: &ObjectState,
    conn: &mut DbConn,
    bucket_name: &str,
    keys: Vec<String>,
) -> Result<Vec<HeadOutcome>, BatchServiceError> {
    let limit = state.limits.batch_head_max;
    enforce_cap(keys.len(), limit)?;

    let bucket = bucket_service::lookup_by_name(conn, bucket_name)?;

    let mut results = Vec::with_capacity(keys.len());
    for key in keys {
        use objects::dsl as o;
        let row: Option<ObjectRow> = o::objects
            .filter(o::bucket_id.eq(bucket.id))
            .filter(o::object_key.eq(&key))
            .select(ObjectRow::as_select())
            .first::<ObjectRow>(conn)
            .optional()?;

        match row {
            Some(obj) if obj.status == "active" => {
                let version_id_text = match obj.current_version_id {
                    Some(vid) => {
                        use object_versions::dsl as v;
                        v::object_versions
                            .filter(v::id.eq(vid))
                            .select(v::version_id)
                            .first::<String>(conn)
                            .optional()?
                    }
                    None => None,
                };
                results.push(HeadOutcome {
                    key,
                    status: "ok".into(),
                    size_bytes: Some(obj.size_bytes),
                    etag: obj.etag,
                    version_id: version_id_text,
                    content_type: obj.content_type,
                    custom_metadata: Some(obj.custom_metadata),
                    modified_at: Some(obj.modified_at),
                    error: None,
                });
            }
            _ => {
                results.push(HeadOutcome {
                    key,
                    status: "error".into(),
                    size_bytes: None,
                    etag: None,
                    version_id: None,
                    content_type: None,
                    custom_metadata: None,
                    modified_at: None,
                    error: Some("not_found".into()),
                });
            }
        }
    }
    Ok(results)
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

fn enforce_cap(actual: usize, limit: usize) -> Result<(), BatchServiceError> {
    if actual == 0 {
        return Err(BatchServiceError::EmptyList);
    }
    if actual > limit {
        return Err(BatchServiceError::TooManyItems { actual, limit });
    }
    Ok(())
}

/// Delete a single version of an object identified by `(bucket, key,
/// version_id_text)`. Updates `objects.current_version_id` if the
/// removed row was current. Returns a string error code on failure so
/// the per-item outcome can be filled.
fn delete_specific_version(
    conn: &mut DbConn,
    bucket_id: Uuid,
    object_key: &str,
    version_id_text: &str,
) -> Result<(), String> {
    let object: ObjectRow = {
        use objects::dsl as o;
        o::objects
            .filter(o::bucket_id.eq(bucket_id))
            .filter(o::object_key.eq(object_key))
            .select(ObjectRow::as_select())
            .first::<ObjectRow>(conn)
            .optional()
            .map_err(|e| format!("db: {e}"))?
            .ok_or_else(|| "object_not_found".to_string())?
    };

    let version: ObjectVersionRow = {
        use object_versions::dsl as v;
        v::object_versions
            .filter(v::object_id.eq(object.id))
            .filter(v::version_id.eq(version_id_text))
            .select(ObjectVersionRow::as_select())
            .first::<ObjectVersionRow>(conn)
            .optional()
            .map_err(|e| format!("db: {e}"))?
            .ok_or_else(|| "version_not_found".to_string())?
    };

    let shard_rows: Vec<ObjectShardRow> = {
        use object_shards::dsl as os;
        os::object_shards
            .filter(os::version_id.eq(version.id))
            .select(ObjectShardRow::as_select())
            .load::<ObjectShardRow>(conn)
            .map_err(|e| format!("db: {e}"))?
    };
    let nodes = load_nodes(conn).map_err(|e| format!("db: {e}"))?;

    if !version.is_tombstone && !version.sha256.is_empty() {
        let remaining = dedup::release(conn, &version.sha256)
            .map_err(|e| format!("db: {e}"))?;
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

    // If the removed version was current, repoint to the next-newest.
    if object.current_version_id == Some(version.id) {
        use object_versions::dsl as v;
        let next: Option<ObjectVersionRow> = v::object_versions
            .filter(v::object_id.eq(object.id))
            .filter(v::id.ne(version.id))
            .order(v::created_at.desc())
            .select(ObjectVersionRow::as_select())
            .first::<ObjectVersionRow>(conn)
            .optional()
            .map_err(|e| format!("db: {e}"))?;

        let new_status = match &next {
            Some(nv) if nv.is_tombstone => "tombstone",
            Some(_) => "active",
            None => "deleted",
        };

        use objects::dsl as o;
        let new_etag: Option<String> = next.as_ref().map(|nv| nv.etag.clone());
        let new_sha: Option<String> = next.as_ref().map(|nv| nv.sha256.clone());
        let new_ct: Option<String> = next.as_ref().and_then(|nv| nv.content_type.clone());
        let new_size: i64 = next.as_ref().map(|nv| nv.size_bytes).unwrap_or(0);
        let new_metadata = next
            .as_ref()
            .map(|nv| nv.custom_metadata.clone())
            .unwrap_or_else(|| serde_json::json!({}));

        diesel::update(o::objects.filter(o::id.eq(object.id)))
            .set((
                o::current_version_id.eq(next.as_ref().map(|nv| nv.id)),
                o::size_bytes.eq(new_size),
                o::etag.eq(new_etag),
                o::sha256.eq(new_sha),
                o::content_type.eq(new_ct),
                o::custom_metadata.eq(new_metadata),
                o::status.eq(new_status),
                o::modified_at.eq(Utc::now()),
            ))
            .execute(conn)
            .map_err(|e| format!("db: {e}"))?;
    }

    {
        use object_versions::dsl as v;
        diesel::delete(v::object_versions.filter(v::id.eq(version.id)))
            .execute(conn)
            .map_err(|e| format!("db: {e}"))?;
    }

    Ok(())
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

    #[test]
    fn enforce_cap_rejects_empty() {
        let err = enforce_cap(0, 100).unwrap_err();
        assert!(matches!(err, BatchServiceError::EmptyList));
    }

    #[test]
    fn enforce_cap_rejects_overflow() {
        let err = enforce_cap(1001, 1000).unwrap_err();
        assert!(matches!(err, BatchServiceError::TooManyItems { .. }));
    }

    #[test]
    fn enforce_cap_accepts_in_range() {
        enforce_cap(1, 1000).unwrap();
        enforce_cap(1000, 1000).unwrap();
    }

    #[test]
    fn enforce_cap_boundary_below_limit() {
        enforce_cap(999, 1000).unwrap();
    }

    #[test]
    fn enforce_cap_one_over_is_rejected() {
        let err = enforce_cap(1001, 1000).unwrap_err();
        match err {
            BatchServiceError::TooManyItems { actual, limit } => {
                assert_eq!(actual, 1001);
                assert_eq!(limit, 1000);
            }
            other => panic!("expected TooManyItems, got {other:?}"),
        }
    }

    #[test]
    fn enforce_cap_zero_is_empty_list() {
        let err = enforce_cap(0, 500).unwrap_err();
        assert!(matches!(err, BatchServiceError::EmptyList));
    }

    #[test]
    fn delete_outcome_serialises_with_expected_fields() {
        let ok = DeleteOutcome {
            key: "a".into(),
            version_id: None,
            status: "deleted".into(),
            error: None,
        };
        let v = serde_json::to_value(&ok).unwrap();
        assert_eq!(v["key"], "a");
        assert_eq!(v["status"], "deleted");
        assert!(v.get("error").is_none(), "None error must be skipped");
        assert!(v.get("version_id").is_none(), "None version_id must be skipped");

        let err_outcome = DeleteOutcome {
            key: "ghost".into(),
            version_id: Some("v1".into()),
            status: "error".into(),
            error: Some("not_found".into()),
        };
        let v2 = serde_json::to_value(&err_outcome).unwrap();
        assert_eq!(v2["error"], "not_found");
        assert_eq!(v2["version_id"], "v1");
    }

    #[test]
    fn head_outcome_serialises_only_present_optional_fields() {
        let outcome = HeadOutcome {
            key: "k".into(),
            status: "error".into(),
            size_bytes: None,
            etag: None,
            version_id: None,
            content_type: None,
            custom_metadata: None,
            modified_at: None,
            error: Some("not_found".into()),
        };
        let v = serde_json::to_value(&outcome).unwrap();
        // Only `key`, `status`, `error` should appear in the JSON.
        let obj = v.as_object().unwrap();
        let keys: std::collections::BTreeSet<&str> =
            obj.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            ["error", "key", "status"]
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
        );
    }
}
