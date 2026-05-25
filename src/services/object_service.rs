//! Single-object service: orchestrates the ingest pipeline (Module 11),
//! the erasure-coding engine (Module 10), placement (Module 9), and
//! shard I/O on top of the metadata schema (Module 3).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use diesel::prelude::*;
use serde::Serialize;
use serde_json::Value as JsonValue;
use thiserror::Error;
use uuid::Uuid;

use crate::config::topology::Topology;
use crate::config::{AppConfig, ErasureConfig, LimitsConfig};
use crate::db::models::{
    NewObject, NewObjectShard, NewObjectVersion, NewShardNode, ObjectRow, ObjectShardRow,
    ObjectVersionRow, ShardNodeRow,
};
use crate::db::schema::{
    bucket_policies, object_shards, object_versions, objects, shard_nodes, tier_state,
};
use crate::db::{DbConn, DbPool};
use crate::ingest::{self, dedup, IngestError, ProcessOptions};
use crate::services::bucket_service::{self, BucketServiceError};
use crate::storage::{erasure, placement, shard_io, HashRing};

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct ObjectState {
    pub pool: DbPool,
    pub erasure: ErasureConfig,
    pub limits: LimitsConfig,
    pub topology: Topology,
    pub hash_ring: HashRing,
    pub mount_paths: HashMap<String, PathBuf>,
    /// Local staging directory used by the multipart-upload pipeline
    /// (see [`crate::services::multipart_service`]).
    pub scratch_dir: PathBuf,
}

impl ObjectState {
    pub fn new(pool: DbPool, app: &AppConfig, topology: Topology) -> Self {
        let hash_ring = HashRing::new(&topology.nodes);
        let mount_paths = topology
            .nodes
            .iter()
            .map(|n| (n.id.clone(), n.mount_path.clone()))
            .collect();
        let scratch_dir = topology
            .nodes
            .first()
            .map(|n| n.mount_path.join(".staging"))
            .unwrap_or_else(|| std::env::temp_dir().join("vaultmesh-staging"));
        Self {
            pool,
            erasure: app.erasure.clone(),
            limits: app.limits.clone(),
            topology,
            hash_ring,
            mount_paths,
            scratch_dir,
        }
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum ObjectServiceError {
    #[error("bucket: {0}")]
    Bucket(#[from] BucketServiceError),
    #[error("ingest: {0}")]
    Ingest(#[from] IngestError),
    #[error("erasure: {0}")]
    Erasure(#[from] erasure::ErasureError),
    #[error("placement: {0}")]
    Placement(#[from] placement::PlacementError),
    #[error("shard io: {0}")]
    ShardIo(#[from] shard_io::ShardIoError),
    #[error("object not found")]
    NotFound,
    #[error("quota exceeded: {used} bytes would exceed limit of {quota}")]
    QuotaExceeded { used: i64, quota: i64 },
    #[error("precondition failed")]
    PreconditionFailed,
    #[error("not modified")]
    NotModified,
    #[error("inconsistent state: {0}")]
    Inconsistent(String),
    #[error("connection pool: {0}")]
    Pool(String),
    #[error("db: {0}")]
    Db(#[from] diesel::result::Error),
}

// ---------------------------------------------------------------------------
// Result views
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct PutResult {
    pub object_id: Uuid,
    pub version_id: String,
    pub etag: String,
    pub size_bytes: u64,
    pub content_type: String,
    pub deduped: bool,
}

#[derive(Debug, Clone)]
pub struct GetResult {
    pub bytes: Vec<u8>,
    pub etag: String,
    pub version_id: String,
    pub size_bytes: u64,
    pub content_type: Option<String>,
    pub custom_metadata: JsonValue,
    pub modified_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct HeadResult {
    pub etag: String,
    pub version_id: String,
    pub size_bytes: u64,
    pub content_type: Option<String>,
    pub custom_metadata: JsonValue,
    pub modified_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Conditional-header helpers
// ---------------------------------------------------------------------------

fn etag_matches(header_value: &str, current: &str) -> bool {
    header_value.split(',').any(|t| {
        let trimmed = t
            .trim()
            .trim_start_matches("W/")
            .trim()
            .trim_matches('"');
        trimmed == current
    })
}

pub fn check_get_conditionals(
    current_etag: &str,
    if_match: Option<&str>,
    if_none_match: Option<&str>,
) -> Result<(), ObjectServiceError> {
    if let Some(inm) = if_none_match {
        if inm.trim() == "*" || etag_matches(inm, current_etag) {
            return Err(ObjectServiceError::NotModified);
        }
    }
    if let Some(im) = if_match {
        if im.trim() != "*" && !etag_matches(im, current_etag) {
            return Err(ObjectServiceError::PreconditionFailed);
        }
    }
    Ok(())
}

pub fn check_put_conditionals(
    existing_etag: Option<&str>,
    if_match: Option<&str>,
    if_none_match: Option<&str>,
) -> Result<(), ObjectServiceError> {
    if let Some(inm) = if_none_match {
        if inm.trim() == "*" {
            if existing_etag.is_some() {
                return Err(ObjectServiceError::PreconditionFailed);
            }
        } else if let Some(et) = existing_etag {
            if etag_matches(inm, et) {
                return Err(ObjectServiceError::PreconditionFailed);
            }
        }
    }
    if let Some(im) = if_match {
        if im.trim() == "*" {
            if existing_etag.is_none() {
                return Err(ObjectServiceError::PreconditionFailed);
            }
        } else {
            match existing_etag {
                None => return Err(ObjectServiceError::PreconditionFailed),
                Some(et) => {
                    if !etag_matches(im, et) {
                        return Err(ObjectServiceError::PreconditionFailed);
                    }
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn lookup_object(
    conn: &mut DbConn,
    bucket_id: Uuid,
    object_key: &str,
) -> Result<Option<ObjectRow>, ObjectServiceError> {
    use objects::dsl as o;
    Ok(o::objects
        .filter(o::bucket_id.eq(bucket_id))
        .filter(o::object_key.eq(object_key))
        .select(ObjectRow::as_select())
        .first::<ObjectRow>(conn)
        .optional()?)
}

fn ensure_node_uuids(
    conn: &mut DbConn,
    state: &ObjectState,
) -> Result<HashMap<String, Uuid>, ObjectServiceError> {
    use shard_nodes::dsl as sn;
    let existing: Vec<(String, Uuid)> = sn::shard_nodes
        .select((sn::node_id, sn::id))
        .load::<(String, Uuid)>(conn)?;
    let mut map: HashMap<String, Uuid> = existing.into_iter().collect();
    for node in &state.topology.nodes {
        if !map.contains_key(&node.id) {
            let mount_str = node.mount_path.to_string_lossy().to_string();
            let new = NewShardNode {
                node_id: &node.id,
                zone: &node.zone,
                mount_path: &mount_str,
                capacity_bytes: node.capacity_bytes as i64,
            };
            let row: ShardNodeRow = diesel::insert_into(shard_nodes::table)
                .values(&new)
                .get_result::<ShardNodeRow>(conn)?;
            map.insert(row.node_id, row.id);
        }
    }
    Ok(map)
}

fn load_shard_nodes(
    conn: &mut DbConn,
) -> Result<HashMap<Uuid, ShardNodeRow>, ObjectServiceError> {
    use shard_nodes::dsl as sn;
    let rows: Vec<ShardNodeRow> = sn::shard_nodes
        .select(ShardNodeRow::as_select())
        .load::<ShardNodeRow>(conn)?;
    Ok(rows.into_iter().map(|n| (n.id, n)).collect())
}

fn touch_access(conn: &mut DbConn, object_id: Uuid) -> Result<(), ObjectServiceError> {
    use objects::dsl as o;
    let now = Utc::now();
    diesel::update(o::objects.filter(o::id.eq(object_id)))
        .set(o::last_access_at.eq(now))
        .execute(conn)?;
    use tier_state::dsl as t;
    diesel::update(t::tier_state.filter(t::object_id.eq(object_id)))
        .set(t::last_access_at.eq(now))
        .execute(conn)?;
    Ok(())
}

fn upsert_tier_hot(
    conn: &mut DbConn,
    object_id: Uuid,
) -> Result<(), ObjectServiceError> {
    use diesel::pg::upsert::excluded;
    use tier_state::dsl as t;
    let now = Utc::now();
    diesel::insert_into(t::tier_state)
        .values((
            t::object_id.eq(object_id),
            t::tier.eq("hot"),
            t::last_access_at.eq(now),
            t::classified_at.eq(now),
        ))
        .on_conflict(t::object_id)
        .do_update()
        .set((
            t::tier.eq(excluded(t::tier)),
            t::last_access_at.eq(excluded(t::last_access_at)),
        ))
        .execute(conn)?;
    Ok(())
}

struct ShardInsert {
    shard_index: i32,
    kind: String,
    node_id: Uuid,
    relative_path: String,
    sha256: String,
    byte_size: i64,
}

// ---------------------------------------------------------------------------
// PUT
// ---------------------------------------------------------------------------

pub fn put_object(
    state: &ObjectState,
    conn: &mut DbConn,
    bucket_name: &str,
    object_key: &str,
    payload: Vec<u8>,
    custom_headers: Vec<(String, String)>,
    content_type_hint: Option<&str>,
    actor_user_id: Option<Uuid>,
    if_match: Option<&str>,
    if_none_match: Option<&str>,
) -> Result<PutResult, ObjectServiceError> {
    let bucket = bucket_service::lookup_by_name(conn, bucket_name)?;
    let policy = bucket_service::lookup_policy(conn, bucket.id)?;
    // `_versioning_state` retained for future per-mode behavior (see
    // services::versioning_service); quota / used_bytes drive the
    // per-write quota check below.
    let (_versioning_state, quota_bytes, used_bytes) = match policy {
        Some(p) => (p.versioning_state, p.quota_bytes, p.used_bytes),
        None => ("disabled".to_string(), None, 0),
    };

    let existing = lookup_object(conn, bucket.id, object_key)?;
    let existing_etag = existing.as_ref().and_then(|o| o.etag.clone());
    let prev_size = existing.as_ref().map(|o| o.size_bytes).unwrap_or(0);

    check_put_conditionals(existing_etag.as_deref(), if_match, if_none_match)?;

    let processed = ingest::process_payload(
        payload,
        custom_headers,
        ProcessOptions {
            max_payload_bytes: state.limits.max_object_bytes,
            max_metadata_bytes: state.limits.custom_metadata_max_bytes,
            allowed_types: &[],
            content_type_hint,
        },
    )?;

    if let Some(quota) = quota_bytes {
        let new_used = used_bytes - prev_size + processed.size_bytes as i64;
        if new_used > quota {
            return Err(ObjectServiceError::QuotaExceeded {
                used: new_used,
                quota,
            });
        }
    }

    // The text version_id MUST be unique per write because the
    // `object_versions` table has a UNIQUE(object_id, version_id)
    // constraint. Even in `disabled` versioning mode (where the user
    // never queries by version_id), two PUTs to the same key would
    // otherwise violate the constraint on the second insert and
    // surface as a 500. We use a UUIDv7 across the board so the
    // identifier is also time-ordered for any later inspection.
    let version_id_str = Uuid::now_v7().to_string();

    // Disk-path identifier for shards. MUST be unique per write,
    // because two writes with the same `shard_path_id` would land on
    // identical files (`<v1>/<v2>/<id>/shard-NNNN.bin`) and overwrite
    // each other on disk — the GET path then collapses for the older
    // object and any DELETE wipes the survivor's shards.
    let shard_path_id = Uuid::new_v4().to_string();

    // Insert/get the object row.
    let object_row = match existing {
        Some(o) => o,
        None => {
            let new_obj = NewObject {
                bucket_id: bucket.id,
                object_key,
                size_bytes: 0,
                sha256: None,
                etag: None,
                content_type: None,
                custom_metadata: serde_json::json!({}),
                status: "active",
            };
            diesel::insert_into(objects::table)
                .values(&new_obj)
                .get_result::<ObjectRow>(conn)?
        }
    };

    // Encode + place + write shards (or share via dedup).
    let dedup_hit = dedup::lookup(conn, &processed.sha256_hex)?;
    let (shard_inserts, deduped) = match dedup_hit
        .as_ref()
        .and_then(|h| h.canonical_version_id)
    {
        Some(canonical_vid) => {
            use object_shards::dsl as os;
            let canonical: Vec<ObjectShardRow> = os::object_shards
                .filter(os::version_id.eq(canonical_vid))
                .order(os::shard_index.asc())
                .select(ObjectShardRow::as_select())
                .load::<ObjectShardRow>(conn)?;
            let inserts = canonical
                .into_iter()
                .map(|s| ShardInsert {
                    shard_index: s.shard_index,
                    kind: s.kind,
                    node_id: s.node_id,
                    relative_path: s.relative_path,
                    sha256: s.sha256,
                    byte_size: s.byte_size,
                })
                .collect::<Vec<_>>();
            (inserts, true)
        }
        None => {
            let encoded = erasure::encode(
                &processed.bytes,
                state.erasure.data_shards,
                state.erasure.parity_shards,
            )?;
            let key_seed =
                format!("{}/{}/{}", bucket.name, object_key, version_id_str);
            let plc = placement::place_object(
                &state.hash_ring,
                &state.topology.nodes,
                &state.erasure,
                &key_seed,
            )?;
            let node_uuids = ensure_node_uuids(conn, state)?;

            let mut inserts = Vec::with_capacity(plc.shards.len());
            for (idx, slot) in plc.shards.iter().enumerate() {
                let mount = state.mount_paths.get(&slot.node_id).ok_or_else(|| {
                    ObjectServiceError::Inconsistent(format!(
                        "no mount path for node {}",
                        slot.node_id
                    ))
                })?;
                let relative = shard_io::shard_relative_path(&shard_path_id, idx);
                let bytes = &encoded.shards[idx];
                shard_io::write_shard(mount, &relative, bytes)?;

                let node_uuid = node_uuids.get(&slot.node_id).copied().ok_or_else(|| {
                    ObjectServiceError::Inconsistent(format!(
                        "no shard_nodes row for {}",
                        slot.node_id
                    ))
                })?;
                inserts.push(ShardInsert {
                    shard_index: idx as i32,
                    kind: slot.kind.as_str().to_string(),
                    node_id: node_uuid,
                    relative_path: relative.to_string_lossy().to_string(),
                    sha256: erasure::sha256_hex(bytes),
                    byte_size: bytes.len() as i64,
                });
            }
            (inserts, false)
        }
    };

    // Insert object_versions row.
    let parent_version_id = object_row.current_version_id;
    let new_version = NewObjectVersion {
        object_id: object_row.id,
        version_id: &version_id_str,
        parent_version_id,
        size_bytes: processed.size_bytes as i64,
        sha256: &processed.sha256_hex,
        etag: &processed.etag,
        content_type: Some(processed.content_type.as_str()),
        custom_metadata: processed.custom_metadata.clone(),
        is_tombstone: false,
        created_by: actor_user_id,
    };
    let version_row: ObjectVersionRow = diesel::insert_into(object_versions::table)
        .values(&new_version)
        .get_result::<ObjectVersionRow>(conn)?;

    // Insert the per-shard rows.
    for s in shard_inserts {
        let new_shard = NewObjectShard {
            version_id: version_row.id,
            shard_index: s.shard_index,
            kind: &s.kind,
            node_id: s.node_id,
            relative_path: &s.relative_path,
            sha256: &s.sha256,
            byte_size: s.byte_size,
        };
        diesel::insert_into(object_shards::table)
            .values(&new_shard)
            .execute(conn)?;
    }

    // Register dedup. The first registration captures the canonical id;
    // every later registration just bumps the reference count.
    dedup::register(
        conn,
        &processed.sha256_hex,
        processed.size_bytes,
        Some(version_row.id),
    )?;

    // Update the objects row.
    {
        use objects::dsl as o;
        diesel::update(o::objects.filter(o::id.eq(object_row.id)))
            .set((
                o::current_version_id.eq(Some(version_row.id)),
                o::size_bytes.eq(processed.size_bytes as i64),
                o::sha256.eq(Some(processed.sha256_hex.as_str())),
                o::etag.eq(Some(processed.etag.as_str())),
                o::content_type.eq(Some(processed.content_type.as_str())),
                o::custom_metadata.eq(processed.custom_metadata.clone()),
                o::status.eq("active"),
                o::modified_at.eq(Utc::now()),
                o::last_access_at.eq(Utc::now()),
            ))
            .execute(conn)?;
    }

    // Bucket-level usage counter.
    let delta = processed.size_bytes as i64 - prev_size;
    if delta != 0 {
        use bucket_policies::dsl as bp;
        diesel::update(bp::bucket_policies.filter(bp::bucket_id.eq(bucket.id)))
            .set((
                bp::used_bytes.eq(bp::used_bytes + delta),
                bp::updated_at.eq(Utc::now()),
            ))
            .execute(conn)?;
    }

    upsert_tier_hot(conn, object_row.id)?;

    // Field-level change history vs the previous version's metadata.
    let prev_metadata: Option<serde_json::Value> = match parent_version_id {
        Some(pid) => {
            use object_versions::dsl as v;
            v::object_versions
                .filter(v::id.eq(pid))
                .select(v::custom_metadata)
                .first::<serde_json::Value>(conn)
                .optional()?
        }
        None => None,
    };
    crate::services::versioning_service::record_metadata_changes(
        conn,
        object_row.id,
        version_row.id,
        prev_metadata.as_ref(),
        &processed.custom_metadata,
        actor_user_id,
    )?;

    // Cap retention to the configured maximum (≤ 50 by config validation).
    crate::services::versioning_service::enforce_retention(
        conn,
        object_row.id,
        state.limits.version_retention,
    )?;

    Ok(PutResult {
        object_id: object_row.id,
        version_id: version_id_str,
        etag: processed.etag,
        size_bytes: processed.size_bytes,
        content_type: processed.content_type,
        deduped,
    })
}

// ---------------------------------------------------------------------------
// GET
// ---------------------------------------------------------------------------

pub fn get_object(
    state: &ObjectState,
    conn: &mut DbConn,
    bucket_name: &str,
    object_key: &str,
    if_match: Option<&str>,
    if_none_match: Option<&str>,
) -> Result<GetResult, ObjectServiceError> {
    let bucket = bucket_service::lookup_by_name(conn, bucket_name)?;
    let object = lookup_object(conn, bucket.id, object_key)?
        .ok_or(ObjectServiceError::NotFound)?;
    if object.status != "active" {
        return Err(ObjectServiceError::NotFound);
    }
    let current_etag = object.etag.clone().ok_or(ObjectServiceError::NotFound)?;
    check_get_conditionals(&current_etag, if_match, if_none_match)?;

    let version_id = object.current_version_id.ok_or(ObjectServiceError::NotFound)?;
    let version: ObjectVersionRow = {
        use object_versions::dsl as v;
        v::object_versions
            .filter(v::id.eq(version_id))
            .select(ObjectVersionRow::as_select())
            .first::<ObjectVersionRow>(conn)?
    };
    if version.is_tombstone {
        return Err(ObjectServiceError::NotFound);
    }

    let shard_rows: Vec<ObjectShardRow> = {
        use object_shards::dsl as os;
        os::object_shards
            .filter(os::version_id.eq(version_id))
            .order(os::shard_index.asc())
            .select(ObjectShardRow::as_select())
            .load::<ObjectShardRow>(conn)?
    };
    let nodes = load_shard_nodes(conn)?;

    let mut available: Vec<(usize, Vec<u8>)> = Vec::new();
    for shard in &shard_rows {
        if available.len() >= state.erasure.data_shards {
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
        state.erasure.data_shards,
        state.erasure.parity_shards,
        version.size_bytes as usize,
    )?;

    touch_access(conn, object.id)?;

    Ok(GetResult {
        bytes,
        etag: version.etag,
        version_id: version.version_id,
        size_bytes: version.size_bytes as u64,
        content_type: version.content_type,
        custom_metadata: version.custom_metadata,
        modified_at: object.modified_at,
    })
}

// ---------------------------------------------------------------------------
// HEAD
// ---------------------------------------------------------------------------

pub fn head_object(
    conn: &mut DbConn,
    bucket_name: &str,
    object_key: &str,
    if_match: Option<&str>,
    if_none_match: Option<&str>,
) -> Result<HeadResult, ObjectServiceError> {
    let bucket = bucket_service::lookup_by_name(conn, bucket_name)?;
    let object = lookup_object(conn, bucket.id, object_key)?
        .ok_or(ObjectServiceError::NotFound)?;
    if object.status != "active" {
        return Err(ObjectServiceError::NotFound);
    }
    let etag = object.etag.clone().ok_or(ObjectServiceError::NotFound)?;
    check_get_conditionals(&etag, if_match, if_none_match)?;

    let version_id = object.current_version_id.ok_or(ObjectServiceError::NotFound)?;
    let version: ObjectVersionRow = {
        use object_versions::dsl as v;
        v::object_versions
            .filter(v::id.eq(version_id))
            .select(ObjectVersionRow::as_select())
            .first::<ObjectVersionRow>(conn)?
    };
    if version.is_tombstone {
        return Err(ObjectServiceError::NotFound);
    }

    touch_access(conn, object.id)?;

    Ok(HeadResult {
        etag: version.etag,
        version_id: version.version_id,
        size_bytes: version.size_bytes as u64,
        content_type: version.content_type,
        custom_metadata: version.custom_metadata,
        modified_at: object.modified_at,
    })
}

// ---------------------------------------------------------------------------
// DELETE
// ---------------------------------------------------------------------------

pub fn delete_object(
    state: &ObjectState,
    conn: &mut DbConn,
    bucket_name: &str,
    object_key: &str,
    actor_user_id: Option<Uuid>,
) -> Result<(), ObjectServiceError> {
    let bucket = bucket_service::lookup_by_name(conn, bucket_name)?;
    let policy = bucket_service::lookup_policy(conn, bucket.id)?;
    let versioning_state = policy
        .as_ref()
        .map(|p| p.versioning_state.as_str())
        .unwrap_or("disabled")
        .to_string();

    let object = lookup_object(conn, bucket.id, object_key)?
        .ok_or(ObjectServiceError::NotFound)?;
    if object.status != "active" {
        return Err(ObjectServiceError::NotFound);
    }

    if versioning_state == "enabled" || versioning_state == "suspended" {
        let version_id_str = if versioning_state == "enabled" {
            Uuid::new_v4().to_string()
        } else {
            "null".to_string()
        };

        let new_version = NewObjectVersion {
            object_id: object.id,
            version_id: &version_id_str,
            parent_version_id: object.current_version_id,
            size_bytes: 0,
            sha256: "",
            etag: "",
            content_type: None,
            custom_metadata: serde_json::json!({}),
            is_tombstone: true,
            created_by: actor_user_id,
        };
        let version_row: ObjectVersionRow = diesel::insert_into(object_versions::table)
            .values(&new_version)
            .get_result::<ObjectVersionRow>(conn)?;

        use objects::dsl as o;
        diesel::update(o::objects.filter(o::id.eq(object.id)))
            .set((
                o::current_version_id.eq(Some(version_row.id)),
                o::status.eq("tombstone"),
                o::modified_at.eq(Utc::now()),
            ))
            .execute(conn)?;
        return Ok(());
    }

    // Hard delete (versioning disabled).
    let prev_size = object.size_bytes;
    let prev_sha = object.sha256.clone();

    let shard_rows: Vec<ObjectShardRow> =
        if let Some(version_id) = object.current_version_id {
            use object_shards::dsl as os;
            os::object_shards
                .filter(os::version_id.eq(version_id))
                .select(ObjectShardRow::as_select())
                .load::<ObjectShardRow>(conn)?
        } else {
            Vec::new()
        };
    let nodes = load_shard_nodes(conn)?;

    if let Some(sha) = prev_sha {
        let remaining = dedup::release(conn, &sha)?;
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

    use objects::dsl as o;
    diesel::delete(o::objects.filter(o::id.eq(object.id))).execute(conn)?;

    if prev_size != 0 {
        use bucket_policies::dsl as bp;
        diesel::update(bp::bucket_policies.filter(bp::bucket_id.eq(bucket.id)))
            .set((
                bp::used_bytes.eq(bp::used_bytes - prev_size),
                bp::updated_at.eq(Utc::now()),
            ))
            .execute(conn)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etag_matches_strips_quotes_and_weak_marker() {
        assert!(etag_matches("\"abc\"", "abc"));
        assert!(etag_matches("W/\"abc\"", "abc"));
        assert!(etag_matches("\"a\", \"b\", \"c\"", "b"));
        assert!(!etag_matches("\"a\"", "b"));
    }

    #[test]
    fn put_conditional_star_blocks_overwrite() {
        let r = check_put_conditionals(Some("e1"), None, Some("*"));
        assert!(matches!(r, Err(ObjectServiceError::PreconditionFailed)));
        let r = check_put_conditionals(None, None, Some("*"));
        assert!(r.is_ok());
    }

    #[test]
    fn put_if_match_requires_existing() {
        let r = check_put_conditionals(None, Some("\"e1\""), None);
        assert!(matches!(r, Err(ObjectServiceError::PreconditionFailed)));
        let r = check_put_conditionals(Some("e1"), Some("\"e1\""), None);
        assert!(r.is_ok());
        let r = check_put_conditionals(Some("e1"), Some("\"e2\""), None);
        assert!(matches!(r, Err(ObjectServiceError::PreconditionFailed)));
    }

    #[test]
    fn get_if_none_match_yields_not_modified() {
        let r = check_get_conditionals("e1", None, Some("\"e1\""));
        assert!(matches!(r, Err(ObjectServiceError::NotModified)));
        let r = check_get_conditionals("e1", None, Some("*"));
        assert!(matches!(r, Err(ObjectServiceError::NotModified)));
        let r = check_get_conditionals("e1", None, Some("\"other\""));
        assert!(r.is_ok());
    }

    #[test]
    fn get_if_match_yields_precondition_failed() {
        let r = check_get_conditionals("e1", Some("\"other\""), None);
        assert!(matches!(r, Err(ObjectServiceError::PreconditionFailed)));
        let r = check_get_conditionals("e1", Some("\"e1\""), None);
        assert!(r.is_ok());
    }
}
