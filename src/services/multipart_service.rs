//! Multipart upload pipeline.
//!
//! Lifecycle:
//!   1. `initiate` — allocates an `upload_id`, persists the
//!      [`MultipartUploadRow`] in `in_progress`, and creates the
//!      per-upload scratch directory.
//!   2. `upload_part` — buffers a single part (≤ 100 MB) atomically into
//!      the scratch dir and upserts a [`MultipartPartRow`].
//!   3. `complete` — verifies declared part ETags match what we have on
//!      disk, concatenates the parts in `part_number` order, and runs
//!      the bytes through [`object_service::put_object`] (which handles
//!      ingest validation, dedup, EXIF stripping, encoding, placement,
//!      and shard write).
//!   4. `abort` — flips `status = 'aborted'`, deletes the part rows,
//!      and removes the scratch dir.

use std::fs;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use diesel::pg::upsert::excluded;
use diesel::prelude::*;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use thiserror::Error;
use uuid::Uuid;

use crate::db::models::{
    BucketRow, MultipartPartRow, MultipartUploadRow, NewMultipartPart,
    NewMultipartUpload,
};
use crate::db::schema::{buckets, multipart_parts, multipart_uploads};
use crate::db::DbConn;
use crate::ingest::{self, IngestError};
use crate::services::bucket_service::{self, BucketServiceError};
use crate::services::object_service::{self, ObjectServiceError, ObjectState, PutResult};
use crate::storage::erasure;

pub const MIN_PART_NUMBER: i32 = 1;
pub const MAX_PART_NUMBER: i32 = 10_000;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum MultipartServiceError {
    #[error("bucket: {0}")]
    Bucket(#[from] BucketServiceError),
    #[error("upload not found")]
    UploadNotFound,
    #[error("upload is not in progress")]
    NotInProgress,
    #[error("invalid part number {0}: must be in 1..=10000")]
    InvalidPartNumber(i32),
    #[error("part too large: {actual} bytes exceeds {limit}")]
    PartTooLarge { actual: u64, limit: u64 },
    #[error("invalid part list: {0}")]
    InvalidPartList(String),
    #[error("etag mismatch for part {part_number}")]
    PartEtagMismatch { part_number: i32 },
    #[error("scratch io: {0}")]
    ScratchIo(String),
    #[error("ingest: {0}")]
    Ingest(#[from] IngestError),
    #[error("object service: {0}")]
    Object(#[from] ObjectServiceError),
    #[error("connection pool: {0}")]
    Pool(String),
    #[error("db: {0}")]
    Db(#[from] diesel::result::Error),
}

// ---------------------------------------------------------------------------
// Result views + declared-part shape
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct InitiateResult {
    pub upload_id: String,
    pub bucket: String,
    pub key: String,
    pub initiated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PartUploaded {
    pub part_number: i32,
    pub etag: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeclaredPart {
    pub part_number: i32,
    pub etag: String,
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

pub fn initiate(
    state: &ObjectState,
    conn: &mut DbConn,
    bucket_name: &str,
    object_key: &str,
    custom_headers: Vec<(String, String)>,
    content_type_hint: Option<&str>,
    initiated_by: Option<Uuid>,
) -> Result<InitiateResult, MultipartServiceError> {
    let bucket = bucket_service::lookup_by_name(conn, bucket_name)?;

    // Pre-validate metadata size so the failure happens at initiate time.
    let custom_metadata = ingest::validation::parse_custom_metadata(
        custom_headers,
        state.limits.custom_metadata_max_bytes,
    )?;

    let upload_id = format!("UM{}", random_suffix());
    let scratch = scratch_path_for(&state.scratch_dir, &upload_id);
    fs::create_dir_all(&scratch).map_err(|e| {
        MultipartServiceError::ScratchIo(format!("mkdir {}: {}", scratch.display(), e))
    })?;

    let new_upload = NewMultipartUpload {
        upload_id: &upload_id,
        bucket_id: bucket.id,
        object_key,
        initiated_by,
        custom_metadata,
        content_type: content_type_hint,
    };
    let row: MultipartUploadRow = diesel::insert_into(multipart_uploads::table)
        .values(&new_upload)
        .get_result::<MultipartUploadRow>(conn)?;

    Ok(InitiateResult {
        upload_id: row.upload_id,
        bucket: bucket_name.to_string(),
        key: object_key.to_string(),
        initiated_at: row.initiated_at,
    })
}

pub fn upload_part(
    state: &ObjectState,
    conn: &mut DbConn,
    upload_id: &str,
    part_number: i32,
    bytes: Vec<u8>,
) -> Result<PartUploaded, MultipartServiceError> {
    if !(MIN_PART_NUMBER..=MAX_PART_NUMBER).contains(&part_number) {
        return Err(MultipartServiceError::InvalidPartNumber(part_number));
    }
    if (bytes.len() as u64) > state.limits.max_part_bytes {
        return Err(MultipartServiceError::PartTooLarge {
            actual: bytes.len() as u64,
            limit: state.limits.max_part_bytes,
        });
    }

    let upload = lookup_upload(conn, upload_id)?;
    if upload.status != "in_progress" {
        return Err(MultipartServiceError::NotInProgress);
    }

    let sha = erasure::sha256_hex(&bytes);
    let etag = sha.clone();

    let scratch = scratch_path_for(&state.scratch_dir, upload_id);
    fs::create_dir_all(&scratch).map_err(|e| {
        MultipartServiceError::ScratchIo(format!("mkdir {}: {}", scratch.display(), e))
    })?;
    let part_file = scratch.join(format!("part-{:05}.bin", part_number));

    // Atomic write via tmp + rename.
    let tmp = part_file.with_extension("bin.tmp");
    fs::write(&tmp, &bytes).map_err(|e| {
        MultipartServiceError::ScratchIo(format!("write {}: {}", tmp.display(), e))
    })?;
    if part_file.exists() {
        let _ = fs::remove_file(&part_file);
    }
    fs::rename(&tmp, &part_file).map_err(|e| {
        MultipartServiceError::ScratchIo(format!(
            "rename {}: {}",
            part_file.display(),
            e
        ))
    })?;

    let scratch_path_str = part_file.to_string_lossy().to_string();
    let new_part = NewMultipartPart {
        upload_id: upload.id,
        part_number,
        size_bytes: bytes.len() as i64,
        sha256: &sha,
        etag: &etag,
        scratch_path: &scratch_path_str,
    };
    diesel::insert_into(multipart_parts::table)
        .values(&new_part)
        .on_conflict((multipart_parts::upload_id, multipart_parts::part_number))
        .do_update()
        .set((
            multipart_parts::size_bytes.eq(excluded(multipart_parts::size_bytes)),
            multipart_parts::sha256.eq(excluded(multipart_parts::sha256)),
            multipart_parts::etag.eq(excluded(multipart_parts::etag)),
            multipart_parts::scratch_path.eq(excluded(multipart_parts::scratch_path)),
            multipart_parts::uploaded_at.eq(Utc::now()),
        ))
        .execute(conn)?;

    Ok(PartUploaded {
        part_number,
        etag,
        size_bytes: bytes.len() as u64,
    })
}

pub fn complete(
    state: &ObjectState,
    conn: &mut DbConn,
    upload_id: &str,
    declared: Vec<DeclaredPart>,
    actor_user_id: Option<Uuid>,
) -> Result<PutResult, MultipartServiceError> {
    let upload = lookup_upload(conn, upload_id)?;
    if upload.status != "in_progress" {
        return Err(MultipartServiceError::NotInProgress);
    }
    if declared.is_empty() {
        return Err(MultipartServiceError::InvalidPartList(
            "declared parts list is empty".into(),
        ));
    }

    let stored: Vec<MultipartPartRow> = {
        use multipart_parts::dsl as p;
        p::multipart_parts
            .filter(p::upload_id.eq(upload.id))
            .order(p::part_number.asc())
            .select(MultipartPartRow::as_select())
            .load::<MultipartPartRow>(conn)?
    };

    if stored.len() != declared.len() {
        return Err(MultipartServiceError::InvalidPartList(format!(
            "expected {} parts, declared {}",
            stored.len(),
            declared.len()
        )));
    }

    // Sort declared parts by part_number and pair with stored.
    let mut declared = declared;
    declared.sort_by_key(|d| d.part_number);
    for (decl, st) in declared.iter().zip(stored.iter()) {
        if decl.part_number != st.part_number {
            return Err(MultipartServiceError::InvalidPartList(format!(
                "missing or duplicate part {}",
                decl.part_number
            )));
        }
        if normalize_etag(&decl.etag) != st.etag {
            return Err(MultipartServiceError::PartEtagMismatch {
                part_number: st.part_number,
            });
        }
    }

    // Concatenate bytes.
    let total: usize = stored.iter().map(|s| s.size_bytes as usize).sum();
    let mut payload: Vec<u8> = Vec::with_capacity(total);
    for st in &stored {
        let bytes = fs::read(&st.scratch_path).map_err(|e| {
            MultipartServiceError::ScratchIo(format!(
                "read {}: {}",
                st.scratch_path, e
            ))
        })?;
        payload.extend(bytes);
    }

    // Resolve bucket name for the put call.
    let bucket_row: BucketRow = {
        use buckets::dsl as b;
        b::buckets
            .filter(b::id.eq(upload.bucket_id))
            .select(BucketRow::as_select())
            .first::<BucketRow>(conn)?
    };

    let custom_headers = metadata_to_headers(&upload.custom_metadata);
    let content_type_hint = upload.content_type.clone();
    let object_key = upload.object_key.clone();

    let put_result = object_service::put_object(
        state,
        conn,
        &bucket_row.name,
        &object_key,
        payload,
        custom_headers,
        content_type_hint.as_deref(),
        actor_user_id,
        None,
        None,
    )?;

    // Mark upload completed.
    {
        use multipart_uploads::dsl as mu;
        diesel::update(mu::multipart_uploads.filter(mu::id.eq(upload.id)))
            .set((
                mu::status.eq("completed"),
                mu::completed_at.eq(Some(Utc::now())),
            ))
            .execute(conn)?;
    }

    // Clean scratch.
    let scratch = scratch_path_for(&state.scratch_dir, upload_id);
    let _ = fs::remove_dir_all(scratch);

    Ok(put_result)
}

pub fn abort(
    state: &ObjectState,
    conn: &mut DbConn,
    upload_id: &str,
) -> Result<(), MultipartServiceError> {
    let upload = lookup_upload(conn, upload_id)?;

    if upload.status == "in_progress" {
        use multipart_uploads::dsl as mu;
        diesel::update(mu::multipart_uploads.filter(mu::id.eq(upload.id)))
            .set((
                mu::status.eq("aborted"),
                mu::completed_at.eq(Some(Utc::now())),
            ))
            .execute(conn)?;
    }

    {
        use multipart_parts::dsl as p;
        diesel::delete(p::multipart_parts.filter(p::upload_id.eq(upload.id)))
            .execute(conn)?;
    }

    let scratch = scratch_path_for(&state.scratch_dir, upload_id);
    let _ = fs::remove_dir_all(scratch);

    Ok(())
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

fn lookup_upload(
    conn: &mut DbConn,
    upload_id: &str,
) -> Result<MultipartUploadRow, MultipartServiceError> {
    use multipart_uploads::dsl as mu;
    mu::multipart_uploads
        .filter(mu::upload_id.eq(upload_id))
        .select(MultipartUploadRow::as_select())
        .first::<MultipartUploadRow>(conn)
        .optional()?
        .ok_or(MultipartServiceError::UploadNotFound)
}

fn random_suffix() -> String {
    let mut buf = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut buf);
    B64URL.encode(buf)
}

fn scratch_path_for(base: &Path, upload_id: &str) -> PathBuf {
    base.join(upload_id)
}

fn normalize_etag(etag: &str) -> String {
    etag.trim()
        .trim_start_matches("W/")
        .trim()
        .trim_matches('"')
        .to_string()
}

fn metadata_to_headers(metadata: &JsonValue) -> Vec<(String, String)> {
    let Some(obj) = metadata.as_object() else {
        return Vec::new();
    };
    obj.iter()
        .map(|(k, v)| {
            let val = match v {
                JsonValue::String(s) => s.clone(),
                other => other.to_string(),
            };
            (format!("x-vaultmesh-meta-{}", k), val)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etag_normalization_strips_quotes_and_weak_marker() {
        assert_eq!(normalize_etag("\"abc\""), "abc");
        assert_eq!(normalize_etag("W/\"abc\""), "abc");
        assert_eq!(normalize_etag("abc"), "abc");
    }

    #[test]
    fn metadata_to_headers_round_trips_strings() {
        let v = serde_json::json!({"owner": "alice", "tag": "blue"});
        let mut h = metadata_to_headers(&v);
        h.sort();
        assert_eq!(
            h,
            vec![
                ("x-vaultmesh-meta-owner".to_string(), "alice".to_string()),
                ("x-vaultmesh-meta-tag".to_string(), "blue".to_string()),
            ]
        );
    }
}
