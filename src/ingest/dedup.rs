//! SHA-256-fingerprint dedup index.
//!
//! Each unique payload digest gets a row in `dedup_index` that tracks
//! the canonical `object_versions.id` and a reference count. New
//! incoming payloads with a matching digest can link to the existing
//! shard set instead of being re-encoded and re-written.

use diesel::prelude::*;
use uuid::Uuid;

use crate::db::models::{DedupIndexRow, NewDedupIndex};
use crate::db::schema::dedup_index;
use crate::db::DbConn;

#[derive(Debug, Clone)]
pub struct DedupHit {
    pub sha256: String,
    pub canonical_version_id: Option<Uuid>,
    pub size_bytes: u64,
    pub reference_count: i64,
}

impl From<DedupIndexRow> for DedupHit {
    fn from(r: DedupIndexRow) -> Self {
        Self {
            sha256: r.sha256,
            canonical_version_id: r.canonical_version_id,
            size_bytes: r.size_bytes as u64,
            reference_count: r.reference_count,
        }
    }
}

/// Look up an existing entry by SHA-256 hex.
pub fn lookup(conn: &mut DbConn, sha256_hex: &str) -> QueryResult<Option<DedupHit>> {
    use dedup_index::dsl as d;
    let row: Option<DedupIndexRow> = d::dedup_index
        .filter(d::sha256.eq(sha256_hex))
        .select(DedupIndexRow::as_select())
        .first::<DedupIndexRow>(conn)
        .optional()?;
    Ok(row.map(DedupHit::from))
}

/// Register a new write of a payload. Inserts a row when the digest is
/// unseen (capturing the canonical version) or increments the existing
/// reference count by 1.
pub fn register(
    conn: &mut DbConn,
    sha256_hex: &str,
    size_bytes: u64,
    canonical_version_id: Option<Uuid>,
) -> QueryResult<DedupHit> {
    use dedup_index::dsl as d;
    let existing = lookup(conn, sha256_hex)?;
    if let Some(_hit) = existing {
        diesel::update(d::dedup_index.filter(d::sha256.eq(sha256_hex)))
            .set(d::reference_count.eq(d::reference_count + 1))
            .execute(conn)?;
    } else {
        let new = NewDedupIndex {
            sha256: sha256_hex,
            canonical_version_id,
            size_bytes: size_bytes as i64,
            reference_count: 1,
        };
        diesel::insert_into(dedup_index::table)
            .values(&new)
            .execute(conn)?;
    }
    // Re-read so the caller sees the post-update state.
    Ok(lookup(conn, sha256_hex)?.expect("just inserted/updated"))
}

/// Decrement the reference count. The row is deleted when the counter
/// drops to zero. Returns the new reference count, or `0` if deleted,
/// or `-1` if no row existed in the first place.
pub fn release(conn: &mut DbConn, sha256_hex: &str) -> QueryResult<i64> {
    use dedup_index::dsl as d;
    let row: Option<DedupIndexRow> = d::dedup_index
        .filter(d::sha256.eq(sha256_hex))
        .select(DedupIndexRow::as_select())
        .first::<DedupIndexRow>(conn)
        .optional()?;
    let Some(row) = row else { return Ok(-1) };
    let new_count = row.reference_count - 1;
    if new_count <= 0 {
        diesel::delete(d::dedup_index.filter(d::sha256.eq(sha256_hex)))
            .execute(conn)?;
        Ok(0)
    } else {
        diesel::update(d::dedup_index.filter(d::sha256.eq(sha256_hex)))
            .set(d::reference_count.eq(new_count))
            .execute(conn)?;
        Ok(new_count)
    }
}
