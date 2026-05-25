//! Bucket service: domain logic for bucket lifecycle and policy.
//!
//! Each bucket has a 1:1 `bucket_policies` row created alongside it.
//! Policy fields `versioning_state`, `lifecycle_expire_days`, and
//! `quota_bytes` are mutated through dedicated functions so the API
//! layer can stay thin.

use chrono::Utc;
use diesel::prelude::*;
use thiserror::Error;
use uuid::Uuid;

use crate::db::models::{BucketPolicyRow, BucketRow, NewBucket, NewBucketPolicy};
use crate::db::schema::{bucket_policies, buckets, objects};
use crate::db::DbConn;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum BucketServiceError {
    #[error("invalid bucket name: {0}")]
    InvalidName(String),
    #[error("bucket already exists: {0}")]
    AlreadyExists(String),
    #[error("bucket not found: {0}")]
    NotFound(String),
    #[error("bucket is not empty")]
    NotEmpty,
    #[error("invalid versioning state '{0}' (expected 'enabled' or 'suspended')")]
    InvalidVersioningState(String),
    #[error("lifecycle expire_days must be >= 1")]
    InvalidLifecycle,
    #[error("quota_bytes must be >= 0")]
    InvalidQuota,
    #[error("connection pool: {0}")]
    Pool(String),
    #[error("db: {0}")]
    Db(#[from] diesel::result::Error),
}

// ---------------------------------------------------------------------------
// Bucket name validation (DNS-style, S3-flavoured)
// ---------------------------------------------------------------------------

/// Validate a bucket name. Rules: 3..=63 chars, lowercase ASCII +
/// digits + `-`/`.`, must start and end with `[a-z0-9]`, no `..`,
/// `-.`, or `.-` substrings, and must not parse as an IP address.
pub fn validate_bucket_name(name: &str) -> Result<(), BucketServiceError> {
    if name.len() < 3 || name.len() > 63 {
        return Err(BucketServiceError::InvalidName(
            "must be 3..=63 characters".into(),
        ));
    }
    if !name.chars().all(|c| {
        c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.'
    }) {
        return Err(BucketServiceError::InvalidName(
            "only lowercase letters, digits, '-' and '.' are allowed".into(),
        ));
    }
    let first = name.chars().next().unwrap();
    let last = name.chars().last().unwrap();
    if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
        return Err(BucketServiceError::InvalidName(
            "must start and end with [a-z0-9]".into(),
        ));
    }
    if name.contains("..") || name.contains(".-") || name.contains("-.") {
        return Err(BucketServiceError::InvalidName(
            "must not contain '..', '.-' or '-.'".into(),
        ));
    }
    if name.parse::<std::net::IpAddr>().is_ok() {
        return Err(BucketServiceError::InvalidName(
            "must not be formatted as an IP address".into(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/// Create a bucket and its default-policy row in a single transaction.
pub fn create(
    conn: &mut DbConn,
    name: &str,
    owner_id: Uuid,
) -> Result<(BucketRow, BucketPolicyRow), BucketServiceError> {
    validate_bucket_name(name)?;
    conn.transaction::<_, BucketServiceError, _>(|conn| {
        let new = NewBucket { name, owner_id };
        let bucket: BucketRow = match diesel::insert_into(buckets::table)
            .values(&new)
            .get_result::<BucketRow>(conn)
        {
            Ok(b) => b,
            Err(diesel::result::Error::DatabaseError(
                diesel::result::DatabaseErrorKind::UniqueViolation,
                _,
            )) => return Err(BucketServiceError::AlreadyExists(name.to_string())),
            Err(e) => return Err(e.into()),
        };

        let new_policy = NewBucketPolicy {
            bucket_id: bucket.id,
            versioning_state: "disabled".to_string(),
            lifecycle_expire_days: None,
            quota_bytes: None,
        };
        let policy: BucketPolicyRow = diesel::insert_into(bucket_policies::table)
            .values(&new_policy)
            .get_result::<BucketPolicyRow>(conn)?;
        Ok((bucket, policy))
    })
}

/// List every bucket together with its policy row (when present).
pub fn list(
    conn: &mut DbConn,
) -> Result<Vec<(BucketRow, Option<BucketPolicyRow>)>, BucketServiceError> {
    use buckets::dsl as b;
    let bs: Vec<BucketRow> = b::buckets
        .order(b::name.asc())
        .select(BucketRow::as_select())
        .load::<BucketRow>(conn)?;
    let mut out = Vec::with_capacity(bs.len());
    for bucket in bs {
        let policy = lookup_policy(conn, bucket.id)?;
        out.push((bucket, policy));
    }
    Ok(out)
}

/// Delete a bucket. Refuses if any object rows still reference the
/// bucket, regardless of their lifecycle status.
pub fn delete(conn: &mut DbConn, name: &str) -> Result<(), BucketServiceError> {
    let bucket = lookup_by_name(conn, name)?;
    use objects::dsl as o;
    let count: i64 = o::objects
        .filter(o::bucket_id.eq(bucket.id))
        .count()
        .get_result(conn)?;
    if count > 0 {
        return Err(BucketServiceError::NotEmpty);
    }
    use buckets::dsl as b;
    diesel::delete(b::buckets.filter(b::id.eq(bucket.id))).execute(conn)?;
    Ok(())
}

/// Set the bucket's versioning state. Accepts only `"enabled"` or
/// `"suspended"`.
pub fn set_versioning(
    conn: &mut DbConn,
    name: &str,
    state: &str,
) -> Result<BucketPolicyRow, BucketServiceError> {
    if state != "enabled" && state != "suspended" {
        return Err(BucketServiceError::InvalidVersioningState(state.into()));
    }
    let bucket = lookup_by_name(conn, name)?;
    use bucket_policies::dsl as p;
    let updated: BucketPolicyRow = diesel::update(
        p::bucket_policies.filter(p::bucket_id.eq(bucket.id)),
    )
    .set((
        p::versioning_state.eq(state),
        p::updated_at.eq(Utc::now()),
    ))
    .returning(BucketPolicyRow::as_returning())
    .get_result::<BucketPolicyRow>(conn)?;
    Ok(updated)
}

/// Set the lifecycle expiration threshold. `expire_days` must be >= 1.
pub fn set_lifecycle(
    conn: &mut DbConn,
    name: &str,
    expire_days: i32,
) -> Result<BucketPolicyRow, BucketServiceError> {
    if expire_days < 1 {
        return Err(BucketServiceError::InvalidLifecycle);
    }
    let bucket = lookup_by_name(conn, name)?;
    use bucket_policies::dsl as p;
    let updated: BucketPolicyRow = diesel::update(
        p::bucket_policies.filter(p::bucket_id.eq(bucket.id)),
    )
    .set((
        p::lifecycle_expire_days.eq(Some(expire_days)),
        p::updated_at.eq(Utc::now()),
    ))
    .returning(BucketPolicyRow::as_returning())
    .get_result::<BucketPolicyRow>(conn)?;
    Ok(updated)
}

/// Set the bucket's hard byte quota. `quota_bytes` must be >= 0.
pub fn set_quota(
    conn: &mut DbConn,
    name: &str,
    quota_bytes: i64,
) -> Result<BucketPolicyRow, BucketServiceError> {
    if quota_bytes < 0 {
        return Err(BucketServiceError::InvalidQuota);
    }
    let bucket = lookup_by_name(conn, name)?;
    use bucket_policies::dsl as p;
    let updated: BucketPolicyRow = diesel::update(
        p::bucket_policies.filter(p::bucket_id.eq(bucket.id)),
    )
    .set((
        p::quota_bytes.eq(Some(quota_bytes)),
        p::updated_at.eq(Utc::now()),
    ))
    .returning(BucketPolicyRow::as_returning())
    .get_result::<BucketPolicyRow>(conn)?;
    Ok(updated)
}

// ---------------------------------------------------------------------------
// Internal lookups
// ---------------------------------------------------------------------------

pub fn lookup_by_name(
    conn: &mut DbConn,
    name: &str,
) -> Result<BucketRow, BucketServiceError> {
    use buckets::dsl as b;
    b::buckets
        .filter(b::name.eq(name))
        .select(BucketRow::as_select())
        .first::<BucketRow>(conn)
        .optional()?
        .ok_or_else(|| BucketServiceError::NotFound(name.to_string()))
}

pub fn lookup_policy(
    conn: &mut DbConn,
    bucket_id: Uuid,
) -> Result<Option<BucketPolicyRow>, BucketServiceError> {
    use bucket_policies::dsl as p;
    let row: Option<BucketPolicyRow> = p::bucket_policies
        .filter(p::bucket_id.eq(bucket_id))
        .select(BucketPolicyRow::as_select())
        .first::<BucketPolicyRow>(conn)
        .optional()?;
    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_too_short_or_long() {
        assert!(matches!(
            validate_bucket_name("ab"),
            Err(BucketServiceError::InvalidName(_))
        ));
        let long = "a".repeat(64);
        assert!(validate_bucket_name(&long).is_err());
    }

    #[test]
    fn name_must_be_lowercase() {
        assert!(validate_bucket_name("MyBucket").is_err());
    }

    #[test]
    fn name_disallows_adjacent_punct() {
        assert!(validate_bucket_name("foo..bar").is_err());
        assert!(validate_bucket_name("foo.-bar").is_err());
        assert!(validate_bucket_name("foo-.bar").is_err());
    }

    #[test]
    fn name_disallows_ip_form() {
        assert!(validate_bucket_name("192.168.0.1").is_err());
    }

    #[test]
    fn good_names_pass() {
        validate_bucket_name("my-bucket").unwrap();
        validate_bucket_name("a1b").unwrap();
        validate_bucket_name("foo.bar").unwrap();
    }
}
