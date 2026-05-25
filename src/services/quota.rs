//! Bucket quota gate.
//!
//! Used by the PUT and multipart-complete paths before any shards are
//! written. Quotas are stored in `bucket_policies.quota_bytes` (NULL =
//! "no limit"). The check accepts the previous size of the object being
//! overwritten so re-uploads against an existing key only count the
//! delta toward usage.

use diesel::prelude::*;
use thiserror::Error;
use uuid::Uuid;

use crate::db::models::BucketPolicyRow;
use crate::db::schema::bucket_policies;
use crate::db::DbConn;

#[derive(Debug, Error)]
pub enum QuotaError {
    #[error("bucket policy not found")]
    BucketPolicyNotFound,
    #[error("quota exceeded: would use {used} of {quota} bytes")]
    Exceeded { used: i64, quota: i64 },
    #[error("db: {0}")]
    Db(#[from] diesel::result::Error),
}

/// Snapshot of a bucket's current usage.
#[derive(Debug, Clone, Copy)]
pub struct UsageView {
    pub used_bytes: i64,
    pub quota_bytes: Option<i64>,
}

impl UsageView {
    pub fn is_within_quota(&self) -> bool {
        match self.quota_bytes {
            Some(q) => self.used_bytes <= q,
            None => true,
        }
    }
}

/// Read the current `(used_bytes, quota_bytes)` for `bucket_id`.
pub fn current_usage(
    conn: &mut DbConn,
    bucket_id: Uuid,
) -> Result<UsageView, QuotaError> {
    use bucket_policies::dsl as bp;
    let row: Option<BucketPolicyRow> = bp::bucket_policies
        .filter(bp::bucket_id.eq(bucket_id))
        .select(BucketPolicyRow::as_select())
        .first::<BucketPolicyRow>(conn)
        .optional()?;
    match row {
        Some(p) => Ok(UsageView {
            used_bytes: p.used_bytes,
            quota_bytes: p.quota_bytes,
        }),
        None => Err(QuotaError::BucketPolicyNotFound),
    }
}

/// The 507 gate. `prev_size` is the size of the existing object that's
/// being overwritten (0 for fresh writes); `incoming_size` is the size
/// of the new payload after EXIF strip.
pub fn check(
    conn: &mut DbConn,
    bucket_id: Uuid,
    prev_size: i64,
    incoming_size: u64,
) -> Result<(), QuotaError> {
    let usage = current_usage(conn, bucket_id)?;
    let Some(quota) = usage.quota_bytes else {
        return Ok(());
    };
    let new_used = usage.used_bytes - prev_size + incoming_size as i64;
    if new_used > quota {
        return Err(QuotaError::Exceeded {
            used: new_used,
            quota,
        });
    }
    Ok(())
}

/// Pure-arithmetic variant for callers that already have the
/// `(used, quota)` pair loaded — used by hot paths that read the policy
/// for other reasons too.
pub fn would_exceed(
    used_bytes: i64,
    quota_bytes: Option<i64>,
    prev_size: i64,
    incoming_size: u64,
) -> Option<(i64, i64)> {
    let quota = quota_bytes?;
    let new_used = used_bytes - prev_size + incoming_size as i64;
    if new_used > quota {
        Some((new_used, quota))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_quota_means_unlimited() {
        assert!(would_exceed(1_000_000, None, 0, 1_000_000).is_none());
    }

    #[test]
    fn delta_account_for_overwrite() {
        // 100-byte object replaced with 90-byte payload — usage drops.
        assert!(would_exceed(1000, Some(1000), 100, 90).is_none());
    }

    #[test]
    fn exceeds_when_total_above_quota() {
        let exceeded = would_exceed(800, Some(1000), 0, 250).unwrap();
        assert_eq!(exceeded, (1050, 1000));
    }

    #[test]
    fn within_at_exact_quota() {
        assert!(would_exceed(990, Some(1000), 0, 10).is_none());
    }
}
