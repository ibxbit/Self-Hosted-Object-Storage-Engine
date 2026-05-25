//! Account-lockout bookkeeping for failed logins.
//!
//! A row in `login_attempts` holds the per-user failure counter and the
//! current lock expiration. When `failed_count` reaches `policy.threshold`,
//! the account is locked for `policy.duration_seconds`. A successful
//! login resets the counter.

use chrono::{DateTime, Duration, Utc};
use diesel::prelude::*;
use uuid::Uuid;

use crate::db::schema::login_attempts;
use crate::db::DbConn;

/// Lockout knobs sourced from `auth` section of `config.yaml`.
#[derive(Debug, Clone, Copy)]
pub struct LockoutPolicy {
    pub threshold: u32,
    pub duration_seconds: u64,
}

/// Outcome of `record_failure`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureOutcome {
    /// Account remains unlocked but the counter increased.
    Counted { failed_count: i32 },
    /// Account just transitioned to locked.
    Locked { until: DateTime<Utc> },
}

/// Returns `Some(unlock_at)` if the account is currently locked.
pub fn current_lock(
    conn: &mut DbConn,
    user_id: Uuid,
) -> QueryResult<Option<DateTime<Utc>>> {
    use login_attempts::dsl as la;
    let row: Option<Option<DateTime<Utc>>> = la::login_attempts
        .filter(la::user_id.eq(user_id))
        .select(la::locked_until)
        .first::<Option<DateTime<Utc>>>(conn)
        .optional()?;
    Ok(row.flatten().filter(|t| *t > Utc::now()))
}

/// Increment the failure counter, locking the account when the threshold
/// is reached. Delegates the threshold/duration math to
/// [`classify_failure`] so the live path and the unit-tested policy
/// share one implementation.
pub fn record_failure(
    conn: &mut DbConn,
    user_id: Uuid,
    policy: &LockoutPolicy,
) -> QueryResult<FailureOutcome> {
    use login_attempts::dsl as la;
    let now = Utc::now();

    let existing: Option<i32> = la::login_attempts
        .filter(la::user_id.eq(user_id))
        .select(la::failed_count)
        .first::<i32>(conn)
        .optional()?;

    let outcome = classify_failure(existing.unwrap_or(0), policy, now);
    let (new_count, locked_until) = match outcome {
        FailureOutcome::Counted { failed_count } => (failed_count, None),
        FailureOutcome::Locked { until } => {
            (existing.unwrap_or(0) + 1, Some(until))
        }
    };

    if existing.is_some() {
        diesel::update(la::login_attempts.filter(la::user_id.eq(user_id)))
            .set((
                la::failed_count.eq(new_count),
                la::last_failed_at.eq(Some(now)),
                la::locked_until.eq(locked_until),
            ))
            .execute(conn)?;
    } else {
        diesel::insert_into(login_attempts::table)
            .values((
                la::user_id.eq(user_id),
                la::failed_count.eq(new_count),
                la::last_failed_at.eq(Some(now)),
                la::locked_until.eq(locked_until),
            ))
            .execute(conn)?;
    }

    Ok(outcome)
}

/// Reset counter on a successful login.
pub fn record_success(conn: &mut DbConn, user_id: Uuid) -> QueryResult<()> {
    use login_attempts::dsl as la;
    let exists: Option<Uuid> = la::login_attempts
        .filter(la::user_id.eq(user_id))
        .select(la::user_id)
        .first::<Uuid>(conn)
        .optional()?;
    if exists.is_some() {
        diesel::update(la::login_attempts.filter(la::user_id.eq(user_id)))
            .set((
                la::failed_count.eq(0),
                la::last_failed_at.eq::<Option<DateTime<Utc>>>(None),
                la::locked_until.eq::<Option<DateTime<Utc>>>(None),
            ))
            .execute(conn)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Pure-policy helper used by `record_failure` and re-tested below
// without needing a database. Keeping the threshold/duration math in a
// single function lets us unit-test all the boundary cases — and have
// the live DB path call the same function so behavior cannot drift.
// ---------------------------------------------------------------------------

/// Given the current failed-count and a policy, decide whether the next
/// failure should lock the account, and produce the outcome that the
/// DB-backed path will persist.
pub fn classify_failure(
    existing_failed_count: i32,
    policy: &LockoutPolicy,
    now: DateTime<Utc>,
) -> FailureOutcome {
    let new_count = existing_failed_count + 1;
    if new_count >= policy.threshold as i32 {
        FailureOutcome::Locked {
            until: now + Duration::seconds(policy.duration_seconds as i64),
        }
    } else {
        FailureOutcome::Counted {
            failed_count: new_count,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(threshold: u32, duration_seconds: u64) -> LockoutPolicy {
        LockoutPolicy {
            threshold,
            duration_seconds,
        }
    }

    #[test]
    fn classify_counts_below_threshold() {
        let now = Utc::now();
        let p = policy(5, 900);
        assert_eq!(
            classify_failure(0, &p, now),
            FailureOutcome::Counted { failed_count: 1 }
        );
        assert_eq!(
            classify_failure(3, &p, now),
            FailureOutcome::Counted { failed_count: 4 }
        );
    }

    #[test]
    fn classify_locks_at_threshold() {
        let now = Utc::now();
        let p = policy(5, 900);
        match classify_failure(4, &p, now) {
            FailureOutcome::Locked { until } => {
                let delta = (until - now).num_seconds();
                assert_eq!(delta, 900);
            }
            other => panic!("expected Locked, got {other:?}"),
        }
    }

    #[test]
    fn classify_locks_past_threshold() {
        let now = Utc::now();
        let p = policy(5, 900);
        // Repeat-press past the threshold still locks (not "ratchet up").
        for existing in 4..10 {
            assert!(matches!(
                classify_failure(existing, &p, now),
                FailureOutcome::Locked { .. }
            ));
        }
    }

    #[test]
    fn threshold_one_locks_on_first_failure() {
        let now = Utc::now();
        let p = policy(1, 60);
        assert!(matches!(
            classify_failure(0, &p, now),
            FailureOutcome::Locked { .. }
        ));
    }
}
