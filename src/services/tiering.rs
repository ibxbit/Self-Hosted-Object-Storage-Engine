//! Hot/cold tiering classifier.
//!
//! State lives in `tier_state` (`object_id` PK + `tier` + `last_access_at`).
//! `mark_hot` is called on PUT, `touch_access` on HEAD/GET (debounced
//! to at most one DB write per `debounce_secs` per object). The
//! periodic tier worker calls `apply_all` to flip stale rows from hot
//! to cold (or back) based on the configured threshold.

use chrono::{DateTime, Duration, Utc};
use diesel::pg::upsert::excluded;
use diesel::prelude::*;
use thiserror::Error;
use uuid::Uuid;

use crate::config::AppConfig;
use crate::db::models::TierStateRow;
use crate::db::schema::tier_state;
use crate::db::DbConn;

/// Spec default — overridable via `tiering.cold_after_days` in
/// `config.yaml` or the system-config center.
pub const DEFAULT_COLD_AFTER_DAYS: u32 = 30;
/// Per-spec debounce: at most one tier-state write per minute per object.
pub const DEFAULT_DEBOUNCE_SECS: i64 = 60;

// ---------------------------------------------------------------------------
// Tier enum + policy
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    Hot,
    Cold,
}

impl Tier {
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Hot => "hot",
            Tier::Cold => "cold",
        }
    }

    pub fn from_str(s: &str) -> Option<Tier> {
        match s {
            "hot" => Some(Tier::Hot),
            "cold" => Some(Tier::Cold),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct TieringPolicy {
    pub cold_after_days: u32,
    pub debounce_secs: i64,
}

impl Default for TieringPolicy {
    fn default() -> Self {
        Self {
            cold_after_days: DEFAULT_COLD_AFTER_DAYS,
            debounce_secs: DEFAULT_DEBOUNCE_SECS,
        }
    }
}

impl TieringPolicy {
    pub fn from_config(cfg: &AppConfig) -> Self {
        Self {
            cold_after_days: cfg.tiering.cold_after_days,
            debounce_secs: DEFAULT_DEBOUNCE_SECS,
        }
    }
}

#[derive(Debug, Error)]
pub enum TieringError {
    #[error("db: {0}")]
    Db(#[from] diesel::result::Error),
}

// ---------------------------------------------------------------------------
// Pure classifier
// ---------------------------------------------------------------------------

/// Decide the tier for an object given its `last_access` and the
/// configured `cold_after_days` threshold.
pub fn classify(
    last_access: DateTime<Utc>,
    cold_after_days: u32,
    now: DateTime<Utc>,
) -> Tier {
    if cold_after_days == 0 {
        // Treat 0-day threshold as "always cold" — defensive only;
        // config validation enforces >= 1.
        return Tier::Cold;
    }
    let age = now.signed_duration_since(last_access);
    if age >= Duration::days(cold_after_days as i64) {
        Tier::Cold
    } else {
        Tier::Hot
    }
}

// ---------------------------------------------------------------------------
// Hot-path writes (called from PUT / GET / HEAD)
// ---------------------------------------------------------------------------

/// PUT path: upsert the row to `tier='hot'` and refresh both timestamps.
pub fn mark_hot(conn: &mut DbConn, object_id: Uuid) -> Result<(), TieringError> {
    use tier_state::dsl as t;
    let now = Utc::now();
    diesel::insert_into(t::tier_state)
        .values((
            t::object_id.eq(object_id),
            t::tier.eq(Tier::Hot.as_str()),
            t::last_access_at.eq(now),
            t::classified_at.eq(now),
        ))
        .on_conflict(t::object_id)
        .do_update()
        .set((
            t::tier.eq(excluded(t::tier)),
            t::last_access_at.eq(excluded(t::last_access_at)),
            t::classified_at.eq(excluded(t::classified_at)),
        ))
        .execute(conn)?;
    Ok(())
}

/// GET / HEAD path: bump `last_access_at` if the previous bump was more
/// than `debounce_secs` ago. Returns `true` if a write actually
/// happened, `false` if it was debounced.
///
/// When no row yet exists the object is inserted in the `hot` tier.
pub fn touch_access(
    conn: &mut DbConn,
    object_id: Uuid,
    debounce_secs: i64,
) -> Result<bool, TieringError> {
    use tier_state::dsl as t;
    let now = Utc::now();
    let last_access: Option<DateTime<Utc>> = t::tier_state
        .filter(t::object_id.eq(object_id))
        .select(t::last_access_at)
        .first::<DateTime<Utc>>(conn)
        .optional()?;

    match last_access {
        Some(last) => {
            if now.signed_duration_since(last).num_seconds() < debounce_secs {
                return Ok(false);
            }
            diesel::update(t::tier_state.filter(t::object_id.eq(object_id)))
                .set(t::last_access_at.eq(now))
                .execute(conn)?;
            Ok(true)
        }
        None => {
            diesel::insert_into(t::tier_state)
                .values((
                    t::object_id.eq(object_id),
                    t::tier.eq(Tier::Hot.as_str()),
                    t::last_access_at.eq(now),
                    t::classified_at.eq(now),
                ))
                .execute(conn)?;
            Ok(true)
        }
    }
}

// ---------------------------------------------------------------------------
// Periodic reclassification (Module 20 worker entry point)
// ---------------------------------------------------------------------------

/// Reclassify a single object. Returns the resulting tier and whether
/// the row was actually rewritten.
pub fn apply_to_object(
    conn: &mut DbConn,
    object_id: Uuid,
    cold_after_days: u32,
) -> Result<Option<(Tier, bool)>, TieringError> {
    use tier_state::dsl as t;
    let row: Option<TierStateRow> = t::tier_state
        .filter(t::object_id.eq(object_id))
        .select(TierStateRow::as_select())
        .first::<TierStateRow>(conn)
        .optional()?;
    let Some(row) = row else { return Ok(None) };
    let now = Utc::now();
    let new_tier = classify(row.last_access_at, cold_after_days, now);
    if row.tier == new_tier.as_str() {
        return Ok(Some((new_tier, false)));
    }
    diesel::update(t::tier_state.filter(t::object_id.eq(object_id)))
        .set((
            t::tier.eq(new_tier.as_str()),
            t::classified_at.eq(now),
        ))
        .execute(conn)?;
    Ok(Some((new_tier, true)))
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TierReport {
    pub scanned: usize,
    pub promoted_to_hot: usize,
    pub demoted_to_cold: usize,
}

/// Reclassify every object in the cluster.
pub fn apply_all(
    conn: &mut DbConn,
    policy: TieringPolicy,
) -> Result<TierReport, TieringError> {
    use tier_state::dsl as t;
    let rows: Vec<TierStateRow> = t::tier_state
        .select(TierStateRow::as_select())
        .load::<TierStateRow>(conn)?;
    let now = Utc::now();
    let mut report = TierReport {
        scanned: rows.len(),
        ..TierReport::default()
    };
    for row in rows {
        let new_tier = classify(row.last_access_at, policy.cold_after_days, now);
        if row.tier == new_tier.as_str() {
            continue;
        }
        diesel::update(t::tier_state.filter(t::object_id.eq(row.object_id)))
            .set((
                t::tier.eq(new_tier.as_str()),
                t::classified_at.eq(now),
            ))
            .execute(conn)?;
        match new_tier {
            Tier::Hot => report.promoted_to_hot += 1,
            Tier::Cold => report.demoted_to_cold += 1,
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_returns_hot_when_recently_accessed() {
        let now = Utc::now();
        let recent = now - Duration::days(5);
        assert_eq!(classify(recent, 30, now), Tier::Hot);
    }

    #[test]
    fn classify_returns_cold_when_idle_past_threshold() {
        let now = Utc::now();
        let stale = now - Duration::days(31);
        assert_eq!(classify(stale, 30, now), Tier::Cold);
    }

    #[test]
    fn classify_at_exact_threshold_is_cold() {
        let now = Utc::now();
        let exactly = now - Duration::days(30);
        assert_eq!(classify(exactly, 30, now), Tier::Cold);
    }

    #[test]
    fn tier_round_trip() {
        for t in [Tier::Hot, Tier::Cold] {
            assert_eq!(Tier::from_str(t.as_str()), Some(t));
        }
        assert_eq!(Tier::from_str("frozen"), None);
    }

    #[test]
    fn default_policy_matches_spec_thirty_days() {
        let p = TieringPolicy::default();
        assert_eq!(p.cold_after_days, 30);
        assert_eq!(p.debounce_secs, 60);
    }
}
