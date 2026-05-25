//! Audit-log writer + reader and change-history reader.
//!
//! `record` is the canonical write entry point used by the audit
//! middleware (api/audit.rs). `list` and `list_changes` back the admin
//! query endpoints.

use chrono::{DateTime, Utc};
use diesel::prelude::*;
use serde::Serialize;
use serde_json::Value as JsonValue;
use thiserror::Error;
use uuid::Uuid;

use crate::db::models::{AuditLogRow, ChangeHistoryRow, NewAuditLog};
use crate::db::schema::{audit_log, buckets, change_history};
use crate::db::DbConn;

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("bucket not found: {0}")]
    BucketNotFound(String),
    #[error("connection pool: {0}")]
    Pool(String),
    #[error("db: {0}")]
    Db(#[from] diesel::result::Error),
}

// ---------------------------------------------------------------------------
// Public views
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct AuditEntry {
    pub id: Uuid,
    pub ts: DateTime<Utc>,
    pub actor_user_id: Option<Uuid>,
    pub actor_token_id: Option<Uuid>,
    pub role: Option<String>,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub status: String,
    pub request_id: Option<String>,
    pub details: JsonValue,
}

impl From<AuditLogRow> for AuditEntry {
    fn from(r: AuditLogRow) -> Self {
        Self {
            id: r.id,
            ts: r.ts,
            actor_user_id: r.actor_user_id,
            actor_token_id: r.actor_token_id,
            role: r.role,
            action: r.action,
            resource_type: r.resource_type,
            resource_id: r.resource_id,
            status: r.status,
            request_id: r.request_id,
            details: r.details,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ChangeEntry {
    pub id: Uuid,
    pub object_id: Uuid,
    pub version_id: Option<Uuid>,
    pub field_name: String,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
    pub changed_by: Option<Uuid>,
    pub changed_at: DateTime<Utc>,
}

impl From<ChangeHistoryRow> for ChangeEntry {
    fn from(r: ChangeHistoryRow) -> Self {
        Self {
            id: r.id,
            object_id: r.object_id,
            version_id: r.version_id,
            field_name: r.field_name,
            old_value: r.old_value,
            new_value: r.new_value,
            changed_by: r.changed_by,
            changed_at: r.changed_at,
        }
    }
}

// ---------------------------------------------------------------------------
// Write API
// ---------------------------------------------------------------------------

/// Owned-string version of [`crate::db::models::NewAuditLog`] so the
/// middleware can construct an entry without juggling lifetimes when
/// it's about to ship the work into a blocking task.
#[derive(Debug, Clone)]
pub struct AuditWrite {
    pub actor_user_id: Option<Uuid>,
    pub actor_token_id: Option<Uuid>,
    pub role: Option<String>,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub status: String,
    pub request_id: Option<String>,
    pub details: JsonValue,
}

pub fn record(conn: &mut DbConn, entry: &AuditWrite) -> QueryResult<Uuid> {
    let new = NewAuditLog {
        actor_user_id: entry.actor_user_id,
        actor_token_id: entry.actor_token_id,
        role: entry.role.as_deref(),
        action: &entry.action,
        resource_type: &entry.resource_type,
        resource_id: entry.resource_id.as_deref(),
        status: &entry.status,
        request_id: entry.request_id.as_deref(),
        details: entry.details.clone(),
    };
    let row: AuditLogRow = diesel::insert_into(audit_log::table)
        .values(&new)
        .get_result::<AuditLogRow>(conn)?;
    Ok(row.id)
}

// ---------------------------------------------------------------------------
// Read APIs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct AuditFilter {
    pub bucket: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub actor: Option<Uuid>,
    pub limit: i64,
    pub offset: i64,
}

impl Default for AuditFilter {
    fn default() -> Self {
        Self {
            bucket: None,
            from: None,
            to: None,
            actor: None,
            limit: 100,
            offset: 0,
        }
    }
}

pub fn list(
    conn: &mut DbConn,
    filter: &AuditFilter,
) -> Result<Vec<AuditEntry>, AuditError> {
    use audit_log::dsl as al;

    let limit = filter.limit.clamp(1, 1000);
    let offset = filter.offset.max(0);

    // Resolve the bucket-name filter to a stringified bucket id so we
    // can match against `audit_log.resource_id`.
    let bucket_id_str: Option<String> = match filter.bucket.as_deref() {
        Some(name) => {
            use buckets::dsl as b;
            let id: Option<Uuid> = b::buckets
                .filter(b::name.eq(name))
                .select(b::id)
                .first::<Uuid>(conn)
                .optional()?;
            match id {
                Some(uuid) => Some(uuid.to_string()),
                None => return Err(AuditError::BucketNotFound(name.to_string())),
            }
        }
        None => None,
    };

    let mut q = al::audit_log.into_boxed::<diesel::pg::Pg>();
    if let Some(actor) = filter.actor {
        q = q.filter(al::actor_user_id.eq(actor));
    }
    if let Some(from) = filter.from {
        q = q.filter(al::ts.ge(from));
    }
    if let Some(to) = filter.to {
        q = q.filter(al::ts.le(to));
    }
    if let Some(bid) = bucket_id_str.as_ref() {
        q = q.filter(al::resource_id.eq(bid.clone()));
    }

    let rows: Vec<AuditLogRow> = q
        .order(al::ts.desc())
        .limit(limit)
        .offset(offset)
        .select(AuditLogRow::as_select())
        .load::<AuditLogRow>(conn)?;
    Ok(rows.into_iter().map(AuditEntry::from).collect())
}

pub fn list_changes(
    conn: &mut DbConn,
    object_id: Uuid,
) -> Result<Vec<ChangeEntry>, AuditError> {
    use change_history::dsl as ch;
    let rows: Vec<ChangeHistoryRow> = ch::change_history
        .filter(ch::object_id.eq(object_id))
        .order(ch::changed_at.desc())
        .select(ChangeHistoryRow::as_select())
        .load::<ChangeHistoryRow>(conn)?;
    Ok(rows.into_iter().map(ChangeEntry::from).collect())
}
