//! Diesel ORM models matching `schema.rs`.
//!
//! For each table we define:
//!   * a `*Row` `Queryable` struct used to read rows out of PostgreSQL,
//!   * a `New*` `Insertable` struct used for inserts.
//!
//! Update structs are deliberately omitted at this stage; subsequent
//! modules will introduce purpose-specific `AsChangeset` views.

use chrono::{DateTime, Utc};
use diesel::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use uuid::Uuid;

use super::schema::*;

// ---------------------------------------------------------------------------
// users
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Queryable, Identifiable, Selectable, Serialize, Deserialize)]
#[diesel(table_name = users)]
pub struct UserRow {
    pub id: Uuid,
    pub username: String,
    pub password_hash: String,
    pub role: String,
    pub disabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Insertable)]
#[diesel(table_name = users)]
pub struct NewUser<'a> {
    pub username: &'a str,
    pub password_hash: &'a str,
    pub role: &'a str,
}

// ---------------------------------------------------------------------------
// refresh_tokens
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Queryable, Identifiable, Selectable, Serialize, Deserialize)]
#[diesel(table_name = refresh_tokens)]
pub struct RefreshTokenRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub token_hash: String,
    pub jti: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub rotated_from: Option<Uuid>,
}

#[derive(Debug, Clone, Insertable)]
#[diesel(table_name = refresh_tokens)]
pub struct NewRefreshToken<'a> {
    pub user_id: Uuid,
    pub token_hash: &'a str,
    pub jti: &'a str,
    pub expires_at: DateTime<Utc>,
    pub rotated_from: Option<Uuid>,
}

// ---------------------------------------------------------------------------
// api_tokens
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Queryable, Identifiable, Selectable, Serialize, Deserialize)]
#[diesel(table_name = api_tokens)]
pub struct ApiTokenRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub access_key: String,
    pub secret_ciphertext: Vec<u8>,
    pub secret_nonce: Vec<u8>,
    pub label: Option<String>,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Insertable)]
#[diesel(table_name = api_tokens)]
pub struct NewApiToken<'a> {
    pub user_id: Uuid,
    pub access_key: &'a str,
    pub secret_ciphertext: &'a [u8],
    pub secret_nonce: &'a [u8],
    pub label: Option<&'a str>,
}

// ---------------------------------------------------------------------------
// login_attempts
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Queryable, Identifiable, Selectable, Serialize, Deserialize)]
#[diesel(table_name = login_attempts, primary_key(user_id))]
pub struct LoginAttemptRow {
    pub user_id: Uuid,
    pub failed_count: i32,
    pub last_failed_at: Option<DateTime<Utc>>,
    pub locked_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Insertable)]
#[diesel(table_name = login_attempts)]
pub struct NewLoginAttempt {
    pub user_id: Uuid,
    pub failed_count: i32,
    pub last_failed_at: Option<DateTime<Utc>>,
    pub locked_until: Option<DateTime<Utc>>,
}

// ---------------------------------------------------------------------------
// buckets
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Queryable, Identifiable, Selectable, Serialize, Deserialize)]
#[diesel(table_name = buckets)]
pub struct BucketRow {
    pub id: Uuid,
    pub name: String,
    pub owner_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub status: String,
}

#[derive(Debug, Clone, Insertable)]
#[diesel(table_name = buckets)]
pub struct NewBucket<'a> {
    pub name: &'a str,
    pub owner_id: Uuid,
}

// ---------------------------------------------------------------------------
// bucket_policies
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Queryable, Identifiable, Selectable, Serialize, Deserialize)]
#[diesel(table_name = bucket_policies, primary_key(bucket_id))]
pub struct BucketPolicyRow {
    pub bucket_id: Uuid,
    pub versioning_state: String,
    pub lifecycle_expire_days: Option<i32>,
    pub quota_bytes: Option<i64>,
    pub used_bytes: i64,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Insertable)]
#[diesel(table_name = bucket_policies)]
pub struct NewBucketPolicy {
    pub bucket_id: Uuid,
    pub versioning_state: String,
    pub lifecycle_expire_days: Option<i32>,
    pub quota_bytes: Option<i64>,
}

// ---------------------------------------------------------------------------
// objects
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Queryable, Identifiable, Selectable, Serialize, Deserialize)]
#[diesel(table_name = objects)]
pub struct ObjectRow {
    pub id: Uuid,
    pub bucket_id: Uuid,
    pub object_key: String,
    pub current_version_id: Option<Uuid>,
    pub size_bytes: i64,
    pub sha256: Option<String>,
    pub etag: Option<String>,
    pub content_type: Option<String>,
    pub custom_metadata: JsonValue,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub modified_at: DateTime<Utc>,
    pub last_access_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Insertable)]
#[diesel(table_name = objects)]
pub struct NewObject<'a> {
    pub bucket_id: Uuid,
    pub object_key: &'a str,
    pub size_bytes: i64,
    pub sha256: Option<&'a str>,
    pub etag: Option<&'a str>,
    pub content_type: Option<&'a str>,
    pub custom_metadata: JsonValue,
    pub status: &'a str,
}

// ---------------------------------------------------------------------------
// object_versions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Queryable, Identifiable, Selectable, Serialize, Deserialize)]
#[diesel(table_name = object_versions)]
pub struct ObjectVersionRow {
    pub id: Uuid,
    pub object_id: Uuid,
    pub version_id: String,
    pub parent_version_id: Option<Uuid>,
    pub size_bytes: i64,
    pub sha256: String,
    pub etag: String,
    pub content_type: Option<String>,
    pub custom_metadata: JsonValue,
    pub is_tombstone: bool,
    pub status: String,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Insertable)]
#[diesel(table_name = object_versions)]
pub struct NewObjectVersion<'a> {
    pub object_id: Uuid,
    pub version_id: &'a str,
    pub parent_version_id: Option<Uuid>,
    pub size_bytes: i64,
    pub sha256: &'a str,
    pub etag: &'a str,
    pub content_type: Option<&'a str>,
    pub custom_metadata: JsonValue,
    pub is_tombstone: bool,
    pub created_by: Option<Uuid>,
}

// ---------------------------------------------------------------------------
// shard_nodes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Queryable, Identifiable, Selectable, Serialize, Deserialize)]
#[diesel(table_name = shard_nodes)]
pub struct ShardNodeRow {
    pub id: Uuid,
    pub node_id: String,
    pub zone: String,
    pub mount_path: String,
    pub capacity_bytes: i64,
    pub used_bytes: i64,
    pub status: String,
    pub last_seen_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Insertable)]
#[diesel(table_name = shard_nodes)]
pub struct NewShardNode<'a> {
    pub node_id: &'a str,
    pub zone: &'a str,
    pub mount_path: &'a str,
    pub capacity_bytes: i64,
}

// ---------------------------------------------------------------------------
// object_shards
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Queryable, Identifiable, Selectable, Serialize, Deserialize)]
#[diesel(table_name = object_shards)]
pub struct ObjectShardRow {
    pub id: Uuid,
    pub version_id: Uuid,
    pub shard_index: i32,
    pub kind: String,
    pub node_id: Uuid,
    pub relative_path: String,
    pub sha256: String,
    pub byte_size: i64,
    pub status: String,
    pub last_verified_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Insertable)]
#[diesel(table_name = object_shards)]
pub struct NewObjectShard<'a> {
    pub version_id: Uuid,
    pub shard_index: i32,
    pub kind: &'a str,
    pub node_id: Uuid,
    pub relative_path: &'a str,
    pub sha256: &'a str,
    pub byte_size: i64,
}

// ---------------------------------------------------------------------------
// multipart_uploads
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Queryable, Identifiable, Selectable, Serialize, Deserialize)]
#[diesel(table_name = multipart_uploads)]
pub struct MultipartUploadRow {
    pub id: Uuid,
    pub upload_id: String,
    pub bucket_id: Uuid,
    pub object_key: String,
    pub initiated_by: Option<Uuid>,
    pub custom_metadata: JsonValue,
    pub content_type: Option<String>,
    pub status: String,
    pub initiated_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Insertable)]
#[diesel(table_name = multipart_uploads)]
pub struct NewMultipartUpload<'a> {
    pub upload_id: &'a str,
    pub bucket_id: Uuid,
    pub object_key: &'a str,
    pub initiated_by: Option<Uuid>,
    pub custom_metadata: JsonValue,
    pub content_type: Option<&'a str>,
}

// ---------------------------------------------------------------------------
// multipart_parts
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Queryable, Identifiable, Selectable, Serialize, Deserialize)]
#[diesel(table_name = multipart_parts)]
pub struct MultipartPartRow {
    pub id: Uuid,
    pub upload_id: Uuid,
    pub part_number: i32,
    pub size_bytes: i64,
    pub sha256: String,
    pub etag: String,
    pub scratch_path: String,
    pub uploaded_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Insertable)]
#[diesel(table_name = multipart_parts)]
pub struct NewMultipartPart<'a> {
    pub upload_id: Uuid,
    pub part_number: i32,
    pub size_bytes: i64,
    pub sha256: &'a str,
    pub etag: &'a str,
    pub scratch_path: &'a str,
}

// ---------------------------------------------------------------------------
// dedup_index
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Queryable, Identifiable, Selectable, Serialize, Deserialize)]
#[diesel(table_name = dedup_index, primary_key(sha256))]
pub struct DedupIndexRow {
    pub sha256: String,
    pub canonical_version_id: Option<Uuid>,
    pub size_bytes: i64,
    pub reference_count: i64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Insertable)]
#[diesel(table_name = dedup_index)]
pub struct NewDedupIndex<'a> {
    pub sha256: &'a str,
    pub canonical_version_id: Option<Uuid>,
    pub size_bytes: i64,
    pub reference_count: i64,
}

// ---------------------------------------------------------------------------
// system_config
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Queryable, Identifiable, Selectable, Serialize, Deserialize)]
#[diesel(table_name = system_config, primary_key(key))]
pub struct SystemConfigRow {
    pub key: String,
    pub value: String,
    pub encrypted: bool,
    pub updated_at: DateTime<Utc>,
    pub updated_by: Option<Uuid>,
}

#[derive(Debug, Clone, Insertable)]
#[diesel(table_name = system_config)]
pub struct NewSystemConfig<'a> {
    pub key: &'a str,
    pub value: &'a str,
    pub encrypted: bool,
    pub updated_by: Option<Uuid>,
}

// ---------------------------------------------------------------------------
// audit_log
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Queryable, Identifiable, Selectable, Serialize, Deserialize)]
#[diesel(table_name = audit_log)]
pub struct AuditLogRow {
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

#[derive(Debug, Clone, Insertable)]
#[diesel(table_name = audit_log)]
pub struct NewAuditLog<'a> {
    pub actor_user_id: Option<Uuid>,
    pub actor_token_id: Option<Uuid>,
    pub role: Option<&'a str>,
    pub action: &'a str,
    pub resource_type: &'a str,
    pub resource_id: Option<&'a str>,
    pub status: &'a str,
    pub request_id: Option<&'a str>,
    pub details: JsonValue,
}

// ---------------------------------------------------------------------------
// change_history
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Queryable, Identifiable, Selectable, Serialize, Deserialize)]
#[diesel(table_name = change_history)]
pub struct ChangeHistoryRow {
    pub id: Uuid,
    pub object_id: Uuid,
    pub version_id: Option<Uuid>,
    pub field_name: String,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
    pub changed_by: Option<Uuid>,
    pub changed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Insertable)]
#[diesel(table_name = change_history)]
pub struct NewChangeHistory<'a> {
    pub object_id: Uuid,
    pub version_id: Option<Uuid>,
    pub field_name: &'a str,
    pub old_value: Option<&'a str>,
    pub new_value: Option<&'a str>,
    pub changed_by: Option<Uuid>,
}

// ---------------------------------------------------------------------------
// tier_state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Queryable, Identifiable, Selectable, Serialize, Deserialize)]
#[diesel(table_name = tier_state, primary_key(object_id))]
pub struct TierStateRow {
    pub object_id: Uuid,
    pub tier: String,
    pub last_access_at: DateTime<Utc>,
    pub classified_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Insertable)]
#[diesel(table_name = tier_state)]
pub struct NewTierState {
    pub object_id: Uuid,
    pub tier: String,
}
