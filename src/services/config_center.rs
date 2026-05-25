//! PG-backed runtime configuration center.
//!
//! Three surfaces:
//!   * Free-form key/value entries in `system_config` with per-key
//!     validators (numeric ranges, enums) and explicit redaction of
//!     sensitive entries.
//!   * Storage-topology mutations via the `shard_nodes` table —
//!     add/remove nodes with an optional rebalance flag.
//!   * Scheduled job definitions stored as `jobs.<name>` rows whose
//!     value is a JSON object `{interval_seconds, enabled}`.
//!
//! A tokio broadcast bus ([`ReloadBus`]) lets the scheduler and
//! middleware react to live config changes.

use std::path::PathBuf;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use diesel::pg::upsert::excluded;
use diesel::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use thiserror::Error;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::db::models::{NewShardNode, NewSystemConfig, ShardNodeRow, SystemConfigRow};
use crate::db::schema::{shard_nodes, system_config};
use crate::db::{DbConn, DbPool};
use crate::security::{aes, MasterKey};

const REDACTED: &str = "***redacted***";
const JOB_PREFIX: &str = "jobs.";
pub const REBALANCE_KEY: &str = "storage.rebalance_pending";

/// Versioned envelope marker for at-rest encrypted config values. The
/// payload after the prefix is a base64 string holding `nonce(12) ||
/// ciphertext_with_tag` (the standard [`aes::encrypt`] output). Future
/// formats can use `enc:v2:` etc. without breaking decoding of legacy
/// rows.
const ENC_PREFIX_V1: &str = "enc:v1:";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid value for {key}: {reason}")]
    Invalid { key: String, reason: String },
    #[error("config key not found: {0}")]
    NotFound(String),
    #[error("connection pool: {0}")]
    Pool(String),
    #[error("db: {0}")]
    Db(#[from] diesel::result::Error),
    #[error("at-rest encryption failed for {key}: {reason}")]
    Crypto { key: String, reason: String },
}

// ---------------------------------------------------------------------------
// Reload event bus
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum ReloadEvent {
    ConfigChanged { key: String },
    ConfigDeleted { key: String },
    JobChanged { name: String },
    JobDeleted { name: String },
    NodeAdded { node_id: String },
    NodeRemoved { node_id: String },
    RebalanceRequested,
}

#[derive(Clone)]
pub struct ReloadBus {
    sender: broadcast::Sender<ReloadEvent>,
}

impl Default for ReloadBus {
    fn default() -> Self {
        Self::new(64)
    }
}

impl ReloadBus {
    pub fn new(capacity: usize) -> Self {
        let (tx, _rx) = broadcast::channel(capacity);
        Self { sender: tx }
    }
    pub fn subscribe(&self) -> broadcast::Receiver<ReloadEvent> {
        self.sender.subscribe()
    }
    pub fn publish(&self, event: ReloadEvent) {
        let _ = self.sender.send(event);
    }
}

// ---------------------------------------------------------------------------
// Shared state for the API handlers
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct ConfigState {
    pub pool: DbPool,
    pub bus: ReloadBus,
    /// Optional AES master key. When present, sensitive (or
    /// `encrypted=true`) entries are encrypted at rest. Optional
    /// because the bare [`ConfigState::new`] constructor — used by
    /// older code paths — keeps the existing behavior to avoid a
    /// breaking change when the key isn't readily available.
    pub master_key: Option<Arc<MasterKey>>,
}

impl ConfigState {
    /// Construct without a master key (no at-rest encryption — use only
    /// in tests or where the key cannot be plumbed).
    pub fn new(pool: DbPool) -> Self {
        Self {
            pool,
            bus: ReloadBus::default(),
            master_key: None,
        }
    }

    /// Construct with the AES master key wired in. This is the
    /// production path used by [`crate::app::AppState`].
    pub fn with_master_key(pool: DbPool, master_key: Arc<MasterKey>) -> Self {
        Self {
            pool,
            bus: ReloadBus::default(),
            master_key: Some(master_key),
        }
    }
}

// ---------------------------------------------------------------------------
// Public views
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct ConfigEntry {
    pub key: String,
    pub value: String,
    pub encrypted: bool,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobDefinition {
    pub name: String,
    pub interval_seconds: u64,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeView {
    pub id: Uuid,
    pub node_id: String,
    pub zone: String,
    pub mount_path: String,
    pub capacity_bytes: i64,
    pub used_bytes: i64,
    pub status: String,
    pub last_seen_at: DateTime<Utc>,
}

impl From<ShardNodeRow> for NodeView {
    fn from(r: ShardNodeRow) -> Self {
        Self {
            id: r.id,
            node_id: r.node_id,
            zone: r.zone,
            mount_path: r.mount_path,
            capacity_bytes: r.capacity_bytes,
            used_bytes: r.used_bytes,
            status: r.status,
            last_seen_at: r.last_seen_at,
        }
    }
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

pub fn validate(key: &str, value: &str) -> Result<(), ConfigError> {
    let invalid = |reason: &str| {
        Err(ConfigError::Invalid {
            key: key.to_string(),
            reason: reason.to_string(),
        })
    };
    match key {
        "worker.reconcile_interval_seconds"
        | "worker.integrity_scan_interval_seconds"
        | "worker.lifecycle_interval_seconds"
        | "worker.tier_classifier_interval_seconds" => {
            let v: u64 = value
                .parse()
                .map_err(|_| ConfigError::Invalid {
                    key: key.into(),
                    reason: "must be a non-negative integer".into(),
                })?;
            if v < 60 {
                return invalid("must be >= 60 seconds");
            }
            Ok(())
        }
        "tiering.cold_after_days" => {
            let v: u32 = value
                .parse()
                .map_err(|_| ConfigError::Invalid {
                    key: key.into(),
                    reason: "must be a non-negative integer".into(),
                })?;
            if v < 1 {
                return invalid("must be >= 1");
            }
            Ok(())
        }
        "rate_limit.requests_per_minute" => {
            let v: u32 = value
                .parse()
                .map_err(|_| ConfigError::Invalid {
                    key: key.into(),
                    reason: "must be u32".into(),
                })?;
            if v < 1 {
                return invalid("must be >= 1");
            }
            Ok(())
        }
        "rate_limit.circuit_breaker_error_rate" => {
            let v: f64 = value.parse().map_err(|_| ConfigError::Invalid {
                key: key.into(),
                reason: "must be f64".into(),
            })?;
            if !(0.0..=1.0).contains(&v) {
                return invalid("must be in 0.0..=1.0");
            }
            Ok(())
        }
        "storage.rebalance_pending" => {
            if !matches!(value, "true" | "false") {
                return invalid("must be 'true' or 'false'");
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub fn is_sensitive(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    ["secret", "password", "token", "api_key", "private_key"]
        .iter()
        .any(|needle| lower.contains(needle))
}

// ---------------------------------------------------------------------------
// At-rest envelope: enc:v1:<base64(nonce || ciphertext)>
// ---------------------------------------------------------------------------

/// Returns true when `stored` is an envelope produced by [`encrypt_value`].
pub fn is_encrypted_envelope(stored: &str) -> bool {
    stored.starts_with(ENC_PREFIX_V1)
}

fn encrypt_value(key_name: &str, plaintext: &str, master_key: &MasterKey) -> Result<String, ConfigError> {
    let body = aes::encrypt(master_key, plaintext.as_bytes()).map_err(|e| ConfigError::Crypto {
        key: key_name.to_string(),
        reason: e.to_string(),
    })?;
    Ok(format!("{ENC_PREFIX_V1}{body}"))
}

/// Decrypt a stored value if it carries the `enc:v1:` envelope; legacy
/// plaintext rows are returned unchanged so older deployments continue
/// to read cleanly during the migration window.
pub fn decode_stored(
    key_name: &str,
    stored: &str,
    master_key: Option<&MasterKey>,
) -> Result<String, ConfigError> {
    let Some(body) = stored.strip_prefix(ENC_PREFIX_V1) else {
        return Ok(stored.to_string());
    };
    let key = master_key.ok_or_else(|| ConfigError::Crypto {
        key: key_name.to_string(),
        reason: "encrypted entry but no master key available".into(),
    })?;
    let bytes = aes::decrypt(key, body).map_err(|e| ConfigError::Crypto {
        key: key_name.to_string(),
        reason: e.to_string(),
    })?;
    String::from_utf8(bytes).map_err(|e| ConfigError::Crypto {
        key: key_name.to_string(),
        reason: format!("utf8: {e}"),
    })
}

// ---------------------------------------------------------------------------
// Free-form key/value CRUD
// ---------------------------------------------------------------------------

/// Read every entry, redacting any value that is encrypted or whose
/// key matches the sensitive heuristic. The redacted view is what
/// non-privileged readers (and audit log consumers) see.
pub fn list_all(conn: &mut DbConn) -> Result<Vec<ConfigEntry>, ConfigError> {
    use system_config::dsl as sc;
    let rows: Vec<SystemConfigRow> = sc::system_config
        .order(sc::key.asc())
        .select(SystemConfigRow::as_select())
        .load::<SystemConfigRow>(conn)?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let redacted = r.encrypted || is_sensitive(&r.key);
            ConfigEntry {
                value: if redacted { REDACTED.into() } else { r.value },
                key: r.key,
                encrypted: r.encrypted,
                updated_at: r.updated_at,
            }
        })
        .collect())
}

/// Raw stored value (envelope-preserving). Useful internally when the
/// caller knows how to handle the envelope. Most callers should use
/// [`get_decrypted`] instead.
pub fn get(conn: &mut DbConn, key: &str) -> Result<Option<String>, ConfigError> {
    use system_config::dsl as sc;
    Ok(sc::system_config
        .filter(sc::key.eq(key))
        .select(sc::value)
        .first::<String>(conn)
        .optional()?)
}

/// Internal-only decrypt path. Returns the cleartext value, transparently
/// peeling the `enc:v1:` envelope when present and falling back to the
/// raw stored bytes for legacy plaintext rows.
pub fn get_decrypted(
    conn: &mut DbConn,
    key: &str,
    master_key: Option<&MasterKey>,
) -> Result<Option<String>, ConfigError> {
    let stored = match get(conn, key)? {
        Some(s) => s,
        None => return Ok(None),
    };
    Ok(Some(decode_stored(key, &stored, master_key)?))
}

/// Upsert a key/value pair.
///
/// When `encrypted=true` (or the key matches [`is_sensitive`]), the
/// `master_key` MUST be provided — sensitive values are never stored in
/// plaintext. Non-sensitive values are persisted as-is.
pub fn upsert(
    conn: &mut DbConn,
    key: &str,
    value: &str,
    encrypted: bool,
    actor: Option<Uuid>,
    master_key: Option<&MasterKey>,
) -> Result<ConfigEntry, ConfigError> {
    validate(key, value)?;
    let must_encrypt = encrypted || is_sensitive(key);

    let (stored_value, stored_encrypted) = if must_encrypt {
        let mk = master_key.ok_or_else(|| ConfigError::Crypto {
            key: key.to_string(),
            reason: "sensitive/encrypted config requires AES master key".into(),
        })?;
        (encrypt_value(key, value, mk)?, true)
    } else {
        (value.to_string(), false)
    };

    use system_config::dsl as sc;
    let new = NewSystemConfig {
        key,
        value: &stored_value,
        encrypted: stored_encrypted,
        updated_by: actor,
    };
    let row: SystemConfigRow = diesel::insert_into(system_config::table)
        .values(&new)
        .on_conflict(sc::key)
        .do_update()
        .set((
            sc::value.eq(excluded(sc::value)),
            sc::encrypted.eq(excluded(sc::encrypted)),
            sc::updated_at.eq(Utc::now()),
            sc::updated_by.eq(excluded(sc::updated_by)),
        ))
        .get_result::<SystemConfigRow>(conn)?;
    let redacted = row.encrypted || is_sensitive(&row.key);
    Ok(ConfigEntry {
        value: if redacted { REDACTED.into() } else { row.value },
        key: row.key,
        encrypted: row.encrypted,
        updated_at: row.updated_at,
    })
}

pub fn delete(conn: &mut DbConn, key: &str) -> Result<bool, ConfigError> {
    use system_config::dsl as sc;
    let n = diesel::delete(sc::system_config.filter(sc::key.eq(key))).execute(conn)?;
    Ok(n > 0)
}

// ---------------------------------------------------------------------------
// Scheduled job definitions
// ---------------------------------------------------------------------------

pub fn list_jobs(conn: &mut DbConn) -> Result<Vec<JobDefinition>, ConfigError> {
    use system_config::dsl as sc;
    let pattern = format!("{JOB_PREFIX}%");
    let rows: Vec<SystemConfigRow> = sc::system_config
        .filter(sc::key.like(pattern))
        .order(sc::key.asc())
        .select(SystemConfigRow::as_select())
        .load::<SystemConfigRow>(conn)?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let name = row.key.trim_start_matches(JOB_PREFIX).to_string();
        let parsed: Result<JsonValue, _> = serde_json::from_str(&row.value);
        let Ok(v) = parsed else { continue };
        let interval_seconds = v
            .get("interval_seconds")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let enabled = v.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true);
        out.push(JobDefinition {
            name,
            interval_seconds,
            enabled,
        });
    }
    Ok(out)
}

pub fn upsert_job(
    conn: &mut DbConn,
    def: &JobDefinition,
    actor: Option<Uuid>,
) -> Result<JobDefinition, ConfigError> {
    if def.interval_seconds < 60 {
        return Err(ConfigError::Invalid {
            key: format!("{JOB_PREFIX}{}", def.name),
            reason: "interval_seconds must be >= 60".into(),
        });
    }
    let key = format!("{JOB_PREFIX}{}", def.name);
    let value = serde_json::json!({
        "interval_seconds": def.interval_seconds,
        "enabled": def.enabled,
    })
    .to_string();
    // Job definitions are not sensitive; pass `None` for the master key.
    upsert(conn, &key, &value, false, actor, None)?;
    Ok(def.clone())
}

pub fn delete_job(conn: &mut DbConn, name: &str) -> Result<bool, ConfigError> {
    let key = format!("{JOB_PREFIX}{}", name);
    delete(conn, &key)
}

// ---------------------------------------------------------------------------
// Storage strategy
// ---------------------------------------------------------------------------

pub fn list_nodes(conn: &mut DbConn) -> Result<Vec<NodeView>, ConfigError> {
    use shard_nodes::dsl as sn;
    let rows: Vec<ShardNodeRow> = sn::shard_nodes
        .order(sn::node_id.asc())
        .select(ShardNodeRow::as_select())
        .load::<ShardNodeRow>(conn)?;
    Ok(rows.into_iter().map(NodeView::from).collect())
}

pub fn add_node(
    conn: &mut DbConn,
    node_id: &str,
    zone: &str,
    mount_path: &PathBuf,
    capacity_bytes: i64,
    rebalance: bool,
    actor: Option<Uuid>,
) -> Result<NodeView, ConfigError> {
    if node_id.trim().is_empty() {
        return Err(ConfigError::Invalid {
            key: "node_id".into(),
            reason: "must be non-empty".into(),
        });
    }
    if capacity_bytes <= 0 {
        return Err(ConfigError::Invalid {
            key: "capacity_bytes".into(),
            reason: "must be > 0".into(),
        });
    }
    let mount_str = mount_path.to_string_lossy().to_string();
    let new = NewShardNode {
        node_id,
        zone,
        mount_path: &mount_str,
        capacity_bytes,
    };
    use shard_nodes::dsl as sn;
    let row: ShardNodeRow = diesel::insert_into(shard_nodes::table)
        .values(&new)
        .on_conflict(sn::node_id)
        .do_update()
        .set((
            sn::zone.eq(excluded(sn::zone)),
            sn::mount_path.eq(excluded(sn::mount_path)),
            sn::capacity_bytes.eq(excluded(sn::capacity_bytes)),
            sn::status.eq("online"),
            sn::last_seen_at.eq(Utc::now()),
        ))
        .get_result::<ShardNodeRow>(conn)?;
    if rebalance {
        // The rebalance flag is a non-sensitive boolean.
        upsert(conn, REBALANCE_KEY, "true", false, actor, None)?;
    }
    Ok(NodeView::from(row))
}

pub fn remove_node(
    conn: &mut DbConn,
    node_id: &str,
    rebalance: bool,
    actor: Option<Uuid>,
) -> Result<bool, ConfigError> {
    use shard_nodes::dsl as sn;
    // Soft-remove by flipping to offline; physical eviction is the
    // reconciliation worker's job.
    let updated = diesel::update(sn::shard_nodes.filter(sn::node_id.eq(node_id)))
        .set((sn::status.eq("offline"), sn::last_seen_at.eq(Utc::now())))
        .execute(conn)?;
    if rebalance {
        // The rebalance flag is a non-sensitive boolean.
        upsert(conn, REBALANCE_KEY, "true", false, actor, None)?;
    }
    Ok(updated > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_accepts_well_formed_intervals() {
        validate("worker.reconcile_interval_seconds", "300").unwrap();
        validate("worker.lifecycle_interval_seconds", "3600").unwrap();
        validate("tiering.cold_after_days", "30").unwrap();
        validate("rate_limit.circuit_breaker_error_rate", "0.5").unwrap();
        validate("storage.rebalance_pending", "true").unwrap();
        // unknown key is free-form
        validate("misc.flag", "anything").unwrap();
    }

    #[test]
    fn validate_rejects_out_of_range_values() {
        assert!(validate("worker.reconcile_interval_seconds", "10").is_err());
        assert!(validate("worker.reconcile_interval_seconds", "nope").is_err());
        assert!(validate("tiering.cold_after_days", "0").is_err());
        assert!(validate("rate_limit.circuit_breaker_error_rate", "1.5").is_err());
        assert!(validate("storage.rebalance_pending", "yes").is_err());
    }

    #[test]
    fn sensitive_substring_match() {
        assert!(is_sensitive("Auth.Jwt.Secret"));
        assert!(is_sensitive("smtp.password"));
        assert!(is_sensitive("integrations.api_key.foo"));
        assert!(!is_sensitive("worker.reconcile_interval_seconds"));
    }

    #[test]
    fn reload_bus_publishes_to_subscribers() {
        let bus = ReloadBus::new(8);
        let mut rx = bus.subscribe();
        bus.publish(ReloadEvent::ConfigChanged { key: "k".into() });
        let event = rx.try_recv().unwrap();
        assert!(matches!(event, ReloadEvent::ConfigChanged { .. }));
    }

    fn fixed_master_key() -> MasterKey {
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7);
        }
        MasterKey::from_bytes(k)
    }

    #[test]
    fn encrypt_value_produces_versioned_envelope() {
        let mk = fixed_master_key();
        let envelope = encrypt_value("auth.smtp.password", "hunter2", &mk).unwrap();
        assert!(envelope.starts_with(ENC_PREFIX_V1));
        assert!(is_encrypted_envelope(&envelope));
        // Cleartext must not appear in the envelope.
        assert!(!envelope.contains("hunter2"));
    }

    #[test]
    fn decode_stored_round_trips_encrypted_envelope() {
        let mk = fixed_master_key();
        let envelope = encrypt_value("auth.smtp.password", "hunter2", &mk).unwrap();
        let decoded = decode_stored("auth.smtp.password", &envelope, Some(&mk)).unwrap();
        assert_eq!(decoded, "hunter2");
    }

    #[test]
    fn decode_stored_passes_legacy_plaintext_through() {
        let mk = fixed_master_key();
        // Legacy rows have no envelope and no key requirement.
        let v = decode_stored("misc.flag", "true", Some(&mk)).unwrap();
        assert_eq!(v, "true");
        let v2 = decode_stored("misc.flag", "true", None).unwrap();
        assert_eq!(v2, "true");
    }

    #[test]
    fn decode_stored_refuses_envelope_without_key() {
        let mk = fixed_master_key();
        let envelope = encrypt_value("auth.smtp.password", "hunter2", &mk).unwrap();
        let err = decode_stored("auth.smtp.password", &envelope, None).unwrap_err();
        assert!(matches!(err, ConfigError::Crypto { .. }));
    }

    #[test]
    fn decode_stored_detects_tampered_ciphertext() {
        let mk = fixed_master_key();
        let envelope = encrypt_value("auth.smtp.password", "hunter2", &mk).unwrap();
        // Decode the body, flip a single bit in the ciphertext, re-encode.
        // This guarantees we still have a structurally-valid base64 blob
        // that AES-GCM should reject on the tag check.
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        let body = envelope.strip_prefix(ENC_PREFIX_V1).unwrap();
        let mut raw = B64.decode(body.as_bytes()).unwrap();
        // Flip a byte in the ciphertext region (after the 12-byte nonce).
        let flip_at = raw.len() - 1;
        raw[flip_at] ^= 0x01;
        let bad = format!("{ENC_PREFIX_V1}{}", B64.encode(&raw));
        let err = decode_stored("auth.smtp.password", &bad, Some(&mk)).unwrap_err();
        assert!(matches!(err, ConfigError::Crypto { .. }));
    }

    #[test]
    fn is_encrypted_envelope_recognizes_only_prefixed_values() {
        assert!(is_encrypted_envelope("enc:v1:abcdef"));
        assert!(!is_encrypted_envelope("plain"));
        assert!(!is_encrypted_envelope("enc:v0:abcdef"));
        assert!(!is_encrypted_envelope("enc:v2:future"));
    }
}
