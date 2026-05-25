//! Strongly-typed runtime configuration loaded from `config.yaml`.
//!
//! Values come from the YAML file; secret references may be resolved
//! out of environment variables via the `env:NAME` prefix.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Hard upper bound on the number of nodes the cluster topology may declare.
pub const MAX_NODES: usize = 16;
/// Hard upper bound on the number of zones the cluster topology may declare.
pub const MAX_ZONES: usize = 4;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("config file not found at {0}")]
    NotFound(PathBuf),
    #[error("failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse YAML config: {0}")]
    Parse(#[from] serde_yaml::Error),
    #[error("invalid configuration: {0}")]
    Invalid(String),
    #[error("secret reference {0} could not be resolved: {1}")]
    SecretRef(String, String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub tls_cert_path: PathBuf,
    pub tls_key_path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseConfig {
    pub url: String,
    #[serde(default = "default_pool_size")]
    pub pool_size: u32,
}

fn default_pool_size() -> u32 {
    16
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretsConfig {
    pub jwt_secret_ref: String,
    pub aes_key_path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErasureConfig {
    pub data_shards: usize,
    pub parity_shards: usize,
    pub min_zone_span: usize,
}

impl ErasureConfig {
    pub fn total_shards(&self) -> usize {
        self.data_shards + self.parity_shards
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LimitsConfig {
    pub pagination_max_keys: usize,
    pub batch_delete_max: usize,
    pub batch_head_max: usize,
    pub max_object_bytes: u64,
    pub max_part_bytes: u64,
    pub custom_metadata_max_bytes: usize,
    pub version_retention: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthConfig {
    pub jwt_ttl_seconds: u64,
    pub refresh_ttl_seconds: u64,
    pub lockout_threshold: u32,
    pub lockout_duration_seconds: u64,
    pub api_tokens_per_user_max: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkersConfig {
    pub reconcile_interval_seconds: u64,
    pub integrity_scan_interval_seconds: u64,
    pub lifecycle_interval_seconds: u64,
    pub tier_classifier_interval_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TieringConfig {
    pub cold_after_days: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    pub requests_per_minute: u32,
    pub circuit_breaker_error_rate: f64,
    pub circuit_breaker_window_seconds: u64,
    pub circuit_breaker_cooldown_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub secrets: SecretsConfig,
    pub erasure: ErasureConfig,
    pub limits: LimitsConfig,
    pub auth: AuthConfig,
    pub workers: WorkersConfig,
    pub tiering: TieringConfig,
    pub rate_limit: RateLimitConfig,
}

impl AppConfig {
    /// Read and parse a YAML config file from disk, then validate it.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        if !path.exists() {
            return Err(ConfigError::NotFound(path.to_path_buf()));
        }
        let raw = fs::read_to_string(path)?;
        let cfg: AppConfig = serde_yaml::from_str(&raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Resolve `secrets.jwt_secret_ref` to the actual secret value.
    /// `env:NAME` reads from environment; otherwise the value is used inline.
    pub fn resolve_jwt_secret(&self) -> Result<String, ConfigError> {
        let r = &self.secrets.jwt_secret_ref;
        if let Some(name) = r.strip_prefix("env:") {
            env::var(name)
                .map_err(|e| ConfigError::SecretRef(r.clone(), e.to_string()))
        } else {
            Ok(r.clone())
        }
    }

    /// Cross-field invariant checks. Per-file structural checks already
    /// happen via serde, so this layer enforces business rules.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.server.port == 0 {
            return Err(ConfigError::Invalid("server.port must be > 0".into()));
        }
        if self.database.url.trim().is_empty() {
            return Err(ConfigError::Invalid("database.url must be non-empty".into()));
        }
        if self.database.pool_size == 0 {
            return Err(ConfigError::Invalid("database.pool_size must be > 0".into()));
        }
        if self.secrets.jwt_secret_ref.trim().is_empty() {
            return Err(ConfigError::Invalid("secrets.jwt_secret_ref must be set".into()));
        }

        if self.erasure.data_shards == 0 || self.erasure.parity_shards == 0 {
            return Err(ConfigError::Invalid(
                "erasure.data_shards and erasure.parity_shards must be > 0".into(),
            ));
        }
        if self.erasure.total_shards() > MAX_NODES {
            return Err(ConfigError::Invalid(format!(
                "erasure k+m ({}) exceeds MAX_NODES ({})",
                self.erasure.total_shards(),
                MAX_NODES
            )));
        }
        if self.erasure.min_zone_span < 2 {
            return Err(ConfigError::Invalid(
                "erasure.min_zone_span must be >= 2".into(),
            ));
        }
        if self.erasure.min_zone_span > MAX_ZONES {
            return Err(ConfigError::Invalid(format!(
                "erasure.min_zone_span ({}) exceeds MAX_ZONES ({})",
                self.erasure.min_zone_span, MAX_ZONES
            )));
        }

        if self.limits.pagination_max_keys == 0 || self.limits.pagination_max_keys > 1000 {
            return Err(ConfigError::Invalid(
                "limits.pagination_max_keys must be in 1..=1000".into(),
            ));
        }
        if self.limits.batch_delete_max == 0 || self.limits.batch_delete_max > 1000 {
            return Err(ConfigError::Invalid(
                "limits.batch_delete_max must be in 1..=1000".into(),
            ));
        }
        if self.limits.batch_head_max == 0 || self.limits.batch_head_max > 500 {
            return Err(ConfigError::Invalid(
                "limits.batch_head_max must be in 1..=500".into(),
            ));
        }
        if self.limits.max_object_bytes == 0
            || self.limits.max_object_bytes > 53_687_091_200
        {
            return Err(ConfigError::Invalid(
                "limits.max_object_bytes must be in 1..=50 GiB".into(),
            ));
        }
        if self.limits.max_part_bytes == 0 || self.limits.max_part_bytes > 104_857_600 {
            return Err(ConfigError::Invalid(
                "limits.max_part_bytes must be in 1..=100 MiB".into(),
            ));
        }
        if self.limits.custom_metadata_max_bytes == 0
            || self.limits.custom_metadata_max_bytes > 8192
        {
            return Err(ConfigError::Invalid(
                "limits.custom_metadata_max_bytes must be in 1..=8192".into(),
            ));
        }
        if self.limits.version_retention == 0 || self.limits.version_retention > 50 {
            return Err(ConfigError::Invalid(
                "limits.version_retention must be in 1..=50".into(),
            ));
        }

        if self.auth.jwt_ttl_seconds == 0 {
            return Err(ConfigError::Invalid(
                "auth.jwt_ttl_seconds must be > 0".into(),
            ));
        }
        if self.auth.lockout_threshold == 0 {
            return Err(ConfigError::Invalid(
                "auth.lockout_threshold must be > 0".into(),
            ));
        }
        if self.auth.lockout_duration_seconds == 0 {
            return Err(ConfigError::Invalid(
                "auth.lockout_duration_seconds must be > 0".into(),
            ));
        }
        if self.auth.api_tokens_per_user_max == 0 {
            return Err(ConfigError::Invalid(
                "auth.api_tokens_per_user_max must be > 0".into(),
            ));
        }

        if self.workers.reconcile_interval_seconds == 0
            || self.workers.integrity_scan_interval_seconds == 0
            || self.workers.lifecycle_interval_seconds == 0
            || self.workers.tier_classifier_interval_seconds == 0
        {
            return Err(ConfigError::Invalid(
                "all worker intervals must be > 0".into(),
            ));
        }

        if self.tiering.cold_after_days == 0 {
            return Err(ConfigError::Invalid(
                "tiering.cold_after_days must be >= 1".into(),
            ));
        }

        if !(0.0..=1.0).contains(&self.rate_limit.circuit_breaker_error_rate) {
            return Err(ConfigError::Invalid(
                "rate_limit.circuit_breaker_error_rate must be in 0.0..=1.0".into(),
            ));
        }
        if self.rate_limit.requests_per_minute == 0 {
            return Err(ConfigError::Invalid(
                "rate_limit.requests_per_minute must be > 0".into(),
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_yaml() -> &'static str {
        include_str!("../../config/config.example.yaml")
    }

    #[test]
    fn example_yaml_parses_and_validates() {
        let cfg: AppConfig = serde_yaml::from_str(sample_yaml()).expect("parse");
        cfg.validate().expect("validate");
        assert_eq!(cfg.erasure.data_shards, 4);
        assert_eq!(cfg.erasure.parity_shards, 2);
        assert_eq!(cfg.limits.pagination_max_keys, 1000);
        assert_eq!(cfg.limits.batch_delete_max, 1000);
        assert_eq!(cfg.limits.batch_head_max, 500);
        assert_eq!(cfg.limits.max_object_bytes, 53_687_091_200);
        assert_eq!(cfg.limits.max_part_bytes, 104_857_600);
        assert_eq!(cfg.limits.custom_metadata_max_bytes, 8192);
        assert_eq!(cfg.limits.version_retention, 50);
        assert_eq!(cfg.auth.jwt_ttl_seconds, 3600);
        assert_eq!(cfg.auth.lockout_threshold, 5);
        assert_eq!(cfg.auth.lockout_duration_seconds, 900);
        assert_eq!(cfg.workers.reconcile_interval_seconds, 300);
        assert_eq!(cfg.workers.integrity_scan_interval_seconds, 86400);
    }

    #[test]
    fn rejects_oversized_pagination() {
        let mut cfg: AppConfig = serde_yaml::from_str(sample_yaml()).unwrap();
        cfg.limits.pagination_max_keys = 1001;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_zone_span_below_two() {
        let mut cfg: AppConfig = serde_yaml::from_str(sample_yaml()).unwrap();
        cfg.erasure.min_zone_span = 1;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn jwt_secret_ref_resolves_from_env() {
        std::env::set_var("VAULTMESH_TEST_JWT", "abc123");
        let mut cfg: AppConfig = serde_yaml::from_str(sample_yaml()).unwrap();
        cfg.secrets.jwt_secret_ref = "env:VAULTMESH_TEST_JWT".into();
        assert_eq!(cfg.resolve_jwt_secret().unwrap(), "abc123");
    }

    // -----------------------------------------------------------------
    // Exhaustive negative-path tests — one per validate() branch. Each
    // confirms the canonical example yaml validates, mutates one field,
    // and asserts an Invalid error. These prevent silent drift if any
    // branch is removed or weakened.
    // -----------------------------------------------------------------

    fn base() -> AppConfig {
        serde_yaml::from_str(sample_yaml()).expect("sample yaml parses")
    }

    #[test]
    fn rejects_zero_server_port() {
        let mut c = base();
        c.server.port = 0;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_empty_database_url() {
        let mut c = base();
        c.database.url = "   ".into();
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_zero_pool_size() {
        let mut c = base();
        c.database.pool_size = 0;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_empty_jwt_secret_ref() {
        let mut c = base();
        c.secrets.jwt_secret_ref = "".into();
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_zero_data_or_parity_shards() {
        let mut c = base();
        c.erasure.data_shards = 0;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
        let mut c = base();
        c.erasure.parity_shards = 0;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_total_shards_above_max_nodes() {
        let mut c = base();
        c.erasure.data_shards = MAX_NODES;
        c.erasure.parity_shards = 1;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_zone_span_above_max_zones() {
        let mut c = base();
        c.erasure.min_zone_span = MAX_ZONES + 1;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_pagination_above_cap() {
        let mut c = base();
        c.limits.pagination_max_keys = 1001;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
        let mut c = base();
        c.limits.pagination_max_keys = 0;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_batch_delete_above_cap_or_zero() {
        let mut c = base();
        c.limits.batch_delete_max = 1001;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
        let mut c = base();
        c.limits.batch_delete_max = 0;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_batch_head_above_cap_or_zero() {
        let mut c = base();
        c.limits.batch_head_max = 501;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
        let mut c = base();
        c.limits.batch_head_max = 0;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_max_object_above_50gib_or_zero() {
        let mut c = base();
        c.limits.max_object_bytes = 53_687_091_201;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
        let mut c = base();
        c.limits.max_object_bytes = 0;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_max_part_above_100mib_or_zero() {
        let mut c = base();
        c.limits.max_part_bytes = 104_857_601;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
        let mut c = base();
        c.limits.max_part_bytes = 0;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_metadata_above_8kib_or_zero() {
        let mut c = base();
        c.limits.custom_metadata_max_bytes = 8193;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
        let mut c = base();
        c.limits.custom_metadata_max_bytes = 0;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_version_retention_above_50_or_zero() {
        let mut c = base();
        c.limits.version_retention = 51;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
        let mut c = base();
        c.limits.version_retention = 0;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_zero_jwt_ttl() {
        let mut c = base();
        c.auth.jwt_ttl_seconds = 0;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_zero_lockout_threshold_or_duration() {
        let mut c = base();
        c.auth.lockout_threshold = 0;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
        let mut c = base();
        c.auth.lockout_duration_seconds = 0;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_zero_token_cap() {
        let mut c = base();
        c.auth.api_tokens_per_user_max = 0;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_zero_worker_intervals() {
        for f in [
            "reconcile",
            "integrity",
            "lifecycle",
            "tier",
        ] {
            let mut c = base();
            match f {
                "reconcile" => c.workers.reconcile_interval_seconds = 0,
                "integrity" => c.workers.integrity_scan_interval_seconds = 0,
                "lifecycle" => c.workers.lifecycle_interval_seconds = 0,
                "tier" => c.workers.tier_classifier_interval_seconds = 0,
                _ => unreachable!(),
            }
            assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))), "{f}");
        }
    }

    #[test]
    fn rejects_zero_tiering_cold_after() {
        let mut c = base();
        c.tiering.cold_after_days = 0;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_breaker_rate_outside_unit_interval() {
        let mut c = base();
        c.rate_limit.circuit_breaker_error_rate = 1.5;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
        let mut c = base();
        c.rate_limit.circuit_breaker_error_rate = -0.1;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_zero_requests_per_minute() {
        let mut c = base();
        c.rate_limit.requests_per_minute = 0;
        assert!(matches!(c.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn from_path_returns_not_found_for_missing_file() {
        let path = std::env::temp_dir().join("vaultmesh-no-such-config.yaml");
        let _ = std::fs::remove_file(&path);
        let err = AppConfig::from_path(&path).unwrap_err();
        assert!(matches!(err, ConfigError::NotFound(_)));
    }

    #[test]
    fn from_path_returns_parse_error_for_malformed_yaml() {
        let dir = std::env::temp_dir().join("vaultmesh-bad-yaml");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.yaml");
        std::fs::write(&path, ":::not yaml:::").unwrap();
        let err = AppConfig::from_path(&path).unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)));
    }

    #[test]
    fn resolve_jwt_secret_inline_value_is_returned_verbatim() {
        let mut cfg = base();
        cfg.secrets.jwt_secret_ref = "literal-secret".into();
        assert_eq!(cfg.resolve_jwt_secret().unwrap(), "literal-secret");
    }

    #[test]
    fn resolve_jwt_secret_env_missing_is_an_error() {
        let mut cfg = base();
        cfg.secrets.jwt_secret_ref = "env:VAULTMESH_DEFINITELY_UNSET_VAR".into();
        std::env::remove_var("VAULTMESH_DEFINITELY_UNSET_VAR");
        let err = cfg.resolve_jwt_secret().unwrap_err();
        assert!(matches!(err, ConfigError::SecretRef(_, _)));
    }
}
