//! Configuration module: typed runtime config + cluster topology.
//!
//! Both YAML files (`config.yaml` and `topology.yaml`) are loaded via
//! the helpers exposed here. The two are validated independently and
//! then cross-checked together via [`load_all`].

use std::env;
use std::path::{Path, PathBuf};

pub mod app_config;
pub mod topology;

pub use app_config::{
    AppConfig, AuthConfig, ConfigError, DatabaseConfig, ErasureConfig, LimitsConfig,
    RateLimitConfig, SecretsConfig, ServerConfig, TieringConfig, WorkersConfig,
    MAX_NODES, MAX_ZONES,
};
pub use topology::{Node, Topology, TopologyError, Zone};

/// Combined config + topology bundle returned by [`load_all`].
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub app: AppConfig,
    pub topology: Topology,
}

/// Top-level loader error wrapping the two underlying error types.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Topology(#[from] TopologyError),
}

/// Default config path. Overridable via the `VAULTMESH_CONFIG_PATH` env var.
pub fn default_config_path() -> PathBuf {
    env::var("VAULTMESH_CONFIG_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./config/config.yaml"))
}

/// Default topology path. Overridable via `VAULTMESH_TOPOLOGY_PATH`.
pub fn default_topology_path() -> PathBuf {
    env::var("VAULTMESH_TOPOLOGY_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./config/topology.yaml"))
}

/// Load both config and topology files and validate them against each other.
///
/// `check_writable` controls whether the topology loader probes each node
/// `mount_path` for write access (skipped when bootstrapping in tests).
pub fn load_all(
    config_path: impl AsRef<Path>,
    topology_path: impl AsRef<Path>,
    check_writable: bool,
) -> Result<LoadedConfig, LoadError> {
    let app = AppConfig::from_path(config_path)?;
    let topology = Topology::from_path(topology_path)?;
    topology.validate(&app.erasure, check_writable)?;
    Ok(LoadedConfig { app, topology })
}
