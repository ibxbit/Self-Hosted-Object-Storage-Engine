//! Cluster topology loaded from `topology.yaml`.
//!
//! Up to 16 nodes can be declared and assigned to up to 4 zones. Every
//! node mount path must be writable by the running process. Validation
//! also cross-checks the topology against the active erasure-coding config
//! (k+m must not exceed node count).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::app_config::{ErasureConfig, MAX_NODES, MAX_ZONES};

#[derive(Debug, Error)]
pub enum TopologyError {
    #[error("topology file not found at {0}")]
    NotFound(PathBuf),
    #[error("failed to read topology file: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse topology YAML: {0}")]
    Parse(#[from] serde_yaml::Error),
    #[error("invalid topology: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Zone {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub zone: String,
    pub mount_path: PathBuf,
    pub capacity_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Topology {
    pub zones: Vec<Zone>,
    pub nodes: Vec<Node>,
}

impl Topology {
    /// Read and parse a YAML topology file from disk. Performs structural
    /// validation but does not check filesystem writability — call
    /// [`Topology::validate`] (with `check_writable = true`) after load
    /// when filesystem access is desired.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, TopologyError> {
        let path = path.as_ref();
        if !path.exists() {
            return Err(TopologyError::NotFound(path.to_path_buf()));
        }
        let raw = fs::read_to_string(path)?;
        let t: Topology = serde_yaml::from_str(&raw)?;
        t.validate_structure()?;
        Ok(t)
    }

    /// Structural checks (no filesystem I/O):
    ///   - 1..=4 zones, all named, unique
    ///   - 1..=16 nodes, unique ids, every node assigned to a known zone
    ///   - capacity_bytes > 0
    pub fn validate_structure(&self) -> Result<(), TopologyError> {
        if self.zones.is_empty() {
            return Err(TopologyError::Invalid("no zones declared".into()));
        }
        if self.zones.len() > MAX_ZONES {
            return Err(TopologyError::Invalid(format!(
                "too many zones ({}); max is {}",
                self.zones.len(),
                MAX_ZONES
            )));
        }
        let mut zone_names: HashSet<&str> = HashSet::new();
        for z in &self.zones {
            if z.name.trim().is_empty() {
                return Err(TopologyError::Invalid("zone has empty name".into()));
            }
            if !zone_names.insert(z.name.as_str()) {
                return Err(TopologyError::Invalid(format!(
                    "duplicate zone name: {}",
                    z.name
                )));
            }
        }

        if self.nodes.is_empty() {
            return Err(TopologyError::Invalid("no nodes declared".into()));
        }
        if self.nodes.len() > MAX_NODES {
            return Err(TopologyError::Invalid(format!(
                "too many nodes ({}); max is {}",
                self.nodes.len(),
                MAX_NODES
            )));
        }

        let mut node_ids: HashSet<&str> = HashSet::new();
        let mut occupied_zones: HashSet<&str> = HashSet::new();
        for n in &self.nodes {
            if n.id.trim().is_empty() {
                return Err(TopologyError::Invalid("node has empty id".into()));
            }
            if !node_ids.insert(n.id.as_str()) {
                return Err(TopologyError::Invalid(format!(
                    "duplicate node id: {}",
                    n.id
                )));
            }
            if !zone_names.contains(n.zone.as_str()) {
                return Err(TopologyError::Invalid(format!(
                    "node {} references unknown zone {}",
                    n.id, n.zone
                )));
            }
            if n.capacity_bytes == 0 {
                return Err(TopologyError::Invalid(format!(
                    "node {} has zero capacity",
                    n.id
                )));
            }
            occupied_zones.insert(n.zone.as_str());
        }

        if occupied_zones.len() < 2 {
            return Err(TopologyError::Invalid(
                "topology must span at least 2 zones".into(),
            ));
        }

        Ok(())
    }

    /// Full validation including writability of each node `mount_path` and
    /// cross-check against the active erasure-coding config.
    pub fn validate(
        &self,
        erasure: &ErasureConfig,
        check_writable: bool,
    ) -> Result<(), TopologyError> {
        self.validate_structure()?;

        let total = erasure.data_shards + erasure.parity_shards;
        if total > self.nodes.len() {
            return Err(TopologyError::Invalid(format!(
                "erasure k+m ({}) exceeds node count ({})",
                total,
                self.nodes.len()
            )));
        }

        let occupied_zones: HashSet<&str> =
            self.nodes.iter().map(|n| n.zone.as_str()).collect();
        if occupied_zones.len() < erasure.min_zone_span {
            return Err(TopologyError::Invalid(format!(
                "topology covers {} zone(s) but erasure.min_zone_span requires {}",
                occupied_zones.len(),
                erasure.min_zone_span
            )));
        }

        if check_writable {
            for n in &self.nodes {
                ensure_writable(&n.id, &n.mount_path)?;
            }
        }
        Ok(())
    }

    /// Number of distinct zones currently populated by at least one node.
    pub fn occupied_zone_count(&self) -> usize {
        let set: HashSet<&str> = self.nodes.iter().map(|n| n.zone.as_str()).collect();
        set.len()
    }

    /// Iterate nodes that belong to a given zone.
    pub fn nodes_in_zone<'a>(&'a self, zone: &'a str) -> impl Iterator<Item = &'a Node> {
        self.nodes.iter().filter(move |n| n.zone == zone)
    }
}

fn ensure_writable(node_id: &str, path: &Path) -> Result<(), TopologyError> {
    if !path.exists() {
        fs::create_dir_all(path).map_err(|e| {
            TopologyError::Invalid(format!(
                "node {} mount_path {} cannot be created: {}",
                node_id,
                path.display(),
                e
            ))
        })?;
    }
    let probe = path.join(".vaultmesh-write-probe");
    fs::write(&probe, b"ok").map_err(|e| {
        TopologyError::Invalid(format!(
            "node {} mount_path {} is not writable: {}",
            node_id,
            path.display(),
            e
        ))
    })?;
    let _ = fs::remove_file(&probe);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn sample_yaml() -> &'static str {
        include_str!("../../config/topology.example.yaml")
    }

    fn default_erasure() -> ErasureConfig {
        ErasureConfig {
            data_shards: 4,
            parity_shards: 2,
            min_zone_span: 2,
        }
    }

    #[test]
    fn example_topology_parses_and_validates() {
        let t: Topology = serde_yaml::from_str(sample_yaml()).expect("parse");
        t.validate_structure().expect("structural validation");
        assert_eq!(t.zones.len(), 4);
        assert_eq!(t.nodes.len(), 6);
        assert!(t.occupied_zone_count() >= 2);
        // Cross-check vs erasure config (no filesystem probe).
        t.validate(&default_erasure(), false).expect("validate");
    }

    #[test]
    fn rejects_topology_with_single_zone() {
        let mut t: Topology = serde_yaml::from_str(sample_yaml()).unwrap();
        for n in t.nodes.iter_mut() {
            n.zone = "zone-a".into();
        }
        assert!(t.validate_structure().is_err());
    }

    #[test]
    fn rejects_unknown_zone_reference() {
        let mut t: Topology = serde_yaml::from_str(sample_yaml()).unwrap();
        t.nodes[0].zone = "zone-z".into();
        assert!(t.validate_structure().is_err());
    }

    #[test]
    fn rejects_duplicate_node_ids() {
        let mut t: Topology = serde_yaml::from_str(sample_yaml()).unwrap();
        let dup = t.nodes[0].clone();
        t.nodes.push(Node { id: dup.id, ..dup });
        assert!(t.validate_structure().is_err());
    }

    #[test]
    fn rejects_when_nodes_below_k_plus_m() {
        let mut t: Topology = serde_yaml::from_str(sample_yaml()).unwrap();
        t.nodes.truncate(5); // erasure 4+2=6 needed
        assert!(t.validate(&default_erasure(), false).is_err());
    }

    #[test]
    fn rejects_more_than_max_nodes() {
        let mut t: Topology = serde_yaml::from_str(sample_yaml()).unwrap();
        let template = t.nodes[0].clone();
        for i in 0..(MAX_NODES + 1) {
            t.nodes.push(Node {
                id: format!("node-extra-{}", i),
                ..template.clone()
            });
        }
        assert!(t.validate_structure().is_err());
    }

    #[test]
    fn from_path_returns_not_found_for_missing_file() {
        let nonexistent = std::env::temp_dir().join("vaultmesh-no-such-topology.yaml");
        let _ = std::fs::remove_file(&nonexistent);
        let err = Topology::from_path(&nonexistent).unwrap_err();
        assert!(matches!(err, TopologyError::NotFound(_)));
    }

    #[test]
    fn from_path_loads_valid_yaml() {
        let dir = std::env::temp_dir().join("vaultmesh-topology-load-test");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("topology.yaml");
        std::fs::write(&p, sample_yaml()).unwrap();
        let t = Topology::from_path(&p).expect("load");
        assert!(!t.nodes.is_empty());
    }

    #[test]
    fn rejects_empty_zones() {
        let t = Topology {
            zones: vec![],
            nodes: vec![Node {
                id: "n1".into(),
                zone: "z1".into(),
                mount_path: PathBuf::from("/tmp/x"),
                capacity_bytes: 1,
            }],
        };
        assert!(t.validate_structure().is_err());
    }

    #[test]
    fn rejects_too_many_zones() {
        let zones: Vec<Zone> = (0..(MAX_ZONES + 1))
            .map(|i| Zone {
                name: format!("z{i}"),
            })
            .collect();
        let t = Topology {
            zones,
            nodes: vec![Node {
                id: "n1".into(),
                zone: "z0".into(),
                mount_path: PathBuf::from("/tmp/x"),
                capacity_bytes: 1,
            }],
        };
        assert!(t.validate_structure().is_err());
    }

    #[test]
    fn rejects_empty_zone_name() {
        let t = Topology {
            zones: vec![Zone { name: "".into() }, Zone { name: "z2".into() }],
            nodes: vec![Node {
                id: "n1".into(),
                zone: "z2".into(),
                mount_path: PathBuf::from("/tmp/x"),
                capacity_bytes: 1,
            }],
        };
        assert!(t.validate_structure().is_err());
    }

    #[test]
    fn rejects_duplicate_zone_name() {
        let t = Topology {
            zones: vec![
                Zone { name: "z1".into() },
                Zone { name: "z1".into() },
            ],
            nodes: vec![Node {
                id: "n1".into(),
                zone: "z1".into(),
                mount_path: PathBuf::from("/tmp/x"),
                capacity_bytes: 1,
            }],
        };
        assert!(t.validate_structure().is_err());
    }

    #[test]
    fn rejects_empty_nodes() {
        let t = Topology {
            zones: vec![
                Zone { name: "z1".into() },
                Zone { name: "z2".into() },
            ],
            nodes: vec![],
        };
        assert!(t.validate_structure().is_err());
    }

    #[test]
    fn rejects_empty_node_id() {
        let t = Topology {
            zones: vec![
                Zone { name: "z1".into() },
                Zone { name: "z2".into() },
            ],
            nodes: vec![
                Node {
                    id: "".into(),
                    zone: "z1".into(),
                    mount_path: PathBuf::from("/tmp/x"),
                    capacity_bytes: 1,
                },
                Node {
                    id: "n2".into(),
                    zone: "z2".into(),
                    mount_path: PathBuf::from("/tmp/x"),
                    capacity_bytes: 1,
                },
            ],
        };
        assert!(t.validate_structure().is_err());
    }

    #[test]
    fn rejects_zero_capacity() {
        let t = Topology {
            zones: vec![
                Zone { name: "z1".into() },
                Zone { name: "z2".into() },
            ],
            nodes: vec![
                Node {
                    id: "n1".into(),
                    zone: "z1".into(),
                    mount_path: PathBuf::from("/tmp/x"),
                    capacity_bytes: 0,
                },
                Node {
                    id: "n2".into(),
                    zone: "z2".into(),
                    mount_path: PathBuf::from("/tmp/y"),
                    capacity_bytes: 1,
                },
            ],
        };
        assert!(t.validate_structure().is_err());
    }

    #[test]
    fn validate_rejects_insufficient_zone_span() {
        // Topology has 2 zones; erasure asks for min_zone_span=3.
        let t = Topology {
            zones: vec![
                Zone { name: "z1".into() },
                Zone { name: "z2".into() },
            ],
            nodes: (0..6)
                .map(|i| Node {
                    id: format!("n{i}"),
                    zone: if i < 3 { "z1".into() } else { "z2".into() },
                    mount_path: PathBuf::from("/tmp/x"),
                    capacity_bytes: 1,
                })
                .collect(),
        };
        let erasure = ErasureConfig {
            data_shards: 4,
            parity_shards: 2,
            min_zone_span: 3,
        };
        assert!(t.validate(&erasure, false).is_err());
    }

    #[test]
    fn nodes_in_zone_filters_correctly() {
        let t: Topology = serde_yaml::from_str(sample_yaml()).unwrap();
        let zone_name = t.zones[0].name.clone();
        let in_zone: Vec<&Node> = t.nodes_in_zone(&zone_name).collect();
        assert!(!in_zone.is_empty());
        for n in &in_zone {
            assert_eq!(n.zone, zone_name);
        }
    }

    #[test]
    fn writability_probe_succeeds_on_temp_dir() {
        let tmp = std::env::temp_dir().join("vaultmesh-topology-test");
        let _ = std::fs::create_dir_all(&tmp);
        let t = Topology {
            zones: vec![
                Zone { name: "z1".into() },
                Zone { name: "z2".into() },
            ],
            nodes: vec![
                Node {
                    id: "n1".into(),
                    zone: "z1".into(),
                    mount_path: tmp.join("n1"),
                    capacity_bytes: 1024,
                },
                Node {
                    id: "n2".into(),
                    zone: "z2".into(),
                    mount_path: tmp.join("n2"),
                    capacity_bytes: 1024,
                },
            ],
        };
        // Use a smaller erasure profile so 2 nodes are sufficient.
        let erasure = ErasureConfig {
            data_shards: 1,
            parity_shards: 1,
            min_zone_span: 2,
        };
        t.validate(&erasure, true).expect("writability ok");
    }
}
