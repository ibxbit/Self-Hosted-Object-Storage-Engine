//! Placement: pick `k+m` distinct nodes for an object's shards while
//! enforcing the `min_zone_span` policy.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::topology::Node;
use crate::config::ErasureConfig;
use crate::storage::hash_ring::HashRing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShardKind {
    Data,
    Parity,
}

impl ShardKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ShardKind::Data => "data",
            ShardKind::Parity => "parity",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShardSlot {
    pub shard_index: usize,
    pub kind: ShardKind,
    pub node_id: String,
    pub zone: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Placement {
    pub shards: Vec<ShardSlot>,
}

#[derive(Debug, Error)]
pub enum PlacementError {
    #[error("not enough usable nodes: need {need}, have {have}")]
    InsufficientNodes { need: usize, have: usize },
    #[error("zone-span policy not satisfiable: need {need} distinct zones, have {have}")]
    InsufficientZones { need: usize, have: usize },
}

/// Pick the placement for an object with the given key. Walks the hash
/// ring, takes the first `k+m` distinct nodes, then if the chosen set
/// covers fewer than `erasure.min_zone_span` zones, swaps the most
/// over-represented zone's nodes for nodes from missing zones.
pub fn place_object(
    ring: &HashRing,
    nodes: &[Node],
    erasure: &ErasureConfig,
    key: &str,
) -> Result<Placement, PlacementError> {
    let total = erasure.data_shards + erasure.parity_shards;
    if nodes.len() < total {
        return Err(PlacementError::InsufficientNodes {
            need: total,
            have: nodes.len(),
        });
    }

    let lookup: HashMap<&str, &Node> =
        nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    // First pass: take the natural ring order.
    let walk = ring.walk(key);
    let mut chosen: Vec<(String, String)> = Vec::with_capacity(total);
    let mut chosen_ids: HashSet<String> = HashSet::new();
    let mut zones: HashSet<String> = HashSet::new();
    for id in walk {
        if chosen.len() >= total {
            break;
        }
        if let Some(node) = lookup.get(id.as_str()) {
            if chosen_ids.insert(node.id.clone()) {
                zones.insert(node.zone.clone());
                chosen.push((node.id.clone(), node.zone.clone()));
            }
        }
    }

    if chosen.len() < total {
        return Err(PlacementError::InsufficientNodes {
            need: total,
            have: chosen.len(),
        });
    }

    // Second pass: enforce the zone-span policy by swapping nodes from
    // over-represented zones for nodes from missing zones.
    if zones.len() < erasure.min_zone_span {
        // Candidate replacements are nodes that aren't already chosen
        // and live in zones not yet represented.
        let candidates: Vec<&Node> = nodes
            .iter()
            .filter(|n| {
                !chosen_ids.contains(&n.id) && !zones.contains(&n.zone)
            })
            .collect();

        for candidate in candidates {
            if zones.len() >= erasure.min_zone_span {
                break;
            }
            // Find the over-represented zone with the highest count.
            let mut zone_count: HashMap<String, usize> = HashMap::new();
            for (_, z) in &chosen {
                *zone_count.entry(z.clone()).or_insert(0) += 1;
            }
            let target_zone = zone_count
                .iter()
                .filter(|(_, c)| **c > 1)
                .max_by_key(|(_, c)| **c)
                .map(|(z, _)| z.clone());

            let Some(tz) = target_zone else { break };
            // Replace the **last** entry whose zone is `tz` so we
            // preserve ring-order priority for the earlier picks.
            let Some(idx) = chosen.iter().rposition(|(_, z)| z == &tz) else {
                break;
            };
            let removed = chosen[idx].clone();
            chosen[idx] = (candidate.id.clone(), candidate.zone.clone());
            chosen_ids.remove(&removed.0);
            chosen_ids.insert(candidate.id.clone());
            zones.insert(candidate.zone.clone());
            // Recompute occupied zones (may have lost `tz` if removed last instance).
            zones.clear();
            for (_, z) in &chosen {
                zones.insert(z.clone());
            }
        }

        if zones.len() < erasure.min_zone_span {
            return Err(PlacementError::InsufficientZones {
                need: erasure.min_zone_span,
                have: zones.len(),
            });
        }
    }

    let shards = chosen
        .into_iter()
        .enumerate()
        .map(|(i, (node_id, zone))| ShardSlot {
            shard_index: i,
            kind: if i < erasure.data_shards {
                ShardKind::Data
            } else {
                ShardKind::Parity
            },
            node_id,
            zone,
        })
        .collect();

    Ok(Placement { shards })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn n(id: &str, zone: &str) -> Node {
        Node {
            id: id.to_string(),
            zone: zone.to_string(),
            mount_path: PathBuf::from(format!("./data/{id}")),
            capacity_bytes: 1024,
        }
    }

    fn erasure(k: usize, m: usize, span: usize) -> ErasureConfig {
        ErasureConfig {
            data_shards: k,
            parity_shards: m,
            min_zone_span: span,
        }
    }

    #[test]
    fn rejects_when_node_count_below_total() {
        let nodes = vec![n("a", "z1"), n("b", "z2"), n("c", "z2")];
        let ring = HashRing::new(&nodes);
        let err = place_object(&ring, &nodes, &erasure(4, 2, 2), "k").unwrap_err();
        assert!(matches!(err, PlacementError::InsufficientNodes { .. }));
    }

    #[test]
    fn rejects_when_only_one_zone_available() {
        let nodes: Vec<Node> = (0..6).map(|i| n(&format!("n{i}"), "z1")).collect();
        let ring = HashRing::new(&nodes);
        let err = place_object(&ring, &nodes, &erasure(4, 2, 2), "k").unwrap_err();
        assert!(matches!(err, PlacementError::InsufficientZones { .. }));
    }

    #[test]
    fn places_4_plus_2_across_at_least_2_zones() {
        let nodes = vec![
            n("a1", "z1"),
            n("a2", "z1"),
            n("a3", "z1"),
            n("b1", "z2"),
            n("b2", "z2"),
            n("b3", "z2"),
        ];
        let ring = HashRing::new(&nodes);
        for k in ["alpha", "beta", "gamma", "delta", "epsilon"] {
            let p = place_object(&ring, &nodes, &erasure(4, 2, 2), k).unwrap();
            assert_eq!(p.shards.len(), 6);
            let zones: HashSet<&str> =
                p.shards.iter().map(|s| s.zone.as_str()).collect();
            assert!(zones.len() >= 2, "key {k} only spans {zones:?}");
            assert_eq!(
                p.shards.iter().filter(|s| s.kind == ShardKind::Data).count(),
                4
            );
            assert_eq!(
                p.shards.iter().filter(|s| s.kind == ShardKind::Parity).count(),
                2
            );
        }
    }

    #[test]
    fn placement_is_deterministic_for_same_key() {
        let nodes = vec![
            n("a", "z1"),
            n("b", "z1"),
            n("c", "z2"),
            n("d", "z2"),
            n("e", "z3"),
            n("f", "z3"),
        ];
        let ring = HashRing::new(&nodes);
        let p1 = place_object(&ring, &nodes, &erasure(4, 2, 2), "key").unwrap();
        let p2 = place_object(&ring, &nodes, &erasure(4, 2, 2), "key").unwrap();
        let ids1: Vec<_> = p1.shards.iter().map(|s| &s.node_id).collect();
        let ids2: Vec<_> = p2.shards.iter().map(|s| &s.node_id).collect();
        assert_eq!(ids1, ids2);
    }

    #[test]
    fn shard_kind_as_str_round_trip() {
        assert_eq!(ShardKind::Data.as_str(), "data");
        assert_eq!(ShardKind::Parity.as_str(), "parity");
    }

    #[test]
    fn zone_swap_satisfies_min_zone_span() {
        // Topology with 10 z1 nodes and one each in z2/z3. With only
        // 2/12 nodes in non-z1 zones, the natural ring walk for most
        // keys picks 5 or 6 z1 nodes, forcing the swap path to bring
        // in the missing zones to satisfy min_zone_span=3.
        let mut nodes: Vec<Node> =
            (0..10).map(|i| n(&format!("a{i}"), "z1")).collect();
        nodes.push(n("b0", "z2"));
        nodes.push(n("c0", "z3"));
        let ring = HashRing::new(&nodes);
        let cfg = erasure(4, 2, 3);
        for k in 0..400 {
            let key = format!("obj-{k}");
            let p = place_object(&ring, &nodes, &cfg, &key).unwrap();
            assert_eq!(p.shards.len(), 6);
            let zones: HashSet<&str> =
                p.shards.iter().map(|s| s.zone.as_str()).collect();
            assert!(
                zones.len() >= 3,
                "key {key} placed only across {zones:?}"
            );
        }
    }

    #[test]
    fn rejects_when_swap_cannot_reach_min_zone_span() {
        // Two zones only, but min_zone_span=3 — the swap branch finds no
        // candidates in a third zone, so InsufficientZones is surfaced.
        let nodes = vec![
            n("a1", "z1"),
            n("a2", "z1"),
            n("a3", "z1"),
            n("b1", "z2"),
            n("b2", "z2"),
            n("b3", "z2"),
        ];
        let ring = HashRing::new(&nodes);
        let err = place_object(&ring, &nodes, &erasure(4, 2, 3), "k").unwrap_err();
        assert!(matches!(err, PlacementError::InsufficientZones { .. }));
    }
}
