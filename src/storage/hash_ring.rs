//! Consistent-hash ring built over the loaded cluster topology.
//!
//! Each real node contributes `vnodes_per_node` virtual entries to the
//! ring (default 128) so that key distribution stays smooth even with a
//! handful of nodes. Hash values come from the first 8 bytes of the
//! SHA-256 of `"<node_id>#<vnode_idx>"`, interpreted big-endian.

use std::collections::HashSet;

use sha2::{Digest, Sha256};

use crate::config::topology::Node;

/// Default number of virtual nodes per real node.
pub const DEFAULT_VNODES: usize = 128;

#[derive(Debug, Clone)]
pub struct HashRing {
    /// Sorted by hash; `(hash, node_id)`.
    ring: Vec<(u64, String)>,
    vnodes_per_node: usize,
}

impl HashRing {
    /// Build a ring with the default 128 virtual nodes per real node.
    pub fn new(nodes: &[Node]) -> Self {
        Self::with_vnodes(nodes, DEFAULT_VNODES)
    }

    /// Build a ring with a custom virtual-node multiplier (≥1).
    pub fn with_vnodes(nodes: &[Node], vnodes_per_node: usize) -> Self {
        let v = vnodes_per_node.max(1);
        let mut ring: Vec<(u64, String)> = Vec::with_capacity(nodes.len() * v);
        for node in nodes {
            for i in 0..v {
                let key = format!("{}#{}", node.id, i);
                ring.push((hash64(key.as_bytes()), node.id.clone()));
            }
        }
        ring.sort_by_key(|(h, _)| *h);
        Self {
            ring,
            vnodes_per_node: v,
        }
    }

    pub fn vnodes_per_node(&self) -> usize {
        self.vnodes_per_node
    }

    /// Number of distinct nodes in the ring.
    pub fn node_count(&self) -> usize {
        let mut s: HashSet<&str> = HashSet::new();
        for (_, id) in &self.ring {
            s.insert(id.as_str());
        }
        s.len()
    }

    /// Walk the ring clockwise starting at `hash(key)`. Returns each
    /// distinct node id in the order it is first encountered.
    pub fn walk(&self, key: &str) -> Vec<String> {
        if self.ring.is_empty() {
            return Vec::new();
        }
        let h = hash64(key.as_bytes());
        let start = self.ring.partition_point(|(rh, _)| *rh < h);
        let mut seen: HashSet<String> = HashSet::new();
        let mut out: Vec<String> = Vec::new();
        let len = self.ring.len();
        for i in 0..len {
            let idx = (start + i) % len;
            let id = &self.ring[idx].1;
            if seen.insert(id.clone()) {
                out.push(id.clone());
            }
        }
        out
    }
}

fn hash64(bytes: &[u8]) -> u64 {
    let mut h = Sha256::new();
    h.update(bytes);
    let d = h.finalize();
    u64::from_be_bytes([
        d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7],
    ])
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

    #[test]
    fn walk_visits_every_node_once() {
        let nodes = vec![
            n("a", "z1"),
            n("b", "z1"),
            n("c", "z2"),
            n("d", "z2"),
        ];
        let ring = HashRing::new(&nodes);
        let walk = ring.walk("some/object/key");
        assert_eq!(walk.len(), 4);
        let unique: HashSet<&String> = walk.iter().collect();
        assert_eq!(unique.len(), 4);
    }

    #[test]
    fn deterministic_for_same_key() {
        let nodes = vec![n("a", "z1"), n("b", "z2")];
        let ring = HashRing::new(&nodes);
        assert_eq!(ring.walk("foo"), ring.walk("foo"));
    }

    #[test]
    fn different_keys_can_land_on_different_first_nodes() {
        let nodes = vec![
            n("a", "z1"),
            n("b", "z1"),
            n("c", "z2"),
            n("d", "z2"),
            n("e", "z3"),
            n("f", "z3"),
        ];
        let ring = HashRing::new(&nodes);
        let mut firsts = HashSet::new();
        for k in 0..50 {
            let key = format!("k{k}");
            firsts.insert(ring.walk(&key)[0].clone());
        }
        assert!(firsts.len() > 1, "first-node should not be a single fixed value");
    }

    #[test]
    fn empty_ring_returns_empty_walk() {
        let ring = HashRing::new(&[]);
        assert!(ring.walk("k").is_empty());
    }

    #[test]
    fn vnodes_and_node_count_accessors() {
        let nodes = vec![n("a", "z1"), n("b", "z1"), n("c", "z2")];
        let ring = HashRing::with_vnodes(&nodes, 16);
        assert_eq!(ring.vnodes_per_node(), 16);
        assert_eq!(ring.node_count(), 3);
    }

    #[test]
    fn with_vnodes_clamps_zero_to_one() {
        let nodes = vec![n("a", "z1")];
        let ring = HashRing::with_vnodes(&nodes, 0);
        assert_eq!(ring.vnodes_per_node(), 1);
    }
}
