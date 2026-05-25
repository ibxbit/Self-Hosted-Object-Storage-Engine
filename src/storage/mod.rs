//! Storage subsystem: hash-ring, placement, per-node health, erasure
//! coding, and shard filesystem I/O.

pub mod erasure;
pub mod hash_ring;
pub mod placement;
pub mod shard_io;
pub mod topology;

pub use erasure::{
    assemble_from_shards, decode, encode, repair, sha256_hex, Encoded, ErasureError,
};
pub use hash_ring::{HashRing, DEFAULT_VNODES};
pub use placement::{place_object, Placement, PlacementError, ShardKind, ShardSlot};
pub use shard_io::{
    delete_shard, read_and_verify_shard, read_shard, shard_relative_path, shard_size,
    verify_shard, write_shard, ShardIoError,
};
pub use topology::{
    directory_size, persist_topology, probe_node, probe_topology, NodeHealth, NodeStatus,
};
