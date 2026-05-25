//! Reed–Solomon erasure coding (default profile k=4, m=2).
//!
//! All shards within an encoded set are exactly `chunk_size` bytes,
//! where `chunk_size = ceil(payload_len / k)`. The original payload
//! length is tracked separately so the decoder can strip the trailing
//! zero-pad of the final data shard.

use reed_solomon_erasure::galois_8::ReedSolomon;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ErasureError {
    #[error("reed-solomon: {0}")]
    Rs(String),
    #[error("not enough shards to reconstruct: have {have}, need {need}")]
    NotEnoughShards { have: usize, need: usize },
    #[error("reconstruct produced an empty data shard")]
    EmptyShard,
    #[error("invalid shard index: {0}")]
    InvalidShardIndex(usize),
    #[error("inconsistent shard sizes")]
    SizeMismatch,
}

impl From<reed_solomon_erasure::Error> for ErasureError {
    fn from(e: reed_solomon_erasure::Error) -> Self {
        ErasureError::Rs(e.to_string())
    }
}

/// One encoded payload — `data_shards` data plus `parity_shards` parity,
/// every shard `chunk_size` bytes long.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Encoded {
    pub shards: Vec<Vec<u8>>,
    pub chunk_size: usize,
    pub original_len: usize,
    pub data_shards: usize,
    pub parity_shards: usize,
}

impl Encoded {
    pub fn total_shards(&self) -> usize {
        self.data_shards + self.parity_shards
    }

    pub fn shard(&self, idx: usize) -> Option<&[u8]> {
        self.shards.get(idx).map(|v| v.as_slice())
    }

    pub fn shard_sha256(&self, idx: usize) -> Option<String> {
        self.shards.get(idx).map(|s| sha256_hex(s))
    }
}

// ---------------------------------------------------------------------------
// Encode
// ---------------------------------------------------------------------------

/// Encode `payload` into `data_shards + parity_shards` equally-sized
/// shards. The last data shard is right-padded with zeros so every
/// shard has the same length.
pub fn encode(
    payload: &[u8],
    data_shards: usize,
    parity_shards: usize,
) -> Result<Encoded, ErasureError> {
    if data_shards == 0 || parity_shards == 0 {
        return Err(ErasureError::Rs(
            "data_shards and parity_shards must be > 0".into(),
        ));
    }
    let chunk_size = ((payload.len() + data_shards - 1) / data_shards).max(1);
    let total = data_shards + parity_shards;
    let mut shards: Vec<Vec<u8>> = Vec::with_capacity(total);

    for i in 0..data_shards {
        let start = i * chunk_size;
        let end = ((i + 1) * chunk_size).min(payload.len());
        let mut chunk = vec![0u8; chunk_size];
        if start < payload.len() {
            chunk[..(end - start)].copy_from_slice(&payload[start..end]);
        }
        shards.push(chunk);
    }
    for _ in 0..parity_shards {
        shards.push(vec![0u8; chunk_size]);
    }

    let r = ReedSolomon::new(data_shards, parity_shards)?;
    r.encode(&mut shards)?;

    Ok(Encoded {
        shards,
        chunk_size,
        original_len: payload.len(),
        data_shards,
        parity_shards,
    })
}

// ---------------------------------------------------------------------------
// Decode
// ---------------------------------------------------------------------------

/// Decode a (possibly partial) shard set back to the original payload.
/// `shards.len()` must equal `data_shards + parity_shards`. Missing
/// shards are represented as `None` and reconstructed from parity.
pub fn decode(
    shards: Vec<Option<Vec<u8>>>,
    data_shards: usize,
    parity_shards: usize,
    original_len: usize,
) -> Result<Vec<u8>, ErasureError> {
    let total = data_shards + parity_shards;
    if shards.len() != total {
        return Err(ErasureError::SizeMismatch);
    }
    let present = shards.iter().filter(|s| s.is_some()).count();
    if present < data_shards {
        return Err(ErasureError::NotEnoughShards {
            have: present,
            need: data_shards,
        });
    }

    let mut shards = shards;
    let r = ReedSolomon::new(data_shards, parity_shards)?;
    r.reconstruct(&mut shards)?;

    let mut out = Vec::with_capacity(original_len);
    for i in 0..data_shards {
        let s = shards[i].as_ref().ok_or(ErasureError::EmptyShard)?;
        if out.len() >= original_len {
            break;
        }
        let remaining = original_len - out.len();
        let take = remaining.min(s.len());
        out.extend_from_slice(&s[..take]);
    }
    Ok(out)
}

/// Reconstruct **every** shard (data + parity) from any `data_shards`
/// healthy survivors. Used by the reconciliation worker to repair
/// missing or corrupt shards.
pub fn repair(
    shards: Vec<Option<Vec<u8>>>,
    data_shards: usize,
    parity_shards: usize,
) -> Result<Vec<Vec<u8>>, ErasureError> {
    let total = data_shards + parity_shards;
    if shards.len() != total {
        return Err(ErasureError::SizeMismatch);
    }
    let present = shards.iter().filter(|s| s.is_some()).count();
    if present < data_shards {
        return Err(ErasureError::NotEnoughShards {
            have: present,
            need: data_shards,
        });
    }

    let mut shards = shards;
    let r = ReedSolomon::new(data_shards, parity_shards)?;
    r.reconstruct(&mut shards)?;
    shards
        .into_iter()
        .map(|opt| opt.ok_or(ErasureError::EmptyShard))
        .collect()
}

// ---------------------------------------------------------------------------
// Read path: assemble payload from a partial shard set
// ---------------------------------------------------------------------------

/// Build the payload back from a list of `(shard_index, bytes)` pairs.
/// The list must contain at least `data_shards` entries. Indices outside
/// `0..data_shards+parity_shards` are rejected.
pub fn assemble_from_shards(
    available: Vec<(usize, Vec<u8>)>,
    data_shards: usize,
    parity_shards: usize,
    original_len: usize,
) -> Result<Vec<u8>, ErasureError> {
    let total = data_shards + parity_shards;
    let mut shards: Vec<Option<Vec<u8>>> = vec![None; total];
    for (idx, bytes) in available {
        if idx >= total {
            return Err(ErasureError::InvalidShardIndex(idx));
        }
        shards[idx] = Some(bytes);
    }
    decode(shards, data_shards, parity_shards, original_len)
}

// ---------------------------------------------------------------------------
// SHA-256 helper
// ---------------------------------------------------------------------------

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let d = h.finalize();
    let mut s = String::with_capacity(64);
    for b in d.iter() {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn round_trip_basic() {
        let p = payload(1000);
        let enc = encode(&p, 4, 2).unwrap();
        assert_eq!(enc.shards.len(), 6);
        assert_eq!(enc.chunk_size, 250);
        let opt: Vec<Option<Vec<u8>>> =
            enc.shards.iter().cloned().map(Some).collect();
        let out = decode(opt, 4, 2, p.len()).unwrap();
        assert_eq!(out, p);
    }

    #[test]
    fn payload_smaller_than_k_pads_correctly() {
        let p = b"hi".to_vec();
        let enc = encode(&p, 4, 2).unwrap();
        // chunk_size = ceil(2/4) = 1; first shard holds 'h', second 'i', rest zero.
        assert_eq!(enc.chunk_size, 1);
        let opt: Vec<Option<Vec<u8>>> =
            enc.shards.iter().cloned().map(Some).collect();
        let out = decode(opt, 4, 2, p.len()).unwrap();
        assert_eq!(out, p);
    }

    #[test]
    fn reconstructs_from_two_lost_data_shards() {
        let p = payload(4096);
        let enc = encode(&p, 4, 2).unwrap();
        let mut opt: Vec<Option<Vec<u8>>> =
            enc.shards.iter().cloned().map(Some).collect();
        // Lose two data shards — Reed-Solomon 4+2 can recover both.
        opt[0] = None;
        opt[3] = None;
        let out = decode(opt, 4, 2, p.len()).unwrap();
        assert_eq!(out, p);
    }

    #[test]
    fn fails_when_too_many_shards_missing() {
        let p = payload(800);
        let enc = encode(&p, 4, 2).unwrap();
        let mut opt: Vec<Option<Vec<u8>>> =
            enc.shards.iter().cloned().map(Some).collect();
        // 4+2 tolerates losing 2; lose 3 -> failure.
        opt[0] = None;
        opt[1] = None;
        opt[4] = None;
        let err = decode(opt, 4, 2, p.len()).unwrap_err();
        assert!(matches!(err, ErasureError::NotEnoughShards { .. }));
    }

    #[test]
    fn assemble_from_minimum_set() {
        let p = payload(2048);
        let enc = encode(&p, 4, 2).unwrap();
        // Pick exactly k shards: indices 1, 2, 4, 5.
        let parts = vec![
            (1, enc.shards[1].clone()),
            (2, enc.shards[2].clone()),
            (4, enc.shards[4].clone()),
            (5, enc.shards[5].clone()),
        ];
        let out = assemble_from_shards(parts, 4, 2, p.len()).unwrap();
        assert_eq!(out, p);
    }

    #[test]
    fn repair_returns_full_shard_set() {
        let p = payload(1024);
        let enc = encode(&p, 4, 2).unwrap();
        let mut opt: Vec<Option<Vec<u8>>> =
            enc.shards.iter().cloned().map(Some).collect();
        opt[2] = None;
        opt[5] = None;
        let full = repair(opt, 4, 2).unwrap();
        assert_eq!(full.len(), 6);
        for (i, s) in full.iter().enumerate() {
            assert_eq!(s, &enc.shards[i], "shard {i} differs");
        }
    }

    #[test]
    fn shard_sha256_is_deterministic() {
        let p = payload(500);
        let enc = encode(&p, 4, 2).unwrap();
        for i in 0..6 {
            let a = enc.shard_sha256(i).unwrap();
            let b = sha256_hex(&enc.shards[i]);
            assert_eq!(a, b);
            assert_eq!(a.len(), 64);
        }
    }

    #[test]
    fn encoded_accessors() {
        let p = payload(100);
        let enc = encode(&p, 4, 2).unwrap();
        assert_eq!(enc.total_shards(), 6);
        assert!(enc.shard(0).is_some());
        assert!(enc.shard(99).is_none());
        assert!(enc.shard_sha256(99).is_none());
    }

    #[test]
    fn encode_rejects_zero_shards() {
        assert!(matches!(encode(b"x", 0, 2), Err(ErasureError::Rs(_))));
        assert!(matches!(encode(b"x", 4, 0), Err(ErasureError::Rs(_))));
    }

    #[test]
    fn decode_size_mismatch_rejected() {
        // shards.len() != data + parity
        let bad: Vec<Option<Vec<u8>>> = vec![Some(vec![0u8; 4]); 5];
        let err = decode(bad, 4, 2, 4).unwrap_err();
        assert!(matches!(err, ErasureError::SizeMismatch));
    }

    #[test]
    fn assemble_rejects_out_of_range_index() {
        let parts = vec![(99usize, vec![0u8; 4])];
        let err = assemble_from_shards(parts, 4, 2, 4).unwrap_err();
        assert!(matches!(err, ErasureError::InvalidShardIndex(99)));
    }

    #[test]
    fn repair_size_mismatch_rejected() {
        let bad: Vec<Option<Vec<u8>>> = vec![Some(vec![0u8; 4]); 7];
        let err = repair(bad, 4, 2).unwrap_err();
        assert!(matches!(err, ErasureError::SizeMismatch));
    }

    #[test]
    fn repair_rejects_too_few_present() {
        let p = payload(128);
        let enc = encode(&p, 4, 2).unwrap();
        let mut opt: Vec<Option<Vec<u8>>> =
            enc.shards.iter().cloned().map(Some).collect();
        // Drop 3 of 6 — leaves only 3 present, below k=4.
        opt[0] = None;
        opt[1] = None;
        opt[2] = None;
        let err = repair(opt, 4, 2).unwrap_err();
        assert!(matches!(err, ErasureError::NotEnoughShards { .. }));
    }
}
