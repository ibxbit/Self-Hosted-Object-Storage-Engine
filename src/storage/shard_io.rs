//! Per-shard filesystem I/O with atomic writes (`tmp` file + rename).
//!
//! Layout: a shard lives at `<mount>/<relative_path>`. Higher-level code
//! decides the relative-path layout; [`shard_relative_path`] provides a
//! sensible default that fans shards out across two prefix directories
//! to keep any single directory small.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::storage::erasure::sha256_hex;

#[derive(Debug, Error)]
pub enum ShardIoError {
    #[error("shard io: {0}")]
    Io(#[from] std::io::Error),
    #[error("checksum mismatch at {path}: expected {expected}, got {actual}")]
    ChecksumMismatch {
        path: PathBuf,
        expected: String,
        actual: String,
    },
}

/// Build the canonical relative path for a shard:
/// `<a>/<ab>/<version_id>/shard-<NN>.bin` where the prefix dirs come
/// from the leading characters of `version_id`. The format is stable so
/// the integrity scanner and repair worker can locate shards by
/// `(version_id, shard_index)` alone.
pub fn shard_relative_path(version_id: &str, shard_index: usize) -> PathBuf {
    let p1: String = version_id.chars().take(2).collect();
    let p2: String = version_id.chars().take(4).collect();
    let p1 = if p1.is_empty() { "00".to_string() } else { p1 };
    let p2 = if p2.is_empty() { "0000".to_string() } else { p2 };
    PathBuf::from(format!("{p1}/{p2}/{version_id}/shard-{shard_index:04}.bin"))
}

/// Atomically write `data` to `<mount>/<relative>`. Writes to a `*.tmp`
/// sibling first, fsyncs, then renames into place.
pub fn write_shard(
    mount: &Path,
    relative: &Path,
    data: &[u8],
) -> Result<(), ShardIoError> {
    let full = mount.join(relative);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = full.with_extension("bin.tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    // rename is atomic on a single filesystem on POSIX and on Windows
    // when the target does not exist; remove a stale target if needed.
    if full.exists() {
        let _ = fs::remove_file(&full);
    }
    fs::rename(&tmp, &full)?;
    Ok(())
}

/// Read the shard at `<mount>/<relative>` into memory.
pub fn read_shard(mount: &Path, relative: &Path) -> Result<Vec<u8>, ShardIoError> {
    Ok(fs::read(mount.join(relative))?)
}

/// Read the shard and verify its SHA-256 against `expected_hex`. Returns
/// the bytes on success or [`ShardIoError::ChecksumMismatch`] otherwise.
pub fn read_and_verify_shard(
    mount: &Path,
    relative: &Path,
    expected_hex: &str,
) -> Result<Vec<u8>, ShardIoError> {
    let bytes = read_shard(mount, relative)?;
    let actual = sha256_hex(&bytes);
    if !actual.eq_ignore_ascii_case(expected_hex) {
        return Err(ShardIoError::ChecksumMismatch {
            path: mount.join(relative),
            expected: expected_hex.to_string(),
            actual,
        });
    }
    Ok(bytes)
}

/// Returns whether the on-disk shard's SHA-256 matches `expected_hex`.
/// `Ok(true)` for a match, `Ok(false)` when the file exists but the
/// digest is wrong, and an `Err` only on lower-level I/O failures.
pub fn verify_shard(
    mount: &Path,
    relative: &Path,
    expected_hex: &str,
) -> Result<bool, ShardIoError> {
    let bytes = read_shard(mount, relative)?;
    Ok(sha256_hex(&bytes).eq_ignore_ascii_case(expected_hex))
}

/// Remove a shard. Missing files are treated as success — deletes are
/// idempotent so the cleanup worker can retry safely.
pub fn delete_shard(mount: &Path, relative: &Path) -> Result<(), ShardIoError> {
    let full = mount.join(relative);
    match fs::remove_file(&full) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Returns the on-disk size of a shard, or `None` if it doesn't exist.
pub fn shard_size(mount: &Path, relative: &Path) -> Result<Option<u64>, ShardIoError> {
    let full = mount.join(relative);
    match fs::metadata(&full) {
        Ok(m) => Ok(Some(m.len())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh_mount(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vaultmesh-shard-io-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn write_then_read_round_trip() {
        let mount = fresh_mount("rt");
        let rel = shard_relative_path("abcdef0123456789", 7);
        let data = b"hello shards";
        write_shard(&mount, &rel, data).unwrap();
        let back = read_shard(&mount, &rel).unwrap();
        assert_eq!(back, data);
    }

    #[test]
    fn verify_detects_corruption() {
        let mount = fresh_mount("verify");
        let rel = shard_relative_path("ffeedd00", 0);
        let data = b"healthy";
        write_shard(&mount, &rel, data).unwrap();
        let good = sha256_hex(data);
        assert!(verify_shard(&mount, &rel, &good).unwrap());
        assert!(!verify_shard(&mount, &rel, &"deadbeef".repeat(8)).unwrap());
    }

    #[test]
    fn read_and_verify_returns_error_on_mismatch() {
        let mount = fresh_mount("rv");
        let rel = shard_relative_path("aaaa1111", 1);
        write_shard(&mount, &rel, b"x").unwrap();
        let err =
            read_and_verify_shard(&mount, &rel, &"00".repeat(32)).unwrap_err();
        assert!(matches!(err, ShardIoError::ChecksumMismatch { .. }));
    }

    #[test]
    fn delete_is_idempotent() {
        let mount = fresh_mount("del");
        let rel = shard_relative_path("ccccdddd", 2);
        write_shard(&mount, &rel, b"bye").unwrap();
        delete_shard(&mount, &rel).unwrap();
        // Second delete on a missing shard still succeeds.
        delete_shard(&mount, &rel).unwrap();
        assert!(shard_size(&mount, &rel).unwrap().is_none());
    }

    #[test]
    fn write_overwrites_atomically() {
        let mount = fresh_mount("over");
        let rel = shard_relative_path("eeee5555", 0);
        write_shard(&mount, &rel, b"first").unwrap();
        write_shard(&mount, &rel, b"second").unwrap();
        assert_eq!(read_shard(&mount, &rel).unwrap(), b"second");
    }

    #[test]
    fn read_and_verify_returns_bytes_on_match() {
        let mount = fresh_mount("rv-ok");
        let rel = shard_relative_path("11112222", 3);
        let data = b"verified payload";
        write_shard(&mount, &rel, data).unwrap();
        let hex = sha256_hex(data);
        let back = read_and_verify_shard(&mount, &rel, &hex).unwrap();
        assert_eq!(back, data);
    }

    #[test]
    fn shard_size_returns_some_for_existing() {
        let mount = fresh_mount("size");
        let rel = shard_relative_path("33334444", 0);
        write_shard(&mount, &rel, b"abcdef").unwrap();
        let sz = shard_size(&mount, &rel).unwrap();
        assert_eq!(sz, Some(6));
    }

    #[test]
    fn shard_relative_path_pads_short_version_id() {
        // Forces the default-fallback branches for empty prefix dirs.
        let p = shard_relative_path("", 0);
        let s = p.to_string_lossy();
        assert!(s.starts_with("00/0000/"));
    }
}
