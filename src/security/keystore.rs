//! AES-256 master key loader.
//!
//! The master key is a fixed 32-byte file referenced from
//! `secrets.aes_key_path` in `config.yaml`. The server refuses to start
//! when the file is missing, the wrong size, or unreadable.

use std::fs;
use std::path::{Path, PathBuf};

use thiserror::Error;
use zeroize_compat::Zeroizing;

/// Required key length for AES-256.
pub const KEY_LEN: usize = 32;

#[derive(Debug, Error)]
pub enum KeystoreError {
    #[error("AES master key file not found at {0}")]
    NotFound(PathBuf),
    #[error("failed to read AES master key: {0}")]
    Io(#[from] std::io::Error),
    #[error(
        "AES master key has wrong length: expected {expected} bytes, found {found}"
    )]
    WrongLength { expected: usize, found: usize },
    #[error("failed to write AES master key: {0}")]
    Write(String),
}

/// Wraps the 32-byte master key. Best-effort zeroization on drop is
/// provided by the local `zeroize_compat` shim to avoid pulling in an
/// extra direct dependency.
pub struct MasterKey {
    bytes: Zeroizing<[u8; KEY_LEN]>,
}

impl MasterKey {
    /// Construct a master key from a raw 32-byte slice.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self {
            bytes: Zeroizing::new(bytes),
        }
    }

    /// Read the master key from disk. Refuses anything that is not exactly
    /// 32 bytes.
    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self, KeystoreError> {
        let path = path.as_ref();
        if !path.exists() {
            return Err(KeystoreError::NotFound(path.to_path_buf()));
        }
        let raw = fs::read(path)?;
        if raw.len() != KEY_LEN {
            return Err(KeystoreError::WrongLength {
                expected: KEY_LEN,
                found: raw.len(),
            });
        }
        let mut buf = [0u8; KEY_LEN];
        buf.copy_from_slice(&raw);
        Ok(Self::from_bytes(buf))
    }

    /// Borrow the key bytes for use with cipher primitives.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterKey").field("bytes", &"<redacted>").finish()
    }
}

/// Generate a new random 32-byte key and persist it at `path`. Used by
/// the `vaultmesh gen-cert` CLI when bootstrapping a fresh deployment.
pub fn generate_and_write(path: impl AsRef<Path>) -> Result<(), KeystoreError> {
    use rand::RngCore;
    let mut key = [0u8; KEY_LEN];
    rand::thread_rng().fill_bytes(&mut key);
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| KeystoreError::Write(e.to_string()))?;
        }
    }
    fs::write(path, key).map_err(|e| KeystoreError::Write(e.to_string()))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Minimal local Zeroizing shim — clears the buffer on drop.
// ---------------------------------------------------------------------------

mod zeroize_compat {
    pub struct Zeroizing<T: AsMut<[u8]>>(T);

    impl<T: AsMut<[u8]>> Zeroizing<T> {
        pub fn new(inner: T) -> Self {
            Self(inner)
        }
    }

    impl<T: AsMut<[u8]>> std::ops::Deref for Zeroizing<T> {
        type Target = T;
        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }

    impl<T: AsMut<[u8]>> std::ops::DerefMut for Zeroizing<T> {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.0
        }
    }

    impl<T: AsMut<[u8]>> Drop for Zeroizing<T> {
        fn drop(&mut self) {
            for b in self.0.as_mut().iter_mut() {
                // volatile-ish overwrite via std::ptr::write_volatile
                unsafe { std::ptr::write_volatile(b, 0) };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_load() {
        let dir = std::env::temp_dir().join("vaultmesh-keystore-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("aes.key");
        generate_and_write(&path).unwrap();
        let key = MasterKey::load_from_path(&path).unwrap();
        assert_eq!(key.as_bytes().len(), KEY_LEN);
    }

    #[test]
    fn rejects_wrong_length() {
        let dir = std::env::temp_dir().join("vaultmesh-keystore-bad");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("short.key");
        std::fs::write(&path, b"not-32-bytes").unwrap();
        let err = MasterKey::load_from_path(&path).unwrap_err();
        matches!(err, KeystoreError::WrongLength { .. });
    }

    #[test]
    fn missing_file_is_an_error() {
        let path = std::env::temp_dir().join("vaultmesh-no-such-key.bin");
        let _ = std::fs::remove_file(&path);
        let err = MasterKey::load_from_path(&path).unwrap_err();
        matches!(err, KeystoreError::NotFound(_));
    }

    #[test]
    fn debug_redacts_bytes() {
        let key = MasterKey::from_bytes([0u8; KEY_LEN]);
        let printed = format!("{:?}", key);
        assert!(printed.contains("redacted"));
        assert!(!printed.contains("0, 0, 0"));
    }
}
