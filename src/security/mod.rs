//! Security primitives: AES-256-GCM at-rest encryption, master-key
//! loading, and TLS bootstrap.

pub mod aes;
pub mod keystore;
pub mod tls;

pub use aes::{decrypt, decrypt_split, encrypt, encrypt_split, AesError, NONCE_LEN};
pub use keystore::{generate_and_write, KeystoreError, MasterKey, KEY_LEN};
pub use tls::{build_server_config, TlsError};
