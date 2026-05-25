//! TLS server configuration loaded from local PEM files.
//!
//! Both the certificate chain and the private key are read from the
//! paths declared in [`ServerConfig`]. The result is a fully-populated
//! `rustls::ServerConfig` ready to hand to Actix's `bind_rustls_0_22`.
//!
//! [`resolve_tls_material_strict`] applies the runtime startup policy
//! used by the `serve` subcommand: TLS is **mandatory**, with no env
//! flag opt-out, no silent fallback, and no plaintext path. When both
//! cert and key are present they are loaded; when both are missing and
//! the deployment opted into auto-bootstrap mode, a self-signed pair is
//! generated up the stack (still HTTPS, never plain HTTP). Any other
//! state is a fatal startup error.

use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig as RustlsServerConfig;
use thiserror::Error;

use crate::config::ServerConfig;

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("TLS file not found at {0}")]
    NotFound(PathBuf),
    #[error("failed to read TLS material: {0}")]
    Io(#[from] std::io::Error),
    #[error("certificate PEM contained no certificates")]
    NoCertificates,
    #[error("private-key PEM contained no usable key")]
    NoPrivateKey,
    #[error("rustls configuration failed: {0}")]
    Rustls(String),
}

/// Decision returned by [`resolve_tls_material_strict`]. The decoder
/// never returns "go plaintext" — the strict policy has no plaintext
/// branch. `AutoGenerate` tells the caller to materialise a fresh
/// self-signed cert+key (still HTTPS) under auto-bootstrap mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrictTlsDecision {
    /// Both cert and key files are already present; the caller should
    /// now load them via [`build_server_config`].
    LoadFromDisk,
    /// Neither file is present and the operator has opted into
    /// auto-bootstrap mode. The caller should write a self-signed
    /// cert+key to disk and then load them — the wire is still HTTPS.
    AutoGenerate,
}

/// Errors that surface specifically from the *startup policy*, before
/// any PEM is read. Distinct from [`TlsError`] so callers can treat a
/// missing-material policy violation differently from a parse failure.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TlsPolicyError {
    #[error(
        "TLS material is incomplete: cert_present={cert_present} \
         key_present={key_present} — provide both or neither"
    )]
    Incomplete {
        cert_present: bool,
        key_present: bool,
    },
    #[error(
        "TLS is required: cert/key not found at {cert} / {key}. \
         Generate them with `vaultmesh gen-cert`, or set \
         VAULTMESH_AUTO_BOOTSTRAP=1 (test/dev) to have the server \
         self-issue a development cert. Plain HTTP is only available \
         via the explicit `vaultmesh dev-serve` subcommand."
    )]
    Required { cert: PathBuf, key: PathBuf },
}

/// Apply the strict startup policy used by `vaultmesh serve` without
/// touching the network. Unlike a generic "may downgrade to plaintext"
/// decoder, this function NEVER returns a plaintext outcome — there is
/// no env flag, no implicit downgrade, and no silent fallback. The only
/// outcomes are "load existing PEMs" or "auto-generate a fresh
/// dev-signed pair (still HTTPS)" or a hard policy error.
///
/// `cert_present` / `key_present` are the on-disk existence checks for
/// `server.tls_cert_path` / `server.tls_key_path`; `auto_bootstrap`
/// reflects whether the deployment opted into the test/dev one-shot
/// bootstrap mode.
pub fn resolve_tls_material_strict(
    server: &ServerConfig,
    cert_present: bool,
    key_present: bool,
    auto_bootstrap: bool,
) -> Result<StrictTlsDecision, TlsPolicyError> {
    if cert_present && key_present {
        return Ok(StrictTlsDecision::LoadFromDisk);
    }
    if cert_present != key_present {
        return Err(TlsPolicyError::Incomplete {
            cert_present,
            key_present,
        });
    }
    if auto_bootstrap {
        return Ok(StrictTlsDecision::AutoGenerate);
    }
    Err(TlsPolicyError::Required {
        cert: server.tls_cert_path.clone(),
        key: server.tls_key_path.clone(),
    })
}

/// Build a rustls `ServerConfig` from the cert/key paths declared in
/// `config.yaml`.
pub fn build_server_config(server: &ServerConfig) -> Result<RustlsServerConfig, TlsError> {
    let certs = load_certificates(&server.tls_cert_path)?;
    let key = load_private_key(&server.tls_key_path)?;

    let cfg = RustlsServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| TlsError::Rustls(e.to_string()))?;

    Ok(cfg)
}

fn open(path: &Path) -> Result<BufReader<File>, TlsError> {
    if !path.exists() {
        return Err(TlsError::NotFound(path.to_path_buf()));
    }
    Ok(BufReader::new(File::open(path)?))
}

fn load_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let mut reader = open(path)?;
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(TlsError::NoCertificates);
    }
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, TlsError> {
    let mut reader = open(path)?;
    // Walk every PEM section and accept the first key we recognize:
    // PKCS#8, RSA (PKCS#1), or SEC1 EC.
    for item in rustls_pemfile::read_all(&mut reader) {
        match item? {
            rustls_pemfile::Item::Pkcs8Key(k) => {
                return Ok(PrivateKeyDer::Pkcs8(k));
            }
            rustls_pemfile::Item::Pkcs1Key(k) => {
                return Ok(PrivateKeyDer::Pkcs1(k));
            }
            rustls_pemfile::Item::Sec1Key(k) => {
                return Ok(PrivateKeyDer::Sec1(k));
            }
            _ => continue,
        }
    }
    Err(TlsError::NoPrivateKey)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn srv() -> ServerConfig {
        ServerConfig {
            host: "127.0.0.1".into(),
            port: 8443,
            tls_cert_path: PathBuf::from("/tmp/vaultmesh-policy-test.cert"),
            tls_key_path: PathBuf::from("/tmp/vaultmesh-policy-test.key"),
        }
    }

    #[test]
    fn both_files_present_loads_from_disk() {
        let s = srv();
        assert_eq!(
            resolve_tls_material_strict(&s, true, true, false).unwrap(),
            StrictTlsDecision::LoadFromDisk
        );
        // The auto-bootstrap flag does not change behavior when
        // material is already present — we always load it.
        assert_eq!(
            resolve_tls_material_strict(&s, true, true, true).unwrap(),
            StrictTlsDecision::LoadFromDisk
        );
    }

    #[test]
    fn missing_both_without_auto_bootstrap_is_required_error() {
        let s = srv();
        let err = resolve_tls_material_strict(&s, false, false, false).unwrap_err();
        match err {
            TlsPolicyError::Required { .. } => {}
            other => panic!("expected Required, got {other:?}"),
        }
    }

    #[test]
    fn missing_both_with_auto_bootstrap_requests_self_issue() {
        // The strict policy NEVER returns a plaintext outcome; the
        // "convenient" bootstrap path is to generate a self-signed
        // cert, not to downgrade to plain HTTP.
        let s = srv();
        assert_eq!(
            resolve_tls_material_strict(&s, false, false, true).unwrap(),
            StrictTlsDecision::AutoGenerate
        );
    }

    #[test]
    fn partial_material_is_always_an_error() {
        let s = srv();
        // Cert without key.
        assert!(matches!(
            resolve_tls_material_strict(&s, true, false, true).unwrap_err(),
            TlsPolicyError::Incomplete { cert_present: true, key_present: false }
        ));
        // Key without cert.
        assert!(matches!(
            resolve_tls_material_strict(&s, false, true, true).unwrap_err(),
            TlsPolicyError::Incomplete { cert_present: false, key_present: true }
        ));
        // Even without auto-bootstrap.
        assert!(matches!(
            resolve_tls_material_strict(&s, true, false, false).unwrap_err(),
            TlsPolicyError::Incomplete { .. }
        ));
    }

    #[test]
    fn strict_policy_never_returns_plaintext() {
        // Exhaustively confirm there is no input combination that
        // produces a "plaintext" decision out of the strict resolver.
        let s = srv();
        for cert_present in [true, false] {
            for key_present in [true, false] {
                for auto_bootstrap in [true, false] {
                    let outcome = resolve_tls_material_strict(
                        &s,
                        cert_present,
                        key_present,
                        auto_bootstrap,
                    );
                    if let Ok(decision) = outcome {
                        assert!(
                            matches!(
                                decision,
                                StrictTlsDecision::LoadFromDisk
                                    | StrictTlsDecision::AutoGenerate
                            ),
                            "strict resolver must never produce a plaintext decision"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn build_server_config_rejects_missing_cert() {
        let s = ServerConfig {
            host: "127.0.0.1".into(),
            port: 8443,
            tls_cert_path: PathBuf::from("/tmp/vaultmesh-no-such-cert.pem"),
            tls_key_path: PathBuf::from("/tmp/vaultmesh-no-such-key.pem"),
        };
        let _ = std::fs::remove_file(&s.tls_cert_path);
        let _ = std::fs::remove_file(&s.tls_key_path);
        let err = build_server_config(&s).unwrap_err();
        assert!(matches!(err, TlsError::NotFound(_)));
    }

    #[test]
    fn build_server_config_rejects_garbage_pem() {
        let dir = std::env::temp_dir().join("vaultmesh-tls-garbage");
        std::fs::create_dir_all(&dir).unwrap();
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        std::fs::write(&cert, b"-----BEGIN CERTIFICATE-----\ngarbage\n-----END CERTIFICATE-----\n")
            .unwrap();
        std::fs::write(&key, b"this is not a key").unwrap();
        let s = ServerConfig {
            host: "127.0.0.1".into(),
            port: 8443,
            tls_cert_path: cert,
            tls_key_path: key,
        };
        let err = build_server_config(&s).unwrap_err();
        // Either no certs were parseable (NoCertificates / Io) or
        // rustls rejected the chain — both are "fail fast" outcomes.
        assert!(
            matches!(
                err,
                TlsError::NoCertificates | TlsError::NoPrivateKey | TlsError::Io(_) | TlsError::Rustls(_)
            ),
            "unexpected error: {err:?}"
        );
    }
}
