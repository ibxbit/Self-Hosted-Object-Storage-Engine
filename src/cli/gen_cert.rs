//! `vaultmesh gen-cert` — generate a self-signed TLS certificate (and
//! optionally a fresh AES master key) for local-only deployments.
//!
//! Usage:
//!     vaultmesh gen-cert [--cert <path>] [--key <path>]
//!                        [--aes-key <path>]
//!                        [--san <dns_or_ip>]...
//!                        [--days <n>] [--force]
//!
//! Defaults are taken from environment variables when present:
//!     VAULTMESH_TLS_CERT_PATH, VAULTMESH_TLS_KEY_PATH,
//!     VAULTMESH_AES_KEY_PATH.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use rcgen::{Certificate, CertificateParams, DistinguishedName, DnType, SanType};
use thiserror::Error;
use tracing::info;

use crate::security::keystore;

#[derive(Debug, Error)]
pub enum GenCertError {
    #[error("failed to write {0}: {1}")]
    Write(PathBuf, String),
    #[error("output already exists at {0} (pass --force to overwrite)")]
    Exists(PathBuf),
    #[error("certificate generation failed: {0}")]
    Rcgen(String),
    #[error("AES master key write failed: {0}")]
    Keystore(#[from] keystore::KeystoreError),
}

/// Parsed options for the subcommand.
pub struct GenCertOptions {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub aes_key_path: Option<PathBuf>,
    pub subject_alt_names: Vec<String>,
    pub days: u32,
    pub force: bool,
}

impl Default for GenCertOptions {
    fn default() -> Self {
        let cert_path = env::var("VAULTMESH_TLS_CERT_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("./secrets/tls_cert.pem"));
        let key_path = env::var("VAULTMESH_TLS_KEY_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("./secrets/tls_key.pem"));
        let aes_key_path = env::var("VAULTMESH_AES_KEY_PATH").ok().map(PathBuf::from);
        Self {
            cert_path,
            key_path,
            aes_key_path,
            subject_alt_names: vec!["localhost".into(), "127.0.0.1".into()],
            days: 365,
            force: false,
        }
    }
}

/// Parse argv (after the subcommand token) into [`GenCertOptions`].
pub fn parse_args(args: &[String]) -> GenCertOptions {
    let mut opts = GenCertOptions::default();
    let mut sans: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cert" => {
                if let Some(v) = args.get(i + 1) {
                    opts.cert_path = PathBuf::from(v);
                    i += 1;
                }
            }
            "--key" => {
                if let Some(v) = args.get(i + 1) {
                    opts.key_path = PathBuf::from(v);
                    i += 1;
                }
            }
            "--aes-key" => {
                if let Some(v) = args.get(i + 1) {
                    opts.aes_key_path = Some(PathBuf::from(v));
                    i += 1;
                }
            }
            "--san" => {
                if let Some(v) = args.get(i + 1) {
                    sans.push(v.clone());
                    i += 1;
                }
            }
            "--days" => {
                if let Some(v) = args.get(i + 1) {
                    if let Ok(n) = v.parse() {
                        opts.days = n;
                    }
                    i += 1;
                }
            }
            "--force" => {
                opts.force = true;
            }
            _ => {}
        }
        i += 1;
    }
    if !sans.is_empty() {
        opts.subject_alt_names = sans;
    }
    opts
}

/// Run the gen-cert subcommand and return the absolute paths produced.
pub fn run(opts: &GenCertOptions) -> Result<(PathBuf, PathBuf), GenCertError> {
    if !opts.force {
        if opts.cert_path.exists() {
            return Err(GenCertError::Exists(opts.cert_path.clone()));
        }
        if opts.key_path.exists() {
            return Err(GenCertError::Exists(opts.key_path.clone()));
        }
    }

    let mut params = CertificateParams::new(opts.subject_alt_names.clone());
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "vaultmesh-local");
    dn.push(DnType::OrganizationName, "VaultMesh");
    params.distinguished_name = dn;

    // Treat numeric SANs as IP addresses.
    params.subject_alt_names = opts
        .subject_alt_names
        .iter()
        .map(|s| match s.parse::<std::net::IpAddr>() {
            Ok(ip) => SanType::IpAddress(ip),
            Err(_) => SanType::DnsName(s.clone()),
        })
        .collect();

    {
        use chrono::Datelike;
        let now = chrono::Utc::now();
        let later = now + chrono::Duration::days(opts.days as i64);
        params.not_before =
            rcgen::date_time_ymd(now.year(), now.month() as u8, now.day() as u8);
        params.not_after =
            rcgen::date_time_ymd(later.year(), later.month() as u8, later.day() as u8);
    }

    let cert = Certificate::from_params(params).map_err(|e| GenCertError::Rcgen(e.to_string()))?;
    let cert_pem = cert
        .serialize_pem()
        .map_err(|e| GenCertError::Rcgen(e.to_string()))?;
    let key_pem = cert.serialize_private_key_pem();

    write_pem(&opts.cert_path, &cert_pem)?;
    write_pem(&opts.key_path, &key_pem)?;

    if let Some(aes_path) = &opts.aes_key_path {
        if !aes_path.exists() || opts.force {
            keystore::generate_and_write(aes_path)?;
            info!(path = %aes_path.display(), "wrote AES master key");
        } else {
            info!(
                path = %aes_path.display(),
                "AES master key already exists — left untouched"
            );
        }
    }

    info!(
        cert = %opts.cert_path.display(),
        key  = %opts.key_path.display(),
        days = opts.days,
        "generated self-signed TLS material"
    );

    Ok((opts.cert_path.clone(), opts.key_path.clone()))
}

fn write_pem(path: &Path, body: &str) -> Result<(), GenCertError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| GenCertError::Write(path.to_path_buf(), e.to_string()))?;
        }
    }
    fs::write(path, body).map_err(|e| GenCertError::Write(path.to_path_buf(), e.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn defaults_are_documented() {
        std::env::remove_var("VAULTMESH_TLS_CERT_PATH");
        std::env::remove_var("VAULTMESH_TLS_KEY_PATH");
        std::env::remove_var("VAULTMESH_AES_KEY_PATH");
        let opts = GenCertOptions::default();
        assert_eq!(opts.cert_path, PathBuf::from("./secrets/tls_cert.pem"));
        assert_eq!(opts.key_path, PathBuf::from("./secrets/tls_key.pem"));
        assert!(opts.aes_key_path.is_none());
        assert_eq!(opts.subject_alt_names, vec!["localhost", "127.0.0.1"]);
        assert_eq!(opts.days, 365);
        assert!(!opts.force);
    }

    #[test]
    fn parse_args_overrides_paths_and_collects_sans() {
        let argv = args(&[
            "--cert", "/tmp/c.pem",
            "--key", "/tmp/k.pem",
            "--aes-key", "/tmp/aes.bin",
            "--san", "host.example.com",
            "--san", "10.0.0.1",
            "--days", "30",
            "--force",
        ]);
        let opts = parse_args(&argv);
        assert_eq!(opts.cert_path, PathBuf::from("/tmp/c.pem"));
        assert_eq!(opts.key_path, PathBuf::from("/tmp/k.pem"));
        assert_eq!(opts.aes_key_path, Some(PathBuf::from("/tmp/aes.bin")));
        assert_eq!(opts.subject_alt_names, vec!["host.example.com", "10.0.0.1"]);
        assert_eq!(opts.days, 30);
        assert!(opts.force);
    }

    #[test]
    fn parse_args_ignores_unknown_flags() {
        let argv = args(&["--unknown", "value", "--cert", "/tmp/x.pem"]);
        let opts = parse_args(&argv);
        assert_eq!(opts.cert_path, PathBuf::from("/tmp/x.pem"));
    }

    #[test]
    fn parse_args_invalid_days_falls_back_to_default() {
        let argv = args(&["--days", "not-a-number"]);
        let opts = parse_args(&argv);
        assert_eq!(opts.days, 365);
    }

    #[test]
    fn parse_args_handles_dangling_flag_at_end() {
        // No panic when a flag has no following value at argv end.
        let argv = args(&["--cert"]);
        let opts = parse_args(&argv);
        // cert_path stays at default.
        assert_eq!(opts.cert_path.file_name().unwrap(), "tls_cert.pem");
    }

    #[test]
    fn run_writes_cert_and_key_to_disk() {
        let dir = std::env::temp_dir().join("vaultmesh-gen-cert-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cert = dir.join("c.pem");
        let key = dir.join("k.pem");
        let aes = dir.join("aes.key");

        let opts = GenCertOptions {
            cert_path: cert.clone(),
            key_path: key.clone(),
            aes_key_path: Some(aes.clone()),
            subject_alt_names: vec!["localhost".into(), "127.0.0.1".into()],
            days: 7,
            force: true,
        };
        let (out_cert, out_key) = run(&opts).expect("gen-cert");
        assert_eq!(out_cert, cert);
        assert_eq!(out_key, key);
        let cert_body = std::fs::read_to_string(&cert).unwrap();
        assert!(cert_body.starts_with("-----BEGIN CERTIFICATE-----"));
        let key_body = std::fs::read_to_string(&key).unwrap();
        assert!(key_body.contains("PRIVATE KEY"));
        assert_eq!(std::fs::metadata(&aes).unwrap().len(), 32);
    }

    #[test]
    fn run_refuses_to_clobber_existing_files_without_force() {
        let dir = std::env::temp_dir().join("vaultmesh-gen-cert-noclobber");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cert = dir.join("c.pem");
        let key = dir.join("k.pem");
        std::fs::write(&cert, "existing").unwrap();
        std::fs::write(&key, "existing").unwrap();

        let opts = GenCertOptions {
            cert_path: cert.clone(),
            key_path: key.clone(),
            aes_key_path: None,
            subject_alt_names: vec!["localhost".into()],
            days: 7,
            force: false,
        };
        let err = run(&opts).unwrap_err();
        assert!(matches!(err, GenCertError::Exists(_)));
        // Pre-existing content untouched.
        assert_eq!(std::fs::read_to_string(&cert).unwrap(), "existing");
    }
}

