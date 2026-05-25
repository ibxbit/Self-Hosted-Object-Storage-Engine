//! Object ingest pipeline.
//!
//! Steps performed by [`process_payload`]:
//!   1. Streaming size enforcement against the configured object cap.
//!   2. Magic-byte content-type detection (with a client-supplied hint
//!      as a fallback).
//!   3. Bucket-policy allow-list check.
//!   4. EXIF stripping for `image/jpeg` and `image/tiff` payloads.
//!   5. SHA-256 fingerprint and ETag computation **after** stripping —
//!      so two photos that differ only in EXIF deduplicate cleanly.
//!   6. Custom-metadata header parsing with the 8 KB cap.
//!
//! The pure-data pipeline is the responsibility of this module. The
//! caller (object service) is responsible for any DB lookups, including
//! [`dedup::lookup`] and [`dedup::register`], because they require a
//! database connection.

pub mod dedup;
pub mod exif;
pub mod validation;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use thiserror::Error;

use crate::storage::erasure::sha256_hex;

pub use dedup::{lookup as lookup_dedup, register as register_dedup, release as release_dedup, DedupHit};

#[derive(Debug, Error)]
pub enum IngestError {
    #[error("payload exceeds size limit: {actual} > {limit}")]
    TooLarge { actual: u64, limit: u64 },
    #[error("custom metadata exceeds size limit: {actual} > {limit}")]
    MetadataTooLarge { actual: usize, limit: usize },
    #[error("content type '{0}' is not allowed by bucket policy")]
    DisallowedType(String),
    #[error("validation: {0}")]
    Validation(String),
}

/// Output of the ingest pipeline. `bytes` is the post-EXIF-strip
/// payload that should be encoded into shards.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessedPayload {
    pub bytes: Vec<u8>,
    pub sha256_hex: String,
    pub etag: String,
    pub size_bytes: u64,
    pub content_type: String,
    pub custom_metadata: JsonValue,
}

/// Tunables passed in from the caller per request. Sourced from
/// [`crate::config::LimitsConfig`] and the bucket's policy row.
pub struct ProcessOptions<'a> {
    pub max_payload_bytes: u64,
    pub max_metadata_bytes: usize,
    /// Empty list means "any content type is acceptable".
    pub allowed_types: &'a [String],
    /// Optional client-supplied hint, used when magic-byte sniffing
    /// fails to identify the format.
    pub content_type_hint: Option<&'a str>,
}

/// Run the full ingest pipeline on an in-memory payload.
pub fn process_payload(
    payload: Vec<u8>,
    custom_headers: impl IntoIterator<Item = (String, String)>,
    opts: ProcessOptions<'_>,
) -> Result<ProcessedPayload, IngestError> {
    // 1. Size enforcement
    validation::enforce_size(payload.len() as u64, opts.max_payload_bytes)?;

    // 2. Content-type detection (sniffer first, hint as fallback).
    let detected = validation::detect_content_type(&payload);
    let content_type = detected
        .map(|s| s.to_string())
        .or_else(|| opts.content_type_hint.map(|s| s.to_string()))
        .unwrap_or_else(|| "application/octet-stream".to_string());

    // 3. Bucket allow-list.
    if !validation::is_type_allowed(&content_type, opts.allowed_types) {
        return Err(IngestError::DisallowedType(content_type));
    }

    // 4. EXIF strip for images.
    let bytes = exif::strip_exif(&content_type, &payload);

    // 5. SHA-256 + ETag (after strip so dedup sees normalized payload).
    let digest = sha256_hex(&bytes);
    let etag = digest.clone();
    let size_bytes = bytes.len() as u64;

    // 6. Custom-metadata parse with 8 KB cap.
    let custom_metadata =
        validation::parse_custom_metadata(custom_headers, opts.max_metadata_bytes)?;

    Ok(ProcessedPayload {
        bytes,
        sha256_hex: digest,
        etag,
        size_bytes,
        content_type,
        custom_metadata,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts<'a>(allowed: &'a [String]) -> ProcessOptions<'a> {
        ProcessOptions {
            max_payload_bytes: 50 * 1024 * 1024,
            max_metadata_bytes: 8192,
            allowed_types: allowed,
            content_type_hint: None,
        }
    }

    #[test]
    fn bytes_round_trip_for_simple_payload() {
        let payload = b"hello vaultmesh".to_vec();
        let p =
            process_payload(payload.clone(), Vec::<(String, String)>::new(), opts(&[]))
                .unwrap();
        assert_eq!(p.bytes, payload);
        assert_eq!(p.size_bytes, payload.len() as u64);
        assert_eq!(p.etag, p.sha256_hex);
        assert_eq!(p.etag.len(), 64);
        assert_eq!(p.content_type, "application/octet-stream");
    }

    #[test]
    fn rejects_oversize_payload() {
        let mut o = opts(&[]);
        o.max_payload_bytes = 4;
        let err = process_payload(b"abcdef".to_vec(), Vec::<(String, String)>::new(), o)
            .unwrap_err();
        assert!(matches!(err, IngestError::TooLarge { .. }));
    }

    #[test]
    fn allowed_types_enforced() {
        let allow = vec!["image/png".to_string()];
        let err = process_payload(
            b"%PDF-1.7".to_vec(),
            Vec::<(String, String)>::new(),
            opts(&allow),
        )
        .unwrap_err();
        assert!(matches!(err, IngestError::DisallowedType(_)));
    }

    #[test]
    fn custom_metadata_lands_in_processed_payload() {
        let headers = vec![
            ("X-VaultMesh-Meta-Owner".into(), "alice".into()),
            ("Content-Type".into(), "x".into()),
        ];
        let p = process_payload(b"x".to_vec(), headers, opts(&[])).unwrap();
        let obj = p.custom_metadata.as_object().unwrap();
        assert_eq!(obj.get("owner").unwrap().as_str().unwrap(), "alice");
    }

    #[test]
    fn jpeg_with_exif_changes_etag_after_strip() {
        // Construct a tiny JPEG with an APP1 EXIF segment, then again without.
        let mut with_exif = vec![0xFF, 0xD8];
        with_exif.extend_from_slice(&[0xFF, 0xE1, 0x00, 0x10]);
        with_exif.extend_from_slice(b"Exif\0\0");
        with_exif.extend_from_slice(&[0x49, 0x49, 0x2A, 0x00, 0x08, 0x00, 0x00, 0x00]);
        // Add a JFIF marker so something remains after strip.
        with_exif.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
        with_exif.extend_from_slice(b"JFIF\0");
        with_exif.extend_from_slice(&[
            0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
        ]);
        with_exif.extend_from_slice(&[0xFF, 0xD9]);

        let mut without = vec![0xFF, 0xD8];
        without.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
        without.extend_from_slice(b"JFIF\0");
        without.extend_from_slice(&[
            0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
        ]);
        without.extend_from_slice(&[0xFF, 0xD9]);

        let p1 = process_payload(
            with_exif.clone(),
            Vec::<(String, String)>::new(),
            opts(&[]),
        )
        .unwrap();
        let p2 = process_payload(
            without.clone(),
            Vec::<(String, String)>::new(),
            opts(&[]),
        )
        .unwrap();

        assert_eq!(p1.content_type, "image/jpeg");
        // After stripping the EXIF segment from `with_exif`, both inputs
        // collapse to the same bytes, so etags must match — that is the
        // dedup guarantee.
        assert_eq!(p1.etag, p2.etag);
        assert_eq!(p1.bytes, p2.bytes);
    }
}
