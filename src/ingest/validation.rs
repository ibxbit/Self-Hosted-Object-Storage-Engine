//! Pre-storage validation: size enforcement, magic-byte content-type
//! detection, allow-list checks, and custom-metadata header parsing
//! (with the 8 KB cap from the spec).

use serde_json::{Map, Value as JsonValue};

use super::IngestError;

/// Header-name prefixes whose values populate the per-object custom
/// metadata map. Matched case-insensitively.
pub const META_PREFIXES: &[&str] = &["x-vaultmesh-meta-", "x-amz-meta-"];

/// Returns `Ok(())` if `actual` is within `limit`, otherwise
/// [`IngestError::TooLarge`].
pub fn enforce_size(actual: u64, limit: u64) -> Result<(), IngestError> {
    if actual > limit {
        Err(IngestError::TooLarge { actual, limit })
    } else {
        Ok(())
    }
}

/// Best-effort magic-byte content-type sniffer. Returns `None` when no
/// pattern matches; callers should fall back to a client hint or
/// `application/octet-stream`.
pub fn detect_content_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 3 && bytes[..3] == [0xFF, 0xD8, 0xFF] {
        return Some("image/jpeg");
    }
    if bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1a\n" {
        return Some("image/png");
    }
    if bytes.len() >= 6
        && (&bytes[..6] == b"GIF87a" || &bytes[..6] == b"GIF89a")
    {
        return Some("image/gif");
    }
    if bytes.len() >= 4
        && (bytes[..4] == [b'I', b'I', 0x2A, 0x00]
            || bytes[..4] == [b'M', b'M', 0x00, 0x2A])
    {
        return Some("image/tiff");
    }
    if bytes.len() >= 12
        && &bytes[..4] == b"RIFF"
        && &bytes[8..12] == b"WEBP"
    {
        return Some("image/webp");
    }
    if bytes.len() >= 4 && &bytes[..4] == b"%PDF" {
        return Some("application/pdf");
    }
    if bytes.len() >= 4 && bytes[..4] == [0x50, 0x4B, 0x03, 0x04] {
        return Some("application/zip");
    }
    if bytes.len() >= 2 && bytes[..2] == [0x1F, 0x8B] {
        return Some("application/gzip");
    }
    None
}

/// Returns `true` when the type is permitted by `allow_list`. An empty
/// `allow_list` permits everything. Patterns may end with `/*` to match
/// a whole top-level family (e.g. `image/*`).
pub fn is_type_allowed(content_type: &str, allow_list: &[String]) -> bool {
    if allow_list.is_empty() {
        return true;
    }
    let ct = content_type.to_ascii_lowercase();
    for pat in allow_list {
        let p = pat.to_ascii_lowercase();
        if let Some(family) = p.strip_suffix("/*") {
            if ct.starts_with(&format!("{family}/")) {
                return true;
            }
        } else if p == ct {
            return true;
        }
    }
    false
}

/// Parse custom-metadata headers (those starting with one of the
/// prefixes in [`META_PREFIXES`]) into a JSON object. Enforces a hard
/// `max_bytes` ceiling on the cumulative size of *suffix-name + value*
/// across all entries — matching the spec's "8 KB per object".
pub fn parse_custom_metadata(
    headers: impl IntoIterator<Item = (String, String)>,
    max_bytes: usize,
) -> Result<JsonValue, IngestError> {
    let mut map: Map<String, JsonValue> = Map::new();
    let mut total: usize = 0;
    for (raw_name, value) in headers {
        let name_lc = raw_name.to_ascii_lowercase();
        let suffix = META_PREFIXES
            .iter()
            .find_map(|p| name_lc.strip_prefix(*p));
        let Some(key) = suffix else { continue };
        if key.is_empty() {
            continue;
        }
        total = total.saturating_add(key.len()).saturating_add(value.len());
        if total > max_bytes {
            return Err(IngestError::MetadataTooLarge {
                actual: total,
                limit: max_bytes,
            });
        }
        map.insert(key.to_string(), JsonValue::String(value));
    }
    Ok(JsonValue::Object(map))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_known_formats() {
        assert_eq!(detect_content_type(&[0xFF, 0xD8, 0xFF, 0xE0]), Some("image/jpeg"));
        assert_eq!(
            detect_content_type(b"\x89PNG\r\n\x1a\nrest"),
            Some("image/png")
        );
        assert_eq!(detect_content_type(b"GIF89a..."), Some("image/gif"));
        assert_eq!(detect_content_type(b"%PDF-1.7"), Some("application/pdf"));
        assert_eq!(detect_content_type(b"random text"), None);
    }

    #[test]
    fn allow_list_supports_wildcards() {
        let allow = vec!["image/*".to_string(), "application/pdf".to_string()];
        assert!(is_type_allowed("image/jpeg", &allow));
        assert!(is_type_allowed("image/png", &allow));
        assert!(is_type_allowed("application/pdf", &allow));
        assert!(!is_type_allowed("video/mp4", &allow));
        // Empty allow-list means "everything"
        assert!(is_type_allowed("anything/at-all", &[]));
    }

    #[test]
    fn metadata_keeps_only_prefixed_headers() {
        let headers = vec![
            ("Content-Type".into(), "image/jpeg".into()),
            ("X-VaultMesh-Meta-Owner".into(), "alice".into()),
            ("x-amz-meta-tag".into(), "blue".into()),
            ("Authorization".into(), "secret".into()),
        ];
        let v = parse_custom_metadata(headers, 8192).unwrap();
        let obj = v.as_object().unwrap();
        assert_eq!(obj.get("owner"), Some(&JsonValue::String("alice".into())));
        assert_eq!(obj.get("tag"), Some(&JsonValue::String("blue".into())));
        assert_eq!(obj.len(), 2);
    }

    #[test]
    fn metadata_size_cap_enforced() {
        let big = "x".repeat(5000);
        let headers = vec![
            ("x-vaultmesh-meta-a".into(), big.clone()),
            ("x-vaultmesh-meta-b".into(), big),
        ];
        let err = parse_custom_metadata(headers, 8192).unwrap_err();
        assert!(matches!(err, IngestError::MetadataTooLarge { .. }));
    }

    #[test]
    fn enforce_size_rejects_oversize() {
        assert!(enforce_size(100, 50).is_err());
        enforce_size(50, 50).unwrap();
        enforce_size(0, 50).unwrap();
    }

    #[test]
    fn detects_tiff_big_endian() {
        let bytes = [b'M', b'M', 0x00, 0x2A, 0, 0, 0, 0];
        assert_eq!(detect_content_type(&bytes), Some("image/tiff"));
    }

    #[test]
    fn detects_webp() {
        let mut bytes = b"RIFF".to_vec();
        bytes.extend_from_slice(&[0u8; 4]);
        bytes.extend_from_slice(b"WEBP");
        bytes.extend_from_slice(&[0u8; 4]);
        assert_eq!(detect_content_type(&bytes), Some("image/webp"));
    }

    #[test]
    fn detects_zip() {
        let bytes = [0x50u8, 0x4B, 0x03, 0x04, 0, 0];
        assert_eq!(detect_content_type(&bytes), Some("application/zip"));
    }

    #[test]
    fn detects_gzip() {
        let bytes = [0x1Fu8, 0x8B, 0, 0];
        assert_eq!(detect_content_type(&bytes), Some("application/gzip"));
    }
}
