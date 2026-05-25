//! HMAC-SHA256 canonical-request construction and verification.
//!
//! The canonical string is:
//!
//! ```text
//! METHOD \n
//! PATH \n
//! SORTED_QUERY \n
//! HEADER_BLOCK \n          (each "name:value\n", lowercase, sorted)
//! BODY_SHA256_HEX \n
//! TIMESTAMP_UNIX
//! ```
//!
//! `compute_signature` and `verify_signature` operate on a [`SigningInput`]
//! shared between the client (when computing) and the server (when
//! verifying). The verification compare is constant-time.

use ::hmac::{Hmac, Mac};
use sha2::Sha256;

/// Header names that participate in the signature.
pub const HEADER_ACCESS_KEY: &str = "x-vaultmesh-accesskey";
pub const HEADER_TIMESTAMP: &str = "x-vaultmesh-timestamp";
pub const HEADER_NONCE: &str = "x-vaultmesh-nonce";
pub const HEADER_SIGNATURE: &str = "x-vaultmesh-signature";
pub const HEADER_CONTENT_SHA256: &str = "x-vaultmesh-content-sha256";

/// Inputs to the canonical-request builder. All strings are expected to
/// already be in their on-the-wire form (no percent-decoding, no
/// case-normalization beyond the rules below).
pub struct SigningInput<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: Vec<(String, String)>,
    pub body_sha256_hex: &'a str,
    pub timestamp: i64,
}

/// Render the canonical request string.
pub fn build_canonical(input: &SigningInput<'_>) -> String {
    // Sort query parameters lexicographically (whole `k=v` segments).
    let mut q: Vec<&str> = input
        .query
        .split('&')
        .filter(|p| !p.is_empty())
        .collect();
    q.sort();
    let q_block = q.join("&");

    // Sort signed headers by lowercase name.
    let mut h = input.headers.clone();
    h.sort_by(|a, b| a.0.cmp(&b.0));
    let h_block: String = h
        .iter()
        .map(|(k, v)| format!("{}:{}", k.to_ascii_lowercase(), v.trim()))
        .collect::<Vec<_>>()
        .join("\n");

    format!(
        "{method}\n{path}\n{query}\n{headers}\n{body}\n{ts}",
        method = input.method.to_ascii_uppercase(),
        path = input.path,
        query = q_block,
        headers = h_block,
        body = input.body_sha256_hex.to_ascii_lowercase(),
        ts = input.timestamp,
    )
}

/// Compute HMAC-SHA256(secret, canonical) and return lowercase hex.
pub fn compute_signature(secret: &str, input: &SigningInput<'_>) -> String {
    let canonical = build_canonical(input);
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(canonical.as_bytes());
    hex_encode(&mac.finalize().into_bytes())
}

/// Constant-time comparison of `expected_hex` against the freshly
/// computed signature.
pub fn verify_signature(
    secret: &str,
    expected_hex: &str,
    input: &SigningInput<'_>,
) -> bool {
    let computed = compute_signature(secret, input);
    constant_time_eq(computed.as_bytes(), expected_hex.as_bytes())
}

/// Lowercase-hex encode an arbitrary byte slice.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input<'a>() -> SigningInput<'a> {
        SigningInput {
            method: "PUT",
            path: "/v1/buckets/my-bucket/key.txt",
            query: "uploads=&partNumber=2",
            headers: vec![
                (HEADER_ACCESS_KEY.into(), "VMABC".into()),
                (HEADER_NONCE.into(), "n-1".into()),
                (HEADER_TIMESTAMP.into(), "1715000000".into()),
            ],
            body_sha256_hex: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            timestamp: 1715000000,
        }
    }

    #[test]
    fn canonical_is_stable_after_query_reorder() {
        let mut a = input();
        let mut b = input();
        a.query = "partNumber=2&uploads=";
        b.query = "uploads=&partNumber=2";
        assert_eq!(build_canonical(&a), build_canonical(&b));
    }

    #[test]
    fn signature_round_trip() {
        let i = input();
        let sig = compute_signature("super-secret", &i);
        assert!(verify_signature("super-secret", &sig, &i));
    }

    #[test]
    fn signature_fails_with_wrong_secret() {
        let i = input();
        let sig = compute_signature("super-secret", &i);
        assert!(!verify_signature("other-secret", &sig, &i));
    }

    #[test]
    fn signature_fails_when_path_changes() {
        let mut i = input();
        let sig = compute_signature("k", &i);
        i.path = "/v1/buckets/other";
        assert!(!verify_signature("k", &sig, &i));
    }

    #[test]
    fn canonical_is_stable_after_header_reorder_and_case() {
        let i1 = SigningInput {
            method: "GET",
            path: "/v1/buckets",
            query: "",
            headers: vec![
                (HEADER_ACCESS_KEY.to_string(), "VMA".into()),
                (HEADER_TIMESTAMP.to_string(), "1".into()),
            ],
            body_sha256_hex: "abc",
            timestamp: 1,
        };
        let i2 = SigningInput {
            method: "GET",
            path: "/v1/buckets",
            query: "",
            headers: vec![
                (HEADER_TIMESTAMP.to_string(), "1".into()),
                (HEADER_ACCESS_KEY.to_string(), "VMA".into()),
            ],
            body_sha256_hex: "ABC",
            timestamp: 1,
        };
        // Headers sort + body_sha256_hex normalises to lowercase.
        assert_eq!(build_canonical(&i1), build_canonical(&i2));
    }

    #[test]
    fn signature_fails_when_method_changes() {
        let mut i = input();
        let sig = compute_signature("k", &i);
        i.method = "POST";
        assert!(!verify_signature("k", &sig, &i));
    }

    #[test]
    fn signature_fails_when_body_hash_differs() {
        let mut i = input();
        let sig = compute_signature("k", &i);
        i.body_sha256_hex =
            "0000000000000000000000000000000000000000000000000000000000000000";
        assert!(!verify_signature("k", &sig, &i));
    }

    #[test]
    fn signature_fails_when_timestamp_drifts() {
        let mut i = input();
        let sig = compute_signature("k", &i);
        i.timestamp = i.timestamp + 1;
        assert!(!verify_signature("k", &sig, &i));
    }

    #[test]
    fn signature_fails_when_a_signed_header_changes() {
        let mut i = input();
        let sig = compute_signature("k", &i);
        // Bump the nonce — must invalidate.
        i.headers[1].1 = "n-2".into();
        assert!(!verify_signature("k", &sig, &i));
    }

    #[test]
    fn constant_time_eq_handles_length_mismatch_and_equal() {
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(!constant_time_eq(b"abcd", b"abc"));
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"same", b"same"));
        assert!(!constant_time_eq(b"same", b"sane"));
    }

    #[test]
    fn hex_encode_is_lowercase_padded() {
        assert_eq!(hex_encode(&[0x00, 0x0a, 0xff, 0x10]), "000aff10");
        assert_eq!(hex_encode(&[]), "");
    }

    #[test]
    fn header_block_trims_value_whitespace() {
        // The canonical builder trims values; clients that ship leading
        // spaces in their HTTP headers must still produce the same
        // canonical bytes as a server that read the trimmed values.
        let mut a = input();
        let mut b = input();
        a.headers[0].1 = " VMABC ".into();
        b.headers[0].1 = "VMABC".into();
        assert_eq!(build_canonical(&a), build_canonical(&b));
    }
}
