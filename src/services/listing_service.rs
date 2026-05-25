//! Object listing with prefix, delimiter, and continuation-token
//! pagination. Server-side caps `max_keys` at 1000.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use diesel::prelude::*;
use serde::Serialize;
use thiserror::Error;
use uuid::Uuid;

use crate::db::models::ObjectRow;
use crate::db::schema::objects;
use crate::db::DbConn;
use crate::services::bucket_service::{self, BucketServiceError};

/// Hard cap mandated by the spec.
pub const MAX_KEYS_LIMIT: usize = 1000;

#[derive(Debug, Error)]
pub enum ListingError {
    #[error("bucket: {0}")]
    Bucket(#[from] BucketServiceError),
    #[error("invalid continuation token: {0}")]
    InvalidToken(String),
    #[error("db: {0}")]
    Db(#[from] diesel::result::Error),
    #[error("connection pool: {0}")]
    Pool(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct ListedObject {
    pub key: String,
    pub size_bytes: i64,
    pub etag: Option<String>,
    pub last_modified: DateTime<Utc>,
    pub version_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListResult {
    pub bucket_name: String,
    pub prefix: Option<String>,
    pub delimiter: Option<String>,
    pub max_keys: usize,
    pub key_count: usize,
    pub is_truncated: bool,
    pub continuation_token: Option<String>,
    pub next_continuation_token: Option<String>,
    pub contents: Vec<ListedObject>,
    pub common_prefixes: Vec<String>,
}

// ---------------------------------------------------------------------------
// Token codec
// ---------------------------------------------------------------------------

fn encode_token(key: &str, version: Option<&Uuid>) -> String {
    let payload = serde_json::json!({
        "k": key,
        "v": version.map(|u| u.to_string()),
    });
    let s = serde_json::to_string(&payload).unwrap_or_default();
    B64URL.encode(s)
}

fn decode_token(token: &str) -> Result<(String, Option<Uuid>), ListingError> {
    let bytes = B64URL
        .decode(token.as_bytes())
        .map_err(|e| ListingError::InvalidToken(e.to_string()))?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| ListingError::InvalidToken(e.to_string()))?;
    let key = value
        .get("k")
        .and_then(|x| x.as_str())
        .ok_or_else(|| ListingError::InvalidToken("missing key".into()))?
        .to_string();
    let ver = value
        .get("v")
        .and_then(|x| x.as_str())
        .and_then(|s| if s.is_empty() { None } else { Uuid::parse_str(s).ok() });
    Ok((key, ver))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn escape_like(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 4);
    for c in input.chars() {
        match c {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(c);
            }
            other => out.push(other),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

pub fn list(
    conn: &mut DbConn,
    bucket_name: &str,
    prefix: Option<&str>,
    delimiter: Option<&str>,
    max_keys: usize,
    continuation_token: Option<&str>,
) -> Result<ListResult, ListingError> {
    let bucket = bucket_service::lookup_by_name(conn, bucket_name)?;
    list_for_bucket_id(
        conn,
        bucket.name.clone(),
        bucket.id,
        prefix,
        delimiter,
        max_keys,
        continuation_token,
    )
}

pub fn list_for_bucket_id(
    conn: &mut DbConn,
    bucket_name: String,
    bucket_id: Uuid,
    prefix: Option<&str>,
    delimiter: Option<&str>,
    max_keys: usize,
    continuation_token: Option<&str>,
) -> Result<ListResult, ListingError> {
    use objects::dsl as o;

    let cap = max_keys.max(1).min(MAX_KEYS_LIMIT);
    let supplied_token = continuation_token.map(String::from);
    let start_key = match continuation_token {
        Some(t) => Some(decode_token(t)?.0),
        None => None,
    };

    let prefix_owned = prefix.map(String::from);
    let delim_owned = delimiter.map(String::from);

    let mut contents: Vec<ListedObject> = Vec::new();
    let mut common_prefixes: Vec<String> = Vec::new();
    let mut last_common: Option<String> = None;
    let mut cursor_key: Option<String> = start_key;
    let mut cursor_version: Option<Uuid> = None;
    let mut is_truncated = false;

    loop {
        let entries = contents.len() + common_prefixes.len();
        if entries >= cap {
            is_truncated = true;
            break;
        }
        let needed = cap - entries + 1;
        let batch_size: i64 = needed.max(64).min(2000) as i64;

        let mut q = o::objects
            .filter(o::bucket_id.eq(bucket_id))
            .filter(o::status.eq("active"))
            .into_boxed();
        if let Some(ck) = cursor_key.as_ref() {
            q = q.filter(o::object_key.gt(ck.clone()));
        }
        if let Some(p) = prefix_owned.as_ref() {
            let pattern = format!("{}%", escape_like(p));
            q = q.filter(o::object_key.like(pattern));
        }
        let batch: Vec<ObjectRow> = q
            .order(o::object_key.asc())
            .limit(batch_size)
            .select(ObjectRow::as_select())
            .load::<ObjectRow>(conn)?;

        if batch.is_empty() {
            break;
        }
        let batch_was_full = (batch.len() as i64) == batch_size;

        for row in batch {
            let entries = contents.len() + common_prefixes.len();
            if entries >= cap {
                is_truncated = true;
                break;
            }
            let row_key = row.object_key.clone();
            let row_version = row.current_version_id;

            let stripped: &str = if let Some(p) = prefix_owned.as_ref() {
                row_key.strip_prefix(p.as_str()).unwrap_or(&row_key)
            } else {
                row_key.as_str()
            };

            let common: Option<String> = match delim_owned.as_ref() {
                Some(d) if !d.is_empty() => stripped.find(d.as_str()).map(|pos| {
                    let pre = prefix_owned.as_deref().unwrap_or("");
                    format!("{}{}{}", pre, &stripped[..pos], d)
                }),
                _ => None,
            };

            cursor_key = Some(row_key.clone());
            cursor_version = row_version;

            if let Some(c) = common {
                if last_common.as_ref() != Some(&c) {
                    common_prefixes.push(c.clone());
                    last_common = Some(c);
                }
                continue;
            }

            contents.push(ListedObject {
                key: row_key,
                size_bytes: row.size_bytes,
                etag: row.etag,
                last_modified: row.modified_at,
                version_id: row_version,
            });
        }

        if is_truncated {
            break;
        }
        if !batch_was_full {
            break;
        }
    }

    let next_continuation_token = if is_truncated {
        cursor_key
            .as_ref()
            .map(|k| encode_token(k, cursor_version.as_ref()))
    } else {
        None
    };

    let key_count = contents.len() + common_prefixes.len();
    Ok(ListResult {
        bucket_name,
        prefix: prefix_owned,
        delimiter: delim_owned,
        max_keys: cap,
        key_count,
        is_truncated,
        continuation_token: supplied_token,
        next_continuation_token,
        contents,
        common_prefixes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_round_trip() {
        let uid = Uuid::new_v4();
        let t = encode_token("alpha/beta.txt", Some(&uid));
        let (k, v) = decode_token(&t).unwrap();
        assert_eq!(k, "alpha/beta.txt");
        assert_eq!(v, Some(uid));
    }

    #[test]
    fn token_without_version() {
        let t = encode_token("just-key", None);
        let (k, v) = decode_token(&t).unwrap();
        assert_eq!(k, "just-key");
        assert_eq!(v, None);
    }

    #[test]
    fn invalid_token_rejected() {
        let err = decode_token("not-base64-!!!").unwrap_err();
        assert!(matches!(err, ListingError::InvalidToken(_)));
    }

    #[test]
    fn escape_like_protects_wildcards() {
        assert_eq!(escape_like("100%_abc"), "100\\%\\_abc");
        assert_eq!(escape_like("plain"), "plain");
        assert_eq!(escape_like("a\\b"), "a\\\\b");
    }

    #[test]
    fn invalid_token_garbage_b64() {
        let err = decode_token("!!!not-base64-url!!!").unwrap_err();
        match err {
            ListingError::InvalidToken(_) => {}
            other => panic!("expected InvalidToken, got {other:?}"),
        }
    }

    #[test]
    fn invalid_token_empty_string() {
        let err = decode_token("").unwrap_err();
        assert!(matches!(err, ListingError::InvalidToken(_)));
    }

    #[test]
    fn invalid_token_decodes_to_non_object_json() {
        // "null" is valid JSON but missing the `k` field.
        let payload = B64URL.encode(b"null");
        let err = decode_token(&payload).unwrap_err();
        assert!(matches!(err, ListingError::InvalidToken(_)));
    }

    #[test]
    fn invalid_token_missing_k_field() {
        let payload = B64URL.encode(b"{\"v\":\"abc\"}");
        let err = decode_token(&payload).unwrap_err();
        assert!(matches!(err, ListingError::InvalidToken(_)));
    }

    #[test]
    fn token_with_unparseable_version_falls_back_to_none() {
        // The codec accepts arbitrary v strings but only parses valid UUIDs.
        let payload = B64URL.encode(b"{\"k\":\"key\",\"v\":\"not-a-uuid\"}");
        let (k, v) = decode_token(&payload).unwrap();
        assert_eq!(k, "key");
        assert_eq!(v, None);
    }

    #[test]
    fn escape_like_no_op_for_safe_input() {
        assert_eq!(escape_like(""), "");
        assert_eq!(escape_like("Bucket-key/with.dots"), "Bucket-key/with.dots");
    }

    #[test]
    fn escape_like_double_escapes_backslash() {
        // A single backslash must become two; otherwise a like('\\X') would
        // be interpreted as an escape of X.
        assert_eq!(escape_like("\\"), "\\\\");
        assert_eq!(escape_like("a\\%b"), "a\\\\\\%b");
    }
}
