//! `vaultmesh testkit <subcommand>` — pure-logic helpers used by the
//! Python unit-test suite.
//!
//! Every subcommand reads a JSON request from `stdin` and writes a JSON
//! response to `stdout`. Errors go to `stderr` with a non-zero exit
//! code.

use std::io::{self, Read};
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chrono::DateTime;
use diesel::prelude::*;
use diesel::pg::PgConnection;
use serde_json::Value;

use crate::auth::hmac::{compute_signature, SigningInput};
use crate::config::topology::Node;
use crate::config::ErasureConfig;
use crate::db::schema::system_config;
use crate::security::aes;
use crate::security::keystore::MasterKey;
use crate::services::lifecycle;
use crate::storage::{erasure, place_object, HashRing};

pub fn run(args: &[String]) -> io::Result<()> {
    let Some(sub) = args.first() else {
        return io_err("missing subcommand");
    };

    let mut buf = String::new();
    io::stdin().read_to_string(&mut buf)?;
    let payload: Value = serde_json::from_str(buf.trim())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

    let result = match sub.as_str() {
        "hmac-sign" => hmac_sign(&payload),
        "aes-encrypt" => aes_encrypt(&payload),
        "aes-decrypt" => aes_decrypt(&payload),
        "placement" => placement_run(&payload),
        "erasure-encode" => erasure_encode(&payload),
        "erasure-decode" => erasure_decode(&payload),
        "lockout-check" => lockout_check(&payload),
        "lifecycle-eligible" => lifecycle_check(&payload),
        "fetch-config-row" => fetch_config_row(&payload),
        other => Err(format!("unknown subcommand: {other}")),
    };

    match result {
        Ok(out) => {
            let s = serde_json::to_string(&out)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
            println!("{s}");
            Ok(())
        }
        Err(msg) => io_err(&msg),
    }
}

fn io_err(msg: &str) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Other, msg.to_string()))
}

// ---------------------------------------------------------------------------
// HMAC
// ---------------------------------------------------------------------------

fn hmac_sign(p: &Value) -> Result<Value, String> {
    let secret = field_str(p, "secret")?;
    let method = field_str(p, "method")?;
    let path = field_str(p, "path")?;
    let query = p.get("query").and_then(|v| v.as_str()).unwrap_or("");
    let body_sha256_hex = field_str(p, "body_sha256_hex")?;
    let timestamp = p
        .get("timestamp")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| "timestamp missing".to_string())?;
    let headers: Vec<(String, String)> = p
        .get("headers")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|e| {
                    let pair = e.as_array()?;
                    let k = pair.first()?.as_str()?;
                    let v = pair.get(1)?.as_str()?;
                    Some((k.to_string(), v.to_string()))
                })
                .collect()
        })
        .unwrap_or_default();

    let input = SigningInput {
        method,
        path,
        query,
        headers,
        body_sha256_hex,
        timestamp,
    };
    let sig = compute_signature(secret, &input);
    Ok(serde_json::json!({"signature": sig}))
}

// ---------------------------------------------------------------------------
// AES-256-GCM
// ---------------------------------------------------------------------------

fn aes_encrypt(p: &Value) -> Result<Value, String> {
    let key = parse_master_key(p)?;
    let plain = parse_b64_field(p, "plain_b64")?;
    let ct = aes::encrypt(&key, &plain).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({"ciphertext_b64": ct}))
}

fn aes_decrypt(p: &Value) -> Result<Value, String> {
    let key = parse_master_key(p)?;
    let ct = field_str(p, "ciphertext_b64")?;
    let plain = aes::decrypt(&key, ct).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({"plain_b64": B64.encode(&plain)}))
}

fn parse_master_key(p: &Value) -> Result<MasterKey, String> {
    let key_hex = field_str(p, "key_hex")?;
    let bytes = hex_to_bytes(key_hex)?;
    if bytes.len() != 32 {
        return Err("key must be 32 bytes".into());
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&bytes);
    Ok(MasterKey::from_bytes(k))
}

// ---------------------------------------------------------------------------
// Placement
// ---------------------------------------------------------------------------

fn placement_run(p: &Value) -> Result<Value, String> {
    let key = field_str(p, "key")?;
    let erasure_v = p.get("erasure").ok_or_else(|| "erasure missing".to_string())?;
    let erasure_cfg = ErasureConfig {
        data_shards: erasure_v
            .get("data_shards")
            .and_then(|v| v.as_u64())
            .unwrap_or(4) as usize,
        parity_shards: erasure_v
            .get("parity_shards")
            .and_then(|v| v.as_u64())
            .unwrap_or(2) as usize,
        min_zone_span: erasure_v
            .get("min_zone_span")
            .and_then(|v| v.as_u64())
            .unwrap_or(2) as usize,
    };
    let nodes_v = p
        .get("nodes")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "nodes missing".to_string())?;
    let nodes: Vec<Node> = nodes_v
        .iter()
        .filter_map(|n| {
            let id = n.get("id")?.as_str()?.to_string();
            let zone = n.get("zone")?.as_str()?.to_string();
            let mount_path = PathBuf::from(n.get("mount_path")?.as_str()?);
            let capacity_bytes = n.get("capacity_bytes")?.as_u64()?;
            Some(Node {
                id,
                zone,
                mount_path,
                capacity_bytes,
            })
        })
        .collect();

    let ring = HashRing::new(&nodes);
    let placement = place_object(&ring, &nodes, &erasure_cfg, key)
        .map_err(|e| e.to_string())?;

    let shards: Vec<Value> = placement
        .shards
        .into_iter()
        .map(|s| {
            serde_json::json!({
                "shard_index": s.shard_index,
                "kind": s.kind.as_str(),
                "node_id": s.node_id,
                "zone": s.zone,
            })
        })
        .collect();
    Ok(serde_json::json!({"shards": shards}))
}

// ---------------------------------------------------------------------------
// Erasure encode / decode
// ---------------------------------------------------------------------------

fn erasure_encode(p: &Value) -> Result<Value, String> {
    let k = field_u64(p, "k")? as usize;
    let m = field_u64(p, "m")? as usize;
    let payload = parse_b64_field(p, "payload_b64")?;
    let enc = erasure::encode(&payload, k, m).map_err(|e| e.to_string())?;
    let shards: Vec<String> = enc.shards.iter().map(|s| B64.encode(s)).collect();
    Ok(serde_json::json!({
        "shards": shards,
        "chunk_size": enc.chunk_size,
        "original_len": enc.original_len,
    }))
}

fn erasure_decode(p: &Value) -> Result<Value, String> {
    let k = field_u64(p, "k")? as usize;
    let m = field_u64(p, "m")? as usize;
    let original_len = field_u64(p, "original_len")? as usize;
    let shards_v = p
        .get("shards")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "shards missing".to_string())?;
    let mut available: Vec<(usize, Vec<u8>)> = Vec::new();
    for s in shards_v {
        let idx = s
            .get("index")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| "shard.index missing".to_string())? as usize;
        let bytes_b64 = s
            .get("bytes_b64")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "shard.bytes_b64 missing".to_string())?;
        let bytes = B64.decode(bytes_b64).map_err(|e| e.to_string())?;
        available.push((idx, bytes));
    }
    let payload = erasure::assemble_from_shards(available, k, m, original_len)
        .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({"payload_b64": B64.encode(payload)}))
}

// ---------------------------------------------------------------------------
// Lockout / lifecycle (pure helpers)
// ---------------------------------------------------------------------------

fn lockout_check(p: &Value) -> Result<Value, String> {
    let failed = field_u64(p, "failed_count")? as i32;
    let threshold = field_u64(p, "threshold")? as i32;
    Ok(serde_json::json!({"locked": failed >= threshold}))
}

// ---------------------------------------------------------------------------
// fetch-config-row — DB-level introspection for the encryption-at-rest
// regression test. Queries `system_config` directly using the
// `database_url` field of the JSON request and returns the raw stored
// `value` plus the `encrypted` flag. Python tests use this to assert
// that sensitive entries are persisted as `enc:v1:...` envelopes and
// never as the original plaintext.
// ---------------------------------------------------------------------------

fn fetch_config_row(p: &Value) -> Result<Value, String> {
    let url = field_str(p, "database_url")?;
    let key = field_str(p, "key")?;
    let mut conn = PgConnection::establish(url)
        .map_err(|e| format!("connect: {e}"))?;
    use system_config::dsl as sc;
    let row: Option<(String, bool)> = sc::system_config
        .filter(sc::key.eq(key))
        .select((sc::value, sc::encrypted))
        .first::<(String, bool)>(&mut conn)
        .optional()
        .map_err(|e| format!("query: {e}"))?;
    match row {
        Some((value, encrypted)) => Ok(serde_json::json!({
            "found": true,
            "raw_value": value,
            "encrypted": encrypted,
        })),
        None => Ok(serde_json::json!({"found": false})),
    }
}

fn lifecycle_check(p: &Value) -> Result<Value, String> {
    let modified_at = field_str(p, "modified_at")?;
    let now = field_str(p, "now")?;
    let expire_days = field_u64(p, "expire_days")? as i32;
    let modified = DateTime::parse_from_rfc3339(modified_at)
        .map_err(|e| e.to_string())?
        .with_timezone(&chrono::Utc);
    let now_dt = DateTime::parse_from_rfc3339(now)
        .map_err(|e| e.to_string())?
        .with_timezone(&chrono::Utc);
    let eligible = lifecycle::is_expired(modified, expire_days, now_dt);
    Ok(serde_json::json!({"eligible": eligible}))
}

// ---------------------------------------------------------------------------
// Field helpers
// ---------------------------------------------------------------------------

fn field_str<'a>(p: &'a Value, key: &str) -> Result<&'a str, String> {
    p.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("{key} missing or not a string"))
}

fn field_u64(p: &Value, key: &str) -> Result<u64, String> {
    p.get(key)
        .and_then(|v| v.as_u64())
        .ok_or_else(|| format!("{key} missing or not a u64"))
}

fn parse_b64_field(p: &Value, key: &str) -> Result<Vec<u8>, String> {
    let s = field_str(p, key)?;
    B64.decode(s).map_err(|e| e.to_string())
}

fn hex_to_bytes(h: &str) -> Result<Vec<u8>, String> {
    if h.len() % 2 != 0 {
        return Err("hex length must be even".into());
    }
    let mut out = Vec::with_capacity(h.len() / 2);
    for i in (0..h.len()).step_by(2) {
        let byte = u8::from_str_radix(&h[i..i + 2], 16).map_err(|e| e.to_string())?;
        out.push(byte);
    }
    Ok(out)
}
