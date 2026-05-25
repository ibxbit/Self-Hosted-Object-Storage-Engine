//! Version-listing and per-version retrieval endpoints.
//!
//! Single GET handler at `/v1/object-versions/{bucket}/{key:.*}` that
//! dispatches on the query string:
//!   * `?versions`             — list all versions of the object
//!   * `?versionId=<vid>`      — retrieve the bytes of one specific version
//!
//! The endpoint is split off from the standard object route so the
//! `{key:.*}` greedy match doesn't fight with the trailing query
//! parameters when bucket/key contain slashes.

use std::collections::HashMap;

use actix_web::{
    http::{header, StatusCode},
    web, HttpResponse, Responder, ResponseError,
};

use crate::auth::identity::AuthIdentity;
use crate::db::DbPool;
use crate::middleware::rbac::require_any;
use crate::services::bucket_service::BucketServiceError;
use crate::services::object_service::ObjectState;
use crate::services::versioning_service::{
    self, VersionGetResult, VersionInfo, VersioningError,
};

// ---------------------------------------------------------------------------
// Error → HTTP mapping
// ---------------------------------------------------------------------------

fn versioning_to_response(e: VersioningError) -> HttpResponse {
    use VersioningError as E;
    let (status, code) = match &e {
        E::ObjectNotFound => (StatusCode::NOT_FOUND, "object_not_found"),
        E::VersionNotFound => (StatusCode::NOT_FOUND, "version_not_found"),
        E::Bucket(BucketServiceError::NotFound(_)) => {
            (StatusCode::NOT_FOUND, "bucket_not_found")
        }
        E::Bucket(_) => (StatusCode::BAD_REQUEST, "bucket_error"),
        E::Erasure(_) | E::ShardIo(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "storage_error")
        }
        E::Db(_) | E::Pool(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    };
    HttpResponse::build(status).json(serde_json::json!({
        "error": code,
        "message": e.to_string(),
    }))
}

fn pool_get(pool: &DbPool) -> Result<crate::db::DbConn, VersioningError> {
    pool.get().map_err(|e| VersioningError::Pool(e.to_string()))
}

async fn db_block<F, T>(f: F) -> Result<T, VersioningError>
where
    F: FnOnce() -> Result<T, VersioningError> + Send + 'static,
    T: Send + 'static,
{
    web::block(f)
        .await
        .map_err(|e| VersioningError::Pool(format!("blocking task: {e}")))?
}

fn iter_metadata_headers(
    metadata: &serde_json::Value,
) -> Vec<(String, String)> {
    let Some(obj) = metadata.as_object() else {
        return Vec::new();
    };
    obj.iter()
        .map(|(k, v)| {
            let val = match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            (k.clone(), val)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

pub async fn versions_handler(
    id: AuthIdentity,
    state: web::Data<ObjectState>,
    path: web::Path<(String, String)>,
    query: web::Query<HashMap<String, String>>,
) -> impl Responder {
    if let Err(e) = require_any(&id) {
        return e.error_response();
    }
    let (bucket, key) = path.into_inner();
    let q = query.into_inner();

    if let Some(version_id) = q.get("versionId").cloned() {
        return get_specific_version(state, bucket, key, version_id).await;
    }
    if q.contains_key("versions") {
        return list_versions(state, bucket, key).await;
    }
    HttpResponse::BadRequest().json(serde_json::json!({
        "error": "missing_query_parameter",
        "message": "expected '?versions' or '?versionId=<vid>'",
    }))
}

// ---------------------------------------------------------------------------
// List
// ---------------------------------------------------------------------------

async fn list_versions(
    state: web::Data<ObjectState>,
    bucket: String,
    key: String,
) -> HttpResponse {
    let pool = state.pool.clone();
    let bucket_clone = bucket.clone();
    let key_clone = key.clone();

    let result = db_block(move || -> Result<Vec<VersionInfo>, VersioningError> {
        let mut conn = pool_get(&pool)?;
        versioning_service::list_versions(&mut conn, &bucket_clone, &key_clone)
    })
    .await;

    match result {
        Ok(versions) => HttpResponse::Ok().json(serde_json::json!({
            "bucket": bucket,
            "key": key,
            "versions": versions,
        })),
        Err(e) => versioning_to_response(e),
    }
}

// ---------------------------------------------------------------------------
// Get specific version
// ---------------------------------------------------------------------------

async fn get_specific_version(
    state: web::Data<ObjectState>,
    bucket: String,
    key: String,
    version_id: String,
) -> HttpResponse {
    let st = state.clone();
    let erasure_cfg = state.erasure.clone();

    let result = db_block(move || -> Result<VersionGetResult, VersioningError> {
        let mut conn = pool_get(&st.pool)?;
        versioning_service::get_version(
            &mut conn,
            &erasure_cfg,
            &bucket,
            &key,
            &version_id,
        )
    })
    .await;

    match result {
        Ok(r) if r.is_tombstone => HttpResponse::NotFound().json(serde_json::json!({
            "error": "version_tombstoned",
            "message": "this version is a delete marker",
            "version_id": r.version_id,
        })),
        Ok(r) => {
            let mut resp = HttpResponse::Ok();
            resp.insert_header(("ETag", format!("\"{}\"", r.etag)));
            resp.insert_header(("X-VaultMesh-Version-Id", r.version_id.clone()));
            if let Some(ct) = r.content_type.as_ref() {
                resp.insert_header((header::CONTENT_TYPE, ct.clone()));
            }
            for (k, v) in iter_metadata_headers(&r.custom_metadata) {
                resp.insert_header((format!("X-VaultMesh-Meta-{}", k), v));
            }
            resp.body(r.bytes)
        }
        Err(e) => versioning_to_response(e),
    }
}

// ---------------------------------------------------------------------------
// Route mounting
// ---------------------------------------------------------------------------

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.route(
        "/v1/object-versions/{bucket}/{key:.*}",
        web::get().to(versions_handler),
    );
}
