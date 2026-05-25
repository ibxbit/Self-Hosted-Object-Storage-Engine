//! Single-object HTTP handlers (`PUT/GET/HEAD/DELETE`) under
//! `/v1/objects/{bucket}/{key:.*}`.
//!
//! RBAC:
//!   * `GET` / `HEAD` — any authenticated caller.
//!   * `PUT` / `DELETE` — operator or admin.

use actix_web::{
    http::{header, StatusCode},
    web, HttpRequest, HttpResponse, Responder, ResponseError,
};

use crate::auth::identity::AuthIdentity;
use crate::ingest::IngestError;
use crate::middleware::rbac::{require_any, require_operator_or_admin};
use crate::services::bucket_service::BucketServiceError;
use crate::services::object_service::{self, ObjectServiceError, ObjectState};

// ---------------------------------------------------------------------------
// Error → HTTP mapping
// ---------------------------------------------------------------------------

fn service_to_response(e: ObjectServiceError) -> HttpResponse {
    use ObjectServiceError as E;
    match &e {
        E::NotModified => return HttpResponse::NotModified().finish(),
        _ => {}
    }
    let (status, code) = match &e {
        E::NotFound => (StatusCode::NOT_FOUND, "object_not_found"),
        E::Bucket(BucketServiceError::NotFound(_)) => {
            (StatusCode::NOT_FOUND, "bucket_not_found")
        }
        E::PreconditionFailed => {
            (StatusCode::PRECONDITION_FAILED, "precondition_failed")
        }
        E::QuotaExceeded { .. } => {
            (StatusCode::INSUFFICIENT_STORAGE, "quota_exceeded")
        }
        E::Ingest(IngestError::TooLarge { .. }) => {
            (StatusCode::PAYLOAD_TOO_LARGE, "too_large")
        }
        E::Ingest(IngestError::MetadataTooLarge { .. }) => (
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "metadata_too_large",
        ),
        E::Ingest(IngestError::DisallowedType(_)) => {
            (StatusCode::UNSUPPORTED_MEDIA_TYPE, "disallowed_type")
        }
        E::Ingest(_) => (StatusCode::BAD_REQUEST, "ingest_error"),
        E::Bucket(_) => (StatusCode::BAD_REQUEST, "bucket_error"),
        E::Placement(_) => (StatusCode::SERVICE_UNAVAILABLE, "placement_error"),
        E::Erasure(_) | E::ShardIo(_) | E::Inconsistent(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "storage_error")
        }
        E::Db(_) | E::Pool(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        E::NotModified => unreachable!(),
    };
    HttpResponse::build(status).json(serde_json::json!({
        "error": code,
        "message": e.to_string(),
    }))
}

// ---------------------------------------------------------------------------
// Header helpers
// ---------------------------------------------------------------------------

fn collect_headers(req: &HttpRequest) -> Vec<(String, String)> {
    req.headers()
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|s| (name.as_str().to_string(), s.to_string()))
        })
        .collect()
}

fn header_string(req: &HttpRequest, name: &str) -> Option<String> {
    req.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

fn pool_get(
    pool: &crate::db::DbPool,
) -> Result<crate::db::DbConn, ObjectServiceError> {
    pool.get()
        .map_err(|e| ObjectServiceError::Pool(e.to_string()))
}

async fn db_block<F, T>(f: F) -> Result<T, ObjectServiceError>
where
    F: FnOnce() -> Result<T, ObjectServiceError> + Send + 'static,
    T: Send + 'static,
{
    web::block(f)
        .await
        .map_err(|e| ObjectServiceError::Pool(format!("blocking task: {e}")))?
}

// ---------------------------------------------------------------------------
// PUT
// ---------------------------------------------------------------------------

pub async fn put_object(
    id: AuthIdentity,
    state: web::Data<ObjectState>,
    req: HttpRequest,
    path: web::Path<(String, String)>,
    body: web::Bytes,
) -> impl Responder {
    if let Err(e) = require_operator_or_admin(&id) {
        return e.error_response();
    }
    let (bucket_name, object_key) = path.into_inner();
    let custom_headers = collect_headers(&req);
    let content_type_hint = header_string(&req, header::CONTENT_TYPE.as_str());
    let if_match = header_string(&req, header::IF_MATCH.as_str());
    let if_none_match = header_string(&req, header::IF_NONE_MATCH.as_str());
    let actor_user_id = id.user_id;
    let payload = body.to_vec();
    let st = state.clone();

    let result = db_block(move || -> Result<_, ObjectServiceError> {
        let mut conn = pool_get(&st.pool)?;
        object_service::put_object(
            &st,
            &mut conn,
            &bucket_name,
            &object_key,
            payload,
            custom_headers,
            content_type_hint.as_deref(),
            Some(actor_user_id),
            if_match.as_deref(),
            if_none_match.as_deref(),
        )
    })
    .await;

    match result {
        Ok(r) => {
            let mut resp = HttpResponse::Created();
            resp.insert_header(("ETag", format!("\"{}\"", r.etag)));
            resp.insert_header(("X-VaultMesh-Version-Id", r.version_id.clone()));
            resp.json(serde_json::json!({
                "object_id": r.object_id,
                "version_id": r.version_id,
                "etag": r.etag,
                "size_bytes": r.size_bytes,
                "content_type": r.content_type,
                "deduped": r.deduped,
            }))
        }
        Err(e) => service_to_response(e),
    }
}

// ---------------------------------------------------------------------------
// GET
// ---------------------------------------------------------------------------

pub async fn get_object(
    id: AuthIdentity,
    state: web::Data<ObjectState>,
    req: HttpRequest,
    path: web::Path<(String, String)>,
) -> impl Responder {
    if let Err(e) = require_any(&id) {
        return e.error_response();
    }
    let (bucket_name, object_key) = path.into_inner();
    let if_match = header_string(&req, header::IF_MATCH.as_str());
    let if_none_match = header_string(&req, header::IF_NONE_MATCH.as_str());
    let st = state.clone();

    let result = db_block(move || -> Result<_, ObjectServiceError> {
        let mut conn = pool_get(&st.pool)?;
        object_service::get_object(
            &st,
            &mut conn,
            &bucket_name,
            &object_key,
            if_match.as_deref(),
            if_none_match.as_deref(),
        )
    })
    .await;

    match result {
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
        Err(e) => service_to_response(e),
    }
}

// ---------------------------------------------------------------------------
// HEAD
// ---------------------------------------------------------------------------

pub async fn head_object(
    id: AuthIdentity,
    state: web::Data<ObjectState>,
    req: HttpRequest,
    path: web::Path<(String, String)>,
) -> impl Responder {
    if let Err(e) = require_any(&id) {
        return e.error_response();
    }
    let (bucket_name, object_key) = path.into_inner();
    let if_match = header_string(&req, header::IF_MATCH.as_str());
    let if_none_match = header_string(&req, header::IF_NONE_MATCH.as_str());
    let st = state.clone();

    let result = db_block(move || -> Result<_, ObjectServiceError> {
        let mut conn = pool_get(&st.pool)?;
        object_service::head_object(
            &mut conn,
            &bucket_name,
            &object_key,
            if_match.as_deref(),
            if_none_match.as_deref(),
        )
    })
    .await;

    match result {
        Ok(r) => {
            let mut resp = HttpResponse::Ok();
            resp.insert_header(("ETag", format!("\"{}\"", r.etag)));
            resp.insert_header(("X-VaultMesh-Version-Id", r.version_id.clone()));
            resp.insert_header(("Content-Length", r.size_bytes.to_string()));
            if let Some(ct) = r.content_type.as_ref() {
                resp.insert_header((header::CONTENT_TYPE, ct.clone()));
            }
            for (k, v) in iter_metadata_headers(&r.custom_metadata) {
                resp.insert_header((format!("X-VaultMesh-Meta-{}", k), v));
            }
            resp.finish()
        }
        Err(e) => service_to_response(e),
    }
}

// ---------------------------------------------------------------------------
// DELETE
// ---------------------------------------------------------------------------

pub async fn delete_object(
    id: AuthIdentity,
    state: web::Data<ObjectState>,
    path: web::Path<(String, String)>,
) -> impl Responder {
    if let Err(e) = require_operator_or_admin(&id) {
        return e.error_response();
    }
    let (bucket_name, object_key) = path.into_inner();
    let actor_user_id = id.user_id;
    let st = state.clone();

    let result = db_block(move || -> Result<_, ObjectServiceError> {
        let mut conn = pool_get(&st.pool)?;
        object_service::delete_object(
            &st,
            &mut conn,
            &bucket_name,
            &object_key,
            Some(actor_user_id),
        )
    })
    .await;

    match result {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(e) => service_to_response(e),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn iter_metadata_headers(
    metadata: &serde_json::Value,
) -> Vec<(String, String)> {
    let Some(obj) = metadata.as_object() else {
        return Vec::new();
    };
    obj.iter()
        .filter_map(|(k, v)| match v {
            serde_json::Value::String(s) => Some((k.clone(), s.clone())),
            other => Some((k.clone(), other.to_string())),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Route mounting
// ---------------------------------------------------------------------------

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/v1/objects/{bucket}")
            .route("/{key:.*}", web::put().to(put_object))
            .route("/{key:.*}", web::get().to(get_object))
            .route("/{key:.*}", web::head().to(head_object))
            .route("/{key:.*}", web::delete().to(delete_object)),
    );
}
