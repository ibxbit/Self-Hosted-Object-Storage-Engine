//! Multipart upload HTTP handlers.
//!
//! Routes (operator/admin only):
//!   * `POST   /v1/multipart`                           — initiate
//!   * `PUT    /v1/multipart/{upload_id}/parts/{part_number}` — upload part
//!   * `POST   /v1/multipart/{upload_id}/complete`     — complete
//!   * `DELETE /v1/multipart/{upload_id}`              — abort
//!
//! Bucket and key for an initiate live in the JSON body so the
//! per-upload routes can stay flat (and avoid the actix
//! `{key:.*}/{static}` greedy-match pitfall).

use actix_web::{
    http::{header, StatusCode},
    web, HttpRequest, HttpResponse, Responder, ResponseError,
};
use serde::Deserialize;

use crate::auth::identity::AuthIdentity;
use crate::db::DbPool;
use crate::ingest::IngestError;
use crate::middleware::rbac::require_operator_or_admin;
use crate::services::bucket_service::BucketServiceError;
use crate::services::multipart_service::{
    self, DeclaredPart, MultipartServiceError,
};
use crate::services::object_service::{ObjectServiceError, ObjectState};

// ---------------------------------------------------------------------------
// Request / response payloads
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct InitiateBody {
    pub bucket: String,
    pub key: String,
    pub content_type: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CompleteBody {
    pub parts: Vec<DeclaredPart>,
}

// ---------------------------------------------------------------------------
// Error → HTTP mapping
// ---------------------------------------------------------------------------

fn service_to_response(e: MultipartServiceError) -> HttpResponse {
    use MultipartServiceError as E;
    let (status, code) = match &e {
        E::UploadNotFound => (StatusCode::NOT_FOUND, "upload_not_found"),
        E::Bucket(BucketServiceError::NotFound(_)) => {
            (StatusCode::NOT_FOUND, "bucket_not_found")
        }
        E::NotInProgress => (StatusCode::CONFLICT, "upload_not_in_progress"),
        E::InvalidPartNumber(_) => {
            (StatusCode::BAD_REQUEST, "invalid_part_number")
        }
        E::PartTooLarge { .. } => {
            (StatusCode::PAYLOAD_TOO_LARGE, "part_too_large")
        }
        E::InvalidPartList(_) => {
            (StatusCode::BAD_REQUEST, "invalid_part_list")
        }
        E::PartEtagMismatch { .. } => {
            (StatusCode::BAD_REQUEST, "part_etag_mismatch")
        }
        E::Ingest(IngestError::MetadataTooLarge { .. }) => (
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "metadata_too_large",
        ),
        E::Ingest(IngestError::TooLarge { .. }) => {
            (StatusCode::PAYLOAD_TOO_LARGE, "too_large")
        }
        E::Ingest(IngestError::DisallowedType(_)) => {
            (StatusCode::UNSUPPORTED_MEDIA_TYPE, "disallowed_type")
        }
        E::Ingest(_) => (StatusCode::BAD_REQUEST, "ingest_error"),
        E::Bucket(_) => (StatusCode::BAD_REQUEST, "bucket_error"),
        E::Object(ObjectServiceError::QuotaExceeded { .. }) => {
            (StatusCode::INSUFFICIENT_STORAGE, "quota_exceeded")
        }
        E::Object(_) => (StatusCode::INTERNAL_SERVER_ERROR, "object_error"),
        E::ScratchIo(_) | E::Db(_) | E::Pool(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    };
    HttpResponse::build(status).json(serde_json::json!({
        "error": code,
        "message": e.to_string(),
    }))
}

fn pool_get(pool: &DbPool) -> Result<crate::db::DbConn, MultipartServiceError> {
    pool.get()
        .map_err(|e| MultipartServiceError::Pool(e.to_string()))
}

async fn db_block<F, T>(f: F) -> Result<T, MultipartServiceError>
where
    F: FnOnce() -> Result<T, MultipartServiceError> + Send + 'static,
    T: Send + 'static,
{
    web::block(f)
        .await
        .map_err(|e| MultipartServiceError::Pool(format!("blocking task: {e}")))?
}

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

// ---------------------------------------------------------------------------
// POST /v1/multipart
// ---------------------------------------------------------------------------

pub async fn initiate(
    id: AuthIdentity,
    state: web::Data<ObjectState>,
    req: HttpRequest,
    body: web::Json<InitiateBody>,
) -> impl Responder {
    if let Err(e) = require_operator_or_admin(&id) {
        return e.error_response();
    }
    let payload = body.into_inner();
    let custom_headers = collect_headers(&req);
    let content_type_hint = payload
        .content_type
        .clone()
        .or_else(|| {
            req.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        });
    let actor = id.user_id;
    let st = state.clone();

    let result = db_block(move || -> Result<_, MultipartServiceError> {
        let mut conn = pool_get(&st.pool)?;
        multipart_service::initiate(
            &st,
            &mut conn,
            &payload.bucket,
            &payload.key,
            custom_headers,
            content_type_hint.as_deref(),
            Some(actor),
        )
    })
    .await;

    match result {
        Ok(r) => HttpResponse::Created().json(r),
        Err(e) => service_to_response(e),
    }
}

// ---------------------------------------------------------------------------
// PUT /v1/multipart/{upload_id}/parts/{part_number}
// ---------------------------------------------------------------------------

pub async fn upload_part(
    id: AuthIdentity,
    state: web::Data<ObjectState>,
    path: web::Path<(String, i32)>,
    body: web::Bytes,
) -> impl Responder {
    if let Err(e) = require_operator_or_admin(&id) {
        return e.error_response();
    }
    let (upload_id, part_number) = path.into_inner();
    let bytes = body.to_vec();
    let st = state.clone();

    let result = db_block(move || -> Result<_, MultipartServiceError> {
        let mut conn = pool_get(&st.pool)?;
        multipart_service::upload_part(&st, &mut conn, &upload_id, part_number, bytes)
    })
    .await;

    match result {
        Ok(r) => {
            let mut resp = HttpResponse::Ok();
            resp.insert_header(("ETag", format!("\"{}\"", r.etag)));
            resp.json(r)
        }
        Err(e) => service_to_response(e),
    }
}

// ---------------------------------------------------------------------------
// POST /v1/multipart/{upload_id}/complete
// ---------------------------------------------------------------------------

pub async fn complete(
    id: AuthIdentity,
    state: web::Data<ObjectState>,
    path: web::Path<String>,
    body: web::Json<CompleteBody>,
) -> impl Responder {
    if let Err(e) = require_operator_or_admin(&id) {
        return e.error_response();
    }
    let upload_id = path.into_inner();
    let parts = body.into_inner().parts;
    let actor = id.user_id;
    let st = state.clone();

    let result = db_block(move || -> Result<_, MultipartServiceError> {
        let mut conn = pool_get(&st.pool)?;
        multipart_service::complete(&st, &mut conn, &upload_id, parts, Some(actor))
    })
    .await;

    match result {
        Ok(r) => {
            let mut resp = HttpResponse::Ok();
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
// DELETE /v1/multipart/{upload_id}
// ---------------------------------------------------------------------------

pub async fn abort(
    id: AuthIdentity,
    state: web::Data<ObjectState>,
    path: web::Path<String>,
) -> impl Responder {
    if let Err(e) = require_operator_or_admin(&id) {
        return e.error_response();
    }
    let upload_id = path.into_inner();
    let st = state.clone();

    let result = db_block(move || -> Result<_, MultipartServiceError> {
        let mut conn = pool_get(&st.pool)?;
        multipart_service::abort(&st, &mut conn, &upload_id)
    })
    .await;

    match result {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(e) => service_to_response(e),
    }
}

// ---------------------------------------------------------------------------
// Route mounting
// ---------------------------------------------------------------------------

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.route("/v1/multipart", web::post().to(initiate))
        .route(
            "/v1/multipart/{upload_id}/parts/{part_number}",
            web::put().to(upload_part),
        )
        .route(
            "/v1/multipart/{upload_id}/complete",
            web::post().to(complete),
        )
        .route("/v1/multipart/{upload_id}", web::delete().to(abort));
}
