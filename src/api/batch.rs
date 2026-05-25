//! Batch operation HTTP handlers.
//!
//! Routes:
//!   * `POST /v1/batch/{bucket}/delete` (operator/admin) — body
//!     `{ "items": [{ "key": "...", "version_id": "..." }, …] }`
//!     ≤ 1000 entries.
//!   * `POST /v1/batch/{bucket}/head`   (any authenticated)  — body
//!     `{ "keys": ["k1", "k2", …] }` ≤ 500 entries.
//!
//! Both endpoints return 200 OK with a per-item outcome list (partial
//! success is the norm). The cap is enforced **before** any DB I/O.

use actix_web::{http::StatusCode, web, HttpResponse, Responder, ResponseError};
use serde::Deserialize;

use crate::auth::identity::AuthIdentity;
use crate::db::DbPool;
use crate::middleware::rbac::{require_any, require_operator_or_admin};
use crate::services::batch_service::{
    self, BatchServiceError, DeleteItem, DeleteOutcome, HeadOutcome,
};
use crate::services::bucket_service::BucketServiceError;
use crate::services::object_service::ObjectState;

// ---------------------------------------------------------------------------
// Request bodies
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct BatchDeleteBody {
    pub items: Vec<DeleteItem>,
}

#[derive(Debug, Deserialize)]
pub struct BatchHeadBody {
    pub keys: Vec<String>,
}

// ---------------------------------------------------------------------------
// Error → HTTP mapping
// ---------------------------------------------------------------------------

fn batch_to_response(e: BatchServiceError) -> HttpResponse {
    let (status, code) = match &e {
        BatchServiceError::EmptyList => (StatusCode::BAD_REQUEST, "empty_list"),
        BatchServiceError::TooManyItems { .. } => {
            (StatusCode::BAD_REQUEST, "too_many_items")
        }
        BatchServiceError::Bucket(BucketServiceError::NotFound(_)) => {
            (StatusCode::NOT_FOUND, "bucket_not_found")
        }
        BatchServiceError::Bucket(_) => (StatusCode::BAD_REQUEST, "bucket_error"),
        BatchServiceError::Db(_) | BatchServiceError::Pool(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    };
    HttpResponse::build(status).json(serde_json::json!({
        "error": code,
        "message": e.to_string(),
    }))
}

fn pool_get(pool: &DbPool) -> Result<crate::db::DbConn, BatchServiceError> {
    pool.get().map_err(|e| BatchServiceError::Pool(e.to_string()))
}

async fn db_block<F, T>(f: F) -> Result<T, BatchServiceError>
where
    F: FnOnce() -> Result<T, BatchServiceError> + Send + 'static,
    T: Send + 'static,
{
    web::block(f)
        .await
        .map_err(|e| BatchServiceError::Pool(format!("blocking task: {e}")))?
}

// ---------------------------------------------------------------------------
// POST /v1/batch/{bucket}/delete
// ---------------------------------------------------------------------------

pub async fn batch_delete(
    id: AuthIdentity,
    state: web::Data<ObjectState>,
    path: web::Path<String>,
    body: web::Json<BatchDeleteBody>,
) -> impl Responder {
    if let Err(e) = require_operator_or_admin(&id) {
        return e.error_response();
    }
    let bucket = path.into_inner();
    let items = body.into_inner().items;
    let actor = id.user_id;
    let st = state.clone();

    let result = db_block(move || -> Result<Vec<DeleteOutcome>, BatchServiceError> {
        let mut conn = pool_get(&st.pool)?;
        batch_service::batch_delete(&st, &mut conn, &bucket, items, Some(actor))
    })
    .await;

    match result {
        Ok(results) => {
            let total = results.len();
            let succeeded = results.iter().filter(|o| o.status == "deleted").count();
            HttpResponse::Ok().json(serde_json::json!({
                "total": total,
                "succeeded": succeeded,
                "failed": total - succeeded,
                "results": results,
            }))
        }
        Err(e) => batch_to_response(e),
    }
}

// ---------------------------------------------------------------------------
// POST /v1/batch/{bucket}/head
// ---------------------------------------------------------------------------

pub async fn batch_head(
    id: AuthIdentity,
    state: web::Data<ObjectState>,
    path: web::Path<String>,
    body: web::Json<BatchHeadBody>,
) -> impl Responder {
    if let Err(e) = require_any(&id) {
        return e.error_response();
    }
    let bucket = path.into_inner();
    let keys = body.into_inner().keys;
    let st = state.clone();

    let result = db_block(move || -> Result<Vec<HeadOutcome>, BatchServiceError> {
        let mut conn = pool_get(&st.pool)?;
        batch_service::batch_head(&st, &mut conn, &bucket, keys)
    })
    .await;

    match result {
        Ok(results) => {
            let total = results.len();
            let succeeded = results.iter().filter(|o| o.status == "ok").count();
            HttpResponse::Ok().json(serde_json::json!({
                "total": total,
                "succeeded": succeeded,
                "failed": total - succeeded,
                "results": results,
            }))
        }
        Err(e) => batch_to_response(e),
    }
}

// ---------------------------------------------------------------------------
// Route mounting
// ---------------------------------------------------------------------------

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.route("/v1/batch/{bucket}/delete", web::post().to(batch_delete))
        .route("/v1/batch/{bucket}/head", web::post().to(batch_head));
}
