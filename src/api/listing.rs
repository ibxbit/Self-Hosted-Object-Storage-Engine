//! `GET /v1/buckets/{bucket}/objects` — paginated, prefix/delimiter
//! filtered listing with continuation tokens. Mirrors the S3
//! ListObjectsV2 surface.

use actix_web::{http::StatusCode, web, HttpResponse, Responder, ResponseError};
use serde::Deserialize;

use crate::auth::identity::AuthIdentity;
use crate::db::DbPool;
use crate::middleware::rbac::require_any;
use crate::services::bucket_service::BucketServiceError;
use crate::services::listing_service::{self, ListingError, MAX_KEYS_LIMIT};
use crate::services::object_service::ObjectState;

#[derive(Debug, Deserialize)]
pub struct ListQueryParams {
    /// S3-compatibility marker. Accepted for any value — we always run
    /// the V2-style listing.
    #[serde(rename = "list-type", default)]
    pub list_type: Option<u32>,
    pub prefix: Option<String>,
    pub delimiter: Option<String>,
    #[serde(rename = "max-keys", default)]
    pub max_keys: Option<usize>,
    #[serde(rename = "continuation-token", default)]
    pub continuation_token: Option<String>,
}

fn pool_get(pool: &DbPool) -> Result<crate::db::DbConn, ListingError> {
    pool.get().map_err(|e| ListingError::Pool(e.to_string()))
}

async fn db_block<F, T>(f: F) -> Result<T, ListingError>
where
    F: FnOnce() -> Result<T, ListingError> + Send + 'static,
    T: Send + 'static,
{
    web::block(f)
        .await
        .map_err(|e| ListingError::Pool(format!("blocking task: {e}")))?
}

fn listing_to_response(e: ListingError) -> HttpResponse {
    let (status, code) = match &e {
        ListingError::Bucket(BucketServiceError::NotFound(_)) => {
            (StatusCode::NOT_FOUND, "bucket_not_found")
        }
        ListingError::Bucket(_) => (StatusCode::BAD_REQUEST, "bucket_error"),
        ListingError::InvalidToken(_) => {
            (StatusCode::BAD_REQUEST, "invalid_continuation_token")
        }
        ListingError::Db(_) | ListingError::Pool(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    };
    HttpResponse::build(status).json(serde_json::json!({
        "error": code,
        "message": e.to_string(),
    }))
}

pub async fn list_objects(
    id: AuthIdentity,
    state: web::Data<ObjectState>,
    path: web::Path<String>,
    query: web::Query<ListQueryParams>,
) -> impl Responder {
    if let Err(e) = require_any(&id) {
        return e.error_response();
    }
    let bucket_name = path.into_inner();
    let q = query.into_inner();
    let max_keys = q.max_keys.unwrap_or(MAX_KEYS_LIMIT);
    let pool = state.pool.clone();

    let result = db_block(move || -> Result<_, ListingError> {
        let mut conn = pool_get(&pool)?;
        listing_service::list(
            &mut conn,
            &bucket_name,
            q.prefix.as_deref(),
            q.delimiter.as_deref(),
            max_keys,
            q.continuation_token.as_deref(),
        )
    })
    .await;

    match result {
        Ok(r) => HttpResponse::Ok().json(r),
        Err(e) => listing_to_response(e),
    }
}

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.route(
        "/v1/buckets/{bucket}/objects",
        web::get().to(list_objects),
    );
}
