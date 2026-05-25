//! HTTP handlers for the bucket APIs.
//!
//! Routes:
//!   * `GET    /v1/buckets`                       — any authenticated caller
//!   * `PUT    /v1/buckets/{name}`                — operator or admin
//!   * `DELETE /v1/buckets/{name}`                — admin (must be empty)
//!   * `PUT    /v1/buckets/{name}/versioning`     — admin
//!   * `PUT    /v1/buckets/{name}/lifecycle`      — admin
//!   * `PUT    /v1/buckets/{name}/quota`          — admin
//!
//! RBAC is enforced explicitly per handler. Authentication itself is
//! provided by the upstream `JwtAuth` / `Signing` middleware via the
//! `AuthIdentity` extractor.

use actix_web::{http::StatusCode, web, HttpResponse, Responder, ResponseError};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::identity::AuthIdentity;
use crate::db::models::{BucketPolicyRow, BucketRow};
use crate::db::DbPool;
use crate::middleware::rbac::{require_admin, require_any, require_operator_or_admin};
use crate::services::bucket_service::{self, BucketServiceError};

// ---------------------------------------------------------------------------
// Response views
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct BucketView {
    pub id: Uuid,
    pub name: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub versioning_state: String,
    pub lifecycle_expire_days: Option<i32>,
    pub quota_bytes: Option<i64>,
    pub used_bytes: i64,
}

impl BucketView {
    fn from_rows(b: BucketRow, p: Option<BucketPolicyRow>) -> Self {
        let (versioning, expire, quota, used) = match p {
            Some(p) => (
                p.versioning_state,
                p.lifecycle_expire_days,
                p.quota_bytes,
                p.used_bytes,
            ),
            None => ("disabled".to_string(), None, None, 0),
        };
        Self {
            id: b.id,
            name: b.name,
            status: b.status,
            created_at: b.created_at,
            versioning_state: versioning,
            lifecycle_expire_days: expire,
            quota_bytes: quota,
            used_bytes: used,
        }
    }
}

// ---------------------------------------------------------------------------
// Request payloads
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct VersioningRequest {
    pub state: String,
}

#[derive(Deserialize)]
pub struct LifecycleRequest {
    pub expire_days: i32,
}

#[derive(Deserialize)]
pub struct QuotaRequest {
    pub quota_bytes: i64,
}

// ---------------------------------------------------------------------------
// Error → HTTP mapping
// ---------------------------------------------------------------------------

fn service_to_response(e: BucketServiceError) -> HttpResponse {
    use BucketServiceError as E;
    let (status, code) = match &e {
        E::InvalidName(_)
        | E::InvalidVersioningState(_)
        | E::InvalidLifecycle
        | E::InvalidQuota => (StatusCode::BAD_REQUEST, "validation_error"),
        E::AlreadyExists(_) => (StatusCode::CONFLICT, "bucket_exists"),
        E::NotFound(_) => (StatusCode::NOT_FOUND, "bucket_not_found"),
        E::NotEmpty => (StatusCode::CONFLICT, "bucket_not_empty"),
        E::Db(_) | E::Pool(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    };
    HttpResponse::build(status).json(serde_json::json!({
        "error": code,
        "message": e.to_string(),
    }))
}

async fn db_block<F, T>(f: F) -> Result<T, BucketServiceError>
where
    F: FnOnce() -> Result<T, BucketServiceError> + Send + 'static,
    T: Send + 'static,
{
    web::block(f)
        .await
        .map_err(|e| BucketServiceError::Pool(format!("blocking task: {e}")))?
}

fn pool_get(
    pool: &DbPool,
) -> Result<crate::db::DbConn, BucketServiceError> {
    pool.get()
        .map_err(|e| BucketServiceError::Pool(e.to_string()))
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

pub async fn list_buckets(
    id: AuthIdentity,
    pool: web::Data<DbPool>,
) -> impl Responder {
    if let Err(e) = require_any(&id) {
        return e.error_response();
    }
    let pool = pool.get_ref().clone();
    let result = db_block(move || -> Result<Vec<BucketView>, BucketServiceError> {
        let mut conn = pool_get(&pool)?;
        let rows = bucket_service::list(&mut conn)?;
        Ok(rows
            .into_iter()
            .map(|(b, p)| BucketView::from_rows(b, p))
            .collect())
    })
    .await;

    match result {
        Ok(list) => HttpResponse::Ok().json(list),
        Err(e) => service_to_response(e),
    }
}

pub async fn create_bucket(
    id: AuthIdentity,
    pool: web::Data<DbPool>,
    path: web::Path<String>,
) -> impl Responder {
    if let Err(e) = require_operator_or_admin(&id) {
        return e.error_response();
    }
    let name = path.into_inner();
    let owner_id = id.user_id;
    let pool = pool.get_ref().clone();

    let result = db_block(move || -> Result<BucketView, BucketServiceError> {
        let mut conn = pool_get(&pool)?;
        let (b, p) = bucket_service::create(&mut conn, &name, owner_id)?;
        Ok(BucketView::from_rows(b, Some(p)))
    })
    .await;

    match result {
        Ok(view) => HttpResponse::Created().json(view),
        Err(e) => service_to_response(e),
    }
}

pub async fn delete_bucket(
    id: AuthIdentity,
    pool: web::Data<DbPool>,
    path: web::Path<String>,
) -> impl Responder {
    if let Err(e) = require_admin(&id) {
        return e.error_response();
    }
    let name = path.into_inner();
    let pool = pool.get_ref().clone();

    let result = db_block(move || -> Result<(), BucketServiceError> {
        let mut conn = pool_get(&pool)?;
        bucket_service::delete(&mut conn, &name)
    })
    .await;

    match result {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(e) => service_to_response(e),
    }
}

pub async fn set_versioning(
    id: AuthIdentity,
    pool: web::Data<DbPool>,
    path: web::Path<String>,
    body: web::Json<VersioningRequest>,
) -> impl Responder {
    if let Err(e) = require_admin(&id) {
        return e.error_response();
    }
    let name = path.into_inner();
    let state = body.into_inner().state;
    let pool = pool.get_ref().clone();

    let result = db_block(move || -> Result<BucketView, BucketServiceError> {
        let mut conn = pool_get(&pool)?;
        let policy = bucket_service::set_versioning(&mut conn, &name, &state)?;
        let bucket = bucket_service::lookup_by_name(&mut conn, &name)?;
        Ok(BucketView::from_rows(bucket, Some(policy)))
    })
    .await;

    match result {
        Ok(view) => HttpResponse::Ok().json(view),
        Err(e) => service_to_response(e),
    }
}

pub async fn set_lifecycle(
    id: AuthIdentity,
    pool: web::Data<DbPool>,
    path: web::Path<String>,
    body: web::Json<LifecycleRequest>,
) -> impl Responder {
    if let Err(e) = require_admin(&id) {
        return e.error_response();
    }
    let name = path.into_inner();
    let expire_days = body.into_inner().expire_days;
    let pool = pool.get_ref().clone();

    let result = db_block(move || -> Result<BucketView, BucketServiceError> {
        let mut conn = pool_get(&pool)?;
        let policy = bucket_service::set_lifecycle(&mut conn, &name, expire_days)?;
        let bucket = bucket_service::lookup_by_name(&mut conn, &name)?;
        Ok(BucketView::from_rows(bucket, Some(policy)))
    })
    .await;

    match result {
        Ok(view) => HttpResponse::Ok().json(view),
        Err(e) => service_to_response(e),
    }
}

pub async fn set_quota(
    id: AuthIdentity,
    pool: web::Data<DbPool>,
    path: web::Path<String>,
    body: web::Json<QuotaRequest>,
) -> impl Responder {
    if let Err(e) = require_admin(&id) {
        return e.error_response();
    }
    let name = path.into_inner();
    let quota = body.into_inner().quota_bytes;
    let pool = pool.get_ref().clone();

    let result = db_block(move || -> Result<BucketView, BucketServiceError> {
        let mut conn = pool_get(&pool)?;
        let policy = bucket_service::set_quota(&mut conn, &name, quota)?;
        let bucket = bucket_service::lookup_by_name(&mut conn, &name)?;
        Ok(BucketView::from_rows(bucket, Some(policy)))
    })
    .await;

    match result {
        Ok(view) => HttpResponse::Ok().json(view),
        Err(e) => service_to_response(e),
    }
}

// ---------------------------------------------------------------------------
// Route mounting
// ---------------------------------------------------------------------------

pub fn configure(cfg: &mut web::ServiceConfig) {
    // Routes are registered individually rather than via web::scope.
    // Reason: an actix `web::scope("/v1/buckets")` exclusively claims
    // every request whose path starts with `/v1/buckets`, returning
    // 404 for sub-paths it doesn't itself route. That would shadow
    // `/v1/buckets/{bucket}/objects` (registered in api/listing.rs)
    // and any future siblings — so we register flat routes here.
    cfg.route("/v1/buckets", web::get().to(list_buckets))
        .route("/v1/buckets/{name}", web::put().to(create_bucket))
        .route("/v1/buckets/{name}", web::delete().to(delete_bucket))
        .route(
            "/v1/buckets/{name}/versioning",
            web::put().to(set_versioning),
        )
        .route(
            "/v1/buckets/{name}/lifecycle",
            web::put().to(set_lifecycle),
        )
        .route("/v1/buckets/{name}/quota", web::put().to(set_quota));
}
