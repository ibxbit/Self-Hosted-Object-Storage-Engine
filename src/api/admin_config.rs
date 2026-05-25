//! Admin endpoints for the system configuration center.
//!
//! All routes are admin-only.
//!
//!   * `GET    /v1/admin/config`                     — list every entry
//!   * `PUT    /v1/admin/config/{key}`               — upsert a value
//!   * `DELETE /v1/admin/config/{key}`               — remove an entry
//!   * `GET    /v1/admin/storage/nodes`              — list shard nodes
//!   * `POST   /v1/admin/storage/nodes`              — add / update a node
//!   * `DELETE /v1/admin/storage/nodes/{node_id}`    — soft-remove a node
//!   * `GET    /v1/admin/jobs`                       — list scheduled jobs
//!   * `PUT    /v1/admin/jobs/{name}`                — upsert a job
//!   * `DELETE /v1/admin/jobs/{name}`                — delete a job

use std::path::PathBuf;

use actix_web::{http::StatusCode, web, HttpResponse, Responder, ResponseError};
use serde::Deserialize;

use crate::auth::identity::AuthIdentity;
use crate::middleware::rbac::require_admin;
use crate::services::config_center::{
    self, ConfigError, ConfigState, JobDefinition, ReloadEvent,
};

// ---------------------------------------------------------------------------
// Request bodies
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct ConfigUpsertBody {
    pub value: String,
    #[serde(default)]
    pub encrypted: bool,
}

#[derive(Debug, Deserialize)]
pub struct AddNodeBody {
    pub node_id: String,
    pub zone: String,
    pub mount_path: PathBuf,
    pub capacity_bytes: i64,
    #[serde(default)]
    pub rebalance: bool,
}

#[derive(Debug, Deserialize)]
pub struct RemoveNodeQuery {
    #[serde(default)]
    pub rebalance: bool,
}

#[derive(Debug, Deserialize)]
pub struct JobUpsertBody {
    pub interval_seconds: u64,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

// ---------------------------------------------------------------------------
// Error → HTTP mapping
// ---------------------------------------------------------------------------

fn config_to_response(e: ConfigError) -> HttpResponse {
    let (status, code) = match &e {
        ConfigError::Invalid { .. } => (StatusCode::BAD_REQUEST, "validation_error"),
        ConfigError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
        ConfigError::Crypto { .. }
        | ConfigError::Db(_)
        | ConfigError::Pool(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    };
    HttpResponse::build(status).json(serde_json::json!({
        "error": code,
        "message": e.to_string(),
    }))
}

fn pool_get(pool: &crate::db::DbPool) -> Result<crate::db::DbConn, ConfigError> {
    pool.get().map_err(|e| ConfigError::Pool(e.to_string()))
}

async fn db_block<F, T>(f: F) -> Result<T, ConfigError>
where
    F: FnOnce() -> Result<T, ConfigError> + Send + 'static,
    T: Send + 'static,
{
    web::block(f)
        .await
        .map_err(|e| ConfigError::Pool(format!("blocking task: {e}")))?
}

// ---------------------------------------------------------------------------
// /v1/admin/config
// ---------------------------------------------------------------------------

pub async fn list_config(
    id: AuthIdentity,
    state: web::Data<ConfigState>,
) -> impl Responder {
    if let Err(e) = require_admin(&id) {
        return e.error_response();
    }
    let pool = state.pool.clone();
    let result = db_block(move || -> Result<_, ConfigError> {
        let mut conn = pool_get(&pool)?;
        config_center::list_all(&mut conn)
    })
    .await;
    match result {
        Ok(entries) => HttpResponse::Ok().json(entries),
        Err(e) => config_to_response(e),
    }
}

pub async fn upsert_config(
    id: AuthIdentity,
    state: web::Data<ConfigState>,
    path: web::Path<String>,
    body: web::Json<ConfigUpsertBody>,
) -> impl Responder {
    if let Err(e) = require_admin(&id) {
        return e.error_response();
    }
    let key = path.into_inner();
    let payload = body.into_inner();
    let actor = id.user_id;
    let pool = state.pool.clone();
    let key_for_block = key.clone();
    let master_key = state.master_key.clone();

    let result = db_block(move || -> Result<_, ConfigError> {
        let mut conn = pool_get(&pool)?;
        config_center::upsert(
            &mut conn,
            &key_for_block,
            &payload.value,
            payload.encrypted,
            Some(actor),
            master_key.as_deref(),
        )
    })
    .await;

    match result {
        Ok(entry) => {
            state.bus.publish(ReloadEvent::ConfigChanged { key });
            HttpResponse::Ok().json(entry)
        }
        Err(e) => config_to_response(e),
    }
}

pub async fn delete_config(
    id: AuthIdentity,
    state: web::Data<ConfigState>,
    path: web::Path<String>,
) -> impl Responder {
    if let Err(e) = require_admin(&id) {
        return e.error_response();
    }
    let key = path.into_inner();
    let pool = state.pool.clone();
    let key_for_block = key.clone();
    let result = db_block(move || -> Result<bool, ConfigError> {
        let mut conn = pool_get(&pool)?;
        config_center::delete(&mut conn, &key_for_block)
    })
    .await;

    match result {
        Ok(true) => {
            state.bus.publish(ReloadEvent::ConfigDeleted { key });
            HttpResponse::NoContent().finish()
        }
        Ok(false) => config_to_response(ConfigError::NotFound(key)),
        Err(e) => config_to_response(e),
    }
}

// ---------------------------------------------------------------------------
// /v1/admin/storage/nodes
// ---------------------------------------------------------------------------

pub async fn list_nodes(
    id: AuthIdentity,
    state: web::Data<ConfigState>,
) -> impl Responder {
    if let Err(e) = require_admin(&id) {
        return e.error_response();
    }
    let pool = state.pool.clone();
    let result = db_block(move || -> Result<_, ConfigError> {
        let mut conn = pool_get(&pool)?;
        config_center::list_nodes(&mut conn)
    })
    .await;
    match result {
        Ok(nodes) => HttpResponse::Ok().json(nodes),
        Err(e) => config_to_response(e),
    }
}

pub async fn add_node(
    id: AuthIdentity,
    state: web::Data<ConfigState>,
    body: web::Json<AddNodeBody>,
) -> impl Responder {
    if let Err(e) = require_admin(&id) {
        return e.error_response();
    }
    let payload = body.into_inner();
    let actor = id.user_id;
    let pool = state.pool.clone();
    let node_id_clone = payload.node_id.clone();
    let rebalance = payload.rebalance;

    let result = db_block(move || -> Result<_, ConfigError> {
        let mut conn = pool_get(&pool)?;
        config_center::add_node(
            &mut conn,
            &payload.node_id,
            &payload.zone,
            &payload.mount_path,
            payload.capacity_bytes,
            payload.rebalance,
            Some(actor),
        )
    })
    .await;

    match result {
        Ok(view) => {
            state
                .bus
                .publish(ReloadEvent::NodeAdded { node_id: node_id_clone });
            if rebalance {
                state.bus.publish(ReloadEvent::RebalanceRequested);
            }
            HttpResponse::Created().json(view)
        }
        Err(e) => config_to_response(e),
    }
}

pub async fn remove_node(
    id: AuthIdentity,
    state: web::Data<ConfigState>,
    path: web::Path<String>,
    query: web::Query<RemoveNodeQuery>,
) -> impl Responder {
    if let Err(e) = require_admin(&id) {
        return e.error_response();
    }
    let node_id = path.into_inner();
    let rebalance = query.into_inner().rebalance;
    let actor = id.user_id;
    let pool = state.pool.clone();
    let node_id_clone = node_id.clone();

    let result = db_block(move || -> Result<bool, ConfigError> {
        let mut conn = pool_get(&pool)?;
        config_center::remove_node(&mut conn, &node_id_clone, rebalance, Some(actor))
    })
    .await;

    match result {
        Ok(true) => {
            state
                .bus
                .publish(ReloadEvent::NodeRemoved { node_id });
            if rebalance {
                state.bus.publish(ReloadEvent::RebalanceRequested);
            }
            HttpResponse::NoContent().finish()
        }
        Ok(false) => HttpResponse::NotFound().json(serde_json::json!({
            "error": "node_not_found",
            "message": format!("no shard node with id '{node_id}'"),
        })),
        Err(e) => config_to_response(e),
    }
}

// ---------------------------------------------------------------------------
// /v1/admin/jobs
// ---------------------------------------------------------------------------

pub async fn list_jobs(
    id: AuthIdentity,
    state: web::Data<ConfigState>,
) -> impl Responder {
    if let Err(e) = require_admin(&id) {
        return e.error_response();
    }
    let pool = state.pool.clone();
    let result = db_block(move || -> Result<_, ConfigError> {
        let mut conn = pool_get(&pool)?;
        config_center::list_jobs(&mut conn)
    })
    .await;
    match result {
        Ok(jobs) => HttpResponse::Ok().json(jobs),
        Err(e) => config_to_response(e),
    }
}

pub async fn upsert_job(
    id: AuthIdentity,
    state: web::Data<ConfigState>,
    path: web::Path<String>,
    body: web::Json<JobUpsertBody>,
) -> impl Responder {
    if let Err(e) = require_admin(&id) {
        return e.error_response();
    }
    let name = path.into_inner();
    let payload = body.into_inner();
    let actor = id.user_id;
    let pool = state.pool.clone();
    let name_clone = name.clone();

    let result = db_block(move || -> Result<_, ConfigError> {
        let mut conn = pool_get(&pool)?;
        let def = JobDefinition {
            name: name_clone,
            interval_seconds: payload.interval_seconds,
            enabled: payload.enabled,
        };
        config_center::upsert_job(&mut conn, &def, Some(actor))
    })
    .await;

    match result {
        Ok(def) => {
            state.bus.publish(ReloadEvent::JobChanged { name });
            HttpResponse::Ok().json(def)
        }
        Err(e) => config_to_response(e),
    }
}

pub async fn delete_job(
    id: AuthIdentity,
    state: web::Data<ConfigState>,
    path: web::Path<String>,
) -> impl Responder {
    if let Err(e) = require_admin(&id) {
        return e.error_response();
    }
    let name = path.into_inner();
    let pool = state.pool.clone();
    let name_clone = name.clone();
    let result = db_block(move || -> Result<bool, ConfigError> {
        let mut conn = pool_get(&pool)?;
        config_center::delete_job(&mut conn, &name_clone)
    })
    .await;

    match result {
        Ok(true) => {
            state.bus.publish(ReloadEvent::JobDeleted { name });
            HttpResponse::NoContent().finish()
        }
        Ok(false) => HttpResponse::NotFound().json(serde_json::json!({
            "error": "job_not_found",
            "message": format!("no job named '{name}'"),
        })),
        Err(e) => config_to_response(e),
    }
}

// ---------------------------------------------------------------------------
// Route mounting
// ---------------------------------------------------------------------------

pub fn configure(cfg: &mut web::ServiceConfig) {
    // Routes are registered flat instead of via web::scope. An actix
    // `web::scope("/v1/admin")` exclusively claims every request whose
    // path starts with `/v1/admin`, returning 404 for sub-paths it
    // doesn't itself route. That would shadow `/v1/admin/audit*`
    // (registered in api/audit.rs) and `/v1/admin/users*` (registered
    // in auth/handlers.rs). Flat registration lets each module own
    // its own subtree.
    cfg.route("/v1/admin/config", web::get().to(list_config))
        .route("/v1/admin/config/{key}", web::put().to(upsert_config))
        .route("/v1/admin/config/{key}", web::delete().to(delete_config))
        .route("/v1/admin/storage/nodes", web::get().to(list_nodes))
        .route("/v1/admin/storage/nodes", web::post().to(add_node))
        .route(
            "/v1/admin/storage/nodes/{node_id}",
            web::delete().to(remove_node),
        )
        .route("/v1/admin/jobs", web::get().to(list_jobs))
        .route("/v1/admin/jobs/{name}", web::put().to(upsert_job))
        .route("/v1/admin/jobs/{name}", web::delete().to(delete_job));
}
