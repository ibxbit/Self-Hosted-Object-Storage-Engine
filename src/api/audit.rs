//! Admin-only audit and change-history endpoints, plus the audit
//! writer middleware that records every (non-observability) request.

use std::rc::Rc;

use actix_web::dev::{
    forward_ready, Service, ServiceRequest, ServiceResponse, Transform,
};
use actix_web::{
    http::StatusCode, web, Error, HttpMessage, HttpResponse, Responder, ResponseError,
};
use chrono::{DateTime, Utc};
use futures::future::{ok, LocalBoxFuture, Ready};
use serde::Deserialize;
use uuid::Uuid;

use crate::auth::identity::AuthIdentity;
use crate::db::DbPool;
use crate::middleware::auth::VerifiedJwt;
use crate::middleware::rbac::require_admin;
use crate::middleware::signing::VerifiedSigning;
use crate::services::audit::{self, AuditError, AuditFilter, AuditWrite};

// ---------------------------------------------------------------------------
// Audit writer middleware
// ---------------------------------------------------------------------------

pub struct AuditWriter {
    pool: Rc<DbPool>,
}

impl AuditWriter {
    pub fn new(pool: DbPool) -> Self {
        Self {
            pool: Rc::new(pool),
        }
    }
}

impl<S, B> Transform<S, ServiceRequest> for AuditWriter
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Transform = AuditWriterMiddleware<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ok(AuditWriterMiddleware {
            service: Rc::new(service),
            pool: self.pool.clone(),
        })
    }
}

pub struct AuditWriterMiddleware<S> {
    service: Rc<S>,
    pool: Rc<DbPool>,
}

impl<S, B> Service<ServiceRequest> for AuditWriterMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let svc = self.service.clone();
        let pool = self.pool.clone();

        let path = req.path().to_string();
        let method = req.method().as_str().to_string();
        let request_id = req
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let skip = should_skip(&path);

        Box::pin(async move {
            let res = svc.call(req).await?;
            if !skip {
                // Extract the actor identity AFTER the inner service
                // chain has run — the JwtAuth / Signing middleware
                // populate `VerifiedJwt` / `VerifiedSigning` in the
                // request extensions only at that point. Reading the
                // extensions before `svc.call` (the previous design)
                // always returned None for role/actor_user_id, so
                // every audit row was un-attributed.
                let (actor_user_id, actor_token_id, role) =
                    extract_actor_from_response(&res);
                let status = res.status().as_u16().to_string();
                let resource_type = derive_resource_type(&path);
                let entry = AuditWrite {
                    actor_user_id,
                    actor_token_id,
                    role,
                    action: method,
                    resource_type,
                    resource_id: Some(path),
                    status,
                    request_id,
                    details: serde_json::json!({}),
                };
                let pool = (*pool).clone();
                tokio::task::spawn_blocking(move || {
                    if let Ok(mut conn) = pool.get() {
                        let _ = audit::record(&mut conn, &entry);
                    }
                });
            }
            Ok(res)
        })
    }
}

fn extract_actor_from_response<B>(
    res: &ServiceResponse<B>,
) -> (Option<Uuid>, Option<Uuid>, Option<String>) {
    let req = res.request();
    let ext = req.extensions();
    let user_id = ext.get::<VerifiedJwt>().map(|j| j.user_id);
    let token_id = ext.get::<VerifiedSigning>().map(|s| s.token_id);
    let role = ext
        .get::<VerifiedJwt>()
        .map(|j| j.role.clone())
        .or_else(|| ext.get::<VerifiedSigning>().map(|s| s.role.clone()));
    (user_id, token_id, role)
}

fn should_skip(path: &str) -> bool {
    // Observability endpoints + the audit-read endpoints themselves.
    // Auditing audit-list reads creates a feedback loop that breaks
    // pagination consistency (each `GET /v1/admin/audit?...` would
    // insert a new row, shifting subsequent paginated reads).
    path == "/metrics"
        || path == "/healthz"
        || path == "/"
        || path == "/v1/admin/audit"
        || path.starts_with("/v1/admin/audit/")
}

fn derive_resource_type(path: &str) -> String {
    if path.starts_with("/v1/buckets") {
        "bucket".into()
    } else if path.starts_with("/v1/objects") {
        "object".into()
    } else if path.starts_with("/v1/object-versions") {
        "object_version".into()
    } else if path.starts_with("/v1/multipart") {
        "multipart".into()
    } else if path.starts_with("/v1/batch") {
        "batch".into()
    } else if path.starts_with("/v1/auth") {
        "auth".into()
    } else if path.starts_with("/v1/admin/users") {
        "user".into()
    } else if path.starts_with("/v1/admin/audit") {
        "audit".into()
    } else if path.starts_with("/v1/admin/jobs") {
        "job".into()
    } else if path.starts_with("/v1/admin/storage") {
        "storage".into()
    } else if path.starts_with("/v1/admin/config") {
        "config".into()
    } else if path.starts_with("/v1/admin") {
        "admin".into()
    } else if path.starts_with("/v1/tokens") {
        "api_token".into()
    } else {
        "other".into()
    }
}

// ---------------------------------------------------------------------------
// Read endpoints
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct AuditQueryParams {
    pub bucket: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub actor: Option<Uuid>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
}

fn audit_to_response(e: AuditError) -> HttpResponse {
    let (status, code) = match &e {
        AuditError::BucketNotFound(_) => (StatusCode::NOT_FOUND, "bucket_not_found"),
        AuditError::Db(_) | AuditError::Pool(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    };
    HttpResponse::build(status).json(serde_json::json!({
        "error": code,
        "message": e.to_string(),
    }))
}

fn pool_get(pool: &DbPool) -> Result<crate::db::DbConn, AuditError> {
    pool.get().map_err(|e| AuditError::Pool(e.to_string()))
}

async fn db_block<F, T>(f: F) -> Result<T, AuditError>
where
    F: FnOnce() -> Result<T, AuditError> + Send + 'static,
    T: Send + 'static,
{
    web::block(f)
        .await
        .map_err(|e| AuditError::Pool(format!("blocking task: {e}")))?
}

pub async fn list_audit(
    id: AuthIdentity,
    pool: web::Data<DbPool>,
    query: web::Query<AuditQueryParams>,
) -> impl Responder {
    if let Err(e) = require_admin(&id) {
        return e.error_response();
    }
    let q = query.into_inner();
    let pool = pool.get_ref().clone();

    let result = db_block(move || -> Result<_, AuditError> {
        let mut conn = pool_get(&pool)?;
        let filter = AuditFilter {
            bucket: q.bucket,
            from: q.from,
            to: q.to,
            actor: q.actor,
            limit: q.limit.unwrap_or(100),
            offset: q.offset.unwrap_or(0),
        };
        let entries = audit::list(&mut conn, &filter)?;
        let next_offset = filter.offset + entries.len() as i64;
        Ok(serde_json::json!({
            "limit": filter.limit,
            "offset": filter.offset,
            "count": entries.len(),
            "next_offset": next_offset,
            "entries": entries,
        }))
    })
    .await;

    match result {
        Ok(v) => HttpResponse::Ok().json(v),
        Err(e) => audit_to_response(e),
    }
}

pub async fn list_changes(
    id: AuthIdentity,
    pool: web::Data<DbPool>,
    path: web::Path<Uuid>,
) -> impl Responder {
    if let Err(e) = require_admin(&id) {
        return e.error_response();
    }
    let object_id = path.into_inner();
    let pool = pool.get_ref().clone();

    let result = db_block(move || -> Result<_, AuditError> {
        let mut conn = pool_get(&pool)?;
        audit::list_changes(&mut conn, object_id)
    })
    .await;

    match result {
        Ok(entries) => HttpResponse::Ok().json(serde_json::json!({
            "object_id": object_id,
            "count": entries.len(),
            "entries": entries,
        })),
        Err(e) => audit_to_response(e),
    }
}

// ---------------------------------------------------------------------------
// Route mounting
// ---------------------------------------------------------------------------

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.route("/v1/admin/audit", web::get().to(list_audit))
        .route(
            "/v1/admin/audit/objects/{object_id}/changes",
            web::get().to(list_changes),
        );
}

#[cfg(test)]
mod middleware_tests {
    use super::{derive_resource_type, should_skip};

    #[test]
    fn skip_observability_and_self_endpoints() {
        assert!(should_skip("/healthz"));
        assert!(should_skip("/metrics"));
        assert!(should_skip("/"));
        // The audit-read endpoints skip themselves so paginated
        // reads do not insert rows that shift subsequent pages.
        assert!(should_skip("/v1/admin/audit"));
        assert!(should_skip(
            "/v1/admin/audit/objects/00000000-0000-0000-0000-000000000000/changes"
        ));
        // Non-audit endpoints still get audited.
        assert!(!should_skip("/v1/buckets"));
        assert!(!should_skip("/v1/admin/users"));
    }

    #[test]
    fn resource_type_classifier_buckets_correctly() {
        assert_eq!(derive_resource_type("/v1/buckets/a"), "bucket");
        assert_eq!(derive_resource_type("/v1/objects/a/b"), "object");
        assert_eq!(derive_resource_type("/v1/object-versions/x"), "object_version");
        assert_eq!(derive_resource_type("/v1/multipart"), "multipart");
        assert_eq!(derive_resource_type("/v1/batch/b/delete"), "batch");
        assert_eq!(derive_resource_type("/v1/auth/login"), "auth");
        assert_eq!(derive_resource_type("/v1/admin/users"), "user");
        assert_eq!(derive_resource_type("/v1/admin/audit"), "audit");
        assert_eq!(derive_resource_type("/v1/admin/jobs/x"), "job");
        assert_eq!(derive_resource_type("/v1/admin/storage/nodes"), "storage");
        assert_eq!(derive_resource_type("/v1/admin/config/k"), "config");
        assert_eq!(derive_resource_type("/v1/admin/something-else"), "admin");
        assert_eq!(derive_resource_type("/v1/tokens"), "api_token");
        assert_eq!(derive_resource_type("/random/url"), "other");
    }
}
