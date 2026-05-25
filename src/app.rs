//! HTTP application wiring.
//!
//! [`AppState`] carries every per-handler state struct + middleware
//! state used by the server. [`run_server`] composes them into the
//! Actix `App` with all middleware (RequestId → Latency → AuditWriter
//! → JwtAuth → Signing → CircuitBreaker → RateLimit → handler) in the
//! intended order, mounts every router, and binds to the requested
//! socket — over rustls when a [`rustls::ServerConfig`] is supplied.

use std::sync::Arc;

use actix_web::{web, App, HttpRequest, HttpResponse, HttpServer, Responder};
use rustls::ServerConfig as RustlsServerConfig;

use crate::api;
use crate::auth;
use crate::auth::api_tokens::TokenState;
use crate::auth::AuthState;
use crate::config::topology::Topology;
use crate::config::AppConfig;
use crate::db::DbPool;
use crate::error::AppError;
use crate::middleware::{
    auth::JwtAuth, circuit_breaker::CircuitBreaker, latency::Latency,
    rate_limit::RateLimit, request_id::RequestIdLayer, signing::Signing,
};
use crate::middleware::{
    circuit_breaker::BreakerState, rate_limit::LimiterState, signing::SigningState,
};
use crate::observability::{
    health::HealthState,
    metrics::{self, MetricsState},
    health,
};
use crate::security::MasterKey;
use crate::services::config_center::ConfigState;
use crate::services::object_service::ObjectState;
use crate::workers::WorkerMetrics;

// ---------------------------------------------------------------------------
// AppState
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct AppState {
    pub pool: DbPool,
    pub jwt_secret: String,
    pub auth: AuthState,
    pub token: TokenState,
    pub object: ObjectState,
    pub config: ConfigState,
    pub metrics: MetricsState,
    pub health: HealthState,
    pub signing: SigningState,
    pub rate_limit: LimiterState,
    pub circuit_breaker: BreakerState,
    pub worker_metrics: WorkerMetrics,
    pub max_payload_bytes: usize,
}

impl AppState {
    pub fn from_config(
        pool: DbPool,
        app_cfg: &AppConfig,
        topology: Topology,
        master_key: Arc<MasterKey>,
    ) -> Result<Self, AppError> {
        let jwt_secret = app_cfg
            .resolve_jwt_secret()
            .map_err(|e| AppError::internal(e.to_string()))?;
        let auth = AuthState::from_config(pool.clone(), app_cfg)
            .map_err(|e| AppError::internal(e.to_string()))?;
        let token = TokenState::from_config(pool.clone(), app_cfg, master_key.clone())
            .map_err(|e| AppError::internal(e.to_string()))?;
        let object = ObjectState::new(pool.clone(), app_cfg, topology.clone());
        let config = ConfigState::with_master_key(pool.clone(), master_key.clone());
        let worker_metrics = WorkerMetrics::default();
        let metrics = MetricsState::new(pool.clone(), worker_metrics.clone())
            .map_err(|e| AppError::internal(e.to_string()))?;
        let health = HealthState::new(pool.clone(), topology.clone());
        let signing = SigningState::new(pool.clone(), master_key.clone());
        let rate_limit = LimiterState::from_config(app_cfg);
        let circuit_breaker = BreakerState::from_config(app_cfg);
        let max_payload_bytes = app_cfg.limits.max_object_bytes as usize;

        Ok(Self {
            pool,
            jwt_secret,
            auth,
            token,
            object,
            config,
            metrics,
            health,
            signing,
            rate_limit,
            circuit_breaker,
            worker_metrics,
            max_payload_bytes,
        })
    }
}

// ---------------------------------------------------------------------------
// Default 404 handler — emits the uniform error envelope
// ---------------------------------------------------------------------------

async fn default_404(req: HttpRequest) -> impl Responder {
    let err = AppError::not_found(req.path()).with_request(&req);
    HttpResponse::build(err.code.status()).json(err.envelope())
}

// ---------------------------------------------------------------------------
// Server entry point
// ---------------------------------------------------------------------------

pub async fn run_server(
    state: AppState,
    host: String,
    port: u16,
    tls: Option<RustlsServerConfig>,
) -> std::io::Result<()> {
    let factory_state = state.clone();

    let server = HttpServer::new(move || {
        let s = factory_state.clone();
        let max_payload = s.max_payload_bytes;

        App::new()
            // Innermost wraps run last on requests. The chain on the
            // request side is: RequestId → Latency → AuditWriter →
            // JwtAuth → Signing → CircuitBreaker → RateLimit → handler.
            .wrap(RateLimit::new(s.rate_limit.clone()))
            .wrap(CircuitBreaker::new(s.circuit_breaker.clone()))
            .wrap(Signing::new(s.signing.clone()))
            .wrap(JwtAuth::new(s.jwt_secret.clone()))
            .wrap(api::audit::AuditWriter::new(s.pool.clone()))
            .wrap(Latency::new(s.metrics.metrics.clone()))
            .wrap(RequestIdLayer)
            // Shared per-handler state.
            .app_data(web::Data::new(s.auth.clone()))
            .app_data(web::Data::new(s.token.clone()))
            .app_data(web::Data::new(s.object.clone()))
            .app_data(web::Data::new(s.config.clone()))
            .app_data(web::Data::new(s.metrics.clone()))
            .app_data(web::Data::new(s.health.clone()))
            .app_data(web::Data::new(s.pool.clone()))
            .app_data(web::PayloadConfig::new(max_payload))
            .app_data(web::JsonConfig::default().limit(8 * 1024 * 1024))
            // Routers.
            .configure(auth::configure)
            .configure(api::buckets::configure)
            .configure(api::objects::configure)
            .configure(api::listing::configure)
            .configure(api::multipart::configure)
            .configure(api::versions::configure)
            .configure(api::batch::configure)
            .configure(api::admin_config::configure)
            .configure(api::audit::configure)
            .configure(metrics::configure)
            .configure(health::configure)
            .default_service(web::to(default_404))
    });

    let bound = match tls {
        Some(cfg) => server.bind_rustls_0_22((host.as_str(), port), cfg)?,
        None => server.bind((host.as_str(), port))?,
    };
    bound.run().await
}
