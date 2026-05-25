//! Authentication module: passwords, JWT, lockout, and HTTP handlers.

pub mod api_tokens;
pub mod handlers;
pub mod hmac;
pub mod identity;
pub mod jwt;
pub mod lockout;
pub mod passwords;

use actix_web::web;

use crate::config::AppConfig;
use crate::db::DbPool;

pub use jwt::{decode_token, issue_access_token, Claims, JwtError};
pub use lockout::{FailureOutcome, LockoutPolicy};
pub use passwords::{hash_password, verify_password, PasswordError};

/// Shared state injected into auth handlers via Actix `web::Data`.
#[derive(Clone)]
pub struct AuthState {
    pub pool: DbPool,
    pub jwt_secret: String,
    pub jwt_ttl_seconds: u64,
    pub refresh_ttl_seconds: u64,
    pub lockout_threshold: u32,
    pub lockout_duration_seconds: u64,
}

impl AuthState {
    /// Build the shared state from the resolved [`AppConfig`] + DB pool.
    pub fn from_config(
        pool: DbPool,
        cfg: &AppConfig,
    ) -> Result<Self, crate::config::ConfigError> {
        Ok(Self {
            pool,
            jwt_secret: cfg.resolve_jwt_secret()?,
            jwt_ttl_seconds: cfg.auth.jwt_ttl_seconds,
            refresh_ttl_seconds: cfg.auth.refresh_ttl_seconds,
            lockout_threshold: cfg.auth.lockout_threshold,
            lockout_duration_seconds: cfg.auth.lockout_duration_seconds,
        })
    }
}

/// Mount the auth routes under their configured paths.
pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/v1/auth")
            .route("/login", web::post().to(handlers::login_handler))
            .route("/refresh", web::post().to(handlers::refresh_handler))
            .route("/logout", web::post().to(handlers::logout_handler)),
    )
    .service(
        web::scope("/v1/admin/users")
            .route("", web::post().to(handlers::create_user_handler))
            .route("/{id}/role", web::put().to(handlers::set_role_handler))
            .route(
                "/{id}/disable",
                web::post().to(handlers::disable_user_handler),
            ),
    );
    api_tokens::configure(cfg);
}
