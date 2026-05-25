//! API token management endpoints.
//!
//! Each user can hold up to `auth.api_tokens_per_user_max` (default 10)
//! active token pairs. Secrets are encrypted at rest with AES-256-GCM
//! and returned in plaintext exactly once at creation time.

use std::sync::Arc;

use actix_web::{http::StatusCode, web, HttpResponse, Responder};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use diesel::dsl::count_star;
use diesel::prelude::*;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::auth::identity::AuthIdentity;
use crate::config::{AppConfig, ConfigError};
use crate::db::models::{ApiTokenRow, NewApiToken};
use crate::db::schema::api_tokens;
use crate::db::DbPool;
use crate::security::{encrypt_split, MasterKey};

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct TokenState {
    pub pool: DbPool,
    pub jwt_secret: String,
    pub master_key: Arc<MasterKey>,
    pub per_user_max: u32,
}

impl TokenState {
    pub fn from_config(
        pool: DbPool,
        cfg: &AppConfig,
        master_key: Arc<MasterKey>,
    ) -> Result<Self, ConfigError> {
        Ok(Self {
            pool,
            jwt_secret: cfg.resolve_jwt_secret()?,
            master_key,
            per_user_max: cfg.auth.api_tokens_per_user_max,
        })
    }
}

// ---------------------------------------------------------------------------
// Error envelope
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
enum TokenApiError {
    #[error("token cap reached ({0})")]
    CapReached(u32),
    #[error("token not found")]
    NotFound,
    #[error("internal error: {0}")]
    Internal(String),
}

impl TokenApiError {
    fn status(&self) -> StatusCode {
        match self {
            TokenApiError::CapReached(_) => StatusCode::CONFLICT,
            TokenApiError::NotFound => StatusCode::NOT_FOUND,
            TokenApiError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn code(&self) -> &'static str {
        match self {
            TokenApiError::CapReached(_) => "token_cap_reached",
            TokenApiError::NotFound => "token_not_found",
            TokenApiError::Internal(_) => "internal_error",
        }
    }

    fn into_response(self) -> HttpResponse {
        HttpResponse::build(self.status()).json(serde_json::json!({
            "error": self.code(),
            "message": self.to_string(),
        }))
    }
}

impl From<diesel::result::Error> for TokenApiError {
    fn from(e: diesel::result::Error) -> Self {
        TokenApiError::Internal(format!("db: {e}"))
    }
}

// ---------------------------------------------------------------------------
// Request / response payloads
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct CreateTokenRequest {
    pub label: Option<String>,
}

#[derive(Serialize)]
pub struct CreateTokenResponse {
    pub id: Uuid,
    pub access_key: String,
    /// Plaintext secret — present **only** in this response.
    pub secret: String,
    pub label: Option<String>,
    pub created_at: DateTime<Utc>,
    pub status: String,
}

#[derive(Serialize)]
pub struct TokenView {
    pub id: Uuid,
    pub access_key: String,
    pub label: Option<String>,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl From<ApiTokenRow> for TokenView {
    fn from(r: ApiTokenRow) -> Self {
        Self {
            id: r.id,
            access_key: r.access_key,
            label: r.label,
            status: r.status,
            created_at: r.created_at,
            last_used_at: r.last_used_at,
            revoked_at: r.revoked_at,
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn rand_b64(n: usize) -> String {
    let mut buf = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut buf);
    B64URL.encode(&buf)
}

async fn db_block<F, T>(f: F) -> Result<T, TokenApiError>
where
    F: FnOnce() -> Result<T, TokenApiError> + Send + 'static,
    T: Send + 'static,
{
    web::block(f)
        .await
        .map_err(|e| TokenApiError::Internal(format!("blocking: {e}")))?
}

// ---------------------------------------------------------------------------
// POST /v1/tokens
// ---------------------------------------------------------------------------

pub async fn create_token_handler(
    id: AuthIdentity,
    state: web::Data<TokenState>,
    body: web::Json<CreateTokenRequest>,
) -> impl Responder {
    let user_id = id.user_id;
    let label = body.into_inner().label;
    let s = state.clone();

    let result = db_block(move || -> Result<CreateTokenResponse, TokenApiError> {
        let mut conn = s
            .pool
            .get()
            .map_err(|e| TokenApiError::Internal(format!("pool: {e}")))?;

        use api_tokens::dsl as t;
        let active: i64 = t::api_tokens
            .filter(t::user_id.eq(user_id))
            .filter(t::status.eq("active"))
            .select(count_star())
            .first::<i64>(&mut conn)?;
        if active >= s.per_user_max as i64 {
            return Err(TokenApiError::CapReached(s.per_user_max));
        }

        let access_key = format!("VM{}", rand_b64(16));
        let secret = rand_b64(32);
        let (nonce, ct) = encrypt_split(&s.master_key, secret.as_bytes())
            .map_err(|e| TokenApiError::Internal(e.to_string()))?;

        let new = NewApiToken {
            user_id,
            access_key: &access_key,
            secret_ciphertext: &ct,
            secret_nonce: &nonce,
            label: label.as_deref(),
        };
        let row: ApiTokenRow = diesel::insert_into(api_tokens::table)
            .values(&new)
            .get_result::<ApiTokenRow>(&mut conn)?;

        Ok(CreateTokenResponse {
            id: row.id,
            access_key: row.access_key,
            secret,
            label: row.label,
            created_at: row.created_at,
            status: row.status,
        })
    })
    .await;

    match result {
        Ok(r) => HttpResponse::Created().json(r),
        Err(e) => e.into_response(),
    }
}

// ---------------------------------------------------------------------------
// GET /v1/tokens
// ---------------------------------------------------------------------------

pub async fn list_tokens_handler(
    id: AuthIdentity,
    state: web::Data<TokenState>,
) -> impl Responder {
    let user_id = id.user_id;
    let s = state.clone();

    let result = db_block(move || -> Result<Vec<TokenView>, TokenApiError> {
        let mut conn = s
            .pool
            .get()
            .map_err(|e| TokenApiError::Internal(format!("pool: {e}")))?;
        use api_tokens::dsl as t;
        let rows: Vec<ApiTokenRow> = t::api_tokens
            .filter(t::user_id.eq(user_id))
            .order(t::created_at.desc())
            .select(ApiTokenRow::as_select())
            .load::<ApiTokenRow>(&mut conn)?;
        Ok(rows.into_iter().map(TokenView::from).collect())
    })
    .await;

    match result {
        Ok(r) => HttpResponse::Ok().json(r),
        Err(e) => e.into_response(),
    }
}

// ---------------------------------------------------------------------------
// DELETE /v1/tokens/{id}
// ---------------------------------------------------------------------------

pub async fn revoke_token_handler(
    id: AuthIdentity,
    state: web::Data<TokenState>,
    path: web::Path<Uuid>,
) -> impl Responder {
    let user_id = id.user_id;
    let token_id = path.into_inner();
    let s = state.clone();

    let result = db_block(move || -> Result<(), TokenApiError> {
        let mut conn = s
            .pool
            .get()
            .map_err(|e| TokenApiError::Internal(format!("pool: {e}")))?;
        use api_tokens::dsl as t;
        let updated = diesel::update(
            t::api_tokens
                .filter(t::id.eq(token_id))
                .filter(t::user_id.eq(user_id))
                .filter(t::status.eq("active")),
        )
        .set((t::status.eq("revoked"), t::revoked_at.eq(Some(Utc::now()))))
        .execute(&mut conn)?;

        if updated == 0 {
            return Err(TokenApiError::NotFound);
        }
        Ok(())
    })
    .await;

    match result {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(e) => e.into_response(),
    }
}

// ---------------------------------------------------------------------------
// Route mounting
// ---------------------------------------------------------------------------

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/v1/tokens")
            .route("", web::post().to(create_token_handler))
            .route("", web::get().to(list_tokens_handler))
            .route("/{id}", web::delete().to(revoke_token_handler)),
    );
}
