//! HTTP handlers for `/v1/auth/*` and the admin user-management endpoints.

use actix_web::{http::StatusCode, web, HttpResponse, Responder, ResponseError};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use chrono::{Duration, Utc};
use diesel::prelude::*;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::auth::identity::AuthIdentity;
use crate::auth::{jwt, lockout, passwords, AuthState};
use crate::db::models::{NewRefreshToken, NewUser, RefreshTokenRow, UserRow};
use crate::db::schema::{refresh_tokens, users};
use crate::middleware::rbac::require_admin;

// ---------------------------------------------------------------------------
// Public handler error type
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
enum AuthApiError {
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("account locked until {0}")]
    Locked(chrono::DateTime<Utc>),
    #[error("account is disabled")]
    Disabled,
    #[error("invalid refresh token")]
    InvalidRefresh,
    #[error("user already exists")]
    UserExists,
    #[error("invalid role: {0}")]
    InvalidRole(String),
    #[error("user not found")]
    UserNotFound,
    #[error("validation: {0}")]
    Validation(String),
    #[error("internal error: {0}")]
    Internal(String),
}

impl AuthApiError {
    fn status(&self) -> StatusCode {
        match self {
            AuthApiError::InvalidCredentials | AuthApiError::InvalidRefresh => {
                StatusCode::UNAUTHORIZED
            }
            AuthApiError::Locked(_) => StatusCode::from_u16(423).unwrap(),
            AuthApiError::Disabled => StatusCode::FORBIDDEN,
            AuthApiError::UserExists => StatusCode::CONFLICT,
            AuthApiError::InvalidRole(_) | AuthApiError::Validation(_) => {
                StatusCode::BAD_REQUEST
            }
            AuthApiError::UserNotFound => StatusCode::NOT_FOUND,
            AuthApiError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn code(&self) -> &'static str {
        match self {
            AuthApiError::InvalidCredentials => "invalid_credentials",
            AuthApiError::Locked(_) => "account_locked",
            AuthApiError::Disabled => "account_disabled",
            AuthApiError::InvalidRefresh => "invalid_refresh",
            AuthApiError::UserExists => "user_exists",
            AuthApiError::InvalidRole(_) => "invalid_role",
            AuthApiError::UserNotFound => "user_not_found",
            AuthApiError::Validation(_) => "validation_error",
            AuthApiError::Internal(_) => "internal_error",
        }
    }

    fn into_response(self) -> HttpResponse {
        HttpResponse::build(self.status()).json(serde_json::json!({
            "error": self.code(),
            "message": self.to_string(),
        }))
    }
}

impl From<diesel::result::Error> for AuthApiError {
    fn from(e: diesel::result::Error) -> Self {
        AuthApiError::Internal(format!("db: {e}"))
    }
}

// ---------------------------------------------------------------------------
// Request / response payloads
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
}

#[derive(Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Deserialize)]
pub struct LogoutRequest {
    pub refresh_token: String,
}

#[derive(Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub password: String,
    pub role: String,
}

#[derive(Deserialize)]
pub struct SetRoleRequest {
    pub role: String,
}

#[derive(Serialize)]
pub struct UserView {
    pub id: Uuid,
    pub username: String,
    pub role: String,
    pub disabled: bool,
}

impl From<UserRow> for UserView {
    fn from(u: UserRow) -> Self {
        Self {
            id: u.id,
            username: u.username,
            role: u.role,
            disabled: u.disabled,
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const VALID_ROLES: &[&str] = &["admin", "operator", "reader"];

fn validate_role(role: &str) -> Result<(), AuthApiError> {
    if VALID_ROLES.contains(&role) {
        Ok(())
    } else {
        Err(AuthApiError::InvalidRole(role.to_string()))
    }
}

fn random_refresh_token() -> String {
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    B64URL.encode(buf)
}

fn hash_token(t: &str) -> String {
    let mut h = Sha256::new();
    h.update(t.as_bytes());
    B64URL.encode(h.finalize())
}

fn issue_pair(
    state: &AuthState,
    conn: &mut crate::db::DbConn,
    user_id: Uuid,
    role: &str,
    rotated_from: Option<Uuid>,
) -> Result<TokenPair, AuthApiError> {
    let (access, _jti) = jwt::issue_access_token(
        &state.jwt_secret,
        user_id,
        role,
        state.jwt_ttl_seconds,
    )
    .map_err(|e| AuthApiError::Internal(e.to_string()))?;

    let raw_refresh = random_refresh_token();
    let token_hash = hash_token(&raw_refresh);
    let refresh_jti = Uuid::new_v4().to_string();
    let expires_at =
        Utc::now() + Duration::seconds(state.refresh_ttl_seconds as i64);

    let new = NewRefreshToken {
        user_id,
        token_hash: &token_hash,
        jti: &refresh_jti,
        expires_at,
        rotated_from,
    };
    diesel::insert_into(refresh_tokens::table)
        .values(&new)
        .execute(conn)?;

    Ok(TokenPair {
        access_token: access,
        refresh_token: raw_refresh,
        token_type: "Bearer",
        expires_in: state.jwt_ttl_seconds,
    })
}

fn run_blocking<F, T>(f: F) -> Result<T, AuthApiError>
where
    F: FnOnce() -> Result<T, AuthApiError> + Send + 'static,
    T: Send + 'static,
{
    // The caller already runs in async context; this helper exists so
    // the closure signature stays uniform.
    f()
}

async fn db_block<F, T>(f: F) -> Result<T, AuthApiError>
where
    F: FnOnce() -> Result<T, AuthApiError> + Send + 'static,
    T: Send + 'static,
{
    web::block(move || run_blocking(f))
        .await
        .map_err(|e| AuthApiError::Internal(format!("blocking: {e}")))?
}

// ---------------------------------------------------------------------------
// /v1/auth/login
// ---------------------------------------------------------------------------

pub async fn login_handler(
    state: web::Data<AuthState>,
    body: web::Json<LoginRequest>,
) -> impl Responder {
    let req = body.into_inner();
    let s = state.clone();
    let result = db_block(move || -> Result<TokenPair, AuthApiError> {
        let mut conn = s
            .pool
            .get()
            .map_err(|e| AuthApiError::Internal(format!("pool: {e}")))?;

        use users::dsl as u;
        let user: Option<UserRow> = u::users
            .filter(u::username.eq(&req.username))
            .select(UserRow::as_select())
            .first::<UserRow>(&mut conn)
            .optional()?;

        let user = user.ok_or(AuthApiError::InvalidCredentials)?;

        if user.disabled {
            return Err(AuthApiError::Disabled);
        }

        if let Some(until) = lockout::current_lock(&mut conn, user.id)? {
            return Err(AuthApiError::Locked(until));
        }

        let policy = lockout::LockoutPolicy {
            threshold: s.lockout_threshold,
            duration_seconds: s.lockout_duration_seconds,
        };

        let ok = passwords::verify_password(&req.password, &user.password_hash)
            .map_err(|e| AuthApiError::Internal(e.to_string()))?;

        if !ok {
            let outcome = lockout::record_failure(&mut conn, user.id, &policy)?;
            return match outcome {
                lockout::FailureOutcome::Locked { until } => {
                    Err(AuthApiError::Locked(until))
                }
                _ => Err(AuthApiError::InvalidCredentials),
            };
        }

        lockout::record_success(&mut conn, user.id)?;
        issue_pair(&s, &mut conn, user.id, &user.role, None)
    })
    .await;

    match result {
        Ok(pair) => HttpResponse::Ok().json(pair),
        Err(e) => e.into_response(),
    }
}

// ---------------------------------------------------------------------------
// /v1/auth/refresh
// ---------------------------------------------------------------------------

pub async fn refresh_handler(
    state: web::Data<AuthState>,
    body: web::Json<RefreshRequest>,
) -> impl Responder {
    let req = body.into_inner();
    let s = state.clone();
    let result = db_block(move || -> Result<TokenPair, AuthApiError> {
        let mut conn = s
            .pool
            .get()
            .map_err(|e| AuthApiError::Internal(format!("pool: {e}")))?;

        let token_hash = hash_token(&req.refresh_token);
        use refresh_tokens::dsl as rt;

        let row: Option<RefreshTokenRow> = rt::refresh_tokens
            .filter(rt::token_hash.eq(&token_hash))
            .select(RefreshTokenRow::as_select())
            .first::<RefreshTokenRow>(&mut conn)
            .optional()?;

        let row = row.ok_or(AuthApiError::InvalidRefresh)?;

        if row.revoked_at.is_some() {
            return Err(AuthApiError::InvalidRefresh);
        }
        if row.expires_at <= Utc::now() {
            return Err(AuthApiError::InvalidRefresh);
        }

        // Look up the owning user (also catches disabled accounts).
        use users::dsl as u;
        let user: UserRow = u::users
            .filter(u::id.eq(row.user_id))
            .select(UserRow::as_select())
            .first::<UserRow>(&mut conn)?;
        if user.disabled {
            return Err(AuthApiError::Disabled);
        }

        // Single-use rotation: revoke old, then issue new.
        diesel::update(rt::refresh_tokens.filter(rt::id.eq(row.id)))
            .set(rt::revoked_at.eq(Some(Utc::now())))
            .execute(&mut conn)?;

        issue_pair(&s, &mut conn, user.id, &user.role, Some(row.id))
    })
    .await;

    match result {
        Ok(pair) => HttpResponse::Ok().json(pair),
        Err(e) => e.into_response(),
    }
}

// ---------------------------------------------------------------------------
// /v1/auth/logout
// ---------------------------------------------------------------------------

pub async fn logout_handler(
    state: web::Data<AuthState>,
    body: web::Json<LogoutRequest>,
) -> impl Responder {
    let req = body.into_inner();
    let s = state.clone();
    let result = db_block(move || -> Result<(), AuthApiError> {
        let mut conn = s
            .pool
            .get()
            .map_err(|e| AuthApiError::Internal(format!("pool: {e}")))?;
        let token_hash = hash_token(&req.refresh_token);
        use refresh_tokens::dsl as rt;

        diesel::update(
            rt::refresh_tokens
                .filter(rt::token_hash.eq(&token_hash))
                .filter(rt::revoked_at.is_null()),
        )
        .set(rt::revoked_at.eq(Some(Utc::now())))
        .execute(&mut conn)?;
        Ok(())
    })
    .await;

    match result {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(e) => e.into_response(),
    }
}

// ---------------------------------------------------------------------------
// Admin user CRUD: POST /v1/admin/users
// ---------------------------------------------------------------------------

pub async fn create_user_handler(
    id: AuthIdentity,
    state: web::Data<AuthState>,
    body: web::Json<CreateUserRequest>,
) -> impl Responder {
    if let Err(e) = require_admin(&id) {
        return e.error_response();
    }
    let payload = body.into_inner();
    let s = state.clone();
    let result = db_block(move || -> Result<UserView, AuthApiError> {
        validate_role(&payload.role)?;
        if payload.username.trim().is_empty() {
            return Err(AuthApiError::Validation("username is required".into()));
        }
        let hash = passwords::hash_password(&payload.password)
            .map_err(|e| AuthApiError::Validation(e.to_string()))?;

        let mut conn = s
            .pool
            .get()
            .map_err(|e| AuthApiError::Internal(format!("pool: {e}")))?;

        let new = NewUser {
            username: &payload.username,
            password_hash: &hash,
            role: &payload.role,
        };

        let row: Result<UserRow, diesel::result::Error> =
            diesel::insert_into(users::table)
                .values(&new)
                .get_result::<UserRow>(&mut conn);

        match row {
            Ok(r) => Ok(r.into()),
            Err(diesel::result::Error::DatabaseError(
                diesel::result::DatabaseErrorKind::UniqueViolation,
                _,
            )) => Err(AuthApiError::UserExists),
            Err(e) => Err(e.into()),
        }
    })
    .await;

    match result {
        Ok(view) => HttpResponse::Created().json(view),
        Err(e) => e.into_response(),
    }
}

// ---------------------------------------------------------------------------
// Admin: PUT /v1/admin/users/{id}/role
// ---------------------------------------------------------------------------

pub async fn set_role_handler(
    id: AuthIdentity,
    state: web::Data<AuthState>,
    path: web::Path<Uuid>,
    body: web::Json<SetRoleRequest>,
) -> impl Responder {
    if let Err(e) = require_admin(&id) {
        return e.error_response();
    }
    let user_id = path.into_inner();
    let payload = body.into_inner();
    let s = state.clone();

    let result = db_block(move || -> Result<UserView, AuthApiError> {
        validate_role(&payload.role)?;
        let mut conn = s
            .pool
            .get()
            .map_err(|e| AuthApiError::Internal(format!("pool: {e}")))?;

        use users::dsl as u;
        let updated: Option<UserRow> = diesel::update(u::users.filter(u::id.eq(user_id)))
            .set((u::role.eq(&payload.role), u::updated_at.eq(Utc::now())))
            .returning(UserRow::as_returning())
            .get_result::<UserRow>(&mut conn)
            .optional()?;

        updated.map(UserView::from).ok_or(AuthApiError::UserNotFound)
    })
    .await;

    match result {
        Ok(view) => HttpResponse::Ok().json(view),
        Err(e) => e.into_response(),
    }
}

// ---------------------------------------------------------------------------
// Admin: POST /v1/admin/users/{id}/disable
// ---------------------------------------------------------------------------

pub async fn disable_user_handler(
    id: AuthIdentity,
    state: web::Data<AuthState>,
    path: web::Path<Uuid>,
) -> impl Responder {
    if let Err(e) = require_admin(&id) {
        return e.error_response();
    }
    let user_id = path.into_inner();
    let s = state.clone();

    let result = db_block(move || -> Result<UserView, AuthApiError> {
        let mut conn = s
            .pool
            .get()
            .map_err(|e| AuthApiError::Internal(format!("pool: {e}")))?;

        use users::dsl as u;
        let updated: Option<UserRow> = diesel::update(u::users.filter(u::id.eq(user_id)))
            .set((u::disabled.eq(true), u::updated_at.eq(Utc::now())))
            .returning(UserRow::as_returning())
            .get_result::<UserRow>(&mut conn)
            .optional()?;

        let view = updated
            .map(UserView::from)
            .ok_or(AuthApiError::UserNotFound)?;

        // Revoke any outstanding refresh tokens.
        use refresh_tokens::dsl as rt;
        diesel::update(
            rt::refresh_tokens
                .filter(rt::user_id.eq(user_id))
                .filter(rt::revoked_at.is_null()),
        )
        .set(rt::revoked_at.eq(Some(Utc::now())))
        .execute(&mut conn)?;

        Ok(view)
    })
    .await;

    match result {
        Ok(view) => HttpResponse::Ok().json(view),
        Err(e) => e.into_response(),
    }
}
