//! r2d2 connection pool helpers built on top of Diesel's PostgreSQL backend.

use std::time::Duration;

use diesel::pg::PgConnection;
use diesel::r2d2::{ConnectionManager, Pool, PooledConnection};
use diesel_migrations::{embed_migrations, EmbeddedMigrations, MigrationHarness};
use thiserror::Error;

use crate::config::DatabaseConfig;

/// Embedded migrations bundled into the binary at compile time.
pub const MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations");

/// Convenience alias for the connection pool.
pub type DbPool = Pool<ConnectionManager<PgConnection>>;

/// Convenience alias for an individual pooled connection.
pub type DbConn = PooledConnection<ConnectionManager<PgConnection>>;

#[derive(Debug, Error)]
pub enum PoolError {
    #[error("failed to build database pool: {0}")]
    Build(String),
    #[error("failed to acquire pooled connection: {0}")]
    Acquire(String),
    #[error("migration failure: {0}")]
    Migration(String),
}

/// Build an r2d2 pool from the typed [`DatabaseConfig`].
pub fn build_pool(cfg: &DatabaseConfig) -> Result<DbPool, PoolError> {
    let manager = ConnectionManager::<PgConnection>::new(&cfg.url);
    Pool::builder()
        .max_size(cfg.pool_size)
        .connection_timeout(Duration::from_secs(10))
        .build(manager)
        .map_err(|e| PoolError::Build(e.to_string()))
}

/// Borrow one pooled connection.
pub fn get_conn(pool: &DbPool) -> Result<DbConn, PoolError> {
    pool.get().map_err(|e| PoolError::Acquire(e.to_string()))
}

/// Run all pending embedded migrations against the pool.
pub fn run_migrations(pool: &DbPool) -> Result<(), PoolError> {
    let mut conn = get_conn(pool)?;
    conn.run_pending_migrations(MIGRATIONS)
        .map_err(|e| PoolError::Migration(e.to_string()))?;
    Ok(())
}
