//! Database layer: schema, ORM models, and r2d2 connection pool.

pub mod models;
pub mod pool;
#[allow(unused_imports, clippy::all)]
pub mod schema;

pub use pool::{build_pool, get_conn, run_migrations, DbConn, DbPool, PoolError, MIGRATIONS};
