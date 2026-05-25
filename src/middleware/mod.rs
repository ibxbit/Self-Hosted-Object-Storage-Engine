//! HTTP middleware: request signing, JWT extraction, RBAC helpers,
//! rate limiting, circuit breaking, per-request latency capture, and
//! request-id propagation.

pub mod auth;
pub mod circuit_breaker;
pub mod latency;
pub mod rate_limit;
pub mod rbac;
pub mod request_id;
pub mod signing;

pub use auth::{JwtAuth, VerifiedJwt};
pub use circuit_breaker::{BreakerState, CircuitBreaker};
pub use latency::Latency;
pub use rate_limit::{LimiterState, RateLimit};
pub use rbac::{
    require_admin, require_any, require_operator_or_admin, require_role_for, RouteGroup,
};
pub use request_id::{RequestId, RequestIdLayer};
pub use signing::{NonceCache, Signing, SigningState, VerifiedSigning};
