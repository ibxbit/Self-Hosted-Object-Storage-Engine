//! Role-based access control: route-group → allowed-roles permission
//! matrix and per-role guard helpers.
//!
//! Handlers receive an [`AuthIdentity`] via the `FromRequest` extractor
//! (returns 401 when no identity is present) and then call one of the
//! `require_*` helpers below to enforce a role policy (returns 403 on
//! mismatch).

use crate::auth::identity::{AuthError, AuthIdentity, Role};

// ---------------------------------------------------------------------------
// Route groups
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RouteGroup {
    /// Public auth endpoints (login / refresh / logout).
    Auth,
    /// API token CRUD — any authenticated user manages their own tokens.
    Tokens,
    /// Bucket lifecycle (create/delete/policy) — admin only.
    BucketsAdmin,
    /// Bucket CRUD operations (everything except hard admin policies).
    BucketsCrud,
    /// Object reads (GET / HEAD / list).
    ObjectsRead,
    /// Object writes (PUT / DELETE).
    ObjectsCrud,
    /// Multipart uploads.
    Multipart,
    /// Batch delete / batch HEAD.
    Batch,
    /// System configuration center.
    AdminConfig,
    /// User management.
    AdminUsers,
    /// Audit-log inspection.
    AuditLog,
    /// Prometheus metrics scrape.
    Metrics,
    /// Cluster health probe.
    Health,
}

const ALL: &[Role] = &[Role::Admin, Role::Operator, Role::Reader];
const OP_ADMIN: &[Role] = &[Role::Admin, Role::Operator];
const ADMIN: &[Role] = &[Role::Admin];

impl RouteGroup {
    /// Roles that may access this group. An empty slice means "no role
    /// gate" (the route is publicly reachable).
    pub fn allowed_roles(self) -> &'static [Role] {
        match self {
            RouteGroup::Auth | RouteGroup::Health | RouteGroup::Metrics => &[],
            RouteGroup::Tokens => ALL,
            RouteGroup::ObjectsRead => ALL,
            RouteGroup::BucketsCrud => OP_ADMIN,
            RouteGroup::ObjectsCrud => OP_ADMIN,
            RouteGroup::Multipart => OP_ADMIN,
            RouteGroup::Batch => OP_ADMIN,
            RouteGroup::BucketsAdmin => ADMIN,
            RouteGroup::AdminConfig => ADMIN,
            RouteGroup::AdminUsers => ADMIN,
            RouteGroup::AuditLog => ADMIN,
        }
    }

    /// Whether this group needs an authenticated caller at all.
    pub fn requires_auth(self) -> bool {
        !matches!(
            self,
            RouteGroup::Auth | RouteGroup::Health | RouteGroup::Metrics
        )
    }

    pub fn allows(self, role: Role) -> bool {
        self.allowed_roles().contains(&role)
    }
}

// ---------------------------------------------------------------------------
// Guard helpers
// ---------------------------------------------------------------------------

/// Reject anything that isn't an admin.
pub fn require_admin(id: &AuthIdentity) -> Result<(), AuthError> {
    if id.role == Role::Admin {
        Ok(())
    } else {
        Err(AuthError::Insufficient(id.role))
    }
}

/// Allow admins and operators only.
pub fn require_operator_or_admin(id: &AuthIdentity) -> Result<(), AuthError> {
    if matches!(id.role, Role::Admin | Role::Operator) {
        Ok(())
    } else {
        Err(AuthError::Insufficient(id.role))
    }
}

/// Accept any authenticated identity (admin / operator / reader).
pub fn require_any(_id: &AuthIdentity) -> Result<(), AuthError> {
    Ok(())
}

/// Look up the policy for `group` and verify the caller's role satisfies it.
pub fn require_role_for(
    id: &AuthIdentity,
    group: RouteGroup,
) -> Result<(), AuthError> {
    if !group.requires_auth() {
        return Ok(());
    }
    if group.allows(id.role) {
        Ok(())
    } else {
        Err(AuthError::Insufficient(id.role))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::identity::{AuthSource, Role};
    use uuid::Uuid;

    fn id(r: Role) -> AuthIdentity {
        AuthIdentity {
            user_id: Uuid::new_v4(),
            role: r,
            source: AuthSource::Jwt {
                jti: Uuid::new_v4(),
            },
        }
    }

    #[test]
    fn admin_passes_all_admin_groups() {
        let a = id(Role::Admin);
        require_admin(&a).unwrap();
        require_role_for(&a, RouteGroup::AdminConfig).unwrap();
        require_role_for(&a, RouteGroup::AdminUsers).unwrap();
        require_role_for(&a, RouteGroup::BucketsAdmin).unwrap();
        require_role_for(&a, RouteGroup::AuditLog).unwrap();
    }

    #[test]
    fn operator_blocked_from_admin_only_groups() {
        let o = id(Role::Operator);
        assert!(require_admin(&o).is_err());
        assert!(require_role_for(&o, RouteGroup::AdminConfig).is_err());
        assert!(require_role_for(&o, RouteGroup::BucketsAdmin).is_err());
    }

    #[test]
    fn operator_can_crud_buckets_objects_multipart_batch() {
        let o = id(Role::Operator);
        require_role_for(&o, RouteGroup::BucketsCrud).unwrap();
        require_role_for(&o, RouteGroup::ObjectsCrud).unwrap();
        require_role_for(&o, RouteGroup::Multipart).unwrap();
        require_role_for(&o, RouteGroup::Batch).unwrap();
        require_operator_or_admin(&o).unwrap();
    }

    #[test]
    fn reader_can_read_only() {
        let r = id(Role::Reader);
        require_role_for(&r, RouteGroup::ObjectsRead).unwrap();
        require_role_for(&r, RouteGroup::Tokens).unwrap();
        require_any(&r).unwrap();

        assert!(require_role_for(&r, RouteGroup::ObjectsCrud).is_err());
        assert!(require_role_for(&r, RouteGroup::BucketsCrud).is_err());
        assert!(require_role_for(&r, RouteGroup::Multipart).is_err());
        assert!(require_role_for(&r, RouteGroup::Batch).is_err());
        assert!(require_operator_or_admin(&r).is_err());
    }

    #[test]
    fn public_groups_accept_anyone_without_role_check() {
        let r = id(Role::Reader);
        require_role_for(&r, RouteGroup::Auth).unwrap();
        require_role_for(&r, RouteGroup::Health).unwrap();
        require_role_for(&r, RouteGroup::Metrics).unwrap();
    }
}
