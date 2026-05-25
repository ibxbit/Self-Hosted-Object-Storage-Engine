-- VaultMesh initial schema.
-- All identifiers are lowercase to match Diesel's default snake_case
-- expectations from `diesel print-schema`.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ----------------------------------------------------------------------------
-- users
-- ----------------------------------------------------------------------------
CREATE TABLE users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'reader')),
    disabled        BOOLEAN NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_users_role ON users (role);

-- ----------------------------------------------------------------------------
-- refresh_tokens
-- ----------------------------------------------------------------------------
CREATE TABLE refresh_tokens (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash      TEXT NOT NULL UNIQUE,
    jti             TEXT NOT NULL UNIQUE,
    issued_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ NOT NULL,
    revoked_at      TIMESTAMPTZ,
    rotated_from    UUID REFERENCES refresh_tokens(id) ON DELETE SET NULL
);

CREATE INDEX idx_refresh_tokens_user ON refresh_tokens (user_id);
CREATE INDEX idx_refresh_tokens_status ON refresh_tokens (revoked_at);

-- ----------------------------------------------------------------------------
-- api_tokens (HMAC pairs, max 10 active per user)
-- ----------------------------------------------------------------------------
CREATE TABLE api_tokens (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id              UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    access_key           TEXT NOT NULL UNIQUE,
    secret_ciphertext    BYTEA NOT NULL,
    secret_nonce         BYTEA NOT NULL,
    label                TEXT,
    status               TEXT NOT NULL DEFAULT 'active'
                         CHECK (status IN ('active', 'revoked')),
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at         TIMESTAMPTZ,
    revoked_at           TIMESTAMPTZ
);

CREATE INDEX idx_api_tokens_user ON api_tokens (user_id);
CREATE INDEX idx_api_tokens_status ON api_tokens (status);
CREATE INDEX idx_api_tokens_token_id ON api_tokens (id);

-- ----------------------------------------------------------------------------
-- login_attempts (lockout tracking)
-- ----------------------------------------------------------------------------
CREATE TABLE login_attempts (
    user_id          UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    failed_count     INTEGER NOT NULL DEFAULT 0,
    last_failed_at   TIMESTAMPTZ,
    locked_until     TIMESTAMPTZ
);

-- ----------------------------------------------------------------------------
-- buckets
-- ----------------------------------------------------------------------------
CREATE TABLE buckets (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name         TEXT NOT NULL UNIQUE,
    owner_id     UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    status       TEXT NOT NULL DEFAULT 'active'
                 CHECK (status IN ('active', 'deleting'))
);

CREATE INDEX idx_buckets_owner ON buckets (owner_id);
CREATE INDEX idx_buckets_status ON buckets (status);

-- ----------------------------------------------------------------------------
-- bucket_policies (versioning + lifecycle + quota)
-- ----------------------------------------------------------------------------
CREATE TABLE bucket_policies (
    bucket_id              UUID PRIMARY KEY REFERENCES buckets(id) ON DELETE CASCADE,
    versioning_state       TEXT NOT NULL DEFAULT 'disabled'
                           CHECK (versioning_state IN ('disabled', 'enabled', 'suspended')),
    lifecycle_expire_days  INTEGER,
    quota_bytes            BIGINT,
    used_bytes             BIGINT NOT NULL DEFAULT 0,
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (lifecycle_expire_days IS NULL OR lifecycle_expire_days >= 1),
    CHECK (quota_bytes IS NULL OR quota_bytes >= 0)
);

-- ----------------------------------------------------------------------------
-- objects (current pointer per bucket+key)
-- ----------------------------------------------------------------------------
CREATE TABLE objects (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    bucket_id           UUID NOT NULL REFERENCES buckets(id) ON DELETE CASCADE,
    object_key          TEXT NOT NULL,
    current_version_id  UUID,
    size_bytes          BIGINT NOT NULL DEFAULT 0,
    sha256              TEXT,
    etag                TEXT,
    content_type        TEXT,
    custom_metadata     JSONB NOT NULL DEFAULT '{}'::jsonb,
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active', 'deleted', 'tombstone')),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    modified_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_access_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (bucket_id, object_key)
);

CREATE INDEX idx_objects_bucket_key ON objects (bucket_id, object_key);
CREATE INDEX idx_objects_sha256 ON objects (sha256);
CREATE INDEX idx_objects_status ON objects (status);
CREATE INDEX idx_objects_last_access ON objects (last_access_at);

-- ----------------------------------------------------------------------------
-- object_versions (history; up to 50 retained per object)
-- ----------------------------------------------------------------------------
CREATE TABLE object_versions (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    object_id           UUID NOT NULL REFERENCES objects(id) ON DELETE CASCADE,
    version_id          TEXT NOT NULL,
    parent_version_id   UUID REFERENCES object_versions(id) ON DELETE SET NULL,
    size_bytes          BIGINT NOT NULL,
    sha256              TEXT NOT NULL,
    etag                TEXT NOT NULL,
    content_type        TEXT,
    custom_metadata     JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_tombstone        BOOLEAN NOT NULL DEFAULT FALSE,
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active', 'expired', 'pruned')),
    created_by          UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (object_id, version_id)
);

CREATE INDEX idx_object_versions_object ON object_versions (object_id);
CREATE INDEX idx_object_versions_sha256 ON object_versions (sha256);
CREATE INDEX idx_object_versions_status ON object_versions (status);

-- Forward-declared FK from objects to object_versions.
ALTER TABLE objects
    ADD CONSTRAINT fk_objects_current_version
    FOREIGN KEY (current_version_id)
    REFERENCES object_versions(id)
    ON DELETE SET NULL;

-- ----------------------------------------------------------------------------
-- shard_nodes (cluster node inventory)
-- ----------------------------------------------------------------------------
CREATE TABLE shard_nodes (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id         TEXT NOT NULL UNIQUE,
    zone            TEXT NOT NULL,
    mount_path      TEXT NOT NULL,
    capacity_bytes  BIGINT NOT NULL,
    used_bytes      BIGINT NOT NULL DEFAULT 0,
    status          TEXT NOT NULL DEFAULT 'online'
                    CHECK (status IN ('online', 'offline', 'degraded')),
    last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_shard_nodes_zone ON shard_nodes (zone);
CREATE INDEX idx_shard_nodes_status ON shard_nodes (status);

-- ----------------------------------------------------------------------------
-- object_shards (per-shard placement records)
-- ----------------------------------------------------------------------------
CREATE TABLE object_shards (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    version_id      UUID NOT NULL REFERENCES object_versions(id) ON DELETE CASCADE,
    shard_index     INTEGER NOT NULL,
    kind            TEXT NOT NULL CHECK (kind IN ('data', 'parity')),
    node_id         UUID NOT NULL REFERENCES shard_nodes(id) ON DELETE RESTRICT,
    relative_path   TEXT NOT NULL,
    sha256          TEXT NOT NULL,
    byte_size       BIGINT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'healthy'
                    CHECK (status IN ('healthy', 'missing', 'corrupt', 'rebuilding')),
    last_verified_at TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (version_id, shard_index)
);

CREATE INDEX idx_object_shards_version ON object_shards (version_id);
CREATE INDEX idx_object_shards_node ON object_shards (node_id);
CREATE INDEX idx_object_shards_sha256 ON object_shards (sha256);
CREATE INDEX idx_object_shards_status ON object_shards (status);

-- ----------------------------------------------------------------------------
-- multipart_uploads
-- ----------------------------------------------------------------------------
CREATE TABLE multipart_uploads (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    upload_id         TEXT NOT NULL UNIQUE,
    bucket_id         UUID NOT NULL REFERENCES buckets(id) ON DELETE CASCADE,
    object_key        TEXT NOT NULL,
    initiated_by      UUID REFERENCES users(id) ON DELETE SET NULL,
    custom_metadata   JSONB NOT NULL DEFAULT '{}'::jsonb,
    content_type      TEXT,
    status            TEXT NOT NULL DEFAULT 'in_progress'
                      CHECK (status IN ('in_progress', 'completed', 'aborted')),
    initiated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at      TIMESTAMPTZ
);

CREATE INDEX idx_multipart_uploads_bucket_key
    ON multipart_uploads (bucket_id, object_key);
CREATE INDEX idx_multipart_uploads_status ON multipart_uploads (status);

-- ----------------------------------------------------------------------------
-- multipart_parts
-- ----------------------------------------------------------------------------
CREATE TABLE multipart_parts (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    upload_id       UUID NOT NULL REFERENCES multipart_uploads(id) ON DELETE CASCADE,
    part_number     INTEGER NOT NULL CHECK (part_number BETWEEN 1 AND 10000),
    size_bytes      BIGINT NOT NULL,
    sha256          TEXT NOT NULL,
    etag            TEXT NOT NULL,
    scratch_path    TEXT NOT NULL,
    uploaded_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (upload_id, part_number)
);

CREATE INDEX idx_multipart_parts_upload ON multipart_parts (upload_id);
CREATE INDEX idx_multipart_parts_sha256 ON multipart_parts (sha256);

-- ----------------------------------------------------------------------------
-- dedup_index (content-addressed shard set)
-- ----------------------------------------------------------------------------
CREATE TABLE dedup_index (
    sha256              TEXT PRIMARY KEY,
    canonical_version_id UUID REFERENCES object_versions(id) ON DELETE SET NULL,
    size_bytes          BIGINT NOT NULL,
    reference_count     BIGINT NOT NULL DEFAULT 1,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_dedup_index_sha256 ON dedup_index (sha256);

-- ----------------------------------------------------------------------------
-- system_config (PG-backed parameter center)
-- ----------------------------------------------------------------------------
CREATE TABLE system_config (
    key          TEXT PRIMARY KEY,
    value        TEXT NOT NULL,
    encrypted    BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_by   UUID REFERENCES users(id) ON DELETE SET NULL
);

-- ----------------------------------------------------------------------------
-- audit_log
-- ----------------------------------------------------------------------------
CREATE TABLE audit_log (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    ts              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_user_id   UUID REFERENCES users(id) ON DELETE SET NULL,
    actor_token_id  UUID REFERENCES api_tokens(id) ON DELETE SET NULL,
    role            TEXT,
    action          TEXT NOT NULL,
    resource_type   TEXT NOT NULL,
    resource_id     TEXT,
    status          TEXT NOT NULL,
    request_id      TEXT,
    details         JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX idx_audit_log_ts ON audit_log (ts);
CREATE INDEX idx_audit_log_actor ON audit_log (actor_user_id);
CREATE INDEX idx_audit_log_resource ON audit_log (resource_type, resource_id);
CREATE INDEX idx_audit_log_status ON audit_log (status);
CREATE INDEX idx_audit_log_token_id ON audit_log (actor_token_id);

-- ----------------------------------------------------------------------------
-- change_history (field-level lineage on object versions)
-- ----------------------------------------------------------------------------
CREATE TABLE change_history (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    object_id     UUID NOT NULL REFERENCES objects(id) ON DELETE CASCADE,
    version_id    UUID REFERENCES object_versions(id) ON DELETE CASCADE,
    field_name    TEXT NOT NULL,
    old_value     TEXT,
    new_value     TEXT,
    changed_by    UUID REFERENCES users(id) ON DELETE SET NULL,
    changed_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_change_history_object ON change_history (object_id);
CREATE INDEX idx_change_history_version ON change_history (version_id);

-- ----------------------------------------------------------------------------
-- tier_state (hot/cold classification per object)
-- ----------------------------------------------------------------------------
CREATE TABLE tier_state (
    object_id        UUID PRIMARY KEY REFERENCES objects(id) ON DELETE CASCADE,
    tier             TEXT NOT NULL DEFAULT 'hot'
                     CHECK (tier IN ('hot', 'cold')),
    last_access_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    classified_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_tier_state_tier ON tier_state (tier);
CREATE INDEX idx_tier_state_last_access ON tier_state (last_access_at);
