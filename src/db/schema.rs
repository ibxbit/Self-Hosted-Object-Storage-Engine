//! Diesel schema. Mirrors the SQL in `migrations/2026-05-10-000000_init/up.sql`.
//! Equivalent to the output of `diesel print-schema` for the same migration.

diesel::table! {
    users (id) {
        id -> Uuid,
        username -> Text,
        password_hash -> Text,
        role -> Text,
        disabled -> Bool,
        created_at -> Timestamptz,
        updated_at -> Timestamptz,
    }
}

diesel::table! {
    refresh_tokens (id) {
        id -> Uuid,
        user_id -> Uuid,
        token_hash -> Text,
        jti -> Text,
        issued_at -> Timestamptz,
        expires_at -> Timestamptz,
        revoked_at -> Nullable<Timestamptz>,
        rotated_from -> Nullable<Uuid>,
    }
}

diesel::table! {
    api_tokens (id) {
        id -> Uuid,
        user_id -> Uuid,
        access_key -> Text,
        secret_ciphertext -> Bytea,
        secret_nonce -> Bytea,
        label -> Nullable<Text>,
        status -> Text,
        created_at -> Timestamptz,
        last_used_at -> Nullable<Timestamptz>,
        revoked_at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    login_attempts (user_id) {
        user_id -> Uuid,
        failed_count -> Int4,
        last_failed_at -> Nullable<Timestamptz>,
        locked_until -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    buckets (id) {
        id -> Uuid,
        name -> Text,
        owner_id -> Uuid,
        created_at -> Timestamptz,
        status -> Text,
    }
}

diesel::table! {
    bucket_policies (bucket_id) {
        bucket_id -> Uuid,
        versioning_state -> Text,
        lifecycle_expire_days -> Nullable<Int4>,
        quota_bytes -> Nullable<Int8>,
        used_bytes -> Int8,
        updated_at -> Timestamptz,
    }
}

diesel::table! {
    objects (id) {
        id -> Uuid,
        bucket_id -> Uuid,
        object_key -> Text,
        current_version_id -> Nullable<Uuid>,
        size_bytes -> Int8,
        sha256 -> Nullable<Text>,
        etag -> Nullable<Text>,
        content_type -> Nullable<Text>,
        custom_metadata -> Jsonb,
        status -> Text,
        created_at -> Timestamptz,
        modified_at -> Timestamptz,
        last_access_at -> Timestamptz,
    }
}

diesel::table! {
    object_versions (id) {
        id -> Uuid,
        object_id -> Uuid,
        version_id -> Text,
        parent_version_id -> Nullable<Uuid>,
        size_bytes -> Int8,
        sha256 -> Text,
        etag -> Text,
        content_type -> Nullable<Text>,
        custom_metadata -> Jsonb,
        is_tombstone -> Bool,
        status -> Text,
        created_by -> Nullable<Uuid>,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    shard_nodes (id) {
        id -> Uuid,
        node_id -> Text,
        zone -> Text,
        mount_path -> Text,
        capacity_bytes -> Int8,
        used_bytes -> Int8,
        status -> Text,
        last_seen_at -> Timestamptz,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    object_shards (id) {
        id -> Uuid,
        version_id -> Uuid,
        shard_index -> Int4,
        kind -> Text,
        node_id -> Uuid,
        relative_path -> Text,
        sha256 -> Text,
        byte_size -> Int8,
        status -> Text,
        last_verified_at -> Nullable<Timestamptz>,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    multipart_uploads (id) {
        id -> Uuid,
        upload_id -> Text,
        bucket_id -> Uuid,
        object_key -> Text,
        initiated_by -> Nullable<Uuid>,
        custom_metadata -> Jsonb,
        content_type -> Nullable<Text>,
        status -> Text,
        initiated_at -> Timestamptz,
        completed_at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    multipart_parts (id) {
        id -> Uuid,
        upload_id -> Uuid,
        part_number -> Int4,
        size_bytes -> Int8,
        sha256 -> Text,
        etag -> Text,
        scratch_path -> Text,
        uploaded_at -> Timestamptz,
    }
}

diesel::table! {
    dedup_index (sha256) {
        sha256 -> Text,
        canonical_version_id -> Nullable<Uuid>,
        size_bytes -> Int8,
        reference_count -> Int8,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    system_config (key) {
        key -> Text,
        value -> Text,
        encrypted -> Bool,
        updated_at -> Timestamptz,
        updated_by -> Nullable<Uuid>,
    }
}

diesel::table! {
    audit_log (id) {
        id -> Uuid,
        ts -> Timestamptz,
        actor_user_id -> Nullable<Uuid>,
        actor_token_id -> Nullable<Uuid>,
        role -> Nullable<Text>,
        action -> Text,
        resource_type -> Text,
        resource_id -> Nullable<Text>,
        status -> Text,
        request_id -> Nullable<Text>,
        details -> Jsonb,
    }
}

diesel::table! {
    change_history (id) {
        id -> Uuid,
        object_id -> Uuid,
        version_id -> Nullable<Uuid>,
        field_name -> Text,
        old_value -> Nullable<Text>,
        new_value -> Nullable<Text>,
        changed_by -> Nullable<Uuid>,
        changed_at -> Timestamptz,
    }
}

diesel::table! {
    tier_state (object_id) {
        object_id -> Uuid,
        tier -> Text,
        last_access_at -> Timestamptz,
        classified_at -> Timestamptz,
    }
}

// ---- Foreign-key relationships ----

diesel::joinable!(refresh_tokens -> users (user_id));
diesel::joinable!(api_tokens -> users (user_id));
diesel::joinable!(login_attempts -> users (user_id));
diesel::joinable!(buckets -> users (owner_id));
diesel::joinable!(bucket_policies -> buckets (bucket_id));
diesel::joinable!(objects -> buckets (bucket_id));
diesel::joinable!(object_versions -> objects (object_id));
diesel::joinable!(object_versions -> users (created_by));
diesel::joinable!(object_shards -> object_versions (version_id));
diesel::joinable!(object_shards -> shard_nodes (node_id));
diesel::joinable!(multipart_uploads -> buckets (bucket_id));
diesel::joinable!(multipart_uploads -> users (initiated_by));
diesel::joinable!(multipart_parts -> multipart_uploads (upload_id));
diesel::joinable!(audit_log -> users (actor_user_id));
diesel::joinable!(audit_log -> api_tokens (actor_token_id));
diesel::joinable!(change_history -> objects (object_id));
diesel::joinable!(change_history -> object_versions (version_id));
diesel::joinable!(change_history -> users (changed_by));
diesel::joinable!(tier_state -> objects (object_id));
diesel::joinable!(system_config -> users (updated_by));

diesel::allow_tables_to_appear_in_same_query!(
    api_tokens,
    audit_log,
    bucket_policies,
    buckets,
    change_history,
    dedup_index,
    login_attempts,
    multipart_parts,
    multipart_uploads,
    object_shards,
    object_versions,
    objects,
    refresh_tokens,
    shard_nodes,
    system_config,
    tier_state,
    users,
);
