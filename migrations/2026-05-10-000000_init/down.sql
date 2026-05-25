-- Drop the entire VaultMesh schema in reverse-dependency order.

DROP TABLE IF EXISTS tier_state;
DROP TABLE IF EXISTS change_history;
DROP TABLE IF EXISTS audit_log;
DROP TABLE IF EXISTS system_config;
DROP TABLE IF EXISTS dedup_index;
DROP TABLE IF EXISTS multipart_parts;
DROP TABLE IF EXISTS multipart_uploads;
DROP TABLE IF EXISTS object_shards;
DROP TABLE IF EXISTS shard_nodes;

ALTER TABLE IF EXISTS objects DROP CONSTRAINT IF EXISTS fk_objects_current_version;

DROP TABLE IF EXISTS object_versions;
DROP TABLE IF EXISTS objects;
DROP TABLE IF EXISTS bucket_policies;
DROP TABLE IF EXISTS buckets;
DROP TABLE IF EXISTS login_attempts;
DROP TABLE IF EXISTS api_tokens;
DROP TABLE IF EXISTS refresh_tokens;
DROP TABLE IF EXISTS users;
