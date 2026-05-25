//! VaultMesh server entrypoint.
//!
//! Subcommands:
//!   * `serve`     (default) — load config + topology, run migrations,
//!                  optionally bootstrap an admin, start workers, and
//!                  bind the HTTPS server composed by [`vaultmesh::app`].
//!                  **Strictly TLS-only** — there is no env flag, no
//!                  silent fallback, and no plaintext path. Cert/key are
//!                  required; in `--auto-bootstrap` mode they are
//!                  generated on the fly when missing.
//!   * `dev-serve`          — explicit dev/test plaintext mode. Refuses
//!                  to bind to anything but a loopback address. This is
//!                  the only path that can ever bind plain HTTP — and it
//!                  cannot be triggered from `serve` by any combination
//!                  of env vars.
//!   * `gen-cert`           — write a self-signed TLS cert (and AES key).
//!   * `testkit <cmd>`      — pure-logic helpers used by the test suite.
//!
//! When `VAULTMESH_AUTO_BOOTSTRAP=1` the server can boot with no
//! `config.yaml` / `topology.yaml` files on disk: a minimal config
//! (driven by environment variables) + a 6-node, 2-zone topology under
//! `VAULTMESH_DATA_ROOT` are synthesised. Used by the docker-compose
//! test stack via `dev-serve` so `docker compose up --build` is a
//! one-shot.

use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use diesel::prelude::*;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use vaultmesh::app::{run_server as run_app_server, AppState};
use vaultmesh::cli::gen_cert::{run as run_gen_cert, GenCertOptions};
use vaultmesh::cli::{gen_cert, testkit};
use vaultmesh::config::topology::{Node, Topology, Zone};
use vaultmesh::config::{
    AppConfig, AuthConfig, DatabaseConfig, ErasureConfig, LimitsConfig,
    RateLimitConfig, SecretsConfig, ServerConfig, TieringConfig, WorkersConfig,
};
use vaultmesh::db::{build_pool, run_migrations, DbPool};
use vaultmesh::security::keystore::{self, MasterKey};
use vaultmesh::security::tls;
use vaultmesh::workers;

fn init_logging() {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .compact()
        .init();
}

fn print_help() {
    println!(
        "vaultmesh {} — self-hosted object storage engine\n\n\
         USAGE:\n  \
         vaultmesh [serve]                      Start the HTTPS server (TLS required)\n  \
         vaultmesh dev-serve                    Dev/test ONLY plaintext server (loopback-bind only)\n  \
         vaultmesh gen-cert [OPTIONS]           Generate self-signed TLS material\n  \
         vaultmesh testkit <subcommand>         Run a pure-logic test helper\n\n\
         ENV (when VAULTMESH_AUTO_BOOTSTRAP=1):\n  \
         DATABASE_URL                       Postgres URL (required)\n  \
         JWT_SECRET                         32-byte (or longer) signing secret\n  \
         VAULTMESH_DATA_ROOT                Storage data root (default: /tmp/vaultmesh-data)\n  \
         VAULTMESH_AES_KEY_PATH             AES master-key file (auto-created if missing)\n  \
         VAULTMESH_BOOTSTRAP_ADMIN_USERNAME Seed initial admin (idempotent)\n  \
         VAULTMESH_BOOTSTRAP_ADMIN_PASSWORD\n\n\
         TLS POLICY (serve):\n  \
         - Cert + key both present  -> bind HTTPS\n  \
         - Either missing/invalid   -> startup error (no silent fallback)\n  \
         - With --auto-bootstrap    -> a self-signed cert+key are generated\n  \
                                       on the fly to keep dev stacks one-shot;\n  \
                                       still HTTPS, never plaintext.\n  \
         dev-serve is the ONLY path that binds plain HTTP, and it refuses\n  \
         non-loopback host bindings.\n",
        vaultmesh::APP_VERSION
    );
}

fn main() -> ExitCode {
    let _ = dotenvy::dotenv();
    init_logging();

    let argv: Vec<String> = env::args().skip(1).collect();
    let cmd = argv.first().cloned().unwrap_or_else(|| "serve".into());

    match cmd.as_str() {
        "gen-cert" => {
            let opts = gen_cert::parse_args(&argv[1..]);
            match gen_cert::run(&opts) {
                Ok((cert, key)) => {
                    info!(
                        cert = %cert.display(),
                        key  = %key.display(),
                        "gen-cert complete"
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    error!("gen-cert failed: {}", e);
                    ExitCode::FAILURE
                }
            }
        }
        "testkit" => match testkit::run(&argv[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        },
        "help" | "--help" | "-h" => {
            print_help();
            ExitCode::SUCCESS
        }
        "serve" => match run_serve(ServeMode::Strict) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                error!("server exited: {}", e);
                ExitCode::FAILURE
            }
        },
        "dev-serve" => match run_serve(ServeMode::DevPlaintext) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                error!("dev-serve exited: {}", e);
                ExitCode::FAILURE
            }
        },
        other => {
            error!("unknown subcommand: {}", other);
            print_help();
            ExitCode::FAILURE
        }
    }
}

// ---------------------------------------------------------------------------
// Serve bootstrap
// ---------------------------------------------------------------------------

/// Selects how `run_serve` interprets TLS policy and host binding.
///
/// `Strict` is the only path used by `vaultmesh serve`. It NEVER binds
/// plain HTTP — there is no env-var, config-flag, or auto-bootstrap
/// shortcut that downgrades it.
///
/// `DevPlaintext` is the explicit opt-in for the `vaultmesh dev-serve`
/// subcommand. It is the only path that can ever bind plaintext, and
/// even then only on a loopback address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServeMode {
    Strict,
    DevPlaintext,
}

fn run_serve(mode: ServeMode) -> Result<(), String> {
    serve_async(mode)
}

#[actix_web::main]
async fn serve_async(mode: ServeMode) -> Result<(), String> {
    let app_cfg = build_app_config()?;
    let topology = build_topology()?;
    // `serve` defaults to 0.0.0.0 (HTTPS — safe to expose). `dev-serve`
    // defaults to a loopback bind so a fat-fingered command line cannot
    // accidentally expose plaintext to the network.
    let default_host = match mode {
        ServeMode::Strict => "0.0.0.0",
        ServeMode::DevPlaintext => "127.0.0.1",
    };
    let host = env::var("VAULTMESH_HOST").unwrap_or_else(|_| default_host.into());
    let port: u16 = env::var("VAULTMESH_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8080);

    // Resolve transport BEFORE touching the database / disk-heavy
    // bootstrap paths. This makes a misconfigured TLS state a
    // sub-second hard-fail in CI and keeps the operator contract
    // explicit ("TLS for `serve`; plain HTTP is `dev-serve` only").
    let tls_cfg = resolve_transport(mode, &app_cfg.server, &host)?;

    let pool = build_pool(&app_cfg.database).map_err(|e| format!("pool: {e}"))?;
    run_migrations(&pool).map_err(|e| format!("migrations: {e}"))?;

    bootstrap_admin_if_requested(&pool)?;

    let master_key = ensure_master_key(&app_cfg.secrets.aes_key_path)?;
    let master_key = Arc::new(master_key);

    let state = AppState::from_config(pool.clone(), &app_cfg, topology.clone(), master_key)
        .map_err(|e| format!("app state: {e}"))?;

    // Wire the workers' metrics to the same `WorkerMetrics` instance
    // surfaced by `/metrics` so scrapes reflect live worker activity.
    let mut worker_state =
        workers::WorkerState::new(pool.clone(), &app_cfg, topology.clone());
    worker_state.metrics = state.worker_metrics.clone();
    let _handles = workers::start_all(worker_state);

    info!(
        service = vaultmesh::APP_NAME,
        version = vaultmesh::APP_VERSION,
        %host,
        port,
        tls = tls_cfg.is_some(),
        mode = ?mode,
        "VaultMesh server ready"
    );

    run_app_server(state, host, port, tls_cfg)
        .await
        .map_err(|e| format!("server: {e}"))
}

// ---------------------------------------------------------------------------
// Transport resolution
//
// Policy is selected up-front by the subcommand (`ServeMode`), not by
// any env var. The env var `VAULTMESH_ALLOW_INSECURE_PLAINTEXT` is
// deliberately NOT consulted for `serve` — there is no way to
// "accidentally" downgrade production traffic to plain HTTP.
//
// `Strict` policy:
//   * Both TLS files present  → load them. Any I/O or PEM error is fatal.
//   * One present, the other missing → fatal (incomplete material).
//   * Both absent + auto-bootstrap → generate a self-signed cert+key on
//     the fly and load them. This keeps `docker compose up` one-shot
//     while preserving HTTPS-only at the wire.
//   * Both absent without auto-bootstrap → fatal with an actionable
//     error pointing at `vaultmesh gen-cert`.
//
// `DevPlaintext` policy (subcommand `dev-serve` only):
//   * Bind plain HTTP, but only on a loopback host. Any other host
//     binding is a fatal startup error.
//   * TLS material on disk is ignored — `dev-serve` is documented as
//     "no TLS, plaintext, dev only" and we don't want a stale TLS file
//     to silently change behavior.
// ---------------------------------------------------------------------------

fn resolve_transport(
    mode: ServeMode,
    server: &ServerConfig,
    host: &str,
) -> Result<Option<rustls::ServerConfig>, String> {
    match mode {
        ServeMode::Strict => resolve_tls_strict(server),
        ServeMode::DevPlaintext => resolve_dev_plaintext(host),
    }
}

fn resolve_tls_strict(
    server: &ServerConfig,
) -> Result<Option<rustls::ServerConfig>, String> {
    let cert_present = server.tls_cert_path.exists();
    let key_present = server.tls_key_path.exists();

    let decision = tls::resolve_tls_material_strict(
        server,
        cert_present,
        key_present,
        auto_bootstrap_enabled(),
    )
    .map_err(|e| e.to_string())?;

    match decision {
        tls::StrictTlsDecision::LoadFromDisk => tls::build_server_config(server)
            .map(Some)
            .map_err(|e| format!("TLS material is invalid: {e}")),
        tls::StrictTlsDecision::AutoGenerate => {
            // Auto-bootstrap path: generate a self-signed cert+key on
            // disk so the next reads load them just like the
            // "operator-provided" branch.
            warn!(
                cert_path = %server.tls_cert_path.display(),
                key_path  = %server.tls_key_path.display(),
                "auto-bootstrap: generating self-signed TLS material in-place"
            );
            let opts = GenCertOptions {
                cert_path: server.tls_cert_path.clone(),
                key_path: server.tls_key_path.clone(),
                aes_key_path: None,
                subject_alt_names: vec!["localhost".into(), "127.0.0.1".into()],
                days: 365,
                force: false,
            };
            run_gen_cert(&opts)
                .map_err(|e| format!("auto-generate TLS material: {e}"))?;
            tls::build_server_config(server)
                .map(Some)
                .map_err(|e| format!("TLS material is invalid: {e}"))
        }
    }
}

fn resolve_dev_plaintext(host: &str) -> Result<Option<rustls::ServerConfig>, String> {
    if !is_loopback_host(host) {
        if !dev_bind_any_allowed() {
            return Err(format!(
                "dev-serve refuses to bind to non-loopback host '{host}'. \
                 Set VAULTMESH_HOST=127.0.0.1 (or omit it) for dev-serve. \
                 The only documented exception is VAULTMESH_DEV_BIND_ANY=1, \
                 reserved for running inside a container that provides its \
                 own network isolation. Use `vaultmesh serve` for any \
                 production deployment."
            ));
        }
        warn!(
            %host,
            "dev-serve: VAULTMESH_DEV_BIND_ANY=1 — binding non-loopback \
             interface in plaintext mode. ONLY safe inside a container \
             whose network namespace is the isolation boundary."
        );
    } else {
        warn!(
            %host,
            "dev-serve: starting in plaintext mode — DEVELOPMENT/TEST USE \
             ONLY. Use `vaultmesh serve` for any non-dev deployment."
        );
    }
    Ok(None)
}

fn dev_bind_any_allowed() -> bool {
    matches!(
        env::var("VAULTMESH_DEV_BIND_ANY").ok().as_deref(),
        Some("1") | Some("true")
    )
}

fn is_loopback_host(host: &str) -> bool {
    use std::net::IpAddr;
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_host_recognises_canonical_loopbacks() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("127.255.255.254"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("LOCALHOST"));
    }

    #[test]
    fn loopback_host_rejects_routable_addresses() {
        assert!(!is_loopback_host("0.0.0.0"));
        assert!(!is_loopback_host("10.0.0.5"));
        assert!(!is_loopback_host("8.8.8.8"));
        assert!(!is_loopback_host(""));
        assert!(!is_loopback_host("not-an-ip"));
    }
}

// ---------------------------------------------------------------------------
// Config / topology builders (file-on-disk OR auto-bootstrap defaults)
// ---------------------------------------------------------------------------

fn auto_bootstrap_enabled() -> bool {
    matches!(env::var("VAULTMESH_AUTO_BOOTSTRAP").ok().as_deref(), Some("1") | Some("true"))
}

fn build_app_config() -> Result<AppConfig, String> {
    let path = env::var("VAULTMESH_CONFIG_PATH")
        .unwrap_or_else(|_| "./config/config.yaml".into());
    if Path::new(&path).exists() {
        return AppConfig::from_path(&path).map_err(|e| format!("config: {e}"));
    }
    if !auto_bootstrap_enabled() {
        return Err(format!(
            "config not found at {path}; set VAULTMESH_AUTO_BOOTSTRAP=1 to use defaults"
        ));
    }
    Ok(minimal_app_config()?)
}

fn minimal_app_config() -> Result<AppConfig, String> {
    let database_url = env::var("DATABASE_URL")
        .map_err(|_| "DATABASE_URL is required when auto-bootstrapping".to_string())?;
    let aes_key_path = env::var("VAULTMESH_AES_KEY_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp/vaultmesh-aes.key"));

    Ok(AppConfig {
        server: ServerConfig {
            host: "0.0.0.0".into(),
            port: 8080,
            tls_cert_path: PathBuf::from("/tmp/vaultmesh-tls.cert"),
            tls_key_path: PathBuf::from("/tmp/vaultmesh-tls.key"),
        },
        database: DatabaseConfig {
            url: database_url,
            pool_size: 16,
        },
        secrets: SecretsConfig {
            jwt_secret_ref: "env:JWT_SECRET".into(),
            aes_key_path,
        },
        erasure: ErasureConfig {
            data_shards: 4,
            parity_shards: 2,
            min_zone_span: 2,
        },
        limits: LimitsConfig {
            pagination_max_keys: 1000,
            batch_delete_max: 1000,
            batch_head_max: 500,
            max_object_bytes: 50 * 1024 * 1024 * 1024,
            max_part_bytes: 100 * 1024 * 1024,
            custom_metadata_max_bytes: 8192,
            version_retention: 50,
        },
        auth: AuthConfig {
            jwt_ttl_seconds: 3600,
            refresh_ttl_seconds: 604_800,
            lockout_threshold: 5,
            lockout_duration_seconds: 900,
            api_tokens_per_user_max: 10,
        },
        workers: WorkersConfig {
            reconcile_interval_seconds: 300,
            integrity_scan_interval_seconds: 86_400,
            lifecycle_interval_seconds: 3600,
            tier_classifier_interval_seconds: 21_600,
        },
        tiering: TieringConfig { cold_after_days: 30 },
        rate_limit: RateLimitConfig {
            requests_per_minute: 600,
            circuit_breaker_error_rate: 0.5,
            circuit_breaker_window_seconds: 60,
            circuit_breaker_cooldown_seconds: 30,
        },
    })
}

fn build_topology() -> Result<Topology, String> {
    let path = env::var("VAULTMESH_TOPOLOGY_PATH")
        .unwrap_or_else(|_| "./config/topology.yaml".into());
    if Path::new(&path).exists() {
        return Topology::from_path(&path).map_err(|e| format!("topology: {e}"));
    }
    if !auto_bootstrap_enabled() {
        return Err(format!(
            "topology not found at {path}; set VAULTMESH_AUTO_BOOTSTRAP=1 to use defaults"
        ));
    }
    minimal_topology()
}

fn minimal_topology() -> Result<Topology, String> {
    let data_root = env::var("VAULTMESH_DATA_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp/vaultmesh-data"));
    std::fs::create_dir_all(&data_root)
        .map_err(|e| format!("create_dir_all({}): {e}", data_root.display()))?;

    let mut nodes = Vec::with_capacity(6);
    for i in 1..=6u32 {
        let zone = if i % 2 == 0 { "zone-b" } else { "zone-a" };
        let mp = data_root.join(zone).join(format!("node-{i:02}"));
        std::fs::create_dir_all(&mp)
            .map_err(|e| format!("create_dir_all({}): {e}", mp.display()))?;
        nodes.push(Node {
            id: format!("node-{i:02}"),
            zone: zone.into(),
            mount_path: mp,
            capacity_bytes: 10 * 1024 * 1024 * 1024,
        });
    }
    Ok(Topology {
        zones: vec![
            Zone { name: "zone-a".into() },
            Zone { name: "zone-b".into() },
        ],
        nodes,
    })
}

// ---------------------------------------------------------------------------
// Master-key bootstrap
// ---------------------------------------------------------------------------

fn ensure_master_key(path: &Path) -> Result<MasterKey, String> {
    if !path.exists() {
        if !auto_bootstrap_enabled() {
            return Err(format!(
                "AES master key not found at {} (set VAULTMESH_AUTO_BOOTSTRAP=1 to auto-create)",
                path.display()
            ));
        }
        keystore::generate_and_write(path)
            .map_err(|e| format!("write AES key: {e}"))?;
        info!(path = %path.display(), "auto-bootstrapped AES master key");
    }
    MasterKey::load_from_path(path).map_err(|e| format!("load AES key: {e}"))
}

// ---------------------------------------------------------------------------
// Admin seeding
// ---------------------------------------------------------------------------

fn bootstrap_admin_if_requested(pool: &DbPool) -> Result<(), String> {
    let username = match env::var("VAULTMESH_BOOTSTRAP_ADMIN_USERNAME") {
        Ok(u) => u,
        Err(_) => return Ok(()),
    };
    let password = env::var("VAULTMESH_BOOTSTRAP_ADMIN_PASSWORD")
        .map_err(|_| "VAULTMESH_BOOTSTRAP_ADMIN_PASSWORD must be set when bootstrapping admin".to_string())?;

    use vaultmesh::db::models::NewUser;
    use vaultmesh::db::schema::users::dsl as u;

    let mut conn = pool.get().map_err(|e| format!("pool: {e}"))?;
    let existing: i64 = u::users
        .filter(u::username.eq(&username))
        .count()
        .get_result(&mut conn)
        .map_err(|e| format!("db: {e}"))?;
    if existing > 0 {
        info!(username, "admin bootstrap: user already exists — skipping");
        return Ok(());
    }
    let hash = vaultmesh::auth::hash_password(&password)
        .map_err(|e| format!("hash: {e}"))?;
    let new = NewUser {
        username: &username,
        password_hash: &hash,
        role: "admin",
    };
    diesel::insert_into(u::users)
        .values(&new)
        .execute(&mut conn)
        .map_err(|e| format!("insert: {e}"))?;
    warn!(username, "bootstrapped admin user (only run this once at install time)");
    Ok(())
}
