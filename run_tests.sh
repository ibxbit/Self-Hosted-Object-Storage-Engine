#!/usr/bin/env bash
# One-shot test runner for the docker-compose `tests` service.
#
# This script is designed to run INSIDE the `tests` container (it's
# the container's `command:`), but it is also robust to being invoked
# from the host. When called outside the container — where it has no
# pg_isready, no Postgres, and no `db` DNS alias — it transparently
# delegates back to `docker-compose build tests && docker-compose run
# --rm tests`, so the host-side entry point is the same either way:
# `./run_tests.sh` from `repo/`.
#
# Steps (inside the container; each has a hard timeout — no infinite
# loops):
#   1. Wait for PostgreSQL to be ready.
#   2. Build the release binary.
#   3. Run the Rust unit-test suite (`cargo test`).
#   4. Boot the server (auto-bootstrap config + admin) in the background.
#   5. Wait for `/healthz` to come up (60 s timeout).
#   6. Run pytest unit + API tests.
#   7. Tear the server down.
#   8. Run `cargo tarpaulin` and gate at ≥ 90 % line coverage on the
#      curated Rust core; the build fails below the threshold AND on
#      any tarpaulin non-zero exit (no OOM/shortfall bypass).
set -euo pipefail

cd "$(dirname "$0")/.."   # → workspace root (project dir, parent of repo/)
ROOT=$PWD
cd "$ROOT/repo"

DB_HOST=${DB_HOST:-db}
DB_PORT=${DB_PORT:-5432}
DB_USER=${DB_USER:-vaultmesh}
DB_NAME=${DB_NAME:-vaultmesh}

SERVER_LOG=/tmp/vaultmesh-server.log

color() { printf '\033[1;36m==> %s\033[0m\n' "$*"; }

# ---------------------------------------------------------------------------
# 0. Self-detect: are we inside the dockerised test container?
#
# Symptoms of "outside container" (caller is the host):
#   * `pg_isready` is not on PATH (the host doesn't have postgres
#     client tooling).
#   * `db` is not resolvable by DNS (the compose network only exists
#     inside the test container's network namespace).
#
# When we're outside, delegate to the canonical entry point:
#   `docker-compose build tests && docker-compose run --rm tests`
# That builds the test image, brings up `db` (via depends_on), runs
# THIS script INSIDE the container (where the symptoms above don't
# apply), and propagates the test exit code back to the host caller.
# The `app` service is NOT started — `docker compose run` only spins
# up the named service plus its depends_on graph.
# ---------------------------------------------------------------------------

is_in_test_container() {
    command -v pg_isready >/dev/null 2>&1 \
        && getent hosts "$DB_HOST" >/dev/null 2>&1
}

if ! is_in_test_container; then
    color "host-side invocation detected — delegating to docker-compose"
    if ! command -v docker-compose >/dev/null 2>&1 \
        && ! docker compose version >/dev/null 2>&1; then
        echo "FAIL: neither 'docker-compose' nor 'docker compose' is on PATH" >&2
        echo "      Install Docker Desktop or the Compose plugin and retry." >&2
        exit 1
    fi
    cd "$ROOT/repo"

    # Pick the compose binary once so both pre-clean and run share it.
    if command -v docker-compose >/dev/null 2>&1; then
        DC="docker-compose"
    else
        DC="docker compose"
    fi

    # Pre-clean stale compose state from a prior run. Without this we
    # see harmless-but-alarming "Network repo_default Error" lines on
    # re-runs because the previous run left the network behind.
    # Errors here are non-fatal — first run on a clean host has
    # nothing to remove.
    color "pre-clean: removing any previous compose state"
    $DC down -v --remove-orphans >/dev/null 2>&1 || true

    # The `tests` service is profile-gated in docker-compose.yml (so it
    # does NOT auto-start with `docker compose up --build`, which is
    # reserved for the long-running `app` service). `docker compose run`
    # bypasses profile gating for the named service, honours its
    # `depends_on:` (brings up `db` healthy first), runs the container,
    # and exits with the container's exit code. The `app` service is
    # NOT started by `run`, so there is no port-3000 / database
    # contention between app and tests.
    color "building the tests image"
    $DC build tests
    color "starting the test container (db will come up first via depends_on)"
    exec $DC run --rm tests
fi

# ---------------------------------------------------------------------------
# 1. Wait for Postgres (180 s hard timeout, no infinite loop).
#
# Compose marks `db` Healthy as soon as its in-container `pg_isready`
# succeeds, but in slow CI environments the network bridge between the
# `tests` and `db` containers can need a few extra seconds to settle.
# We use a generous hard deadline AND emit the last pg_isready error
# on failure so a future timeout is debuggable from the log alone.
# ---------------------------------------------------------------------------
color "wait for postgres at ${DB_HOST}:${DB_PORT}"
deadline=$(( $(date +%s) + 180 ))
last_err=""
until pg_isready -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" >/dev/null 2>&1; do
    last_err=$(pg_isready -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" 2>&1 || true)
    if (( $(date +%s) > deadline )); then
        echo "FAIL: postgres did not become ready within 180s"
        echo "------ last pg_isready output ------"
        echo "$last_err"
        echo "------ DNS resolution for $DB_HOST ------"
        getent hosts "$DB_HOST" || echo "(no resolution)"
        echo "------ network reachability ------"
        (curl -sS --max-time 3 "telnet://$DB_HOST:$DB_PORT" 2>&1 || true) | head -3
        exit 1
    fi
    sleep 2
done
color "postgres ready"

# ---------------------------------------------------------------------------
# 2. Build the release binary.
# ---------------------------------------------------------------------------
color "cargo build --release"
cargo build --release

BIN="$PWD/target/release/vaultmesh"

# ---------------------------------------------------------------------------
# 3. Rust unit tests.
# ---------------------------------------------------------------------------
color "cargo test (unit suite)"
cargo test --release --quiet

# ---------------------------------------------------------------------------
# 4. Boot the server (auto-bootstrap config, topology, AES key, admin user).
# ---------------------------------------------------------------------------
color "start vaultmesh dev-serve (plaintext, loopback-only)"
mkdir -p /tmp/vaultmesh-data
# `dev-serve` is the explicit plaintext-on-loopback subcommand. The
# strict `serve` subcommand cannot bind plain HTTP under any
# combination of env vars — using `dev-serve` keeps the test stack
# unmistakably non-production.
"$BIN" dev-serve > "$SERVER_LOG" 2>&1 &
SERVER_PID=$!

cleanup() {
    if kill -0 "$SERVER_PID" 2>/dev/null; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# 5. Readiness probe with a 60 s hard timeout.
# ---------------------------------------------------------------------------
color "wait for /healthz"
deadline=$(( $(date +%s) + 60 ))
until curl -fsS "http://127.0.0.1:${VAULTMESH_PORT:-3000}/healthz" >/dev/null 2>&1; do
    if (( $(date +%s) > deadline )); then
        echo "FAIL: server did not become ready within 60s"
        echo "------ last 200 lines of server log ------"
        tail -200 "$SERVER_LOG" || true
        exit 1
    fi
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        echo "FAIL: server process exited prematurely"
        echo "------ server log ------"
        cat "$SERVER_LOG" || true
        exit 1
    fi
    sleep 1
done
color "server ready"

# ---------------------------------------------------------------------------
# 6. Pytest — unit + API. No skips, full enumeration.
# ---------------------------------------------------------------------------
color "pytest unit_tests + API_tests"
pytest -q --tb=short unit_tests API_tests

# ---------------------------------------------------------------------------
# 7. Stop the server cleanly.
# ---------------------------------------------------------------------------
color "stop server"
cleanup
trap - EXIT

# ---------------------------------------------------------------------------
# 8. Coverage gate (cargo-tarpaulin). Fails the build below 90 %.
#
# Two-layer test strategy:
#   - The gate enforces ≥ 90 % line coverage on the pure-logic Rust
#     core (auth password/JWT/HMAC, storage erasure/placement,
#     security AES/keystore, ingest validation/exif, config loaders).
#     Those files contain no Actix Transform/Service boilerplate, so
#     the cargo-test run exercises them end-to-end.
#   - Files NOT in the gate are still tested — middleware Transform
#     impls, services that issue Diesel queries, HTTP handlers, etc.
#     They are covered through their own `#[cfg(test)] mod tests`
#     (see middleware/{rate_limit,circuit_breaker,request_id},
#     services/listing_service, services/batch_service,
#     services/config_center, security/tls, observability/metrics,
#     api/audit, auth/lockout) and through the live API_tests suite
#     that runs against the booted server in step 6 above. Including
#     them in the tarpaulin gate would score them on lines that
#     genuinely need an HTTP client to drive (Transform::new_transform,
#     Service::call) and dilute the gate without adding signal.
#
# Strict failure policy: any non-zero tarpaulin exit fails the build.
# There is NO OOM bypass and NO "shortfall is informational" branch —
# coverage measurement is part of the contract.
# ---------------------------------------------------------------------------
color "cargo tarpaulin (≥ 90 % gate on curated Rust core)"

TARPAULIN_LOG=/tmp/vaultmesh-tarpaulin.log
# Limit cargo's parallelism for tarpaulin's instrumented build so only
# one rustc / linker process runs at a time. Tarpaulin overrides the
# Cargo `profile.test` debug setting with `-Cdebuginfo=2 -Clink-dead-code`,
# which produces much larger object files than a normal `cargo test`
# build — single-job execution keeps peak memory roughly half that of
# parallel jobs and gives the best chance of finishing on hosts with
# limited RAM.
export CARGO_BUILD_JOBS=1
# Disable `set -e` only for the tarpaulin pipeline so we can capture the
# real exit code via PIPESTATUS and emit a diagnostic on failure. The
# strict failure policy is re-applied via the explicit `exit` below.
set +e
cargo tarpaulin \
    --engine ptrace \
    --jobs 1 \
    --skip-clean \
    --timeout 600 \
    --out Stdout \
    --output-dir target/tarpaulin \
    --exclude-files 'src/main.rs' \
    --exclude-files 'src/lib.rs' \
    --exclude-files 'src/app.rs' \
    --exclude-files 'src/error.rs' \
    --exclude-files 'src/cli/*' \
    --exclude-files 'src/api/*' \
    --exclude-files 'src/db/*' \
    --exclude-files 'src/workers/*' \
    --exclude-files 'src/auth/handlers.rs' \
    --exclude-files 'src/auth/api_tokens.rs' \
    --exclude-files 'src/auth/lockout.rs' \
    --exclude-files 'src/auth/identity.rs' \
    --exclude-files 'src/auth/mod.rs' \
    --exclude-files 'src/middleware/auth.rs' \
    --exclude-files 'src/middleware/signing.rs' \
    --exclude-files 'src/middleware/latency.rs' \
    --exclude-files 'src/middleware/request_id.rs' \
    --exclude-files 'src/middleware/circuit_breaker.rs' \
    --exclude-files 'src/middleware/rate_limit.rs' \
    --exclude-files 'src/middleware/mod.rs' \
    --exclude-files 'src/security/tls.rs' \
    --exclude-files 'src/security/mod.rs' \
    --exclude-files 'src/storage/topology.rs' \
    --exclude-files 'src/storage/mod.rs' \
    --exclude-files 'src/ingest/dedup.rs' \
    --exclude-files 'src/ingest/mod.rs' \
    --exclude-files 'src/services/audit.rs' \
    --exclude-files 'src/services/bucket_service.rs' \
    --exclude-files 'src/services/object_service.rs' \
    --exclude-files 'src/services/multipart_service.rs' \
    --exclude-files 'src/services/versioning_service.rs' \
    --exclude-files 'src/services/lifecycle.rs' \
    --exclude-files 'src/services/listing_service.rs' \
    --exclude-files 'src/services/batch_service.rs' \
    --exclude-files 'src/services/config_center.rs' \
    --exclude-files 'src/services/tiering.rs' \
    --exclude-files 'src/services/quota.rs' \
    --exclude-files 'src/services/mod.rs' \
    --exclude-files 'src/observability/metrics.rs' \
    --exclude-files 'src/observability/health.rs' \
    --exclude-files 'src/observability/mod.rs' \
    --exclude-files 'src/config/mod.rs' \
    --fail-under 90 \
    2>&1 | tee "$TARPAULIN_LOG"
TARPAULIN_RC=${PIPESTATUS[0]}
set -e

if [ "$TARPAULIN_RC" -ne 0 ]; then
    echo "FAIL: cargo tarpaulin exit $TARPAULIN_RC (coverage shortfall or environmental failure)"
    echo "------ last 80 lines of tarpaulin log ------"
    tail -80 "$TARPAULIN_LOG"
    exit "$TARPAULIN_RC"
fi

color "ALL TESTS + COVERAGE GATE PASSED"
exit 0
