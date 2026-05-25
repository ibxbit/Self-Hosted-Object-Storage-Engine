# VaultMesh — Self-Hosted Object Storage Engine

> **Project type:** `backend`
> **Stack:** Rust 1.88 (Actix-web + Diesel) + PostgreSQL 15
> **Distribution:** Docker only (single-binary inside a container)
> **Default access (compose):** `http://localhost:3000`

Single-binary, fully offline, S3-compatible object storage for on-prem
infrastructure teams. Reed–Solomon erasure-coded shards on local mount
paths, JWT/HMAC auth with three-role RBAC, a Prometheus surface, and a
docker-compose workflow with two simple entry points: `docker-compose
up --build` brings up the database and the application; `./run_tests.sh`
brings up an isolated test stack and runs the full test matrix with a
≥ 90 % coverage gate.

* Roles — `admin`, `operator`, `reader`
* Auth — bcrypt + JWT (60 min) with rotating refresh, lockout 5/15
* HMAC-SHA256 signed programmatic access (≤ 10 token pairs / user)
* Reed–Solomon **k=4 / m=2** shards across up to 16 nodes / 4 zones,
  spanning ≥ 2 zones via consistent hashing
* Background workers — reconciliation (5 min), integrity audit (24 h),
  lifecycle expiration (1 h), tier classifier (6 h)
* Prometheus `/metrics` and `/healthz` (healthy ≥ 99 %, degraded ≥ 90 %)

---

## Requirements (host)

The only host-side requirements are:

* **Docker** Engine 20.10+ (or Docker Desktop 4.x)
* **Docker Compose** — either the v2 plugin (`docker compose ...`) or
  the v1 standalone (`docker-compose ...`). Both work; commands below
  use `docker-compose` for v1/v2 compatibility.

You do **not** need to install Rust, Postgres, libpq, Python, pytest,
`jq`, `openssl`, or anything else on the host. Every system dependency
is provisioned inside the container image (`Dockerfile`).

---

## Quickstart (Docker — authoritative)

The Docker-compose stack is the **only supported setup path**. There
are two entry points and they cover the two things you do with this
project: run it, and test it.

### Run the application

```bash
# Run from inside the `repo/` directory of this checkout.
cd repo
docker-compose up --build
```

That command:

1. Brings up `db` (Postgres 15) with a healthcheck.
2. Brings up `app` — the long-running `vaultmesh dev-serve` process,
   bound to `http://localhost:3000`. It auto-bootstraps the AES key,
   topology, and seed admin on first start (credentials sourced from
   `.env.example` via compose `env_file:`).
3. `db` and `app` stay running until you `Ctrl+C` or
   `docker-compose down`.

When `app` is healthy, `curl -fsS http://localhost:3000/healthz`
returns `200`.

### Run the full test matrix

```bash
# Run from inside the `repo/` directory of this checkout.
cd repo
./run_tests.sh
```

That script:

1. Detects it is on the host (not in a container) and delegates to
   compose: `docker-compose build tests && docker-compose run --rm tests`.
2. `docker-compose run` honours `depends_on:`, so `db` comes up first.
   The `tests` service is profile-gated, so it is NOT started by
   `docker-compose up --build` — only by this script (or by an
   explicit `docker-compose run --rm tests`).
3. Inside the test container, `run_tests.sh` re-enters and:
   * waits ≤ 180 s for `db` (hard deadline; no infinite loop),
   * builds the release binary,
   * runs `cargo test --release` (Rust unit suite),
   * boots `vaultmesh dev-serve` on container loopback,
   * waits ≤ 60 s for `/healthz` (hard deadline),
   * runs `pytest unit_tests/ API_tests/` end-to-end,
   * tears the server down,
   * runs `cargo tarpaulin --fail-under 90` on the curated Rust core.
4. Exits with the test status — non-zero on **any** failure (Postgres
   unhealthy, server not ready, test failure, **or coverage below
   90 %**). There is no OOM / shortfall bypass.

When `./run_tests.sh` exits with code 0 you should see:

```
==> ALL TESTS + COVERAGE GATE PASSED
```

That exit code 0 IS the canonical, deterministic verification that
the entire system — boot, migrations, auth, RBAC, objects, multipart,
batch, listing, lifecycle, quota, workers, observability,
encryption-at-rest — is wired correctly.

---

## Access

The compose `app` service publishes container port `3000` to the host.

| Item              | Value                                          |
|-------------------|------------------------------------------------|
| Base URL          | `http://localhost:3000`                        |
| Protocol          | HTTP (compose / dev-serve mode)                |
| Port              | `3000`                                         |
| Auth scheme       | `Authorization: Bearer <jwt>` or HMAC headers  |
| Health endpoint   | `GET /healthz`                                 |
| Metrics endpoint  | `GET /metrics`                                 |

> **HTTPS in production:** the same image binds **HTTPS** when started
> with the `serve` subcommand and TLS material. See
> [Production deployment (HTTPS-only)](#production-deployment-https-only)
> below. Production never speaks plain HTTP.

---

## Manual verification (while the stack is up)

While `docker-compose up --build` is running (the `app` service is up
and healthy), the following commands run from the host. Each is
deterministic — exact status code + payload shape. They use `curl`
only (which ships with most OS distributions and the Docker image);
**no `jq`, `grep`, or `openssl` is required**.

```bash
# Run the next four blocks from any host shell.

# 1. Health probe — must return 200 with body containing "healthy".
curl -fsS -o /dev/null -w '%{http_code}\n' http://localhost:3000/healthz
# expected stdout: 200

# 2. Prometheus surface — must return 200, content-type text/plain.
curl -fsS -o /dev/null -w '%{http_code} %{content_type}\n' \
    http://localhost:3000/metrics
# expected stdout: 200 text/plain; version=0.0.4 ...

# 3. Authenticate as the seeded admin — must return 200 with JSON body.
curl -fsS -o /tmp/login.json -w '%{http_code}\n' \
    -X POST http://localhost:3000/v1/auth/login \
    -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"admin12345pass"}'
# expected stdout: 200
# /tmp/login.json contains {"access_token":"...", "refresh_token":"...", ...}

# 4. Round-trip an object using the access token from /tmp/login.json.
# Pure-bash token extraction (no jq, python, sed, awk required).
LOGIN_JSON=$(cat /tmp/login.json)
TOKEN=${LOGIN_JSON#*\"access_token\":\"}
TOKEN=${TOKEN%%\"*}
curl -fsS -o /dev/null -w '%{http_code}\n' \
    -X PUT http://localhost:3000/v1/buckets/smoke \
    -H "Authorization: Bearer $TOKEN"
# expected stdout: 201

curl -fsS -o /dev/null -w '%{http_code}\n' \
    -X PUT http://localhost:3000/v1/objects/smoke/hello.txt \
    -H "Authorization: Bearer $TOKEN" \
    --data 'hello vaultmesh'
# expected stdout: 201

curl -fsS http://localhost:3000/v1/objects/smoke/hello.txt \
    -H "Authorization: Bearer $TOKEN"
# expected stdout: hello vaultmesh
```

If every status matches the expected value above and the final GET
echoes `hello vaultmesh`, the system is fully wired.

> The two-line `LOGIN_JSON` / `TOKEN` snippet in step 4 is a pure-bash
> token extractor — no `jq`, `python`, `sed`, or `awk` needed. It is
> the only documented extraction method for this verification flow.

### Long-running interactive server

`docker-compose up --build` already brings up the long-running `app`
service — same URL (`http://localhost:3000`), same auth (`admin` /
`admin12345pass`), no extra command needed. Stream logs with
`docker-compose logs -f app`. Shut down with `Ctrl+C` or
`docker-compose down`.

---

## Service endpoints

When the compose stack is running, all endpoints are reachable on
`http://localhost:3000`:

| URL                                                        | Purpose                       |
|------------------------------------------------------------|-------------------------------|
| `GET  /healthz`                                            | Cluster health                |
| `GET  /metrics`                                            | Prometheus exposition         |
| `POST /v1/auth/login`                                      | Issue access + refresh tokens |
| `POST /v1/auth/refresh`                                    | Rotate refresh token          |
| `POST /v1/auth/logout`                                     | Revoke refresh token          |
| `GET/POST/DELETE /v1/tokens[/{id}]`                        | Per-user API tokens (HMAC)    |
| `GET/PUT/DELETE /v1/buckets[/{name}]`                      | Bucket CRUD                   |
| `GET/PUT/DELETE/HEAD /v1/objects/{bucket}/{key}`           | Object CRUD                   |
| `GET /v1/buckets/{bucket}/objects`                         | List with pagination          |
| `POST /v1/multipart/...`                                   | Multipart workflow            |
| `POST /v1/batch/{bucket}/{delete,head}`                    | Bulk ops (caps 1000 / 500)    |
| `GET/PUT/DELETE /v1/admin/{config,users,storage,jobs,audit}` | Admin                       |

---

## Demo credentials

The compose stack provisions the admin out of the box. The operator
and reader accounts are created on demand with the snippet below.

| Role     | Username   | Password           | Provisioned by                                              |
|----------|------------|--------------------|-------------------------------------------------------------|
| admin    | `admin`    | `admin12345pass`   | `.env.example` (`VAULTMESH_BOOTSTRAP_ADMIN_*`) — automatic |
| operator | `operator` | `operator-pass-12` | manual snippet below — once per fresh stack                |
| reader   | `reader`   | `reader-pass-12`   | manual snippet below — once per fresh stack                |

All credential defaults live in **`.env.example`** (committed). The
compose `app` / `tests` / `db` services consume it via `env_file:`,
and the Dockerfile bundles `.env.example → .env` into the image so a
container started outside compose has the same defaults. No
credentials are hard-coded in `docker-compose.yml`.

### Provisioning the demo team

After the compose stack is healthy (host-side `curl http://localhost:3000/healthz`
returns 200), run:

```bash
# Run from any host shell. Re-uses /tmp/login.json from the
# verification step above; otherwise fetch a fresh admin token first
# (see "Manual verification" step 3).
# Pure-bash token extraction (same recipe as step 4 of verification).
LOGIN_JSON=$(cat /tmp/login.json)
TOKEN=${LOGIN_JSON#*\"access_token\":\"}
TOKEN=${TOKEN%%\"*}

curl -fsS -o /dev/null -w '%{http_code}\n' \
    -X POST http://localhost:3000/v1/admin/users \
    -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' \
    -d '{"username":"operator","password":"operator-pass-12","role":"operator"}'
# expected stdout: 201

curl -fsS -o /dev/null -w '%{http_code}\n' \
    -X POST http://localhost:3000/v1/admin/users \
    -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' \
    -d '{"username":"reader","password":"reader-pass-12","role":"reader"}'
# expected stdout: 201
```

> Treat the demo passwords as **demo-only**. Replace the
> `admin12345pass` value in `.env.example` (the single source of
> credential defaults) with a strong random secret pulled from a
> secret manager before any non-throwaway deployment.

---

## Tests

`./run_tests.sh` is the single test entry point. It works from a
clean host with nothing else running and brings up everything it
needs via docker-compose — `db` first (via `depends_on:`), then the
`tests` container which runs the full matrix:

* Rust unit suite (`cargo test --release`)
* Python unit tests (`pytest unit_tests/`)
* Python API tests (`pytest API_tests/`) against a freshly-booted
  in-container `vaultmesh dev-serve`
* `cargo tarpaulin --fail-under 90` on the curated Rust core

The script delegates from the host to the test container the first
time it is invoked, then re-enters itself inside the container.

```bash
# Run from inside `repo/`.
./run_tests.sh
```

To re-run the suite without rebuilding the image:

```bash
# Run from inside `repo/`.
docker-compose run --rm -w /workspace/repo tests bash run_tests.sh
```

To run a single pytest module against a still-running container:

```bash
# Run from inside `repo/`.
docker-compose exec -w /workspace/repo tests bash -lc 'pytest -q API_tests/test_security.py'
```

### What the coverage gate means here

`run_tests.sh` runs `cargo tarpaulin --fail-under 90` on a curated
subset of the Rust crate (the "Rust-tested core" — pure logic in
`auth/{passwords,jwt,hmac}`, `services/lifecycle`, `services/quota`,
`storage/{erasure,hash_ring,placement}`, `ingest/exif` &
`ingest/validation`, `security/aes` & `security/keystore`,
`config/{app_config,topology}`, `middleware/rbac`). Files that
primarily glue Actix to the service modules (HTTP handlers, app
wiring, the CLI binary) are excluded from the gate because they
require a live PostgreSQL plus an HTTP client to exercise — those
paths are covered by the API integration suite (`API_tests/`) that
runs against the booted server in the same test run. The tarpaulin
exclusion list is in `run_tests.sh` and is documented inline so the
gate cannot drift silently.

The gate is strict. Any tarpaulin non-zero exit — coverage below
90 %, linker OOM, ptrace permission denied — fails the build. There
is no informational "shortfall" branch and no environmental bypass.

---

## Production deployment (HTTPS-only)

For any non-dev deployment, run the **same Docker image** with the
`serve` subcommand and TLS material mounted in. `serve` is **strictly
TLS-only** — no env flag, no silent fallback, no plaintext code path.

```bash
docker run --rm -d \
    -p 443:8080 \
    -v $PWD/secrets/tls_cert.pem:/secrets/tls_cert.pem:ro \
    -v $PWD/secrets/tls_key.pem:/secrets/tls_key.pem:ro \
    -v $PWD/secrets/aes_master.key:/secrets/aes_master.key:ro \
    -v $PWD/config:/etc/vaultmesh:ro \
    -e DATABASE_URL=postgres://... \
    -e JWT_SECRET=$(openssl rand -hex 32) \
    -e VAULTMESH_AES_KEY_PATH=/secrets/aes_master.key \
    -e VAULTMESH_CONFIG_PATH=/etc/vaultmesh/config.yaml \
    -e VAULTMESH_TOPOLOGY_PATH=/etc/vaultmesh/topology.yaml \
    vaultmesh:latest serve
```

| Cert + key on disk | Auto-bootstrap | Result                                                |
|--------------------|----------------|-------------------------------------------------------|
| both present       | n/a            | binds **HTTPS**; bad PEMs fail fast                   |
| only one present   | n/a            | startup error (incomplete material)                   |
| neither present    | off            | startup error — TLS required (points at `gen-cert`)   |
| neither present    | on             | binary self-issues a dev cert+key, then binds **HTTPS** |

To pre-generate the TLS material outside the container:

```bash
docker run --rm -v $PWD/secrets:/out vaultmesh:latest gen-cert \
    --cert     /out/tls_cert.pem \
    --key      /out/tls_key.pem \
    --aes-key  /out/aes_master.key \
    --san      yourhost.example.com --san 127.0.0.1
```

### At-rest encryption for sensitive system_config entries

Anything written to `/v1/admin/config/{key}` with `encrypted=true` —
or whose key matches the sensitive heuristic (`secret`, `password`,
`token`, `api_key`, `private_key`) — is encrypted on the way to
PostgreSQL using AES-256-GCM under the master key referenced by
`secrets.aes_key_path`. Stored values carry an `enc:v1:` envelope so
the format is upgrade-safe; legacy plaintext rows continue to read
unchanged. List/`GET` endpoints redact sensitive values; the internal
`config_center::get_decrypted` path is the only way to materialise the
plaintext.

---

## Directory layout

```
Self-Hosted Object Storage Engine/
├── Cargo.toml
├── config/                 # config.yaml, topology.yaml (examples)
├── migrations/             # Diesel SQL migrations
├── src/
│   ├── api/                # HTTP handlers (buckets, objects, multipart, …)
│   ├── auth/               # passwords, JWT, lockout, HMAC, identity
│   ├── cli/                # gen-cert, testkit subcommands
│   ├── config/             # AppConfig + Topology loaders
│   ├── db/                 # schema, models, r2d2 pool
│   ├── ingest/             # validation, dedup, EXIF strip
│   ├── middleware/         # auth, signing, rate-limit, breaker, latency, …
│   ├── observability/      # Prometheus metrics + /healthz
│   ├── security/           # AES-256, TLS bootstrap, master key
│   ├── services/           # bucket / object / lifecycle / quota / tiering …
│   ├── storage/            # hash-ring, placement, erasure, shard I/O
│   ├── workers/            # reconcile, integrity, lifecycle, tier scheduler
│   ├── app.rs              # HttpServer composition + middleware order
│   ├── error.rs            # uniform S3-style error envelope
│   ├── lib.rs
│   └── main.rs             # serve | dev-serve | gen-cert | testkit
├── unit_tests/             # pytest helpers driven by `vaultmesh testkit`
├── API_tests/              # pytest end-to-end against a running server
├── docker-compose.yml
├── Dockerfile
└── run_tests.sh
```
