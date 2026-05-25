# Rust 1.88 — covers every transitive `package.rust-version` floor in
# the current Cargo.lock:
#   * actix-http / actix-web / bytestring / time / time-core    → 1.88
#   * diesel / diesel_derives / diesel_migrations               → 1.86
#   * icu_* / idna_adapter (pulled through `url`)               → 1.86
#   * Cargo.lock v4 parsing (default since 1.84) + edition2024  → 1.85
# The codebase itself stays on edition 2021; we only need a compiler
# that can build the dependency tree.
FROM rust:1.88-slim-bookworm

ENV CARGO_HOME=/usr/local/cargo \
    RUSTUP_HOME=/usr/local/rustup \
    DEBIAN_FRONTEND=noninteractive \
    CARGO_NET_RETRY=10 \
    CARGO_HTTP_TIMEOUT=120 \
    CARGO_HTTP_LOW_SPEED_LIMIT=10 \
    RUSTUP_IO_THREADS=1

WORKDIR /workspace

# System libraries: PostgreSQL client, libpq for Diesel, build tooling
# for native crates, and Python + pytest + requests for the existing
# test harness. We deliberately do NOT install rustup's
# `llvm-tools-preview` component — cargo-tarpaulin runs in `ptrace`
# mode in this image (see run_tests.sh), which uses the kernel's
# ptrace facility for line coverage and needs no extra LLVM
# instrumentation. This removes the only flaky 250 MB rustup CDN
# download from the build path.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        pkg-config \
        libssl-dev \
        libpq-dev \
        postgresql-client \
        python3 \
        python3-pip \
        python3-venv \
        ca-certificates \
        curl \
    && rm -rf /var/lib/apt/lists/*

RUN set -e; \
    for i in 1 2 3 4 5; do \
        pip3 install --no-cache-dir --break-system-packages \
            pytest==8.0.* \
            requests==2.31.* \
        && exit 0; \
        echo "pip attempt $i failed; retrying in 20s..." >&2; \
        sleep 20; \
    done; \
    echo "pip install failed after 5 attempts" >&2; \
    exit 1

# Coverage tool. Pinned for reproducibility.
RUN set -e; \
    for i in 1 2 3 4 5; do \
        cargo install cargo-tarpaulin --version 0.27.3 --locked --root /usr/local \
        && exit 0; \
        echo "cargo install cargo-tarpaulin attempt $i failed; retrying in 30s..." >&2; \
        sleep 30; \
    done; \
    echo "cargo install cargo-tarpaulin failed after 5 attempts" >&2; \
    exit 1

# Build context is `repo/` (per docker-compose.yml). The COPY below
# bakes the source into the image so the build can complete; at
# runtime the compose `volumes:` mount overlays the full workspace
# tree at /workspace (parent of repo/), which is why CMD references
# the runtime path `repo/run_tests.sh`.
COPY . /workspace

# Bundle a safe-defaults `.env` into the image so a container started
# outside docker-compose (no env_file) still has sane runtime values.
# docker-compose services additionally load `.env.example` via env_file,
# so the two paths converge on the same defaults.
COPY .env.example /workspace/.env

RUN chmod +x run_tests.sh

CMD ["bash", "repo/run_tests.sh"]
