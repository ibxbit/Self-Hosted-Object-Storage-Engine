"""Shared pytest fixtures for the VaultMesh test suite.

Two flavors of test:

* `unit_tests/`  — exercise pure-logic helpers via the `vaultmesh testkit`
                   subcommand (only needs the binary, which the docker
                   build produces ahead of pytest).
* `API_tests/`   — exercise the running HTTP server. Inside the docker
                   compose `tests` service these env vars are already
                   set; `run_tests.sh` boots the server before pytest
                   runs.

When run outside docker compose the fixtures fall back to localhost
defaults so a developer can `cargo run -- serve` in one shell and
`pytest` in another.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict

import pytest
import requests

REPO = Path(__file__).resolve().parent
RELEASE_BIN = REPO / "target" / "release" / "vaultmesh"
DEBUG_BIN = REPO / "target" / "debug" / "vaultmesh"


def _existing_binary() -> Path | None:
    if RELEASE_BIN.exists():
        return RELEASE_BIN
    if DEBUG_BIN.exists():
        return DEBUG_BIN
    return None


@pytest.fixture(scope="session")
def vaultmesh_binary() -> Path:
    binary = _existing_binary()
    if binary is not None:
        return binary
    if shutil.which("cargo") is None:
        pytest.fail("cargo not available and no prebuilt vaultmesh binary found")
    proc = subprocess.run(
        [
            "cargo",
            "build",
            "--release",
            "--manifest-path",
            str(REPO / "Cargo.toml"),
        ],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        pytest.fail(f"cargo build failed: {proc.stderr[-1500:]}")
    binary = _existing_binary()
    if binary is None:
        pytest.fail("vaultmesh binary missing after cargo build")
    return binary


@pytest.fixture(scope="session")
def testkit(vaultmesh_binary: Path) -> Callable[[str, Dict[str, Any]], Dict[str, Any]]:
    def _run(subcmd: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        proc = subprocess.run(
            [str(vaultmesh_binary), "testkit", subcmd],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise AssertionError(
                f"testkit {subcmd} failed (rc={proc.returncode}): {proc.stderr.strip()}"
            )
        return json.loads(proc.stdout)

    return _run


# ---------------------------------------------------------------------------
# API-test fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def base_url() -> str:
    return os.environ.get("VAULTMESH_BASE_URL", "http://127.0.0.1:3000").rstrip("/")


@pytest.fixture(scope="session")
def http():
    return requests


@pytest.fixture(scope="session")
def admin_credentials() -> tuple[str, str]:
    user = os.environ.get("VAULTMESH_ADMIN_USERNAME", "admin")
    pwd = os.environ.get("VAULTMESH_ADMIN_PASSWORD", "admin12345pass")
    return user, pwd


@pytest.fixture(scope="session")
def database_url() -> str | None:
    """The Postgres URL used by the running server. Tests that need to
    introspect actual stored bytes (e.g. encryption-at-rest assertions)
    use this — they SKIP if it's not set, since they cannot run
    without a live DB."""
    return os.environ.get("DATABASE_URL")


@pytest.fixture(scope="session")
def admin_token(http, base_url, admin_credentials) -> str:
    user, pwd = admin_credentials
    r = http.post(
        f"{base_url}/v1/auth/login",
        json={"username": user, "password": pwd},
        timeout=10,
    )
    if r.status_code != 200:
        pytest.fail(
            f"admin login failed at {base_url}: {r.status_code} {r.text[:300]}"
        )
    return r.json()["access_token"]


@pytest.fixture
def auth_headers(admin_token) -> Dict[str, str]:
    return {"Authorization": f"Bearer {admin_token}"}
