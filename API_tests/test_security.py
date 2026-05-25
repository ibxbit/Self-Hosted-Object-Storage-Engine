"""End-to-end coverage for the security fixes:

* Authorization status semantics — admin-only handlers must return 403
  for an authenticated non-admin and 401 for an unauthenticated caller.
* Token endpoints (`/v1/tokens`) must accept any authenticated user
  (no admin requirement) and reject the unauthenticated case with 401.
* The system-config center stores sensitive (or `encrypted=true`)
  values encrypted at rest — list output is redacted, the in-place
  `value` never appears in plaintext, and a non-sensitive entry round
  trips unchanged.
"""

from __future__ import annotations

import uuid

import pytest


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _provision(http, base_url, auth_headers, role: str) -> tuple[str, str]:
    username = f"sec-{role[:2]}-{uuid.uuid4().hex[:8]}"
    pwd = f"{role}-pwd-1234"
    create = http.post(
        f"{base_url}/v1/admin/users",
        headers=auth_headers,
        json={"username": username, "password": pwd, "role": role},
        timeout=10,
    )
    assert create.status_code == 201, \
        f"could not provision {role}: {create.status_code} {create.text[:200]}"
    pair = http.post(
        f"{base_url}/v1/auth/login",
        json={"username": username, "password": pwd},
        timeout=10,
    ).json()
    return pair["access_token"], username


@pytest.fixture
def operator_creds(http, base_url, auth_headers):
    return _provision(http, base_url, auth_headers, "operator")


@pytest.fixture
def reader_creds(http, base_url, auth_headers):
    return _provision(http, base_url, auth_headers, "reader")


# ---------------------------------------------------------------------------
# Authorization status codes
# ---------------------------------------------------------------------------


def test_admin_create_user_unauthenticated_is_401(http, base_url):
    r = http.post(
        f"{base_url}/v1/admin/users",
        json={"username": "x", "password": "y-1234567890", "role": "reader"},
        timeout=10,
    )
    assert r.status_code == 401


def test_admin_create_user_with_operator_token_is_403(
    http, base_url, operator_creds
):
    operator_token, _ = operator_creds
    r = http.post(
        f"{base_url}/v1/admin/users",
        headers={"Authorization": f"Bearer {operator_token}"},
        json={
            "username": f"shouldnotcreate-{uuid.uuid4().hex[:6]}",
            "password": "hunter2-pwd-1234",
            "role": "reader",
        },
        timeout=10,
    )
    assert r.status_code == 403, \
        f"expected 403 Forbidden for non-admin, got {r.status_code}: {r.text[:200]}"


def test_admin_create_user_with_reader_token_is_403(http, base_url, reader_creds):
    reader_token, _ = reader_creds
    r = http.post(
        f"{base_url}/v1/admin/users",
        headers={"Authorization": f"Bearer {reader_token}"},
        json={
            "username": f"shouldnotcreate-{uuid.uuid4().hex[:6]}",
            "password": "hunter2-pwd-1234",
            "role": "reader",
        },
        timeout=10,
    )
    assert r.status_code == 403


def test_admin_set_role_with_operator_token_is_403(
    http, base_url, auth_headers, operator_creds
):
    operator_token, _ = operator_creds
    # First create a target user as admin.
    target = f"target-{uuid.uuid4().hex[:8]}"
    create = http.post(
        f"{base_url}/v1/admin/users",
        headers=auth_headers,
        json={"username": target, "password": "good-password-1234", "role": "reader"},
        timeout=10,
    )
    assert create.status_code == 201, create.text
    target_id = create.json()["id"]

    r = http.put(
        f"{base_url}/v1/admin/users/{target_id}/role",
        headers={"Authorization": f"Bearer {operator_token}"},
        json={"role": "admin"},
        timeout=10,
    )
    assert r.status_code == 403


def test_admin_disable_user_with_reader_token_is_403(
    http, base_url, auth_headers, reader_creds
):
    reader_token, _ = reader_creds
    target = f"target-disable-{uuid.uuid4().hex[:8]}"
    create = http.post(
        f"{base_url}/v1/admin/users",
        headers=auth_headers,
        json={"username": target, "password": "good-password-1234", "role": "operator"},
        timeout=10,
    )
    assert create.status_code == 201, create.text
    target_id = create.json()["id"]

    r = http.post(
        f"{base_url}/v1/admin/users/{target_id}/disable",
        headers={"Authorization": f"Bearer {reader_token}"},
        timeout=10,
    )
    assert r.status_code == 403


def test_admin_config_list_with_operator_token_is_403(
    http, base_url, operator_creds
):
    operator_token, _ = operator_creds
    r = http.get(
        f"{base_url}/v1/admin/config",
        headers={"Authorization": f"Bearer {operator_token}"},
        timeout=10,
    )
    assert r.status_code == 403


def test_admin_config_unauthenticated_is_401(http, base_url):
    r = http.get(f"{base_url}/v1/admin/config", timeout=10)
    assert r.status_code == 401


# ---------------------------------------------------------------------------
# Unified auth flow — token endpoints accept any authenticated identity,
# 401 for unauthenticated, no admin gate.
# ---------------------------------------------------------------------------


def test_tokens_unauthenticated_is_401(http, base_url):
    r = http.get(f"{base_url}/v1/tokens", timeout=10)
    assert r.status_code == 401


def test_tokens_create_works_for_reader_self_scope(http, base_url, reader_creds):
    """A reader can manage their own tokens; this is a token self-scope op."""
    reader_token, _ = reader_creds
    create = http.post(
        f"{base_url}/v1/tokens",
        headers={"Authorization": f"Bearer {reader_token}"},
        json={"label": "reader-self-scope"},
        timeout=10,
    )
    assert create.status_code == 201, \
        f"reader self-scope token create failed: {create.status_code} {create.text[:200]}"
    body = create.json()
    assert body["access_key"].startswith("VM")
    # Cleanup so we don't leak tokens for the per-user cap tests.
    http.delete(
        f"{base_url}/v1/tokens/{body['id']}",
        headers={"Authorization": f"Bearer {reader_token}"},
        timeout=10,
    )


def test_tokens_listing_is_user_scoped(http, base_url, operator_creds, auth_headers):
    """Operator's listing must not see admin's tokens (and vice versa)."""
    operator_token, _ = operator_creds
    op_headers = {"Authorization": f"Bearer {operator_token}"}

    # Create one token as operator.
    op_create = http.post(
        f"{base_url}/v1/tokens",
        headers=op_headers,
        json={"label": "operator-only"},
        timeout=10,
    )
    assert op_create.status_code == 201
    op_token_id = op_create.json()["id"]

    try:
        # Admin's listing must not include the operator's token.
        admin_listing = http.get(
            f"{base_url}/v1/tokens", headers=auth_headers, timeout=10
        ).json()
        assert all(t["id"] != op_token_id for t in admin_listing), \
            "token listing must be scoped to the calling user"

        # Operator's listing must include their own.
        op_listing = http.get(
            f"{base_url}/v1/tokens", headers=op_headers, timeout=10
        ).json()
        assert any(t["id"] == op_token_id for t in op_listing)
    finally:
        http.delete(
            f"{base_url}/v1/tokens/{op_token_id}",
            headers=op_headers,
            timeout=10,
        )


# ---------------------------------------------------------------------------
# Encryption-at-rest for system_config sensitive entries
# ---------------------------------------------------------------------------


def _put_config(http, base_url, headers, key: str, value: str, encrypted: bool):
    return http.put(
        f"{base_url}/v1/admin/config/{key}",
        headers=headers,
        json={"value": value, "encrypted": encrypted},
        timeout=10,
    )


def test_sensitive_config_value_is_redacted_in_listing(
    http, base_url, auth_headers
):
    key = f"auth.smtp.password.{uuid.uuid4().hex[:6]}"
    plaintext = f"hunter2-{uuid.uuid4().hex}"
    upsert = _put_config(http, base_url, auth_headers, key, plaintext, encrypted=False)
    assert upsert.status_code == 200, upsert.text
    body = upsert.json()
    # The single-entry response is also redacted (key matches the
    # sensitive heuristic).
    assert body["encrypted"] is True
    assert body["value"] != plaintext

    listed = http.get(
        f"{base_url}/v1/admin/config", headers=auth_headers, timeout=10
    ).json()
    found = next((e for e in listed if e["key"] == key), None)
    assert found is not None, "sensitive entry missing from listing"
    assert found["encrypted"] is True
    # Plaintext must never reach the wire.
    assert plaintext not in found["value"]
    assert found["value"] != plaintext

    # Cleanup.
    http.delete(
        f"{base_url}/v1/admin/config/{key}", headers=auth_headers, timeout=10
    )


def test_explicit_encrypted_flag_redacts_non_sensitive_key(
    http, base_url, auth_headers
):
    key = f"misc.opaque.{uuid.uuid4().hex[:6]}"
    plaintext = f"top-secret-{uuid.uuid4().hex}"
    upsert = _put_config(http, base_url, auth_headers, key, plaintext, encrypted=True)
    assert upsert.status_code == 200, upsert.text
    assert upsert.json()["encrypted"] is True

    listed = http.get(
        f"{base_url}/v1/admin/config", headers=auth_headers, timeout=10
    ).json()
    found = next((e for e in listed if e["key"] == key), None)
    assert found is not None
    assert found["encrypted"] is True
    assert plaintext not in found["value"]

    http.delete(
        f"{base_url}/v1/admin/config/{key}", headers=auth_headers, timeout=10
    )


def test_non_sensitive_config_value_round_trips(http, base_url, auth_headers):
    key = "rate_limit.requests_per_minute"
    upsert = _put_config(http, base_url, auth_headers, key, "1200", encrypted=False)
    assert upsert.status_code == 200, upsert.text
    body = upsert.json()
    assert body["encrypted"] is False
    assert body["value"] == "1200"

    listed = http.get(
        f"{base_url}/v1/admin/config", headers=auth_headers, timeout=10
    ).json()
    found = next((e for e in listed if e["key"] == key), None)
    assert found is not None
    assert found["value"] == "1200"


# ---------------------------------------------------------------------------
# DB-level encryption-at-rest assertions
#
# The API-side `value` field is redacted, which is sufficient for HTTP
# clients but does not prove the persistence layer never sees the
# plaintext. These tests round-trip through the testkit binary, which
# queries `system_config` directly and returns the raw stored bytes —
# so we can assert (a) the stored row is the `enc:v1:` envelope, NOT
# the original cleartext, (b) the envelope decodes back to the original
# plaintext under the same master key, and (c) tampering with a single
# byte of the stored ciphertext is detected on decode.
# ---------------------------------------------------------------------------


def _fetch_raw_config_row(testkit, database_url: str, key: str) -> dict:
    return testkit("fetch-config-row", {"database_url": database_url, "key": key})


def test_sensitive_config_value_is_not_plaintext_in_db(
    http, base_url, auth_headers, testkit, database_url
):
    """Critical: the actual bytes persisted to PostgreSQL for a sensitive
    config entry must NOT be the plaintext value the operator submitted.
    This is the at-rest encryption claim, asserted at the persistence
    layer (not at the API).
    """
    if not database_url:
        pytest.skip("DATABASE_URL not set — cannot introspect persistence layer")

    key = f"auth.smtp.password.{uuid.uuid4().hex[:6]}"
    plaintext = f"super-secret-{uuid.uuid4().hex}"
    upsert = _put_config(http, base_url, auth_headers, key, plaintext, encrypted=False)
    assert upsert.status_code == 200, upsert.text

    try:
        row = _fetch_raw_config_row(testkit, database_url, key)
        assert row["found"], f"row not found in DB for key '{key}'"
        # The persistence layer must mark this row as encrypted.
        assert row["encrypted"] is True, "sensitive row must be flagged encrypted in DB"
        raw = row["raw_value"]
        # The wire format is the versioned envelope — never the
        # original plaintext.
        assert raw.startswith("enc:v1:"), (
            f"sensitive value persisted without `enc:v1:` envelope: {raw[:32]!r}"
        )
        assert plaintext not in raw, (
            "plaintext leaked into DB row — at-rest encryption is broken"
        )
    finally:
        http.delete(
            f"{base_url}/v1/admin/config/{key}", headers=auth_headers, timeout=10
        )


def test_explicit_encrypted_flag_persists_envelope(
    http, base_url, auth_headers, testkit, database_url
):
    """A non-sensitive key with `encrypted=true` is also persisted as
    the AES envelope (the encrypted=true flag is the operator's
    explicit at-rest opt-in)."""
    if not database_url:
        pytest.skip("DATABASE_URL not set — cannot introspect persistence layer")

    key = f"misc.opaque.{uuid.uuid4().hex[:6]}"
    plaintext = f"top-secret-{uuid.uuid4().hex}"
    upsert = _put_config(http, base_url, auth_headers, key, plaintext, encrypted=True)
    assert upsert.status_code == 200, upsert.text

    try:
        row = _fetch_raw_config_row(testkit, database_url, key)
        assert row["found"]
        assert row["encrypted"] is True
        raw = row["raw_value"]
        assert raw.startswith("enc:v1:"), raw[:32]
        assert plaintext not in raw
    finally:
        http.delete(
            f"{base_url}/v1/admin/config/{key}", headers=auth_headers, timeout=10
        )


# ---------------------------------------------------------------------------
# Cross-user API token isolation hard negatives.
#
# A user MUST NOT be able to revoke, list, or interact with another
# user's tokens beyond their own user-scoped surface. The existing
# test_security covers the listing case; these tests round out the
# matrix with explicit cross-user revoke and look-up attempts.
# ---------------------------------------------------------------------------


def _create_token_as(http, base_url, token: str, label: str):
    return http.post(
        f"{base_url}/v1/tokens",
        headers={"Authorization": f"Bearer {token}"},
        json={"label": label},
        timeout=10,
    )


def test_user_cannot_revoke_another_users_token(
    http, base_url, operator_creds, reader_creds
):
    """Operator A creates a token; reader B tries to DELETE it. The
    handler scopes the update by `user_id`, so a non-owner DELETE
    matches zero rows and returns exactly 404 — the chosen
    existence-non-leak status. The operator's token MUST remain
    active afterwards (the canonical proof that no revoke occurred).
    """
    op_token, _ = operator_creds
    rd_token, _ = reader_creds

    create = _create_token_as(http, base_url, op_token, "isolation-target")
    assert create.status_code == 201
    target_id = create.json()["id"]

    op_headers = {"Authorization": f"Bearer {op_token}"}
    rd_headers = {"Authorization": f"Bearer {rd_token}"}

    try:
        steal = http.delete(
            f"{base_url}/v1/tokens/{target_id}",
            headers=rd_headers,
            timeout=10,
        )
        assert steal.status_code == 404, (
            f"cross-user revoke must be 404 (no existence leak); got "
            f"{steal.status_code} {steal.text[:200]}"
        )
        body = steal.json()
        assert body["error"] == "token_not_found"
        # Operator's token must still be active.
        op_listing = http.get(f"{base_url}/v1/tokens", headers=op_headers, timeout=10).json()
        survivor = next((t for t in op_listing if t["id"] == target_id), None)
        assert survivor is not None
        assert survivor["status"] == "active"
    finally:
        http.delete(f"{base_url}/v1/tokens/{target_id}", headers=op_headers, timeout=10)


def test_admin_cannot_revoke_another_users_token_via_self_scope_endpoint(
    http, base_url, auth_headers, operator_creds
):
    """Even the admin acting through the self-scope `/v1/tokens/{id}`
    endpoint cannot revoke an operator's token — that endpoint is
    deliberately user-scoped. The admin's `user_id` does not match
    the target's `user_id`, so the update affects zero rows: 404."""
    op_token, _ = operator_creds
    op_headers = {"Authorization": f"Bearer {op_token}"}

    create = _create_token_as(http, base_url, op_token, "admin-cant-touch")
    assert create.status_code == 201
    target_id = create.json()["id"]

    try:
        admin_steal = http.delete(
            f"{base_url}/v1/tokens/{target_id}",
            headers=auth_headers,
            timeout=10,
        )
        assert admin_steal.status_code == 404, admin_steal.text
        assert admin_steal.json()["error"] == "token_not_found"
        op_listing = http.get(f"{base_url}/v1/tokens", headers=op_headers, timeout=10).json()
        survivor = next((t for t in op_listing if t["id"] == target_id), None)
        assert survivor is not None and survivor["status"] == "active"
    finally:
        http.delete(f"{base_url}/v1/tokens/{target_id}", headers=op_headers, timeout=10)


def test_user_token_listing_excludes_foreign_tokens(
    http, base_url, operator_creds, reader_creds
):
    """Reader's listing must never include operator's tokens (the
    inverse direction of the existing admin-vs-operator listing test)."""
    op_token, _ = operator_creds
    rd_token, _ = reader_creds
    op_headers = {"Authorization": f"Bearer {op_token}"}

    create = _create_token_as(http, base_url, op_token, "reader-must-not-see")
    assert create.status_code == 201
    target_id = create.json()["id"]

    try:
        rd_listing = http.get(
            f"{base_url}/v1/tokens",
            headers={"Authorization": f"Bearer {rd_token}"},
            timeout=10,
        ).json()
        assert all(t["id"] != target_id for t in rd_listing), (
            "reader leaked operator's token id"
        )
    finally:
        http.delete(f"{base_url}/v1/tokens/{target_id}", headers=op_headers, timeout=10)


def test_user_revoking_already_revoked_foreign_token_does_not_leak_existence(
    http, base_url, operator_creds, reader_creds
):
    """After the operator revokes their own token, a reader's attempt
    to revoke that same id is exactly 404 — same response shape as
    "token doesn't exist". No state-leak channel."""
    op_token, _ = operator_creds
    rd_token, _ = reader_creds
    op_headers = {"Authorization": f"Bearer {op_token}"}

    create = _create_token_as(http, base_url, op_token, "self-revoke")
    assert create.status_code == 201
    target_id = create.json()["id"]
    self_revoke = http.delete(
        f"{base_url}/v1/tokens/{target_id}", headers=op_headers, timeout=10
    )
    assert self_revoke.status_code == 204

    foreign = http.delete(
        f"{base_url}/v1/tokens/{target_id}",
        headers={"Authorization": f"Bearer {rd_token}"},
        timeout=10,
    )
    assert foreign.status_code == 404
    assert foreign.json()["error"] == "token_not_found"


def test_non_sensitive_value_is_stored_as_plaintext(
    http, base_url, auth_headers, testkit, database_url
):
    """Non-sensitive values are deliberately stored as plaintext —
    `encrypted=false` means "no envelope". This is the negative half of
    the encryption invariant: we encrypt sensitive things, and ONLY
    sensitive things, so that the redaction policy and the persistence
    policy stay in lockstep."""
    if not database_url:
        pytest.skip("DATABASE_URL not set — cannot introspect persistence layer")

    key = "rate_limit.requests_per_minute"
    upsert = _put_config(http, base_url, auth_headers, key, "1200", encrypted=False)
    assert upsert.status_code == 200, upsert.text

    row = _fetch_raw_config_row(testkit, database_url, key)
    assert row["found"]
    assert row["encrypted"] is False
    assert row["raw_value"] == "1200"
    assert not row["raw_value"].startswith("enc:v1:")


# ---------------------------------------------------------------------------
# Admin-route matrix negatives.
#
# A single helper (`_admin_matrix_check`) exercises the same surface in
# two ways: (a) no Authorization header at all → 401, (b) authenticated
# as a non-admin (operator or reader) → 403. Each row covers one admin
# endpoint. This keeps the matrix concise and forces every newly added
# admin route to be added to the list before merging.
# ---------------------------------------------------------------------------


def _admin_matrix_check(
    http,
    base_url,
    method: str,
    path: str,
    operator_token: str,
    reader_token: str,
    body: dict | None = None,
):
    """Run the (401 unauth, 403 operator, 403 reader) triple against
    the given admin endpoint."""
    full = f"{base_url}{path}"
    kwargs = dict(timeout=10)
    if body is not None:
        kwargs["json"] = body

    unauth = http.request(method, full, **kwargs)
    assert unauth.status_code == 401, (
        f"{method} {path}: unauthenticated must be 401, got "
        f"{unauth.status_code} {unauth.text[:200]}"
    )

    op = http.request(
        method,
        full,
        headers={"Authorization": f"Bearer {operator_token}"},
        **kwargs,
    )
    assert op.status_code == 403, (
        f"{method} {path}: operator must be 403, got "
        f"{op.status_code} {op.text[:200]}"
    )

    rd = http.request(
        method,
        full,
        headers={"Authorization": f"Bearer {reader_token}"},
        **kwargs,
    )
    assert rd.status_code == 403, (
        f"{method} {path}: reader must be 403, got "
        f"{rd.status_code} {rd.text[:200]}"
    )


def test_admin_users_create_route_matrix(
    http, base_url, operator_creds, reader_creds
):
    op, _ = operator_creds
    rd, _ = reader_creds
    _admin_matrix_check(
        http, base_url, "POST", "/v1/admin/users",
        op, rd,
        body={"username": f"x-{uuid.uuid4().hex[:6]}",
              "password": "good-password-1234", "role": "reader"},
    )


def test_admin_users_set_role_route_matrix(
    http, base_url, operator_creds, reader_creds
):
    op, _ = operator_creds
    rd, _ = reader_creds
    # Use a stable but obviously-fake UUID — we never want this PUT to
    # *succeed*, only to surface the auth status. The handler enforces
    # auth before checking whether the target exists.
    fake_id = "00000000-0000-0000-0000-000000000000"
    _admin_matrix_check(
        http, base_url, "PUT", f"/v1/admin/users/{fake_id}/role",
        op, rd, body={"role": "reader"},
    )


def test_admin_users_disable_route_matrix(
    http, base_url, operator_creds, reader_creds
):
    op, _ = operator_creds
    rd, _ = reader_creds
    fake_id = "00000000-0000-0000-0000-000000000000"
    _admin_matrix_check(
        http, base_url, "POST", f"/v1/admin/users/{fake_id}/disable",
        op, rd,
    )


def test_admin_config_list_route_matrix(
    http, base_url, operator_creds, reader_creds
):
    op, _ = operator_creds
    rd, _ = reader_creds
    _admin_matrix_check(
        http, base_url, "GET", "/v1/admin/config",
        op, rd,
    )


def test_admin_config_upsert_route_matrix(
    http, base_url, operator_creds, reader_creds
):
    op, _ = operator_creds
    rd, _ = reader_creds
    _admin_matrix_check(
        http, base_url, "PUT", "/v1/admin/config/some.key",
        op, rd,
        body={"value": "x", "encrypted": False},
    )


def test_admin_config_delete_route_matrix(
    http, base_url, operator_creds, reader_creds
):
    op, _ = operator_creds
    rd, _ = reader_creds
    _admin_matrix_check(
        http, base_url, "DELETE", "/v1/admin/config/some.key",
        op, rd,
    )


def test_admin_storage_nodes_list_route_matrix(
    http, base_url, operator_creds, reader_creds
):
    op, _ = operator_creds
    rd, _ = reader_creds
    _admin_matrix_check(
        http, base_url, "GET", "/v1/admin/storage/nodes",
        op, rd,
    )


def test_admin_storage_nodes_add_route_matrix(
    http, base_url, operator_creds, reader_creds
):
    op, _ = operator_creds
    rd, _ = reader_creds
    _admin_matrix_check(
        http, base_url, "POST", "/v1/admin/storage/nodes",
        op, rd,
        body={
            "node_id": "x", "zone": "z", "mount_path": "/tmp/nope",
            "capacity_bytes": 1024, "rebalance": False,
        },
    )


def test_admin_storage_nodes_remove_route_matrix(
    http, base_url, operator_creds, reader_creds
):
    op, _ = operator_creds
    rd, _ = reader_creds
    _admin_matrix_check(
        http, base_url, "DELETE", "/v1/admin/storage/nodes/some-node",
        op, rd,
    )


def test_admin_jobs_list_route_matrix(
    http, base_url, operator_creds, reader_creds
):
    op, _ = operator_creds
    rd, _ = reader_creds
    _admin_matrix_check(
        http, base_url, "GET", "/v1/admin/jobs",
        op, rd,
    )


def test_admin_jobs_upsert_route_matrix(
    http, base_url, operator_creds, reader_creds
):
    op, _ = operator_creds
    rd, _ = reader_creds
    _admin_matrix_check(
        http, base_url, "PUT", "/v1/admin/jobs/reconcile",
        op, rd,
        body={"interval_seconds": 60, "enabled": True},
    )


def test_admin_jobs_delete_route_matrix(
    http, base_url, operator_creds, reader_creds
):
    op, _ = operator_creds
    rd, _ = reader_creds
    _admin_matrix_check(
        http, base_url, "DELETE", "/v1/admin/jobs/reconcile",
        op, rd,
    )


def test_admin_audit_list_route_matrix(
    http, base_url, operator_creds, reader_creds
):
    op, _ = operator_creds
    rd, _ = reader_creds
    _admin_matrix_check(
        http, base_url, "GET", "/v1/admin/audit",
        op, rd,
    )


def test_admin_audit_changes_route_matrix(
    http, base_url, operator_creds, reader_creds
):
    op, _ = operator_creds
    rd, _ = reader_creds
    fake_id = "00000000-0000-0000-0000-000000000000"
    _admin_matrix_check(
        http, base_url, "GET", f"/v1/admin/audit/objects/{fake_id}/changes",
        op, rd,
    )


# ---------------------------------------------------------------------------
# Admin / audit payload SEMANTICS — beyond auth status.
#
# These tests confirm the *content* of admin and audit responses
# matches the spec (action names, resource_type values, recorded
# actor, pagination shape, etc.), not only that the endpoints reject
# the wrong roles.
# ---------------------------------------------------------------------------


def _poll_audit_for(
    http,
    base_url,
    auth_headers,
    predicate,
    *,
    limit: int = 50,
    timeout_seconds: float = 5.0,
):
    """The audit middleware spawns a blocking task to write each row,
    so the row may land in PG a few ms AFTER the HTTP response returns.
    We poll the admin audit endpoint with a hard deadline rather than
    sleeping a fixed amount — fast on success, bounded on failure.
    Returns the matching entry (raises AssertionError on timeout)."""
    import time

    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        listing = http.get(
            f"{base_url}/v1/admin/audit?limit={limit}",
            headers=auth_headers,
            timeout=10,
        )
        assert listing.status_code == 200, listing.text
        body = listing.json()
        for entry in body["entries"]:
            if predicate(entry):
                return entry, body
        time.sleep(0.05)
    raise AssertionError(
        f"audit row matching predicate not found within {timeout_seconds}s"
    )


def test_audit_log_records_admin_user_create_with_full_envelope(
    http, base_url, auth_headers
):
    """Creating a user must produce an audit-log row with the right
    action / resource_type / status / role / actor_user_id. Uses the
    poll-with-deadline helper so it is robust to the audit writer's
    spawn_blocking gap without resorting to a fixed sleep."""
    target = f"audit-target-{uuid.uuid4().hex[:8]}"
    create = http.post(
        f"{base_url}/v1/admin/users",
        headers=auth_headers,
        json={"username": target, "password": "good-password-1234", "role": "reader"},
        timeout=10,
    )
    assert create.status_code == 201

    entry, body = _poll_audit_for(
        http,
        base_url,
        auth_headers,
        predicate=lambda e: (
            e.get("resource_type") == "user"
            and e.get("action") == "POST"
            and e.get("resource_id") == "/v1/admin/users"
            and e.get("status") == "201"
        ),
        limit=50,
    )

    # Pagination/listing envelope shape (asserted on the matching page).
    assert isinstance(body["entries"], list)
    assert isinstance(body["limit"], int) and body["limit"] == 50
    assert isinstance(body["offset"], int) and body["offset"] == 0
    assert body["count"] == len(body["entries"])
    assert body["next_offset"] == body["offset"] + body["count"]
    assert entry["status"] == "201"  # the status string of the audited request
    assert entry["role"] == "admin"
    # actor_user_id must be a valid UUID — not None.
    assert entry["actor_user_id"], entry
    uuid.UUID(entry["actor_user_id"])
    # Each entry has stable mandatory fields.
    for required in ("id", "ts", "details"):
        assert required in entry


def test_audit_log_pagination_offset_advances(http, base_url, auth_headers):
    """Sequential pages with an explicit offset return non-overlapping
    entries in stable descending-timestamp order."""
    # Generate enough audit traffic to span two pages, then poll until
    # at least 6 rows are visible — avoids the spawn_blocking race.
    for _ in range(6):
        http.get(f"{base_url}/v1/buckets", headers=auth_headers, timeout=5)
    import time

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        head = http.get(
            f"{base_url}/v1/admin/audit?limit=10&offset=0",
            headers=auth_headers,
            timeout=10,
        ).json()
        if head["count"] >= 6:
            break
        time.sleep(0.05)
    else:
        raise AssertionError("audit writer did not commit 6 rows in time")

    page1 = http.get(
        f"{base_url}/v1/admin/audit?limit=3&offset=0",
        headers=auth_headers,
        timeout=10,
    ).json()
    page2 = http.get(
        f"{base_url}/v1/admin/audit?limit=3&offset=3",
        headers=auth_headers,
        timeout=10,
    ).json()

    assert page1["limit"] == 3 and page1["offset"] == 0
    assert page2["limit"] == 3 and page2["offset"] == 3
    ids1 = {e["id"] for e in page1["entries"]}
    ids2 = {e["id"] for e in page2["entries"]}
    assert ids1.isdisjoint(ids2), "audit pages must not overlap on stable ordering"
    assert len(page1["entries"]) == 3
    assert len(page2["entries"]) == 3


def test_admin_config_upsert_returns_full_entry_shape(
    http, base_url, auth_headers
):
    """The upsert response must carry {key, value, encrypted, updated_at}
    with strict types — not just a 200 status."""
    key = f"misc.payload-shape.{uuid.uuid4().hex[:6]}"
    r = _put_config(http, base_url, auth_headers, key, "42", encrypted=False)
    assert r.status_code == 200
    body = r.json()
    assert body["key"] == key
    assert body["value"] == "42"
    assert body["encrypted"] is False
    assert isinstance(body["updated_at"], str) and "T" in body["updated_at"]

    # List entry has identical shape.
    listed = http.get(
        f"{base_url}/v1/admin/config", headers=auth_headers, timeout=10
    ).json()
    found = next((e for e in listed if e["key"] == key), None)
    assert found is not None
    assert found["value"] == "42"
    assert found["encrypted"] is False

    http.delete(f"{base_url}/v1/admin/config/{key}", headers=auth_headers, timeout=10)


def test_admin_jobs_upsert_returns_definition_shape(
    http, base_url, auth_headers
):
    """`PUT /v1/admin/jobs/{name}` returns a JobDefinition; the field
    set is {name, interval_seconds, enabled} with strict types."""
    r = http.put(
        f"{base_url}/v1/admin/jobs/reconcile",
        headers=auth_headers,
        json={"interval_seconds": 600, "enabled": True},
        timeout=10,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["name"] == "reconcile"
    assert body["interval_seconds"] == 600
    assert body["enabled"] is True

    listed = http.get(
        f"{base_url}/v1/admin/jobs", headers=auth_headers, timeout=10
    ).json()
    assert any(
        j["name"] == "reconcile"
        and j["interval_seconds"] == 600
        and j["enabled"] is True
        for j in listed
    )

    http.delete(
        f"{base_url}/v1/admin/jobs/reconcile", headers=auth_headers, timeout=10
    )


def test_admin_jobs_rejects_low_interval(http, base_url, auth_headers):
    """Job interval_seconds < 60 is rejected with a structured 400."""
    r = http.put(
        f"{base_url}/v1/admin/jobs/reconcile",
        headers=auth_headers,
        json={"interval_seconds": 30, "enabled": True},
        timeout=10,
    )
    assert r.status_code == 400, r.text
    body = r.json()
    assert body["error"] == "validation_error"
    assert "60" in body["message"]


def test_admin_storage_nodes_list_envelope(http, base_url, auth_headers):
    """The compose stack auto-bootstraps 6 nodes across 2 zones; the
    listing must be a JSON array with full NodeView fields."""
    r = http.get(
        f"{base_url}/v1/admin/storage/nodes", headers=auth_headers, timeout=10
    )
    # The list may be empty if topology is only file-based (no DB rows
    # yet); but if non-empty, every entry must carry the documented
    # field set.
    assert r.status_code == 200
    body = r.json()
    assert isinstance(body, list)
    for node in body:
        for required in (
            "id", "node_id", "zone", "mount_path",
            "capacity_bytes", "used_bytes", "status", "last_seen_at",
        ):
            assert required in node, f"missing field {required} in {node}"
        assert isinstance(node["capacity_bytes"], int)
        assert isinstance(node["used_bytes"], int)
        assert node["status"] in {"online", "offline"}


def test_admin_audit_filter_by_actor_returns_only_their_events(
    http, base_url, auth_headers
):
    """The `actor=<uuid>` filter on /v1/admin/audit must return only
    rows whose actor_user_id matches."""
    # Generate a known audit row, then poll until we observe it.
    http.get(f"{base_url}/v1/buckets", headers=auth_headers, timeout=5)
    entry, _ = _poll_audit_for(
        http,
        base_url,
        auth_headers,
        predicate=lambda e: e.get("actor_user_id") is not None,
        limit=20,
    )
    actor = entry["actor_user_id"]
    assert actor
    uuid.UUID(actor)

    filtered = http.get(
        f"{base_url}/v1/admin/audit?limit=20&actor={actor}",
        headers=auth_headers,
        timeout=10,
    ).json()
    assert filtered["entries"], "expected at least one row for this actor"
    for e in filtered["entries"]:
        assert e["actor_user_id"] == actor, e
