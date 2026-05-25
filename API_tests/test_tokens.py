"""API token CRUD + per-user cap of 10."""


def _create_token(http, base_url, headers, label):
    return http.post(
        f"{base_url}/v1/tokens",
        headers=headers,
        json={"label": label},
        timeout=10,
    )


def _revoke_active_tokens(http, base_url, headers):
    """Best-effort cleanup so the cap test starts from a known slate."""
    listed = http.get(f"{base_url}/v1/tokens", headers=headers, timeout=10)
    for t in listed.json():
        if t.get("status") == "active":
            http.delete(
                f"{base_url}/v1/tokens/{t['id']}",
                headers=headers,
                timeout=10,
            )


def test_create_returns_secret_once(http, base_url, auth_headers):
    r = _create_token(http, base_url, auth_headers, "smoke")
    assert r.status_code == 201
    body = r.json()
    assert body["access_key"].startswith("VM")
    assert "secret" in body and len(body["secret"]) > 20

    # List should expose the token but never the secret.
    listed = http.get(f"{base_url}/v1/tokens", headers=auth_headers, timeout=10).json()
    found = next((t for t in listed if t["id"] == body["id"]), None)
    assert found is not None
    assert "secret" not in found

    # Cleanup.
    http.delete(f"{base_url}/v1/tokens/{body['id']}", headers=auth_headers, timeout=10)


def test_revoke_removes_token(http, base_url, auth_headers):
    body = _create_token(http, base_url, auth_headers, "to-revoke").json()
    r = http.delete(
        f"{base_url}/v1/tokens/{body['id']}",
        headers=auth_headers,
        timeout=10,
    )
    assert r.status_code == 204
    again = http.delete(
        f"{base_url}/v1/tokens/{body['id']}",
        headers=auth_headers,
        timeout=10,
    )
    assert again.status_code == 404


def test_active_token_cap_is_ten(http, base_url, auth_headers):
    _revoke_active_tokens(http, base_url, auth_headers)
    created_ids = []
    try:
        for i in range(10):
            r = _create_token(http, base_url, auth_headers, f"cap-{i}")
            assert r.status_code == 201, r.text
            created_ids.append(r.json()["id"])
        # 11th must be rejected with 409.
        eleventh = _create_token(http, base_url, auth_headers, "cap-11")
        assert eleventh.status_code == 409
    finally:
        for tid in created_ids:
            http.delete(
                f"{base_url}/v1/tokens/{tid}",
                headers=auth_headers,
                timeout=10,
            )
