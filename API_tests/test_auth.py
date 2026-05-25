"""Authentication flow + lockout."""


def test_admin_login_returns_jwt(http, base_url, admin_credentials):
    user, pwd = admin_credentials
    r = http.post(
        f"{base_url}/v1/auth/login",
        json={"username": user, "password": pwd},
        timeout=10,
    )
    assert r.status_code == 200
    body = r.json()
    assert "access_token" in body
    assert "refresh_token" in body
    assert body["token_type"] == "Bearer"
    assert body["expires_in"] >= 60


def test_login_wrong_password_returns_401(http, base_url, admin_credentials):
    user, _pwd = admin_credentials
    r = http.post(
        f"{base_url}/v1/auth/login",
        json={"username": user, "password": "definitely-wrong-password"},
        timeout=10,
    )
    assert r.status_code == 401


def test_refresh_rotates_token(http, base_url, admin_credentials):
    user, pwd = admin_credentials
    initial = http.post(
        f"{base_url}/v1/auth/login",
        json={"username": user, "password": pwd},
        timeout=10,
    ).json()
    refreshed = http.post(
        f"{base_url}/v1/auth/refresh",
        json={"refresh_token": initial["refresh_token"]},
        timeout=10,
    )
    assert refreshed.status_code == 200
    body = refreshed.json()
    assert body["refresh_token"] != initial["refresh_token"], "rotating refresh expected"

    # Old refresh must now be revoked (single-use).
    second = http.post(
        f"{base_url}/v1/auth/refresh",
        json={"refresh_token": initial["refresh_token"]},
        timeout=10,
    )
    assert second.status_code == 401


def test_logout_revokes_refresh(http, base_url, admin_credentials):
    user, pwd = admin_credentials
    pair = http.post(
        f"{base_url}/v1/auth/login",
        json={"username": user, "password": pwd},
        timeout=10,
    ).json()
    out = http.post(
        f"{base_url}/v1/auth/logout",
        json={"refresh_token": pair["refresh_token"]},
        timeout=10,
    )
    assert out.status_code == 204
    again = http.post(
        f"{base_url}/v1/auth/refresh",
        json={"refresh_token": pair["refresh_token"]},
        timeout=10,
    )
    assert again.status_code == 401


def test_lockout_after_five_failures(http, base_url, auth_headers):
    """Create a throwaway operator, fail 5 logins, expect lock (status 423)."""
    import uuid

    username = f"lockout-{uuid.uuid4().hex[:8]}"
    create = http.post(
        f"{base_url}/v1/admin/users",
        headers=auth_headers,
        json={
            "username": username,
            "password": "good-password-1234",
            "role": "operator",
        },
        timeout=10,
    )
    assert create.status_code == 201, \
        f"failed to provision lockout user: {create.status_code} {create.text[:200]}"

    # First 4 wrong-credential attempts must each be exactly 401.
    for attempt in range(1, 5):
        r = http.post(
            f"{base_url}/v1/auth/login",
            json={"username": username, "password": "wrong"},
            timeout=10,
        )
        assert r.status_code == 401, (
            f"attempt {attempt} expected 401, got {r.status_code} {r.text[:200]}"
        )
        body = r.json()
        assert body["error"] == "invalid_credentials"

    # 5th attempt trips the threshold → 423 with the lockout envelope.
    locked_attempt = http.post(
        f"{base_url}/v1/auth/login",
        json={"username": username, "password": "wrong"},
        timeout=10,
    )
    assert locked_attempt.status_code == 423, locked_attempt.text
    assert locked_attempt.json()["error"] == "account_locked"

    # Even valid creds are now refused with 423 until the lock expires.
    locked = http.post(
        f"{base_url}/v1/auth/login",
        json={"username": username, "password": "good-password-1234"},
        timeout=10,
    )
    assert locked.status_code == 423, "valid creds should still be locked out"
    assert locked.json()["error"] == "account_locked"
