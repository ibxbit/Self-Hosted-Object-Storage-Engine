"""Role-based access control: admin / operator / reader matrix."""

import uuid

import pytest


def _provision(http, base_url, auth_headers, role: str) -> str:
    username = f"{role[:2]}-{uuid.uuid4().hex[:8]}"
    pwd = f"{role}-pwd-1234"
    r = http.post(
        f"{base_url}/v1/admin/users",
        headers=auth_headers,
        json={"username": username, "password": pwd, "role": role},
        timeout=10,
    )
    assert r.status_code == 201, \
        f"could not provision {role}: {r.status_code} {r.text[:200]}"
    pair = http.post(
        f"{base_url}/v1/auth/login",
        json={"username": username, "password": pwd},
        timeout=10,
    ).json()
    return pair["access_token"]


@pytest.fixture
def operator_token(http, base_url, auth_headers):
    return _provision(http, base_url, auth_headers, "operator")


@pytest.fixture
def reader_token(http, base_url, auth_headers):
    return _provision(http, base_url, auth_headers, "reader")


def test_unauthenticated_request_is_401(http, base_url):
    r = http.get(f"{base_url}/v1/buckets", timeout=10)
    assert r.status_code == 401


def test_reader_cannot_create_bucket(http, base_url, reader_token):
    r = http.put(
        f"{base_url}/v1/buckets/should-not-create",
        headers={"Authorization": f"Bearer {reader_token}"},
        timeout=10,
    )
    assert r.status_code == 403


def test_operator_can_create_bucket(http, base_url, operator_token):
    name = f"op-bucket-{uuid.uuid4().hex[:8]}"
    r = http.put(
        f"{base_url}/v1/buckets/{name}",
        headers={"Authorization": f"Bearer {operator_token}"},
        timeout=10,
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["name"] == name
    assert body["versioning_state"] == "disabled"


def test_operator_cannot_change_versioning(http, base_url, operator_token, auth_headers):
    name = f"op-ver-{uuid.uuid4().hex[:8]}"
    create = http.put(
        f"{base_url}/v1/buckets/{name}",
        headers={"Authorization": f"Bearer {operator_token}"},
        timeout=10,
    )
    assert create.status_code == 201, create.text
    forbidden = http.put(
        f"{base_url}/v1/buckets/{name}/versioning",
        headers={"Authorization": f"Bearer {operator_token}"},
        json={"state": "enabled"},
        timeout=10,
    )
    assert forbidden.status_code == 403
    # Admin succeeds.
    ok = http.put(
        f"{base_url}/v1/buckets/{name}/versioning",
        headers=auth_headers,
        json={"state": "enabled"},
        timeout=10,
    )
    assert ok.status_code == 200


def test_reader_can_list_buckets(http, base_url, reader_token):
    r = http.get(
        f"{base_url}/v1/buckets",
        headers={"Authorization": f"Bearer {reader_token}"},
        timeout=10,
    )
    assert r.status_code == 200
    assert isinstance(r.json(), list)
