"""Bucket CRUD + versioning, lifecycle, quota policy mutations."""

import uuid


def _bucket_name(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


def test_create_and_delete(http, base_url, auth_headers):
    name = _bucket_name("crud")
    create = http.put(f"{base_url}/v1/buckets/{name}", headers=auth_headers, timeout=10)
    assert create.status_code == 201, create.text
    body = create.json()
    assert body["name"] == name
    assert body["versioning_state"] == "disabled"

    delete = http.delete(f"{base_url}/v1/buckets/{name}", headers=auth_headers, timeout=10)
    assert delete.status_code == 204


def test_create_invalid_names_rejected(http, base_url, auth_headers):
    for bad in ["AB", "MyBucket", "192.168.1.1", "foo..bar", "-leading", "trailing-"]:
        r = http.put(f"{base_url}/v1/buckets/{bad}", headers=auth_headers, timeout=10)
        assert r.status_code == 400, f"expected 400 for {bad!r}, got {r.status_code}"


def test_versioning_enable_then_suspend(http, base_url, auth_headers):
    name = _bucket_name("ver")
    http.put(f"{base_url}/v1/buckets/{name}", headers=auth_headers, timeout=10)
    enabled = http.put(
        f"{base_url}/v1/buckets/{name}/versioning",
        headers=auth_headers,
        json={"state": "enabled"},
        timeout=10,
    )
    assert enabled.status_code == 200
    assert enabled.json()["versioning_state"] == "enabled"
    suspended = http.put(
        f"{base_url}/v1/buckets/{name}/versioning",
        headers=auth_headers,
        json={"state": "suspended"},
        timeout=10,
    )
    assert suspended.status_code == 200
    assert suspended.json()["versioning_state"] == "suspended"


def test_lifecycle_minimum_one_day(http, base_url, auth_headers):
    name = _bucket_name("lc")
    http.put(f"{base_url}/v1/buckets/{name}", headers=auth_headers, timeout=10)
    bad = http.put(
        f"{base_url}/v1/buckets/{name}/lifecycle",
        headers=auth_headers,
        json={"expire_days": 0},
        timeout=10,
    )
    assert bad.status_code == 400
    ok = http.put(
        f"{base_url}/v1/buckets/{name}/lifecycle",
        headers=auth_headers,
        json={"expire_days": 7},
        timeout=10,
    )
    assert ok.status_code == 200
    assert ok.json()["lifecycle_expire_days"] == 7


def test_quota_set_and_reject_negative(http, base_url, auth_headers):
    name = _bucket_name("qt")
    http.put(f"{base_url}/v1/buckets/{name}", headers=auth_headers, timeout=10)
    bad = http.put(
        f"{base_url}/v1/buckets/{name}/quota",
        headers=auth_headers,
        json={"quota_bytes": -1},
        timeout=10,
    )
    assert bad.status_code == 400
    ok = http.put(
        f"{base_url}/v1/buckets/{name}/quota",
        headers=auth_headers,
        json={"quota_bytes": 1024 * 1024},
        timeout=10,
    )
    assert ok.status_code == 200
    assert ok.json()["quota_bytes"] == 1024 * 1024
