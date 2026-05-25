"""Lifecycle expire_days enforcement + quota 507 gating."""

import uuid


def _bucket(http, base_url, headers):
    name = f"lq-{uuid.uuid4().hex[:8]}"
    http.put(f"{base_url}/v1/buckets/{name}", headers=headers, timeout=10)
    return name


def test_lifecycle_expire_days_minimum(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers)
    bad = http.put(
        f"{base_url}/v1/buckets/{bucket}/lifecycle",
        headers=auth_headers,
        json={"expire_days": 0},
        timeout=10,
    )
    assert bad.status_code == 400
    ok = http.put(
        f"{base_url}/v1/buckets/{bucket}/lifecycle",
        headers=auth_headers,
        json={"expire_days": 1},
        timeout=10,
    )
    assert ok.status_code == 200


def test_quota_blocks_overflow_with_507(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers)
    quota = 32  # 32 bytes — tight
    http.put(
        f"{base_url}/v1/buckets/{bucket}/quota",
        headers=auth_headers,
        json={"quota_bytes": quota},
        timeout=10,
    )
    # 16-byte payload fits; second 16-byte payload to a different key would
    # push us past 32 — must reject with 507.
    ok = http.put(
        f"{base_url}/v1/objects/{bucket}/a",
        headers=auth_headers,
        data=b"x" * 16,
        timeout=10,
    )
    assert ok.status_code == 201
    overflow = http.put(
        f"{base_url}/v1/objects/{bucket}/b",
        headers=auth_headers,
        data=b"x" * 64,
        timeout=10,
    )
    assert overflow.status_code == 507


def test_overwrite_under_quota_allowed(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers)
    http.put(
        f"{base_url}/v1/buckets/{bucket}/quota",
        headers=auth_headers,
        json={"quota_bytes": 1024},
        timeout=10,
    )
    http.put(
        f"{base_url}/v1/objects/{bucket}/k",
        headers=auth_headers,
        data=b"x" * 256,
        timeout=10,
    )
    overwrite = http.put(
        f"{base_url}/v1/objects/{bucket}/k",
        headers=auth_headers,
        data=b"y" * 200,
        timeout=10,
    )
    assert overwrite.status_code == 201
