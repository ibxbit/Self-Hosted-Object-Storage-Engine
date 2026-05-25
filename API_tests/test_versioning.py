"""Object versioning + retention cap (50 versions per object)."""

import uuid


def _versioned_bucket(http, base_url, headers):
    name = f"ver-{uuid.uuid4().hex[:8]}"
    http.put(f"{base_url}/v1/buckets/{name}", headers=headers, timeout=10)
    http.put(
        f"{base_url}/v1/buckets/{name}/versioning",
        headers=headers,
        json={"state": "enabled"},
        timeout=10,
    )
    return name


def test_versioned_put_creates_distinct_versions(http, base_url, auth_headers):
    bucket = _versioned_bucket(http, base_url, auth_headers)
    v1 = http.put(
        f"{base_url}/v1/objects/{bucket}/k",
        headers=auth_headers,
        data=b"first",
        timeout=10,
    )
    v2 = http.put(
        f"{base_url}/v1/objects/{bucket}/k",
        headers=auth_headers,
        data=b"second",
        timeout=10,
    )
    id1 = v1.headers["X-VaultMesh-Version-Id"]
    id2 = v2.headers["X-VaultMesh-Version-Id"]
    assert id1 != id2

    listed = http.get(
        f"{base_url}/v1/object-versions/{bucket}/k",
        headers=auth_headers,
        params={"versions": ""},
        timeout=10,
    )
    assert listed.status_code == 200
    body = listed.json()
    ids = {v["version_id"] for v in body["versions"]}
    assert id1 in ids and id2 in ids


def test_get_specific_version(http, base_url, auth_headers):
    bucket = _versioned_bucket(http, base_url, auth_headers)
    http.put(
        f"{base_url}/v1/objects/{bucket}/k",
        headers=auth_headers,
        data=b"first",
        timeout=10,
    )
    second = http.put(
        f"{base_url}/v1/objects/{bucket}/k",
        headers=auth_headers,
        data=b"second",
        timeout=10,
    )
    listed = http.get(
        f"{base_url}/v1/object-versions/{bucket}/k",
        headers=auth_headers,
        params={"versions": ""},
        timeout=10,
    ).json()
    target = next(v for v in listed["versions"] if v["size_bytes"] == len(b"first"))
    r = http.get(
        f"{base_url}/v1/object-versions/{bucket}/k",
        headers=auth_headers,
        params={"versionId": target["version_id"]},
        timeout=10,
    )
    assert r.status_code == 200
    assert r.content == b"first"


def test_versioned_delete_creates_tombstone(http, base_url, auth_headers):
    bucket = _versioned_bucket(http, base_url, auth_headers)
    http.put(
        f"{base_url}/v1/objects/{bucket}/k",
        headers=auth_headers,
        data=b"x",
        timeout=10,
    )
    r = http.delete(
        f"{base_url}/v1/objects/{bucket}/k",
        headers=auth_headers,
        timeout=10,
    )
    assert r.status_code == 204
    head = http.head(
        f"{base_url}/v1/objects/{bucket}/k",
        headers=auth_headers,
        timeout=10,
    )
    assert head.status_code == 404
    # Original version is still listable.
    listed = http.get(
        f"{base_url}/v1/object-versions/{bucket}/k",
        headers=auth_headers,
        params={"versions": ""},
        timeout=10,
    ).json()
    assert any(v["is_tombstone"] for v in listed["versions"])
    assert any(not v["is_tombstone"] for v in listed["versions"])


def test_retention_caps_at_50(http, base_url, auth_headers):
    bucket = _versioned_bucket(http, base_url, auth_headers)
    for i in range(55):
        http.put(
            f"{base_url}/v1/objects/{bucket}/k",
            headers=auth_headers,
            data=str(i).encode(),
            timeout=10,
        )
    listed = http.get(
        f"{base_url}/v1/object-versions/{bucket}/k",
        headers=auth_headers,
        params={"versions": ""},
        timeout=10,
    ).json()
    assert len(listed["versions"]) <= 50
