"""Object PUT/GET/HEAD/DELETE + ETag, custom-metadata 8 KB cap."""

import uuid


def _bucket(http, base_url, headers, prefix):
    name = f"{prefix}-{uuid.uuid4().hex[:8]}"
    http.put(f"{base_url}/v1/buckets/{name}", headers=headers, timeout=10)
    return name


def test_put_get_round_trip(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers, "obj")
    payload = b"hello vaultmesh world"
    put = http.put(
        f"{base_url}/v1/objects/{bucket}/greeting.txt",
        headers={**auth_headers, "Content-Type": "application/octet-stream"},
        data=payload,
        timeout=20,
    )
    assert put.status_code == 201
    etag = put.headers.get("ETag", "").strip('"')
    assert len(etag) == 64

    got = http.get(
        f"{base_url}/v1/objects/{bucket}/greeting.txt",
        headers=auth_headers,
        timeout=20,
    )
    assert got.status_code == 200
    assert got.content == payload
    assert got.headers.get("ETag", "").strip('"') == etag


def test_head_returns_metadata(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers, "head")
    http.put(
        f"{base_url}/v1/objects/{bucket}/file.bin",
        headers={**auth_headers, "X-VaultMesh-Meta-Owner": "alice"},
        data=b"abc",
        timeout=10,
    )
    head = http.head(
        f"{base_url}/v1/objects/{bucket}/file.bin",
        headers=auth_headers,
        timeout=10,
    )
    assert head.status_code == 200
    assert head.headers.get("ETag")
    assert head.headers.get("X-VaultMesh-Version-Id")


def test_if_none_match_returns_304(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers, "cnd")
    put = http.put(
        f"{base_url}/v1/objects/{bucket}/cnd.bin",
        headers=auth_headers,
        data=b"data",
        timeout=10,
    )
    etag = put.headers["ETag"]
    cond = http.get(
        f"{base_url}/v1/objects/{bucket}/cnd.bin",
        headers={**auth_headers, "If-None-Match": etag},
        timeout=10,
    )
    assert cond.status_code == 304


def test_if_match_mismatch_returns_412(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers, "match")
    http.put(
        f"{base_url}/v1/objects/{bucket}/x",
        headers=auth_headers,
        data=b"data",
        timeout=10,
    )
    cond = http.get(
        f"{base_url}/v1/objects/{bucket}/x",
        headers={**auth_headers, "If-Match": '"deadbeef"'},
        timeout=10,
    )
    assert cond.status_code == 412


def test_custom_metadata_size_cap(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers, "meta")
    big = "x" * 5000
    headers = {
        **auth_headers,
        "X-VaultMesh-Meta-A": big,
        "X-VaultMesh-Meta-B": big,
    }
    r = http.put(
        f"{base_url}/v1/objects/{bucket}/meta.bin",
        headers=headers,
        data=b"x",
        timeout=10,
    )
    # Combined metadata is 8194 bytes (1 byte key + 4096 byte value, twice),
    # which trips the 8192-byte cap in `parse_custom_metadata`. The handler
    # maps `IngestError::MetadataTooLarge` to 431 with the canonical envelope.
    assert r.status_code == 431, r.text
    assert r.json()["error"] == "metadata_too_large"


def test_delete_round_trip(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers, "del")
    http.put(
        f"{base_url}/v1/objects/{bucket}/d",
        headers=auth_headers,
        data=b"d",
        timeout=10,
    )
    r = http.delete(
        f"{base_url}/v1/objects/{bucket}/d",
        headers=auth_headers,
        timeout=10,
    )
    assert r.status_code == 204
    gone = http.head(
        f"{base_url}/v1/objects/{bucket}/d",
        headers=auth_headers,
        timeout=10,
    )
    assert gone.status_code == 404
