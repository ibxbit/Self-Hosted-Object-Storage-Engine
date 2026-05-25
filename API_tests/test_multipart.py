"""Multipart upload workflow: initiate / upload-part / complete / abort."""

import uuid


def _bucket(http, base_url, headers):
    name = f"mp-{uuid.uuid4().hex[:8]}"
    http.put(f"{base_url}/v1/buckets/{name}", headers=headers, timeout=10)
    return name


def test_initiate_returns_upload_id(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers)
    r = http.post(
        f"{base_url}/v1/multipart",
        headers=auth_headers,
        json={"bucket": bucket, "key": "big.bin", "content_type": "application/octet-stream"},
        timeout=10,
    )
    assert r.status_code == 201
    body = r.json()
    assert body["upload_id"].startswith("UM")
    assert body["bucket"] == bucket
    assert body["key"] == "big.bin"


def test_part_too_large_rejected(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers)
    init = http.post(
        f"{base_url}/v1/multipart",
        headers=auth_headers,
        json={"bucket": bucket, "key": "huge.bin"},
        timeout=10,
    ).json()
    upload_id = init["upload_id"]
    too_big = b"x" * (101 * 1024 * 1024)  # > 100 MiB
    r = http.put(
        f"{base_url}/v1/multipart/{upload_id}/parts/1",
        headers=auth_headers,
        data=too_big,
        timeout=120,
    )
    assert r.status_code == 413


def test_invalid_part_number_rejected(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers)
    init = http.post(
        f"{base_url}/v1/multipart",
        headers=auth_headers,
        json={"bucket": bucket, "key": "k"},
        timeout=10,
    ).json()
    upload_id = init["upload_id"]
    r = http.put(
        f"{base_url}/v1/multipart/{upload_id}/parts/10001",
        headers=auth_headers,
        data=b"x",
        timeout=10,
    )
    assert r.status_code == 400


def test_complete_round_trip(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers)
    init = http.post(
        f"{base_url}/v1/multipart",
        headers=auth_headers,
        json={"bucket": bucket, "key": "joined.bin"},
        timeout=10,
    ).json()
    upload_id = init["upload_id"]

    parts = []
    for i in range(1, 4):
        chunk = (b"%d-" % i) * 64
        up = http.put(
            f"{base_url}/v1/multipart/{upload_id}/parts/{i}",
            headers=auth_headers,
            data=chunk,
            timeout=20,
        ).json()
        parts.append({"part_number": i, "etag": up["etag"]})

    done = http.post(
        f"{base_url}/v1/multipart/{upload_id}/complete",
        headers=auth_headers,
        json={"parts": parts},
        timeout=20,
    )
    assert done.status_code == 200
    assert done.headers.get("ETag")


def test_abort_cleans_up(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers)
    init = http.post(
        f"{base_url}/v1/multipart",
        headers=auth_headers,
        json={"bucket": bucket, "key": "aborted"},
        timeout=10,
    ).json()
    upload_id = init["upload_id"]
    http.put(
        f"{base_url}/v1/multipart/{upload_id}/parts/1",
        headers=auth_headers,
        data=b"data",
        timeout=10,
    )
    abort = http.delete(
        f"{base_url}/v1/multipart/{upload_id}",
        headers=auth_headers,
        timeout=10,
    )
    assert abort.status_code == 204
    # Subsequent complete must fail with 409 — the upload row exists
    # but is no longer `in_progress`. The handler maps that to the
    # `upload_not_in_progress` envelope.
    fail = http.post(
        f"{base_url}/v1/multipart/{upload_id}/complete",
        headers=auth_headers,
        json={"parts": [{"part_number": 1, "etag": "x"}]},
        timeout=10,
    )
    assert fail.status_code == 409, fail.text
    assert fail.json()["error"] == "upload_not_in_progress"
