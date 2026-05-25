"""Listing: prefix filter, delimiter rollup, pagination ≤ 1000, continuation tokens."""

import base64
import json
import uuid


def _bucket(http, base_url, headers, prefix):
    name = f"{prefix}-{uuid.uuid4().hex[:8]}"
    http.put(f"{base_url}/v1/buckets/{name}", headers=headers, timeout=10)
    return name


def _put(http, base_url, headers, bucket, key, body=b"x"):
    http.put(
        f"{base_url}/v1/objects/{bucket}/{key}",
        headers=headers,
        data=body,
        timeout=10,
    )


def test_prefix_filter(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers, "lst")
    for k in ["alpha/1", "alpha/2", "beta/1", "gamma/1"]:
        _put(http, base_url, auth_headers, bucket, k)
    r = http.get(
        f"{base_url}/v1/buckets/{bucket}/objects",
        headers=auth_headers,
        params={"prefix": "alpha/"},
        timeout=10,
    )
    assert r.status_code == 200
    body = r.json()
    keys = [o["key"] for o in body["contents"]]
    assert all(k.startswith("alpha/") for k in keys), keys
    assert len(keys) == 2


def test_delimiter_rolls_up_common_prefixes(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers, "dlm")
    for k in ["a/1", "a/2", "b/1", "c/1"]:
        _put(http, base_url, auth_headers, bucket, k)
    r = http.get(
        f"{base_url}/v1/buckets/{bucket}/objects",
        headers=auth_headers,
        params={"delimiter": "/"},
        timeout=10,
    )
    body = r.json()
    common = sorted(body["common_prefixes"])
    assert common == ["a/", "b/", "c/"], common


def test_max_keys_capped_at_1000(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers, "cap")
    _put(http, base_url, auth_headers, bucket, "single")
    r = http.get(
        f"{base_url}/v1/buckets/{bucket}/objects",
        headers=auth_headers,
        params={"max-keys": "5000"},  # caller asks for too many
        timeout=10,
    )
    assert r.status_code == 200
    body = r.json()
    assert body["max_keys"] <= 1000


def test_pagination_continuation_token(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers, "pg")
    for i in range(7):
        _put(http, base_url, auth_headers, bucket, f"k{i:03}")

    page1 = http.get(
        f"{base_url}/v1/buckets/{bucket}/objects",
        headers=auth_headers,
        params={"max-keys": "3"},
        timeout=10,
    ).json()
    assert len(page1["contents"]) == 3
    assert page1["is_truncated"] is True
    token = page1["next_continuation_token"]
    assert token

    page2 = http.get(
        f"{base_url}/v1/buckets/{bucket}/objects",
        headers=auth_headers,
        params={"max-keys": "3", "continuation-token": token},
        timeout=10,
    ).json()
    keys1 = [o["key"] for o in page1["contents"]]
    keys2 = [o["key"] for o in page2["contents"]]
    assert set(keys1).isdisjoint(set(keys2)), "pages must not overlap"


# ---------------------------------------------------------------------------
# Continuation-token tamper / invalid-input hard negatives.
#
# The token is opaque from the client's perspective, but the server
# must still treat anything that does not decode as a token-shaped
# payload as a 400, never a 500 — and never silently as "no token".
# These tests fuzz a handful of failure modes (garbage, partial
# base64, empty payload, dropped fields, truncated body) and assert
# the response shape stays in the structured 400 envelope.
# ---------------------------------------------------------------------------


def _list_with_token(http, base_url, headers, bucket, token):
    return http.get(
        f"{base_url}/v1/buckets/{bucket}/objects",
        headers=headers,
        params={"continuation-token": token},
        timeout=10,
    )


def _b64url(payload: bytes) -> str:
    """URL-safe base64 without padding — matches what the server emits."""
    return base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")


def test_invalid_continuation_token_garbage_returns_400(
    http, base_url, auth_headers
):
    bucket = _bucket(http, base_url, auth_headers, "tok-garbage")
    _put(http, base_url, auth_headers, bucket, "alpha")
    r = _list_with_token(http, base_url, auth_headers, bucket, "not-base64-!!!")
    assert r.status_code == 400, r.text
    body = r.json()
    assert body.get("error") == "invalid_continuation_token", body


def test_invalid_continuation_token_truncated_base64_returns_400(
    http, base_url, auth_headers
):
    bucket = _bucket(http, base_url, auth_headers, "tok-trunc")
    _put(http, base_url, auth_headers, bucket, "alpha")
    # Looks like base64 but decodes to nothing meaningful for the codec.
    r = _list_with_token(http, base_url, auth_headers, bucket, "AAAA")
    assert r.status_code == 400, r.text
    body = r.json()
    assert body.get("error") == "invalid_continuation_token"


def test_invalid_continuation_token_missing_required_field_returns_400(
    http, base_url, auth_headers
):
    """The server's token codec serialises `{"k": ..., "v": ...}`; a
    payload that decodes as base64+JSON but does not carry the `k`
    field must produce a 400, not a 500 and not a silent "first page"
    fallback."""
    bucket = _bucket(http, base_url, auth_headers, "tok-shape")
    _put(http, base_url, auth_headers, bucket, "alpha")
    bad_payload = _b64url(json.dumps({"unrelated": "value"}).encode("utf-8"))
    r = _list_with_token(http, base_url, auth_headers, bucket, bad_payload)
    assert r.status_code == 400, r.text
    body = r.json()
    assert body.get("error") == "invalid_continuation_token"


def test_tampered_continuation_token_with_invalid_b64_returns_400(
    http, base_url, auth_headers
):
    """Take a real, valid continuation token and replace its last
    character with a guaranteed-invalid base64-url character so the
    base64 decode itself fails. The server must reject with a 400
    `invalid_continuation_token` — never a 5xx, never a silent
    fallback to page 1."""
    bucket = _bucket(http, base_url, auth_headers, "tok-tamper")
    for i in range(5):
        _put(http, base_url, auth_headers, bucket, f"k{i:03}")
    page1 = http.get(
        f"{base_url}/v1/buckets/{bucket}/objects",
        headers=auth_headers,
        params={"max-keys": "2"},
        timeout=10,
    ).json()
    valid_token = page1["next_continuation_token"]
    assert valid_token

    # `!` is not in the base64-url alphabet — tampering with it
    # guarantees a base64 decode failure, which is a deterministic 400.
    tampered = valid_token[:-1] + "!"

    r = _list_with_token(http, base_url, auth_headers, bucket, tampered)
    assert r.status_code == 400, (
        f"tampered token must be 400; got {r.status_code}: {r.text[:200]}"
    )
    body = r.json()
    assert body["error"] == "invalid_continuation_token"
    assert isinstance(body.get("message"), str) and body["message"]


def test_empty_continuation_token_is_400(http, base_url, auth_headers):
    """An empty `continuation-token=` value reaches the listing
    handler as `Some("")`. The codec rejects it deterministically:
    empty bytes are not parseable as the token JSON. Result is a 400
    with the standard `invalid_continuation_token` envelope — never a
    5xx, never a silent first-page fallback."""
    bucket = _bucket(http, base_url, auth_headers, "tok-empty")
    _put(http, base_url, auth_headers, bucket, "alpha")
    r = _list_with_token(http, base_url, auth_headers, bucket, "")
    assert r.status_code == 400, f"unexpected status {r.status_code}: {r.text}"
    body = r.json()
    assert body["error"] == "invalid_continuation_token"


def test_no_continuation_token_returns_first_page(
    http, base_url, auth_headers
):
    """When the parameter is absent entirely, the listing returns the
    first page deterministically (status 200, contents populated,
    is_truncated=false for the small fixture)."""
    bucket = _bucket(http, base_url, auth_headers, "tok-absent")
    _put(http, base_url, auth_headers, bucket, "alpha")
    r = http.get(
        f"{base_url}/v1/buckets/{bucket}/objects",
        headers=auth_headers,
        timeout=10,
    )
    assert r.status_code == 200
    body = r.json()
    keys = [o["key"] for o in body["contents"]]
    assert keys == ["alpha"]
    assert body["is_truncated"] is False
    assert body["continuation_token"] is None
