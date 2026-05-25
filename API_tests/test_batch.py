"""Batch delete (≤1000) and batch head (≤500) operations."""

import uuid


def _bucket(http, base_url, headers):
    name = f"bx-{uuid.uuid4().hex[:8]}"
    http.put(f"{base_url}/v1/buckets/{name}", headers=headers, timeout=10)
    return name


def test_batch_delete_partial_success(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers)
    for k in ["a", "b", "c"]:
        http.put(
            f"{base_url}/v1/objects/{bucket}/{k}",
            headers=auth_headers,
            data=b"data",
            timeout=10,
        )
    r = http.post(
        f"{base_url}/v1/batch/{bucket}/delete",
        headers=auth_headers,
        json={"items": [{"key": "a"}, {"key": "b"}, {"key": "ghost"}]},
        timeout=15,
    )
    assert r.status_code == 200
    body = r.json()
    statuses = {item["key"]: item["status"] for item in body["results"]}
    assert statuses["a"] == "deleted"
    assert statuses["b"] == "deleted"
    assert statuses["ghost"] == "error"


def test_batch_delete_cap_at_1000(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers)
    items = [{"key": f"k{i}"} for i in range(1001)]
    r = http.post(
        f"{base_url}/v1/batch/{bucket}/delete",
        headers=auth_headers,
        json={"items": items},
        timeout=15,
    )
    assert r.status_code == 400


def test_batch_delete_empty_list_rejected(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers)
    r = http.post(
        f"{base_url}/v1/batch/{bucket}/delete",
        headers=auth_headers,
        json={"items": []},
        timeout=10,
    )
    assert r.status_code == 400


def test_batch_head_returns_per_key_outcomes(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers)
    http.put(
        f"{base_url}/v1/objects/{bucket}/exists",
        headers=auth_headers,
        data=b"present",
        timeout=10,
    )
    r = http.post(
        f"{base_url}/v1/batch/{bucket}/head",
        headers=auth_headers,
        json={"keys": ["exists", "missing"]},
        timeout=10,
    )
    assert r.status_code == 200
    statuses = {o["key"]: o["status"] for o in r.json()["results"]}
    assert statuses["exists"] == "ok"
    assert statuses["missing"] == "error"


def test_batch_head_cap_at_500(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers)
    keys = [f"k{i}" for i in range(501)]
    r = http.post(
        f"{base_url}/v1/batch/{bucket}/head",
        headers=auth_headers,
        json={"keys": keys},
        timeout=15,
    )
    assert r.status_code == 400


# ---------------------------------------------------------------------------
# Mixed / partial-failure depth tests.
#
# The existing happy-path tests confirm "some succeed, some fail". These
# check the per-item outcome shape stays consistent across more
# realistic mixes — interleaved present/missing keys, the summary
# counters in the response body match the per-item statuses, and the
# survivor objects are not collateral-damaged when their batch siblings
# fail.
# ---------------------------------------------------------------------------


def test_batch_delete_mixed_outcome_counters_match_results(
    http, base_url, auth_headers
):
    bucket = _bucket(http, base_url, auth_headers)
    present = [f"present-{i}" for i in range(3)]
    for k in present:
        http.put(
            f"{base_url}/v1/objects/{bucket}/{k}",
            headers=auth_headers,
            data=b"x",
            timeout=10,
        )
    items = []
    # Interleave present and ghost keys so an off-by-one bug in the
    # outcome list would be visible.
    for i, k in enumerate(present):
        items.append({"key": k})
        items.append({"key": f"ghost-{i}"})

    r = http.post(
        f"{base_url}/v1/batch/{bucket}/delete",
        headers=auth_headers,
        json={"items": items},
        timeout=15,
    )
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == len(items)
    succeeded = [o for o in body["results"] if o["status"] == "deleted"]
    failed = [o for o in body["results"] if o["status"] == "error"]
    assert len(succeeded) == 3
    assert len(failed) == 3
    assert body["succeeded"] == len(succeeded)
    assert body["failed"] == len(failed)

    # Per-item outcomes line up with the original keys (the order in
    # `results` mirrors the order in `items`).
    by_key = {o["key"]: o for o in body["results"]}
    for k in present:
        assert by_key[k]["status"] == "deleted"
        assert by_key[k].get("error") is None
    for i, _ in enumerate(present):
        gk = f"ghost-{i}"
        assert by_key[gk]["status"] == "error"
        assert by_key[gk].get("error") is not None, by_key[gk]


def test_batch_delete_failure_does_not_affect_unrelated_objects(
    http, base_url, auth_headers
):
    """A ghost-key item failing inside a batch must NOT roll back or
    side-effect the successful sibling items. We assert this by
    deleting [present, ghost] and then GET-ing both — the present one
    must be 404 (deleted), the unrelated peer must still be 200."""
    bucket = _bucket(http, base_url, auth_headers)
    http.put(
        f"{base_url}/v1/objects/{bucket}/keep-me",
        headers=auth_headers,
        data=b"survivor",
        timeout=10,
    )
    http.put(
        f"{base_url}/v1/objects/{bucket}/delete-me",
        headers=auth_headers,
        data=b"goner",
        timeout=10,
    )
    r = http.post(
        f"{base_url}/v1/batch/{bucket}/delete",
        headers=auth_headers,
        json={"items": [{"key": "delete-me"}, {"key": "ghost"}]},
        timeout=10,
    )
    assert r.status_code == 200
    statuses = {o["key"]: o["status"] for o in r.json()["results"]}
    assert statuses["delete-me"] == "deleted"
    assert statuses["ghost"] == "error"

    deleted_get = http.get(
        f"{base_url}/v1/objects/{bucket}/delete-me",
        headers=auth_headers,
        timeout=10,
    )
    assert deleted_get.status_code == 404
    survivor_get = http.get(
        f"{base_url}/v1/objects/{bucket}/keep-me",
        headers=auth_headers,
        timeout=10,
    )
    assert survivor_get.status_code == 200
    assert survivor_get.content == b"survivor"


def test_batch_head_mixed_outcomes_carry_metadata_only_for_present(
    http, base_url, auth_headers
):
    """For HEAD, the success outcomes must carry size_bytes/etag and
    the failure outcomes must NOT — the response shape is the user's
    only signal of which keys actually exist."""
    bucket = _bucket(http, base_url, auth_headers)
    http.put(
        f"{base_url}/v1/objects/{bucket}/real",
        headers=auth_headers,
        data=b"hello world",
        timeout=10,
    )

    r = http.post(
        f"{base_url}/v1/batch/{bucket}/head",
        headers=auth_headers,
        json={"keys": ["real", "ghost-1", "ghost-2"]},
        timeout=10,
    )
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 3
    assert body["succeeded"] == 1
    assert body["failed"] == 2

    by_key = {o["key"]: o for o in body["results"]}
    assert by_key["real"]["status"] == "ok"
    assert by_key["real"]["size_bytes"] == len(b"hello world")
    assert by_key["real"]["etag"]
    for ghost in ("ghost-1", "ghost-2"):
        outcome = by_key[ghost]
        assert outcome["status"] == "error"
        assert outcome.get("error")
        # No size/etag/content_type leaks for non-existent keys.
        assert "size_bytes" not in outcome or outcome.get("size_bytes") is None
        assert "etag" not in outcome or outcome.get("etag") is None


def test_batch_delete_results_count_matches_request_items(
    http, base_url, auth_headers
):
    """Off-by-one safety: every item in the request must produce
    exactly one outcome — even when none of them exist."""
    bucket = _bucket(http, base_url, auth_headers)
    items = [{"key": f"missing-{i}"} for i in range(10)]
    r = http.post(
        f"{base_url}/v1/batch/{bucket}/delete",
        headers=auth_headers,
        json={"items": items},
        timeout=10,
    )
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 10
    assert body["succeeded"] == 0
    assert body["failed"] == 10
    assert len(body["results"]) == 10
