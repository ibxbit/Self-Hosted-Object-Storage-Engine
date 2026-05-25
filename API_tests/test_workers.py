"""Smoke tests against the worker-driven counters and admin job CRUD.

Direct verification of the reconciliation / integrity workers requires
intentionally corrupting on-disk shards under the data root, which is
out of scope here. We instead verify the surfaces that drive them:

* `vaultmesh_shard_repairs_total` is exposed in `/metrics` (starts at 0).
* `/v1/admin/jobs` round-trips a job definition.
"""


def test_shard_repair_counter_in_metrics(http, base_url):
    r = http.get(f"{base_url}/metrics", timeout=10)
    assert r.status_code == 200
    assert "vaultmesh_shard_repairs_total" in r.text


def test_jobs_crud_round_trip(http, base_url, auth_headers):
    name = "test-recon-shadow"
    upsert = http.put(
        f"{base_url}/v1/admin/jobs/{name}",
        headers=auth_headers,
        json={"interval_seconds": 600, "enabled": True},
        timeout=10,
    )
    assert upsert.status_code == 200
    body = upsert.json()
    assert body["name"] == name
    assert body["interval_seconds"] == 600

    listed = http.get(
        f"{base_url}/v1/admin/jobs",
        headers=auth_headers,
        timeout=10,
    ).json()
    assert any(j["name"] == name for j in listed)

    deleted = http.delete(
        f"{base_url}/v1/admin/jobs/{name}",
        headers=auth_headers,
        timeout=10,
    )
    assert deleted.status_code == 204
    again = http.delete(
        f"{base_url}/v1/admin/jobs/{name}",
        headers=auth_headers,
        timeout=10,
    )
    assert again.status_code == 404


def test_jobs_reject_too_short_interval(http, base_url, auth_headers):
    r = http.put(
        f"{base_url}/v1/admin/jobs/short-interval",
        headers=auth_headers,
        json={"interval_seconds": 5},
        timeout=10,
    )
    assert r.status_code == 400
