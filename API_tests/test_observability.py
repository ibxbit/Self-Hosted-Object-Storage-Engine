"""Strict assertions for `/metrics` (Prometheus) and `/healthz`.

Both endpoints are public (no auth). Under the deterministic compose
test stack the cluster is freshly bootstrapped, so we assert the
healthy-path shape exactly — no permissive 200-or-503 ranges.
"""

from __future__ import annotations


# ---------------------------------------------------------------------------
# /metrics
# ---------------------------------------------------------------------------


REQUIRED_METRICS = (
    "vaultmesh_objects_total",
    "vaultmesh_bytes_stored",
    "vaultmesh_requests_total",
    "vaultmesh_errors_total",
    "vaultmesh_shard_repairs_total",
    "vaultmesh_request_latency_seconds",
)


def test_metrics_endpoint_returns_text_plain_with_all_series(http, base_url):
    r = http.get(f"{base_url}/metrics", timeout=10)
    assert r.status_code == 200
    # Prometheus text-format must be served as text.
    ct = r.headers.get("Content-Type", "")
    assert ct.startswith("text/plain"), f"unexpected content-type: {ct!r}"

    body = r.text
    for series in REQUIRED_METRICS:
        assert series in body, f"missing metric {series}"
        # Each series must carry a Prometheus HELP and TYPE line.
        assert f"# HELP {series}" in body, f"missing HELP for {series}"
        assert f"# TYPE {series}" in body, f"missing TYPE for {series}"


def test_metrics_endpoint_increments_request_counter(http, base_url, auth_headers):
    """Hit a real route, then confirm `vaultmesh_requests_total`
    actually moves between scrapes."""
    def _scrape() -> str:
        return http.get(f"{base_url}/metrics", timeout=10).text

    before = _scrape()
    # Generate some traffic.
    for _ in range(5):
        http.get(f"{base_url}/v1/buckets", headers=auth_headers, timeout=5)
    after = _scrape()

    # Both scrapes must contain the series (sanity).
    assert "vaultmesh_requests_total" in before
    assert "vaultmesh_requests_total" in after
    # The two scrape bodies must differ — counters monotonically increase.
    assert before != after, "request counter did not move under traffic"


# ---------------------------------------------------------------------------
# /healthz
# ---------------------------------------------------------------------------


def test_healthz_in_test_stack_is_healthy(http, base_url):
    """In the deterministic compose stack the cluster is freshly
    bootstrapped — `/healthz` MUST be 200 and report `healthy`."""
    r = http.get(f"{base_url}/healthz", timeout=10)
    assert r.status_code == 200, f"healthz unexpectedly {r.status_code}: {r.text}"

    body = r.json()
    # Strict shape assertions.
    assert body["status"] == "healthy", f"expected healthy; got {body}"
    assert isinstance(body["shard_availability_pct"], (int, float))
    assert 0.0 <= body["shard_availability_pct"] <= 100.0
    assert isinstance(body["zones_up"], int)
    assert body["zones_up"] >= 1, "no zones up"
    assert isinstance(body["total_zones"], int)
    assert body["total_zones"] >= body["zones_up"]
    assert isinstance(body["total_shards"], int)
    assert isinstance(body["healthy_shards"], int)
    assert body["healthy_shards"] >= 0
    assert body["total_shards"] >= body["healthy_shards"]


def test_healthz_response_is_unauthenticated(http, base_url):
    """`/healthz` must not require auth — no Authorization header is
    sent and the response must be 200."""
    r = http.get(f"{base_url}/healthz", timeout=10)
    assert r.status_code == 200
