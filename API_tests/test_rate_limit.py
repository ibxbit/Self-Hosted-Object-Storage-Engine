"""Deterministic rate-limit + circuit-breaker behaviour at the response
layer.

The limiter is a per-bucket-key token-bucket (user_id for JWT,
token_id for HMAC, IP otherwise). With the compose default of 600
requests-per-minute the capacity is 600, refill 10 tokens / second.
A short concurrent burst >> 600 against a freshly-provisioned user
deterministically exhausts the bucket (refill in <1 s of wall clock
is at most ~10 tokens), so we *always* see at least one 429 — and
strictly assert the full envelope on it.

The breaker is harder to drive externally (5xx-only, ≥ min_samples in
the rolling window). We exercise its contract two ways:

* a positive proof that 4xx traffic does NOT open the breaker;
* a unit test (`src/middleware/circuit_breaker.rs::tests`) that drives
  the state machine through every transition.
"""

from __future__ import annotations

import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed

import pytest


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _provision_throwaway_reader(http, base_url, auth_headers) -> str:
    """Create a one-shot reader account, log in, return the JWT.

    A fresh user guarantees a fresh per-user limiter bucket — so the
    burst below cannot be polluted by traffic from other tests."""
    username = f"rl-{uuid.uuid4().hex[:10]}"
    password = "rl-password-1234"
    create = http.post(
        f"{base_url}/v1/admin/users",
        headers=auth_headers,
        json={"username": username, "password": password, "role": "reader"},
        timeout=10,
    )
    assert create.status_code == 201, create.text
    pair = http.post(
        f"{base_url}/v1/auth/login",
        json={"username": username, "password": password},
        timeout=10,
    )
    assert pair.status_code == 200, pair.text
    return pair.json()["access_token"]


def _burst(base_url: str, token: str, count: int, workers: int = 32):
    """Fire `count` GET /healthz calls in `workers` threads. Returns a
    list of (status_code, response) tuples ordered by completion."""
    import requests

    headers = {"Authorization": f"Bearer {token}"}
    session = requests.Session()
    results = []

    def _one(_idx):
        try:
            return session.get(f"{base_url}/healthz", headers=headers, timeout=10)
        except Exception as e:  # network blips
            return e

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_one, i) for i in range(count)]
        for f in as_completed(futures):
            results.append(f.result())
    return results


# ---------------------------------------------------------------------------
# Rate-limit envelope on saturation
# ---------------------------------------------------------------------------


def test_rate_limit_fires_with_full_envelope_under_concurrent_burst(
    http, base_url, auth_headers
):
    """1500 requests fired across 32 threads: total wall-clock is well
    under a second, so refill cannot offset the burst (refill is
    600/60 = 10 tok/sec). The limiter MUST 429 at least once and the
    response carries the canonical envelope."""
    token = _provision_throwaway_reader(http, base_url, auth_headers)
    results = _burst(base_url, token, count=1500, workers=32)

    statuses = [getattr(r, "status_code", None) for r in results]
    throttled = [r for r in results if getattr(r, "status_code", None) == 429]
    assert throttled, (
        "rate limiter never fired across a 1500-request concurrent burst — "
        f"observed statuses: {sorted({s for s in statuses if s})}"
    )

    sample = throttled[0]
    assert sample.status_code == 429
    retry_after = sample.headers.get("Retry-After")
    assert retry_after is not None
    assert retry_after.isdigit() and int(retry_after) >= 1
    body = sample.json()
    assert body["error"] == "rate_limited"
    assert isinstance(body["message"], str) and body["message"]
    assert isinstance(body["retry_after_secs"], int) and body["retry_after_secs"] >= 1


def test_rate_limit_isolates_buckets_across_users(
    http, base_url, auth_headers
):
    """User A draining their bucket must NOT throttle user B."""
    token_a = _provision_throwaway_reader(http, base_url, auth_headers)
    token_b = _provision_throwaway_reader(http, base_url, auth_headers)

    drained_results = _burst(base_url, token_a, count=1500, workers=32)
    drained = any(
        getattr(r, "status_code", None) == 429 for r in drained_results
    )
    assert drained, "could not drain user A's bucket in concurrent burst"

    # User B must still be served immediately.
    r_b = http.get(
        f"{base_url}/healthz",
        headers={"Authorization": f"Bearer {token_b}"},
        timeout=5,
    )
    assert r_b.status_code == 200, (
        f"user B was throttled despite independent bucket: "
        f"{r_b.status_code} {r_b.text[:200]}"
    )


def test_rate_limit_normal_traffic_is_200(http, base_url, auth_headers):
    """A single authenticated request must succeed end-to-end."""
    r = http.get(f"{base_url}/v1/buckets", headers=auth_headers, timeout=5)
    assert r.status_code == 200
    assert isinstance(r.json(), list)


# ---------------------------------------------------------------------------
# Circuit-breaker envelope contract
# ---------------------------------------------------------------------------


def test_circuit_breaker_does_not_open_on_4xx_traffic(
    http, base_url, auth_headers
):
    """The breaker counts 5xx as failure, NOT 4xx. A burst of 404s
    (object that does not exist) must not open the breaker."""
    seen = set()
    for _ in range(20):
        r = http.get(
            f"{base_url}/v1/objects/no-such-bucket/no-such-key",
            headers=auth_headers,
            timeout=5,
        )
        seen.add(r.status_code)
    assert 503 not in seen, (
        f"breaker incorrectly opened on 4xx traffic; statuses seen: {sorted(seen)}"
    )
    assert seen.issubset({404, 400})


def test_circuit_breaker_envelope_when_503_observed(http, base_url, auth_headers):
    """If the breaker fires (forced 5xx storm has tripped it on this
    run), the 503 must carry the breaker envelope. Skip otherwise —
    we rely on the unit-test state machine to cover the open path."""
    r = http.get(f"{base_url}/healthz", headers=auth_headers, timeout=10)
    if r.status_code != 503:
        pytest.skip("breaker did not fire under steady-state traffic")
    body = r.json()
    assert body["error"] == "circuit_open"
    assert isinstance(body["message"], str) and body["message"]
    assert r.headers.get("Retry-After") and r.headers["Retry-After"].isdigit()
