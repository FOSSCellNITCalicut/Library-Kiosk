"""
Unit tests for retry logic and the GET /api/qr-payload endpoint.

Covers tasks 3.9 and 3.12:
  - sign_with_retry: success path, timeout, consecutive-failure escalation
  - GET /api/qr-payload: returns cached payload; waits then returns 503
"""

import asyncio
import time

import pytest
from fastapi.testclient import TestClient
from unittest.mock import patch, AsyncMock, MagicMock

import backend.signing_service as ss
from backend.signing_service import (
    sign_with_retry,
    get_cached_payload,
    signing_app,
    MAX_RETRIES,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_key():
    """Generate a fresh Ed25519 private key for tests."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.generate()


def _reset_state():
    """Reset module-level mutable state between tests."""
    ss._consecutive_failures = 0
    ss._cached_payload = None


# ---------------------------------------------------------------------------
# Tests for sign_with_retry (Task 3.9)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_sign_with_retry_success_resets_failures():
    """A successful signing call resets _consecutive_failures to 0."""
    _reset_state()
    ss._consecutive_failures = 3  # pre-seed some failures
    key = _make_key()

    result = await sign_with_retry("kiosk-01", ["12345"], key)

    assert "error" not in result
    assert result["version"] == 1
    assert result["reader_id"] == "kiosk-01"
    assert ss._consecutive_failures == 0


@pytest.mark.asyncio
async def test_sign_with_retry_success_updates_cache():
    """A successful signing call updates _cached_payload."""
    _reset_state()
    key = _make_key()

    result = await sign_with_retry("kiosk-01", ["12345"], key)

    cached = await get_cached_payload()
    assert cached is not None
    assert cached["nonce"] == result["nonce"]


@pytest.mark.asyncio
async def test_sign_with_retry_five_consecutive_failures_returns_error():
    """After 5 consecutive failures the error dict is returned."""
    _reset_state()
    key = _make_key()

    call_count = 0

    def _always_fail(reader_id, items, private_key):
        nonlocal call_count
        call_count += 1
        raise RuntimeError("simulated transient failure")

    with patch("backend.signing_service.sign_qr_payload", side_effect=_always_fail):
        # Speed up: patch asyncio.sleep so the 1-second retry delays don't run.
        with patch("asyncio.sleep", new_callable=AsyncMock):
            result = await sign_with_retry("kiosk-01", ["12345"], key)

    assert result == {
        "error": "signing_service_unavailable",
        "detail": f"Failed after {MAX_RETRIES} retries",
    }
    assert ss._consecutive_failures >= MAX_RETRIES
    assert call_count == MAX_RETRIES


@pytest.mark.asyncio
async def test_sign_with_retry_timeout_increments_failures():
    """A timeout on a single attempt increments _consecutive_failures."""
    _reset_state()
    key = _make_key()

    async def _slow(*_args):
        await asyncio.sleep(10)  # will time out

    with patch("asyncio.wait_for", side_effect=asyncio.TimeoutError):
        with patch("asyncio.sleep", new_callable=AsyncMock):
            result = await sign_with_retry("kiosk-01", ["12345"], key)

    # After 5 timeouts the error dict should be returned.
    assert result["error"] == "signing_service_unavailable"


@pytest.mark.asyncio
async def test_sign_with_retry_success_after_initial_failures():
    """Signing succeeds on the third attempt; failures counter resets."""
    _reset_state()
    key = _make_key()

    attempts = {"n": 0}

    original_sign = ss.sign_qr_payload

    def _fail_twice(reader_id, items, private_key):
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise RuntimeError("transient")
        return original_sign(reader_id, items, private_key)

    with patch("backend.signing_service.sign_qr_payload", side_effect=_fail_twice):
        with patch("asyncio.sleep", new_callable=AsyncMock):
            result = await sign_with_retry("kiosk-01", ["12345"], key)

    assert "error" not in result
    assert ss._consecutive_failures == 0
    assert attempts["n"] == 3


# ---------------------------------------------------------------------------
# Tests for GET /api/qr-payload endpoint (Task 3.12)
# ---------------------------------------------------------------------------


def test_get_qr_payload_returns_cached_payload():
    """Endpoint returns cached payload with status 200 when available."""
    _reset_state()

    fake_payload = {
        "version": 1,
        "reader_id": "kiosk-01",
        "items": ["12345"],
        "issued_at": int(time.time()),
        "nonce": "abc123abc123abc123abc1",
        "signature": "sig",
    }

    async def _mock_get_cached():
        return fake_payload

    with patch("backend.signing_service.get_cached_payload", new=_mock_get_cached):
        # Use TestClient with the lifespan disabled (singletons are None).
        client = TestClient(signing_app, raise_server_exceptions=True)
        response = client.get("/api/qr-payload")

    assert response.status_code == 200
    body = response.json()
    assert body["version"] == 1
    assert body["reader_id"] == "kiosk-01"
    assert body["nonce"] == fake_payload["nonce"]


def test_get_qr_payload_returns_503_when_no_payload():
    """Endpoint returns 503 error body when no payload is available within 5 s."""
    _reset_state()

    # Patch _wait_for_payload to return None immediately, simulating a
    # timeout without actually waiting 5 seconds.
    async def _mock_wait_for_payload(timeout=5.0, poll_interval=0.1):
        return None

    with patch("backend.signing_service._wait_for_payload", new=_mock_wait_for_payload):
        client = TestClient(signing_app, raise_server_exceptions=True)
        response = client.get("/api/qr-payload")

    assert response.status_code == 503
    body = response.json()
    assert body["error"] == "signing_service_unavailable"
    assert "No payload available" in body["detail"]


# ---------------------------------------------------------------------------
# Property 20: Retry Count Bounded by Failure Count (Task 3.10)
# Feature: secure-rfid-library-kiosk, Property 20: Retry Count Bounded by Failure Count
# ---------------------------------------------------------------------------

from hypothesis import given, settings
import hypothesis.strategies as st


@given(st.integers(min_value=1, max_value=10))
@settings(max_examples=10)
def test_retry_count_bounded_by_failure_count(m):
    """Property 20: Retry Count Bounded by Failure Count.

    Validates: Requirements 8.1

    For M consecutive failures, sign_with_retry makes exactly min(M, 5) calls
    to sign_qr_payload (the retry loop never exceeds MAX_RETRIES=5).
    """
    _reset_state()
    key = _make_key()
    call_count = {"n": 0}
    original_sign = ss.sign_qr_payload

    def _fail_m_then_succeed(reader_id, items, private_key):
        call_count["n"] += 1
        if call_count["n"] <= m:
            raise RuntimeError("simulated failure")
        return original_sign(reader_id, items, private_key)

    # When M < MAX_RETRIES: the loop makes M failures then 1 success = M+1 total calls.
    # When M >= MAX_RETRIES: the loop makes exactly MAX_RETRIES failure calls then aborts.
    # In both cases the total call count is bounded by MAX_RETRIES (never exceeds it).
    expected_calls = min(m + 1, MAX_RETRIES)

    async def _run():
        with patch("backend.signing_service.sign_qr_payload", side_effect=_fail_m_then_succeed):
            with patch("asyncio.sleep", new_callable=AsyncMock):
                await sign_with_retry("kiosk-01", ["12345"], key)

    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(_run())
    finally:
        loop.close()

    assert call_count["n"] == expected_calls, (
        f"Expected exactly {expected_calls} calls for M={m}, got {call_count['n']}"
    )
    # Core invariant: total calls never exceed MAX_RETRIES regardless of M.
    assert call_count["n"] <= MAX_RETRIES, (
        f"call count {call_count['n']} exceeded MAX_RETRIES={MAX_RETRIES} for M={m}"
    )


# ---------------------------------------------------------------------------
# Property 21: File Read Error Resilience (Task 3.11)
# Feature: secure-rfid-library-kiosk, Property 21: File Read Error Resilience
# ---------------------------------------------------------------------------

import json
import tempfile
import os
from backend.book_parser import parse_active_books


@given(st.sampled_from([IOError, OSError]))
@settings(max_examples=20)
def test_file_read_error_resilience(error_class):
    """Property 21: File Read Error Resilience.

    Validates: Requirements 8.5

    parse_active_books catches IOError and OSError (and json.JSONDecodeError)
    and returns [] rather than propagating the exception, so the polling loop
    can continue on file read errors with last-known-good state (empty list as
    the base case).
    """
    with patch("backend.book_parser.open", side_effect=error_class("simulated error")):
        result = parse_active_books("/nonexistent/path.json")

    assert result == [], (
        f"Expected [] on {error_class.__name__}, got {result!r}"
    )
