"""
Tests for the configurable QR_INTERVAL environment variable.

Covers:
  - QR_INTERVAL defaults to 5.0 when the env var is not set
  - QR_INTERVAL reads correctly from the environment (int and float strings)
  - Invalid QR_INTERVAL values raise a clear error at import time
  - polling_loop uses QR_INTERVAL, not a hardcoded 5.0
  - sign_qr_payload includes qr_interval in the returned payload dict
  - qr_interval value in payload matches the module-level QR_INTERVAL
  - detect_transition is unaffected by QR_INTERVAL changes
  - Faster intervals (< 5s) produce correctly timestamped, unique payloads
  - qr_interval is preserved through multiple regeneration cycles
"""

import asyncio
import importlib
import json
import os
import sys
import time
import types
from unittest.mock import AsyncMock, patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def _reload_ss(qr_interval: str):
    """Reload backend.signing_service with QR_INTERVAL set to *qr_interval*."""
    with patch.dict(os.environ, {"QR_INTERVAL": qr_interval,
                                  "KIOSK_PRIVATE_KEY_PATH": "/dev/null",
                                  "READER_ID": "test-kiosk"}):
        import backend.signing_service as ss
        importlib.reload(ss)
        return ss


# ---------------------------------------------------------------------------
# 1. Default value
# ---------------------------------------------------------------------------

def test_qr_interval_default_is_5():
    """QR_INTERVAL defaults to 5.0 when env var is absent."""
    env = {k: v for k, v in os.environ.items() if k != "QR_INTERVAL"}
    with patch.dict(os.environ, env, clear=True):
        import backend.signing_service as ss
        importlib.reload(ss)
        assert ss.QR_INTERVAL == 5.0


# ---------------------------------------------------------------------------
# 2. Reads from environment — integer string
# ---------------------------------------------------------------------------

def test_qr_interval_reads_integer_string():
    """QR_INTERVAL=2 is parsed to 2.0."""
    ss = _reload_ss("2")
    assert ss.QR_INTERVAL == 2.0


# ---------------------------------------------------------------------------
# 3. Reads from environment — float string
# ---------------------------------------------------------------------------

def test_qr_interval_reads_float_string():
    """QR_INTERVAL=1.5 is parsed to 1.5."""
    ss = _reload_ss("1.5")
    assert ss.QR_INTERVAL == 1.5


# ---------------------------------------------------------------------------
# 4. Invalid value raises ValueError at module load
# ---------------------------------------------------------------------------

def test_qr_interval_invalid_value_raises():
    """A non-numeric QR_INTERVAL raises ValueError during module load."""
    with pytest.raises((ValueError, SystemExit)):
        _reload_ss("not-a-number")


# ---------------------------------------------------------------------------
# 5. sign_qr_payload includes qr_interval in the returned dict
# ---------------------------------------------------------------------------

def test_sign_qr_payload_includes_qr_interval():
    """sign_qr_payload must return a dict containing the 'qr_interval' key."""
    import backend.signing_service as ss
    key = _make_key()
    result = ss.sign_qr_payload("kiosk-01", ["12345"], key)
    assert "qr_interval" in result, "qr_interval missing from signed payload"
    assert isinstance(result["qr_interval"], (int, float))


# ---------------------------------------------------------------------------
# 6. qr_interval in payload matches module-level QR_INTERVAL
# ---------------------------------------------------------------------------

def test_sign_qr_payload_qr_interval_matches_module():
    """qr_interval in payload equals the module-level QR_INTERVAL constant."""
    ss = _reload_ss("3")
    key = _make_key()
    result = ss.sign_qr_payload("kiosk-01", ["12345"], key)
    assert result["qr_interval"] == ss.QR_INTERVAL == 3.0


# ---------------------------------------------------------------------------
# 7. polling_loop uses QR_INTERVAL, not hardcoded 5.0
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_polling_loop_respects_fast_interval():
    """
    With QR_INTERVAL=1, the polling loop should regenerate within ~2 poll cycles
    (1s poll + 1s interval). We simulate time by running the loop briefly with
    a mock active_books file and confirm a payload is generated quickly.
    """
    ss = _reload_ss("1")
    key = _make_key()
    ss.SIGNING_KEY = key
    ss.READER_ID = "kiosk-test"
    ss._cached_payload = None
    ss._consecutive_failures = 0

    import tempfile
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump({"time_window": 1, "timestamp": int(time.time()),
                   "books": ["11111"]}, f)
        books_path = f.name

    try:
        task = asyncio.create_task(
            ss.polling_loop(books_path, key, "kiosk-test")
        )
        # With QR_INTERVAL=1 and POLL_INTERVAL=1, a payload should appear within 3s
        deadline = time.monotonic() + 3.0
        payload = None
        while time.monotonic() < deadline:
            await asyncio.sleep(0.1)
            payload = await ss.get_cached_payload()
            if payload is not None:
                break
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    finally:
        os.unlink(books_path)

    assert payload is not None, "No payload generated within 3s at QR_INTERVAL=1"
    assert payload["qr_interval"] == 1.0


# ---------------------------------------------------------------------------
# 8. Faster interval produces unique nonces across consecutive regenerations
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_fast_interval_produces_unique_nonces():
    """
    Running the polling loop at QR_INTERVAL=1 for ~4 seconds should produce
    at least 2 distinct payloads with distinct nonces.
    """
    ss = _reload_ss("1")
    key = _make_key()
    ss.SIGNING_KEY = key
    ss.READER_ID = "kiosk-test"
    ss._cached_payload = None
    ss._consecutive_failures = 0

    import tempfile
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump({"time_window": 1, "timestamp": int(time.time()),
                   "books": ["22222"]}, f)
        books_path = f.name

    seen_nonces: list[str] = []

    try:
        task = asyncio.create_task(
            ss.polling_loop(books_path, key, "kiosk-test")
        )
        # Collect nonces for ~4 seconds (should see at least 2 at 1s interval)
        deadline = time.monotonic() + 4.0
        last_nonce = None
        while time.monotonic() < deadline:
            await asyncio.sleep(0.2)
            p = await ss.get_cached_payload()
            if p is not None and p.get("nonce") != last_nonce:
                last_nonce = p["nonce"]
                seen_nonces.append(last_nonce)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    finally:
        os.unlink(books_path)

    assert len(seen_nonces) >= 2, (
        f"Expected ≥2 distinct nonces at QR_INTERVAL=1 over 4s, got {seen_nonces}"
    )
    assert len(seen_nonces) == len(set(seen_nonces)), "Nonces are not unique"


# ---------------------------------------------------------------------------
# 9. detect_transition is unaffected by QR_INTERVAL
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("interval", ["1", "2", "5", "10"])
def test_detect_transition_unaffected_by_qr_interval(interval):
    """detect_transition logic is independent of QR_INTERVAL."""
    ss = _reload_ss(interval)
    assert ss.detect_transition([], ["12345"]) is True
    assert ss.detect_transition(["12345"], []) is True
    assert ss.detect_transition([], []) is False
    assert ss.detect_transition(["12345"], ["67890"]) is False


# ---------------------------------------------------------------------------
# 10. qr_interval is non-negative
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("interval", ["1", "2", "5", "10", "0.5"])
def test_qr_interval_is_positive(interval):
    """Any positive QR_INTERVAL value is accepted and stored correctly."""
    ss = _reload_ss(interval)
    assert ss.QR_INTERVAL > 0
    assert ss.QR_INTERVAL == float(interval)
