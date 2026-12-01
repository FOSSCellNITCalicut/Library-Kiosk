"""
Integration tests for the backend verification latency budget.

Covers:
  - Verification steps 1–8 (reader_id lookup through nonce check) must complete within 200 ms
    as measured by time.perf_counter.

Requirement: 4.8
"""

import time
from datetime import datetime

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from backend.models import KioskEntry
from backend.nonce_store import NonceStore
from backend.verification import verify_qr_payload


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_registry_and_key() -> tuple[dict, Ed25519PrivateKey]:
    """Create a fresh registry with one registered kiosk; return (registry, private_key)."""
    private_key = Ed25519PrivateKey.generate()
    public_pem = private_key.public_key().public_bytes(
        encoding=Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo,
    ).decode()

    registry = {
        "kiosk-latency": KioskEntry(
            reader_id="kiosk-latency",
            public_key_pem=public_pem,
            registered_at=datetime.utcnow(),
        )
    }
    return registry, private_key


def _make_valid_payload(reader_id: str, items: list[str], private_key: Ed25519PrivateKey) -> dict:
    """Build a fresh, fully-signed QR payload."""
    import base64
    import json
    import secrets

    nonce = secrets.token_urlsafe(16)
    issued_at = int(time.time())

    fields = {
        "issued_at": issued_at,
        "items": items,
        "nonce": nonce,
        "reader_id": reader_id,
        "version": 1,
    }
    canonical = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_bytes = private_key.sign(canonical)
    signature = base64.urlsafe_b64encode(sig_bytes).rstrip(b"=").decode("ascii")

    return {
        "version": 1,
        "reader_id": reader_id,
        "items": items,
        "issued_at": issued_at,
        "nonce": nonce,
        "signature": signature,
    }


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_verification_latency_under_200ms():
    """verify_qr_payload must complete within 200 ms for all 10 consecutive calls."""
    registry, private_key = _make_registry_and_key()
    reader_id = "kiosk-latency"
    items = ["11111", "22222"]

    ITERATIONS = 10
    BUDGET_SECONDS = 0.200

    for i in range(ITERATIONS):
        # Fresh nonce store and payload each iteration so nonce replay doesn't interfere
        nonce_store = NonceStore()
        payload = _make_valid_payload(reader_id, items, private_key)
        now = time.time()

        t0 = time.perf_counter()
        result = verify_qr_payload(payload, registry, nonce_store, now)
        elapsed = time.perf_counter() - t0

        assert result.success, (
            f"Iteration {i}: verification unexpectedly failed: {result.error_code}"
        )
        assert elapsed < BUDGET_SECONDS, (
            f"Iteration {i}: verification took {elapsed:.4f}s, budget is {BUDGET_SECONDS}s"
        )
