"""
Unit and property tests for the Koha checkout integration path.

Covers:
  - Property 17: Koha Checkout Completeness and Response Code

**Validates: Requirements 6.1, 6.2, 6.3, 6.4**
"""

import base64
import json
import secrets
import time
from datetime import datetime
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from hypothesis import given, settings
from hypothesis import strategies as st

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from backend.main import app, kiosk_registry, nonce_store
from backend.models import KioskEntry


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _generate_keypair() -> tuple[Ed25519PrivateKey, str]:
    private_key = Ed25519PrivateKey.generate()
    public_key_pem = (
        private_key.public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    return private_key, public_key_pem


def _make_valid_payload(
    reader_id: str,
    private_key: Ed25519PrivateKey,
    items: list[str],
    now: float | None = None,
) -> dict:
    """Return a fully signed, valid QR payload dict."""
    nonce = secrets.token_urlsafe(16)
    issued_at = int(now) if now is not None else int(time.time())

    payload_no_sig = {
        "version": 1,
        "reader_id": reader_id,
        "items": items,
        "issued_at": issued_at,
        "nonce": nonce,
    }
    canonical = json.dumps(payload_no_sig, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_bytes = private_key.sign(canonical)
    signature = base64.urlsafe_b64encode(sig_bytes).rstrip(b"=").decode("ascii")
    return {**payload_no_sig, "signature": signature}


def _register_kiosk(reader_id: str, public_key_pem: str) -> None:
    """Directly insert a kiosk entry into the in-memory registry."""
    kiosk_registry[reader_id] = KioskEntry(
        reader_id=reader_id,
        public_key_pem=public_key_pem,
        registered_at=datetime.utcnow(),
    )


def _clear_state(reader_id: str | None = None) -> None:
    """Remove a kiosk entry and clear the nonce store between tests."""
    if reader_id and reader_id in kiosk_registry:
        del kiosk_registry[reader_id]
    nonce_store._store.clear()


# ---------------------------------------------------------------------------
# Feature: secure-rfid-library-kiosk, Property 17: Koha Checkout Completeness
# and Response Code
# ---------------------------------------------------------------------------


@settings(max_examples=50)
@given(
    book_ids=st.lists(
        st.from_regex(r'[0-9]{5}', fullmatch=True),
        min_size=1,
        max_size=20,
    )
)
def test_property_17_koha_checkout_completeness_all_pass(book_ids: list[str]) -> None:
    """
    For N items where all Koha calls succeed:
      - Koha is called exactly N times (once per Book_ID).
      - Response is HTTP 200 with all N Book_IDs in "checked_out".

    **Validates: Requirements 6.1, 6.2**
    """
    reader_id = "kiosk-p17-pass"
    private_key, pub_pem = _generate_keypair()
    _clear_state(reader_id)
    _register_kiosk(reader_id, pub_pem)

    client = TestClient(app)
    now = time.time()
    payload = _make_valid_payload(reader_id, private_key, book_ids, now=now)

    call_log: list[tuple[str, str]] = []

    def mock_koha(book_id: str, student_id: str) -> bool:
        call_log.append((book_id, student_id))
        return True

    with patch("backend.main.koha_checkout", side_effect=mock_koha):
        resp = client.post(
            "/api/checkout",
            json={"qr_payload": payload, "student_token": "test-student"},
        )

    assert resp.status_code == 200, resp.json()
    body = resp.json()
    assert body["status"] == "success"
    assert set(body["checked_out"]) == set(book_ids)
    assert len(body["checked_out"]) == len(book_ids)

    # Exactly N calls, one per book_id (order preserved)
    assert len(call_log) == len(book_ids)
    assert [c[0] for c in call_log] == book_ids

    _clear_state(reader_id)


@settings(max_examples=50)
@given(
    book_ids=st.lists(
        st.from_regex(r'[0-9]{5}', fullmatch=True),
        min_size=2,   # Need at least 2 items to have a partial failure
        max_size=20,
    )
)
def test_property_17_koha_checkout_partial_failure_no_rollback(book_ids: list[str]) -> None:
    """
    For N items where the first Koha call fails and the rest succeed:
      - Koha is called exactly N times.
      - Response is HTTP 207 with per-item results for all N items.
      - Successfully processed items are NOT rolled back (their success=True).

    **Validates: Requirements 6.1, 6.3, 6.4**
    """
    reader_id = "kiosk-p17-partial"
    private_key, pub_pem = _generate_keypair()
    _clear_state(reader_id)
    _register_kiosk(reader_id, pub_pem)

    client = TestClient(app)
    now = time.time()
    payload = _make_valid_payload(reader_id, private_key, book_ids, now=now)

    call_count = 0

    def mock_koha_first_fails(book_id: str, student_id: str) -> bool:
        nonlocal call_count
        call_count += 1
        # First call fails; all others succeed
        return call_count > 1

    with patch("backend.main.koha_checkout", side_effect=mock_koha_first_fails):
        resp = client.post(
            "/api/checkout",
            json={"qr_payload": payload, "student_token": "test-student"},
        )

    assert resp.status_code == 207, resp.json()
    body = resp.json()
    assert body["status"] == "partial"

    results = body["results"]
    assert len(results) == len(book_ids), "Must include per-item detail for ALL N items"

    # Verify: exactly N Koha calls were made
    assert call_count == len(book_ids)

    # Verify: first item failed, rest succeeded (no rollback)
    assert results[0]["success"] is False
    for r in results[1:]:
        assert r["success"] is True, f"Item {r['book_id']} should not have been rolled back"

    # Verify all book_ids appear in results
    assert [r["book_id"] for r in results] == book_ids

    _clear_state(reader_id)
