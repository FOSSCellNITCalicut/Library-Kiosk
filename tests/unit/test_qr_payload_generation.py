"""
Unit and property tests for QR payload construction and Ed25519 signing.

Covers:
  - Property 3: Generated QR Payload Structural Validity
  - Property 4: Signature Round-Trip Correctness
  - Property 5: Nonce Uniqueness
  - Property 6: Transition-Triggered Regeneration
"""

import base64
import json
import re

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import given, settings
from hypothesis import strategies as st

from backend.signing_service import detect_transition, sign_qr_payload

# ---------------------------------------------------------------------------
# Module-level key pair used by tests that need signing/verification
# ---------------------------------------------------------------------------

_private_key: Ed25519PrivateKey = Ed25519PrivateKey.generate()
_public_key = _private_key.public_key()


# ---------------------------------------------------------------------------
# Property 3: Generated QR Payload Structural Validity
# Feature: secure-rfid-library-kiosk, Property 3: Generated QR Payload Structural Validity
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(
    book_ids=st.lists(st.from_regex(r"[0-9]{5}", fullmatch=True), max_size=20),
    reader_id=st.text(min_size=1),
)
def test_property_3_qr_payload_structural_validity(book_ids, reader_id):
    """Property 3: Generated QR Payload Structural Validity
    Validates: Requirements 2.1, 2.2, 2.3, 2.6
    """
    payload = sign_qr_payload(reader_id, book_ids, _private_key)

    # All required fields present
    assert "version" in payload
    assert "reader_id" in payload
    assert "items" in payload
    assert "issued_at" in payload
    assert "nonce" in payload
    assert "signature" in payload

    # Correct types and values
    assert payload["version"] == 1
    assert payload["reader_id"] == reader_id
    assert payload["items"] == book_ids
    assert isinstance(payload["issued_at"], int)
    assert isinstance(payload["nonce"], str)
    assert len(payload["nonce"]) >= 22
    assert isinstance(payload["signature"], str)
    assert len(payload["signature"]) > 0

    # Empty book_ids → items is empty list
    if not book_ids:
        assert payload["items"] == []


# ---------------------------------------------------------------------------
# Property 4: Signature Round-Trip Correctness
# Feature: secure-rfid-library-kiosk, Property 4: Signature Round-Trip Correctness
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(
    book_ids=st.lists(st.from_regex(r"[0-9]{5}", fullmatch=True), max_size=20),
)
def test_property_4_signature_round_trip_correctness(book_ids):
    """Property 4: Signature Round-Trip Correctness
    Validates: Requirements 2.4, 4.1
    """
    reader_id = "kiosk-01"
    payload = sign_qr_payload(reader_id, book_ids, _private_key)

    # Reconstruct canonical JSON (all fields except signature)
    payload_dict_no_sig = {
        "issued_at": payload["issued_at"],
        "items": payload["items"],
        "nonce": payload["nonce"],
        "reader_id": payload["reader_id"],
        "version": payload["version"],
    }
    canonical_bytes = json.dumps(
        payload_dict_no_sig, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")

    # Decode the base64url signature (re-add stripped padding)
    sig_b64 = payload["signature"]
    padding = "=" * (4 - len(sig_b64) % 4) if len(sig_b64) % 4 else ""
    sig_bytes = base64.urlsafe_b64decode(sig_b64 + padding)

    # Verify with the matching public key — must succeed
    _public_key.verify(sig_bytes, canonical_bytes)

    # Verify with a DIFFERENT key — must raise InvalidSignature
    other_private_key = Ed25519PrivateKey.generate()
    other_public_key = other_private_key.public_key()
    with pytest.raises(InvalidSignature):
        other_public_key.verify(sig_bytes, canonical_bytes)


# ---------------------------------------------------------------------------
# Property 5: Nonce Uniqueness
# Feature: secure-rfid-library-kiosk, Property 5: Nonce Uniqueness
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(n=st.integers(min_value=2, max_value=20))
def test_property_5_nonce_uniqueness(n):
    """Property 5: Nonce Uniqueness
    Validates: Requirements 2.5
    """
    reader_id = "kiosk-01"
    book_ids = ["12345"]

    payloads = [sign_qr_payload(reader_id, book_ids, _private_key) for _ in range(n)]
    nonces = [p["nonce"] for p in payloads]

    # All nonces must be distinct
    assert len(nonces) == len(set(nonces))

    # Each nonce must be a valid base64url string of ≥ 22 chars
    base64url_pattern = re.compile(r"^[A-Za-z0-9_-]{22,}$")
    for nonce in nonces:
        assert base64url_pattern.match(nonce), (
            f"Nonce '{nonce}' does not match base64url pattern of ≥22 chars"
        )


# ---------------------------------------------------------------------------
# Property 6: Transition-Triggered Regeneration
# Feature: secure-rfid-library-kiosk, Property 6: Transition-Triggered Regeneration
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(
    previous=st.lists(st.from_regex(r"[0-9]{5}", fullmatch=True)),
    current=st.lists(st.from_regex(r"[0-9]{5}", fullmatch=True)),
)
def test_property_6_transition_triggered_regeneration(previous, current):
    """Property 6: Transition-Triggered Regeneration
    Validates: Requirements 2.2
    """
    result = detect_transition(previous, current)

    # Returns True iff exactly one list is empty (XOR)
    assert result == (bool(previous) != bool(current))

    # Both empty → False
    if not previous and not current:
        assert result is False

    # Both non-empty → False
    if previous and current:
        assert result is False

    # Exactly one empty → True
    if bool(previous) != bool(current):
        assert result is True
