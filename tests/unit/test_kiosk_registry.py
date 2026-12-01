"""
Unit and property tests for the Kiosk Registry (reader_id → public key store).

Covers:
  - Property 14: Independent Multi-Kiosk Registration
  - Property 15: Registration Idempotency (Conflict Preservation)
  - Property 16: Invalid Key Material Rejection at Startup
"""

import tempfile
import os

import pytest
from fastapi.testclient import TestClient
from hypothesis import given, settings, assume
import hypothesis.strategies as st

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    PrivateFormat,
    NoEncryption,
)

from backend.main import app, kiosk_registry
from backend.signing_service import load_signing_key


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _fresh_public_key_pem() -> str:
    """Generate a fresh Ed25519 key pair and return the public key as PEM."""
    return (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )


def _valid_ed25519_private_pem() -> bytes:
    """Return a valid Ed25519 private key as PEM bytes."""
    return Ed25519PrivateKey.generate().private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
    )


# ---------------------------------------------------------------------------
# Property 16: Invalid Key Material Rejection at Startup
# Feature: secure-rfid-library-kiosk, Property 16: Invalid Key Material Rejection at Startup
# ---------------------------------------------------------------------------

@given(st.binary())
@settings(max_examples=100)
def test_property_16_invalid_key_material_raises_system_exit(data: bytes):
    """
    **Validates: Requirements 5.6, 2.7**

    For any arbitrary byte sequence that is NOT a valid Ed25519 private key PEM,
    load_signing_key must call sys.exit(1), surfacing as SystemExit.
    """
    # Filter out byte sequences that happen to be valid Ed25519 PEM private keys
    # so we only test genuinely invalid inputs.
    try:
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        key = load_pem_private_key(data, password=None)
        is_valid_ed25519 = isinstance(key, Ed25519PrivateKey)
    except Exception:
        is_valid_ed25519 = False

    assume(not is_valid_ed25519)

    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(data)
        tmp_path = f.name

    try:
        with pytest.raises(SystemExit):
            load_signing_key(tmp_path)
    finally:
        os.unlink(tmp_path)


# ---------------------------------------------------------------------------
# Property 14: Independent Multi-Kiosk Registration
# Feature: secure-rfid-library-kiosk, Property 14: Independent Multi-Kiosk Registration
# ---------------------------------------------------------------------------

@given(
    st.lists(
        st.text(min_size=1, max_size=20).filter(lambda s: s.strip()),
        unique=True,
        min_size=1,
        max_size=5,
    )
)
@settings(max_examples=30)
def test_property_14_independent_multi_kiosk_registration(reader_ids: list[str]):
    """
    **Validates: Requirements 5.3**

    Registering N kiosks independently must:
    - Return 201 for each registration.
    - Store each kiosk's public key without interference from the others.
    """
    kiosk_registry.clear()
    client = TestClient(app)

    submitted: dict[str, str] = {}

    for reader_id in reader_ids:
        pem = _fresh_public_key_pem()
        response = client.post(
            "/api/kiosks/register",
            json={"reader_id": reader_id, "public_key": pem},
        )
        assert response.status_code == 201, (
            f"Expected 201 for reader_id={reader_id!r}, got {response.status_code}: {response.text}"
        )
        submitted[reader_id] = pem

    # Verify stored keys match what was submitted — no cross-contamination
    for reader_id, pem in submitted.items():
        assert reader_id in kiosk_registry, f"reader_id {reader_id!r} missing from registry"
        assert kiosk_registry[reader_id].public_key_pem == pem, (
            f"Stored public key for {reader_id!r} does not match submitted key"
        )


# ---------------------------------------------------------------------------
# Property 15: Registration Idempotency (Conflict Preservation)
# Feature: secure-rfid-library-kiosk, Property 15: Registration Idempotency (Conflict Preservation)
# ---------------------------------------------------------------------------

@given(
    st.text(min_size=1, max_size=20).filter(lambda s: s.strip())
)
@settings(max_examples=50)
def test_property_15_registration_idempotency_conflict_preservation(reader_id: str):
    """
    **Validates: Requirements 5.4**

    Re-registering an already-registered kiosk with a different key must:
    - Return 409 Conflict.
    - Leave the originally registered public key unchanged in the registry.
    """
    kiosk_registry.clear()
    client = TestClient(app)

    pem_1 = _fresh_public_key_pem()
    pem_2 = _fresh_public_key_pem()

    # First registration — must succeed
    r1 = client.post(
        "/api/kiosks/register",
        json={"reader_id": reader_id, "public_key": pem_1},
    )
    assert r1.status_code == 201, (
        f"Initial registration failed with {r1.status_code}: {r1.text}"
    )

    # Second registration with a different key — must conflict
    r2 = client.post(
        "/api/kiosks/register",
        json={"reader_id": reader_id, "public_key": pem_2},
    )
    assert r2.status_code == 409, (
        f"Expected 409 on re-registration, got {r2.status_code}: {r2.text}"
    )

    # Original key must be preserved
    assert reader_id in kiosk_registry
    assert kiosk_registry[reader_id].public_key_pem == pem_1, (
        "Re-registration overwrote the original public key — idempotency violated"
    )
