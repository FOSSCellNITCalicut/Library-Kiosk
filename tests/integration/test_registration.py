"""
Integration tests for the kiosk registration endpoint.

Covers:
  - Successful registration returns HTTP 201
  - Duplicate reader_id returns HTTP 409 Conflict with original key preserved

Requirements: 5.2, 5.3, 5.4
"""

import pytest
from fastapi.testclient import TestClient

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import backend.main as main_module
from backend.main import app


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_public_pem() -> str:
    private_key = Ed25519PrivateKey.generate()
    return private_key.public_key().public_bytes(
        encoding=Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo,
    ).decode()


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def reset_registry():
    """Clear the kiosk registry before and after each test."""
    main_module.kiosk_registry.clear()
    yield
    main_module.kiosk_registry.clear()


@pytest.fixture
def client():
    return TestClient(app)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_successful_registration(client):
    """POST a valid reader_id + Ed25519 public key → HTTP 201 with reader_id in body."""
    public_pem = _make_public_pem()

    resp = client.post("/api/kiosks/register", json={
        "reader_id": "kiosk-01",
        "public_key": public_pem,
    })

    assert resp.status_code == 201
    body = resp.json()
    assert body["reader_id"] == "kiosk-01"
    # Kiosk must now be in the registry
    assert "kiosk-01" in main_module.kiosk_registry


def test_duplicate_registration_conflict(client):
    """Registering the same reader_id a second time → HTTP 409; original key unchanged."""
    first_pem = _make_public_pem()
    second_pem = _make_public_pem()

    # First registration succeeds
    resp1 = client.post("/api/kiosks/register", json={
        "reader_id": "kiosk-02",
        "public_key": first_pem,
    })
    assert resp1.status_code == 201

    # Capture the original stored PEM
    original_pem_in_registry = main_module.kiosk_registry["kiosk-02"].public_key_pem

    # Second registration with a different key → conflict
    resp2 = client.post("/api/kiosks/register", json={
        "reader_id": "kiosk-02",
        "public_key": second_pem,
    })
    assert resp2.status_code == 409

    # Original key must be unchanged
    assert main_module.kiosk_registry["kiosk-02"].public_key_pem == original_pem_in_registry
