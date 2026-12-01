"""
Integration tests for the end-to-end checkout flow.

Covers:
  - Happy path: valid QR payload → verification → nonce recording → Koha checkout → HTTP 200
  - Partial Koha failure path: some items fail → HTTP 207 with per-item detail

Uses FastAPI TestClient with mocked Koha responses.
"""

import time
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    NoEncryption,
    PrivateFormat,
)

import backend.main as main_module
from backend.main import app
from backend.models import KioskEntry
from backend.nonce_store import NonceStore


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _generate_private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def _public_pem(private_key: Ed25519PrivateKey) -> str:
    return private_key.public_key().public_bytes(
        encoding=Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo,
    ).decode()


def _build_signed_payload(reader_id: str, items: list[str], private_key: Ed25519PrivateKey) -> dict:
    """Build a fully signed QR payload dict using the given private key."""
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
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def reset_module_state():
    """Clear the kiosk registry and nonce store before each test."""
    main_module.kiosk_registry.clear()
    main_module.nonce_store._store.clear()
    yield
    main_module.kiosk_registry.clear()
    main_module.nonce_store._store.clear()


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def registered_kiosk():
    """Register a kiosk and return (reader_id, private_key)."""
    from datetime import datetime

    reader_id = "kiosk-01"
    private_key = _generate_private_key()
    public_key_pem = _public_pem(private_key)
    main_module.kiosk_registry[reader_id] = KioskEntry(
        reader_id=reader_id,
        public_key_pem=public_key_pem,
        registered_at=datetime.utcnow(),
    )
    return reader_id, private_key


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_checkout_happy_path(client, registered_kiosk):
    """Happy path: valid signed payload → HTTP 200, all book IDs in checked_out."""
    reader_id, private_key = registered_kiosk
    items = ["11111", "22222", "33333"]
    payload = _build_signed_payload(reader_id, items, private_key)

    resp = client.post("/api/checkout", json={
        "qr_payload": payload,
        "student_token": "student-abc",
    })

    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "success"
    assert set(body["checked_out"]) == set(items)


def test_checkout_partial_koha_failure(client, registered_kiosk):
    """Second item fails Koha → HTTP 207 with per-item results; first item is NOT rolled back."""
    reader_id, private_key = registered_kiosk
    items = ["11111", "22222", "33333"]
    payload = _build_signed_payload(reader_id, items, private_key)

    call_count = [0]

    def mock_koha_checkout(book_id: str, student_id: str) -> bool:
        call_count[0] += 1
        # Fail on the second call (second item)
        return call_count[0] != 2

    with patch("backend.main.koha_checkout", side_effect=mock_koha_checkout):
        resp = client.post("/api/checkout", json={
            "qr_payload": payload,
            "student_token": "student-abc",
        })

    assert resp.status_code == 207
    body = resp.json()
    assert body["status"] == "partial"

    results_by_id = {r["book_id"]: r for r in body["results"]}

    # First item succeeded and is NOT rolled back
    assert results_by_id["11111"]["success"] is True

    # Second item failed
    assert results_by_id["22222"]["success"] is False
    assert results_by_id["22222"]["detail"] == "koha_error"

    # Third item succeeded
    assert results_by_id["33333"]["success"] is True
