"""
Unit and property tests for the QR payload verification logic in the FastAPI backend.

Covers:
  - Property 9:  Timestamp Window Enforcement
  - Property 10: Nonce Replay Prevention
  - Property 11: Nonce Recording on Successful Checkout
  - Property 12: Unsupported Version Rejection
  - Property 13: Missing Required Fields Rejection
"""

import secrets

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from backend.models import KioskEntry
from backend.nonce_store import NonceStore
from backend.signing_service import sign_qr_payload
from backend.verification import verify_qr_payload

from datetime import datetime


# ---------------------------------------------------------------------------
# Shared test helpers
# ---------------------------------------------------------------------------

def _generate_keypair() -> tuple[Ed25519PrivateKey, str]:
    """Generate a fresh Ed25519 key pair. Returns (private_key, public_key_pem)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        PublicFormat,
        NoEncryption,
    )

    private_key = Ed25519PrivateKey.generate()
    public_key_pem = (
        private_key.public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    return private_key, public_key_pem


def _make_registry(reader_id: str, public_key_pem: str) -> dict:
    """Build a minimal kiosk registry with one entry."""
    return {
        reader_id: KioskEntry(
            reader_id=reader_id,
            public_key_pem=public_key_pem,
            registered_at=datetime.utcnow(),
        )
    }


def _make_valid_payload(
    reader_id: str,
    private_key: Ed25519PrivateKey,
    items: list[str] | None = None,
    now: float | None = None,
) -> dict:
    """Return a fully signed, valid QR payload dict for the given reader/key."""
    import time, json, base64

    if items is None:
        items = ["12345"]

    # Build unsigned dict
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


# ---------------------------------------------------------------------------
# Unit tests — specific examples
# ---------------------------------------------------------------------------


class TestUnknownKiosk:
    def test_unknown_reader_id_returns_404(self):
        private_key, pub_pem = _generate_keypair()
        registry = _make_registry("kiosk-01", pub_pem)
        store = NonceStore()
        import time
        now = time.time()

        payload = _make_valid_payload("kiosk-99", private_key, now=now)
        result = verify_qr_payload(payload, registry, store, now)

        assert result.success is False
        assert result.http_status == 404
        assert result.error_code == "unknown_kiosk"


class TestVersionCheck:
    def test_version_2_returns_422_unsupported_version(self):
        private_key, pub_pem = _generate_keypair()
        registry = _make_registry("kiosk-01", pub_pem)
        store = NonceStore()
        import time
        now = time.time()

        payload = _make_valid_payload("kiosk-01", private_key, now=now)
        payload["version"] = 2  # mutate version after signing (not checking sig here)

        result = verify_qr_payload(payload, registry, store, now)
        assert result.success is False
        assert result.http_status == 422
        assert result.error_code == "unsupported_version"

    def test_version_0_returns_422_unsupported_version(self):
        private_key, pub_pem = _generate_keypair()
        registry = _make_registry("kiosk-01", pub_pem)
        store = NonceStore()
        import time
        now = time.time()

        payload = _make_valid_payload("kiosk-01", private_key, now=now)
        payload["version"] = 0

        result = verify_qr_payload(payload, registry, store, now)
        assert result.success is False
        assert result.http_status == 422
        assert result.error_code == "unsupported_version"


class TestMissingFields:
    @pytest.mark.parametrize("field", ["version", "reader_id", "issued_at", "nonce", "signature", "items"])
    def test_missing_single_field_returns_422(self, field):
        private_key, pub_pem = _generate_keypair()
        registry = _make_registry("kiosk-01", pub_pem)
        store = NonceStore()
        import time
        now = time.time()

        payload = _make_valid_payload("kiosk-01", private_key, now=now)
        # reader_id must stay for the registry lookup to pass first
        # but version must stay for the version check to pass
        # The check order is: reader_id → version → fields
        # For missing 'reader_id' the error is unknown_kiosk (404), not missing_fields (422).
        # For missing 'version', we need reader_id present; version check fires before fields check.
        # So 'missing_fields' fires for: issued_at, nonce, signature, items (after reader+version pass).
        # For 'reader_id' missing → 404 unknown_kiosk
        # For 'version' missing → 422 unsupported_version (payload.get("version") is None != 1)
        del payload[field]

        result = verify_qr_payload(payload, registry, store, now)
        assert result.success is False
        assert result.http_status in (404, 422)
        # Specifically for fields that make it past reader_id/version checks:
        if field not in ("reader_id", "version"):
            assert result.error_code == "missing_fields"
            assert result.http_status == 422


class TestInvalidSignature:
    def test_tampered_items_causes_invalid_signature(self):
        private_key, pub_pem = _generate_keypair()
        registry = _make_registry("kiosk-01", pub_pem)
        store = NonceStore()
        import time
        now = time.time()

        payload = _make_valid_payload("kiosk-01", private_key, items=["11111"], now=now)
        payload["items"] = ["99999"]  # tamper after signing

        result = verify_qr_payload(payload, registry, store, now)
        assert result.success is False
        assert result.http_status == 401
        assert result.error_code == "invalid_signature"

    def test_garbage_signature_causes_401(self):
        private_key, pub_pem = _generate_keypair()
        registry = _make_registry("kiosk-01", pub_pem)
        store = NonceStore()
        import time
        now = time.time()

        payload = _make_valid_payload("kiosk-01", private_key, now=now)
        payload["signature"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

        result = verify_qr_payload(payload, registry, store, now)
        assert result.success is False
        assert result.http_status == 401
        assert result.error_code == "invalid_signature"


class TestTimestampWindow:
    def test_well_within_window_start_passes(self):
        """issued_at = now - 4 is safely inside the [now-5, now+2] window."""
        private_key, pub_pem = _generate_keypair()
        registry = _make_registry("kiosk-01", pub_pem)
        store = NonceStore()
        import time
        now = time.time()

        # Use now - 4 to stay comfortably inside [now-5, now+2]
        payload = _make_valid_payload("kiosk-01", private_key, now=now - 4)
        result = verify_qr_payload(payload, registry, store, now)
        assert result.error_code != "qr_expired"

    def test_exactly_at_window_end_passes(self):
        private_key, pub_pem = _generate_keypair()
        registry = _make_registry("kiosk-01", pub_pem)
        store = NonceStore()
        import time
        now = time.time()

        payload = _make_valid_payload("kiosk-01", private_key, now=now + 2)
        result = verify_qr_payload(payload, registry, store, now)
        assert result.error_code != "qr_expired"

    def test_6_seconds_old_returns_410(self):
        private_key, pub_pem = _generate_keypair()
        registry = _make_registry("kiosk-01", pub_pem)
        store = NonceStore()
        import time
        now = time.time()

        payload = _make_valid_payload("kiosk-01", private_key, now=now - 6)
        result = verify_qr_payload(payload, registry, store, now)
        assert result.success is False
        assert result.http_status == 410
        assert result.error_code == "qr_expired"

    def test_3_seconds_in_future_returns_410(self):
        private_key, pub_pem = _generate_keypair()
        registry = _make_registry("kiosk-01", pub_pem)
        store = NonceStore()
        import time
        now = time.time()

        payload = _make_valid_payload("kiosk-01", private_key, now=now + 3)
        result = verify_qr_payload(payload, registry, store, now)
        assert result.success is False
        assert result.http_status == 410
        assert result.error_code == "qr_expired"


class TestReplayDetection:
    def test_duplicate_nonce_returns_409(self):
        private_key, pub_pem = _generate_keypair()
        registry = _make_registry("kiosk-01", pub_pem)
        store = NonceStore()
        import time
        now = time.time()

        payload = _make_valid_payload("kiosk-01", private_key, now=now)
        # Pre-populate the nonce store to simulate a previous checkout
        store.record(payload["nonce"])

        result = verify_qr_payload(payload, registry, store, now)
        assert result.success is False
        assert result.http_status == 409
        assert result.error_code == "replay_detected"


class TestEmptyItems:
    def test_empty_items_returns_422_no_items(self):
        private_key, pub_pem = _generate_keypair()
        registry = _make_registry("kiosk-01", pub_pem)
        store = NonceStore()
        import time
        now = time.time()

        payload = _make_valid_payload("kiosk-01", private_key, items=[], now=now)
        result = verify_qr_payload(payload, registry, store, now)
        assert result.success is False
        assert result.http_status == 422
        assert result.error_code == "no_items"


class TestHappyPath:
    def test_valid_payload_returns_200_success(self):
        private_key, pub_pem = _generate_keypair()
        registry = _make_registry("kiosk-01", pub_pem)
        store = NonceStore()
        import time
        now = time.time()

        payload = _make_valid_payload("kiosk-01", private_key, items=["12345", "67890"], now=now)
        result = verify_qr_payload(payload, registry, store, now)
        assert result.success is True
        assert result.http_status == 200
        assert result.error_code is None
        assert result.reject_reason is None


# ---------------------------------------------------------------------------
# Property tests (Hypothesis)
# ---------------------------------------------------------------------------


# Feature: secure-rfid-library-kiosk, Property 9: Timestamp Window Enforcement
@settings(max_examples=100)
@given(offset=st.floats(min_value=-100.0, max_value=100.0, allow_nan=False, allow_infinity=False))
def test_property_9_timestamp_window_enforcement(offset: float) -> None:
    """
    For any QR payload whose issued_at differs from now by offset t:
      - t < -5 or t > +2 → HTTP 410 "qr_expired"
      - -5 <= t <= +2    → no timestamp rejection (error_code != "qr_expired")

    Validates: Requirements 4.3
    """
    import time

    private_key, pub_pem = _generate_keypair()
    registry = _make_registry("kiosk-01", pub_pem)
    store = NonceStore()
    now = time.time()

    issued_at = now + offset
    payload = _make_valid_payload("kiosk-01", private_key, now=issued_at)
    # _make_valid_payload truncates issued_at to int; use the actual stored value
    actual_issued_at = payload["issued_at"]
    result = verify_qr_payload(payload, registry, store, now)

    # Determine expected outcome based on the actual integer issued_at vs now
    is_outside_window = actual_issued_at < now - 5.0 or actual_issued_at > now + 2.0
    if is_outside_window:
        assert result.success is False
        assert result.http_status == 410
        assert result.error_code == "qr_expired"
    else:
        # Within the valid window — should not be rejected for timestamp reasons
        assert result.error_code != "qr_expired"


# Feature: secure-rfid-library-kiosk, Property 10: Nonce Replay Prevention
@settings(max_examples=100)
@given(nonce_suffix=st.text(
    alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
    min_size=1,
    max_size=20,
))
def test_property_10_nonce_replay_prevention(nonce_suffix: str) -> None:
    """
    For any nonce recorded in the Nonce_Store, any subsequent checkout request
    containing that nonce SHALL be rejected with HTTP 409 "replay_detected".

    Validates: Requirements 4.4
    """
    import time

    private_key, pub_pem = _generate_keypair()
    registry = _make_registry("kiosk-01", pub_pem)
    store = NonceStore()
    now = time.time()

    payload = _make_valid_payload("kiosk-01", private_key, now=now)
    # Manually record the nonce in the store to simulate a prior checkout
    store.record(payload["nonce"])

    result = verify_qr_payload(payload, registry, store, now)
    assert result.success is False
    assert result.http_status == 409
    assert result.error_code == "replay_detected"


# Feature: secure-rfid-library-kiosk, Property 11: Nonce Recording on Successful Checkout
@settings(max_examples=50)
@given(items=st.lists(
    st.from_regex(r'[0-9]{5}', fullmatch=True),
    min_size=1,
    max_size=10,
))
def test_property_11_nonce_recorded_after_successful_verification(items: list) -> None:
    """
    After a successful verification, the caller is expected to record the nonce.
    verify_qr_payload itself returns success=True with the nonce available in the
    payload; this test verifies that recording the nonce immediately after results
    in an expiry ~60 s in the future.

    Validates: Requirements 4.5
    """
    import time

    private_key, pub_pem = _generate_keypair()
    registry = _make_registry("kiosk-01", pub_pem)
    store = NonceStore()
    now = time.time()

    payload = _make_valid_payload("kiosk-01", private_key, items=items, now=now)
    result = verify_qr_payload(payload, registry, store, now)
    assert result.success is True

    # Simulate what the checkout endpoint does: record the nonce after success
    before = time.time()
    store.record(payload["nonce"])
    after = time.time()

    expires_at = store._store[payload["nonce"]]
    assert before + 59 <= expires_at <= after + 61

    # A second verification attempt with the same nonce should be rejected
    result2 = verify_qr_payload(payload, registry, store, now)
    assert result2.success is False
    assert result2.http_status == 409
    assert result2.error_code == "replay_detected"


# Feature: secure-rfid-library-kiosk, Property 12: Unsupported Version Rejection
@settings(max_examples=100)
@given(version=st.integers().filter(lambda v: v != 1))
def test_property_12_unsupported_version_rejection(version: int) -> None:
    """
    For any integer version value other than 1, the backend SHALL reject the
    request with HTTP 422 and error_code "unsupported_version".

    Validates: Requirements 4.7
    """
    import time

    private_key, pub_pem = _generate_keypair()
    registry = _make_registry("kiosk-01", pub_pem)
    store = NonceStore()
    now = time.time()

    # Build a payload with reader_id present (passes step 1) but wrong version
    payload = _make_valid_payload("kiosk-01", private_key, now=now)
    payload["version"] = version

    result = verify_qr_payload(payload, registry, store, now)
    assert result.success is False
    assert result.http_status == 422
    assert result.error_code == "unsupported_version"


# Feature: secure-rfid-library-kiosk, Property 13: Missing Required Fields Rejection
_ALL_REQUIRED_FIELDS = ["version", "reader_id", "issued_at", "nonce", "signature", "items"]


@settings(max_examples=100)
@given(fields_to_drop=st.frozensets(
    st.sampled_from(["issued_at", "nonce", "signature", "items"]),
    min_size=1,
))
def test_property_13_missing_fields_rejection(fields_to_drop: frozenset) -> None:
    """
    For any non-empty subset of the required fields that is absent from a submitted
    QR payload, the backend SHALL reject with HTTP 422 "missing_fields", before
    attempting signature verification. We test the fields that are checked after
    reader_id and version (since those two fire their own distinct errors first).

    Validates: Requirements 4.9
    """
    import time

    private_key, pub_pem = _generate_keypair()
    registry = _make_registry("kiosk-01", pub_pem)
    store = NonceStore()
    now = time.time()

    payload = _make_valid_payload("kiosk-01", private_key, now=now)
    for field in fields_to_drop:
        del payload[field]

    result = verify_qr_payload(payload, registry, store, now)
    assert result.success is False
    assert result.http_status == 422
    assert result.error_code == "missing_fields"
