"""
QR payload verification for the Secure RFID Library Kiosk backend.

Implements fail-fast verification of signed QR payloads submitted by the mobile app
at the POST /api/checkout endpoint. Checks are performed in a strict order so that
each failure mode returns a distinct HTTP status and error code.

Verification order:
  1. reader_id present in registry          → 404 unknown_kiosk
  2. version == 1                           → 422 unsupported_version
  3. All required fields present            → 422 missing_fields
  4. Ed25519 signature valid                → 401 invalid_signature
  5. issued_at within [now-5, now+2]        → 410 qr_expired
  6. Nonce not already in nonce_store       → 409 replay_detected
  7. Nonce store not at capacity            → 503 nonce_store_unavailable
  8. items non-empty                        → 422 no_items
  9. All checks passed                      → 200 success
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from backend.nonce_store import NonceStore, NonceStoreFullError

# Required fields that every QR payload must carry.
_REQUIRED_FIELDS = frozenset({"version", "reader_id", "issued_at", "nonce", "signature", "items"})

# Validity window: payload must have been issued within this many seconds of `now`.
_WINDOW_PAST = 5   # seconds before now
_WINDOW_FUTURE = 2  # seconds after now


@dataclass
class VerificationResult:
    """Structured outcome of a QR payload verification attempt.

    Attributes:
        success:       True when all checks pass; False on any failure.
        http_status:   HTTP status code to return to the caller.
        error_code:    Machine-readable error token (e.g. "invalid_signature"), or None
                       on success.
        reject_reason: Human-readable explanation of the failure, or None on success.
    """

    success: bool
    http_status: int
    error_code: str | None
    reject_reason: str | None


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _build_canonical_bytes(payload: dict) -> bytes:
    """Return the UTF-8 canonical JSON bytes used for signature verification.

    Only the five non-signature fields are included, with keys in lexicographic
    order and no whitespace, matching the signing convention in the Signing Service.
    """
    fields = {k: payload[k] for k in ("issued_at", "items", "nonce", "reader_id", "version")}
    return json.dumps(fields, sort_keys=True, separators=(',', ':')).encode('utf-8')


def _fail(http_status: int, error_code: str, reject_reason: str) -> VerificationResult:
    """Return a failed VerificationResult."""
    return VerificationResult(
        success=False,
        http_status=http_status,
        error_code=error_code,
        reject_reason=reject_reason,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def verify_qr_payload(
    payload: dict,
    registry: dict,
    nonce_store: NonceStore,
    now: float,
) -> VerificationResult:
    """Verify a QR payload in fail-fast order and return a structured result.

    Args:
        payload:     The parsed QR payload dict submitted by the mobile app.
        registry:    Kiosk registry mapping reader_id → KioskEntry (with
                     .public_key_pem attribute).
        nonce_store: The backend NonceStore instance used for replay prevention.
        now:         Current Unix timestamp (seconds), injected for testability.

    Returns:
        A VerificationResult with success=True (HTTP 200) when all checks pass,
        or success=False with the appropriate HTTP status and error_code for the
        first failing check.
    """

    # ------------------------------------------------------------------
    # Step 1: reader_id present in registry
    # ------------------------------------------------------------------
    reader_id = payload.get("reader_id")
    if reader_id not in registry:
        return _fail(404, "unknown_kiosk", f"reader_id {reader_id!r} is not registered")

    # ------------------------------------------------------------------
    # Step 2: version == 1
    # ------------------------------------------------------------------
    version = payload.get("version")
    if version != 1:
        return _fail(
            422,
            "unsupported_version",
            f"payload version {version!r} is not supported; expected 1",
        )

    # ------------------------------------------------------------------
    # Step 3: All required fields present
    # ------------------------------------------------------------------
    missing = _REQUIRED_FIELDS - payload.keys()
    if missing:
        sorted_missing = sorted(missing)
        return _fail(
            422,
            "missing_fields",
            f"required field(s) missing: {', '.join(sorted_missing)}",
        )

    # ------------------------------------------------------------------
    # Step 4: Ed25519 signature valid
    # ------------------------------------------------------------------
    entry = registry[reader_id]
    try:
        public_key = load_pem_public_key(entry.public_key_pem.encode())
        if not isinstance(public_key, Ed25519PublicKey):
            return _fail(401, "invalid_signature", "registry key is not an Ed25519 public key")

        raw_signature = base64.urlsafe_b64decode(
            payload["signature"] + "=" * (4 - len(payload["signature"]) % 4)
        )
        canonical = _build_canonical_bytes(payload)
        public_key.verify(raw_signature, canonical)
    except (InvalidSignature, ValueError, Exception) as exc:
        return _fail(401, "invalid_signature", f"signature verification failed: {exc}")

    # ------------------------------------------------------------------
    # Step 5: issued_at within [now - 5, now + 2]
    # ------------------------------------------------------------------
    issued_at = payload["issued_at"]
    earliest = now - _WINDOW_PAST
    latest = now + _WINDOW_FUTURE
    if not (earliest <= issued_at <= latest):
        age = now - issued_at
        return _fail(
            410,
            "qr_expired",
            f"payload issued_at {issued_at} is outside the validity window "
            f"[{earliest:.1f}, {latest:.1f}] (age={age:.1f}s)",
        )

    # ------------------------------------------------------------------
    # Step 6: Nonce not already in nonce_store
    # ------------------------------------------------------------------
    nonce = payload["nonce"]
    if nonce_store.contains(nonce):
        return _fail(
            409,
            "replay_detected",
            f"nonce {nonce!r} has already been used",
        )

    # ------------------------------------------------------------------
    # Step 7: Nonce store not at capacity
    # Dry-run capacity check: evict expired entries then see if still full.
    # We do NOT record the nonce here — that happens in the checkout endpoint
    # after a successful verification.
    # ------------------------------------------------------------------
    if len(nonce_store._store) > NonceStore._CAPACITY:
        nonce_store.evict_expired()
        if len(nonce_store._store) > NonceStore._CAPACITY:
            return _fail(
                503,
                "nonce_store_unavailable",
                "nonce store is at capacity with no expired entries to evict",
            )

    # ------------------------------------------------------------------
    # Step 8: items non-empty
    # ------------------------------------------------------------------
    items = payload["items"]
    if not items:
        return _fail(422, "no_items", "payload contains no items to check out")

    # ------------------------------------------------------------------
    # All checks passed
    # ------------------------------------------------------------------
    return VerificationResult(
        success=True,
        http_status=200,
        error_code=None,
        reject_reason=None,
    )
