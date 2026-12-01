import base64
import json
import logging
import os
import time
from datetime import datetime

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_der_public_key,
    load_pem_public_key,
)

from backend.models import KioskEntry
from backend.audit_log import (
    log_qr_verification,
    log_koha_checkout,
    log_replay_detected,
)
from backend.nonce_store import NonceStore
from backend.verification import verify_qr_payload

logger = logging.getLogger(__name__)

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ACTIVE_BOOKS_FILE = os.path.join(os.path.dirname(BASE_DIR), "active_books.json")

# In-memory kiosk registry: reader_id -> KioskEntry
kiosk_registry: dict[str, KioskEntry] = {}

# Module-level nonce store for replay prevention
nonce_store = NonceStore()


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------

class KioskRegistrationRequest(BaseModel):
    reader_id: str
    public_key: str  # PEM or base64url Ed25519 public key


class CheckoutRequest(BaseModel):
    qr_payload: dict
    student_token: str


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------

def parse_ed25519_public_key(key_str: str) -> Ed25519PublicKey:
    """Parse an Ed25519 public key from PEM or base64url DER encoding.

    Returns an Ed25519PublicKey on success; raises ValueError otherwise.
    """
    pem_error: Exception | None = None

    # Try PEM first
    try:
        key = load_pem_public_key(key_str.encode())
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError(
                f"Expected Ed25519 public key, got {type(key).__name__}"
            )
        return key
    except Exception as exc:
        pem_error = exc

    # Try base64url DER
    try:
        # Accept URL-safe base64 with or without padding
        padded = key_str + "=" * (4 - len(key_str) % 4)
        decoded_bytes = base64.urlsafe_b64decode(padded)
        key = load_der_public_key(decoded_bytes)
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError(
                f"Expected Ed25519 public key, got {type(key).__name__}"
            )
        return key
    except Exception as der_error:
        raise ValueError(
            f"Could not parse public key as PEM ({pem_error}) "
            f"or base64url DER ({der_error})"
        ) from der_error


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.post("/api/kiosks/register")
def register_kiosk(req: KioskRegistrationRequest):
    """Register a kiosk's Ed25519 public key.

    Returns 201 on success, 409 if reader_id is already registered,
    422 if the supplied key material is invalid.
    """
    if req.reader_id in kiosk_registry:
        return JSONResponse(
            status_code=409,
            content={"detail": "reader_id already registered"},
        )

    try:
        public_key = parse_ed25519_public_key(req.public_key)
    except ValueError as exc:
        return JSONResponse(
            status_code=422,
            content={"detail": f"Invalid public key: {exc}"},
        )

    # Serialize back to PEM for storage
    public_key_pem = public_key.public_bytes(
        encoding=Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo,
    ).decode()

    kiosk_registry[req.reader_id] = KioskEntry(
        reader_id=req.reader_id,
        public_key_pem=public_key_pem,
        registered_at=datetime.utcnow(),
    )

    return JSONResponse(
        status_code=201,
        content={"message": "registered", "reader_id": req.reader_id},
    )


@app.get("/api/active-scan")
def get_active_scan():
    if not os.path.exists(ACTIVE_BOOKS_FILE):
        return {"count": 0, "epcs": []}

    try:
        with open(ACTIVE_BOOKS_FILE, "r") as f:
            data = json.load(f)
        epcs = data.get("books", [])
    except json.JSONDecodeError:
        epcs = []

    return {
        "count": len(epcs),
        "epcs": epcs,
    }


# ---------------------------------------------------------------------------
# Stubs
# ---------------------------------------------------------------------------

def check_student_privileges(student_token: str) -> bool:
    """MVP stub: always returns True. Real implementation injects Koha/LDAP auth."""
    return True


def koha_checkout(book_id: str, student_id: str) -> bool:
    """Stub Koha ILS checkout call. Logs the attempt and returns True.

    Real Koha credentials are injected via environment variables at deploy time.
    """
    logger.info("koha_checkout: book_id=%s student_id=%s", book_id, student_id)
    return True


# ---------------------------------------------------------------------------
# Checkout endpoint
# ---------------------------------------------------------------------------

@app.post("/api/checkout")
def checkout(req: CheckoutRequest):
    """Verify a signed QR payload and perform Koha checkout for each item.

    Returns:
      403  {"error": "no_borrowing_privileges"}  — student check failed
      404  {"error": "unknown_kiosk"}             — verification failure
      401/409/410/422/503 {"error": "..."}        — other verification failures
      200  {"status": "success", "checked_out": [...]} — all items succeeded
      207  {"status": "partial", "results": [...]}     — some items failed
    """
    # Step 1: Check student privileges before anything else
    # MVP: student_id is just the token string
    student_id = req.student_token
    if not check_student_privileges(req.student_token):
        return JSONResponse(
            status_code=403,
            content={"error": "no_borrowing_privileges"},
        )

    # Steps 1-8: Verify the QR payload
    result = verify_qr_payload(
        payload=req.qr_payload,
        registry=kiosk_registry,
        nonce_store=nonce_store,
        now=time.time(),
    )

    # Audit log every verification attempt
    _qr = req.qr_payload
    log_qr_verification(
        reader_id=_qr.get("reader_id", ""),
        nonce=_qr.get("nonce", ""),
        issued_at=_qr.get("issued_at", 0),
        result=result.error_code if not result.success else "success",
        reject_reason=result.reject_reason,
    )

    if not result.success:
        # Emit replay-specific warning log when applicable
        if result.error_code == "replay_detected":
            log_replay_detected(
                nonce=_qr.get("nonce", ""),
                source_ip="unknown",  # source IP injected via Request object in production
            )
        return JSONResponse(
            status_code=result.http_status,
            content={"error": result.error_code},
        )

    # Record the nonce now that verification succeeded
    nonce_store.record(req.qr_payload["nonce"])

    # Call Koha once per item
    items: list[str] = req.qr_payload["items"]
    results = []
    any_failed = False
    for book_id in items:
        try:
            success = koha_checkout(book_id, student_id)
        except Exception as exc:  # noqa: BLE001
            logger.error("koha_checkout raised for book_id=%s: %s", book_id, exc)
            success = False

        results.append({"book_id": book_id, "success": success, "detail": None if success else "koha_error"})
        if not success:
            any_failed = True

    if any_failed:
        log_koha_checkout(
            student_id=student_id,
            reader_id=req.qr_payload.get("reader_id", ""),
            book_ids=items,
            outcome="partial_success",
        )
        return JSONResponse(
            status_code=207,
            content={"status": "partial", "results": results},
        )

    checked_out = [r["book_id"] for r in results]
    log_koha_checkout(
        student_id=student_id,
        reader_id=req.qr_payload.get("reader_id", ""),
        book_ids=checked_out,
        outcome="success",
    )
    return JSONResponse(
        status_code=200,
        content={"status": "success", "checked_out": checked_out},
    )
