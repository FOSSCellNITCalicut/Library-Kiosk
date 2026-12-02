"""
Signing Service for the Secure RFID Library Kiosk.

This module handles:
  - Task 3.1: Startup sequence — load Ed25519 private key and READER_ID from
    environment variables, validate key material, and fatal-exit on any failure.
  - Task 3.3: QR payload construction and Ed25519 signing.
  - Task 3.7: active_books.json polling loop with 5-second QR scheduler and
    transition detection.
  - Task 3.9: Retry logic (up to 5 retries at 1-second intervals) and timeout
    enforcement (warn >2 s, abort >3 s).
  - Task 3.12: GET /api/qr-payload FastAPI endpoint serving on 127.0.0.1:8001.

Usage
-----
Production (direct execution):
    KIOSK_PRIVATE_KEY_PATH=/path/to/kiosk_private.pem READER_ID=kiosk-01 python signing_service.py

Testing (import without side effects):
    from backend.signing_service import initialize, load_signing_key
    signing_key, reader_id = initialize(key_path="/tmp/key.pem", reader_id="kiosk-01")

Requirements: 2.3, 2.4, 2.5, 2.7, 5.5, 5.6, 1.8, 2.1, 2.2, 8.1, 8.2, 8.8, 8.9, 2.8
"""

import asyncio
import base64
import json
import logging
import os
import secrets
import sys
import time
from contextlib import asynccontextmanager

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.book_parser import parse_active_books
from backend.models import QRPayload
from backend.audit_log import log_signing_service_payload

# ---------------------------------------------------------------------------
# Module-level logger
# ---------------------------------------------------------------------------

logging.basicConfig(
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    level=logging.DEBUG,
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Module-level singletons (populated by initialize() or __main__ startup)
# ---------------------------------------------------------------------------

SIGNING_KEY: Ed25519PrivateKey | None = None
READER_ID: str | None = None

# ---------------------------------------------------------------------------
# Polling loop constants and shared state (Task 3.7)
# ---------------------------------------------------------------------------

#: How often the background task polls active_books.json (seconds).
POLL_INTERVAL: float = 1.0

#: How often the signing service regenerates the QR payload (seconds).
#: Override with the QR_INTERVAL environment variable, e.g. QR_INTERVAL=10
QR_INTERVAL: float = float(os.environ.get("QR_INTERVAL", "5"))

#: Protects _cached_payload against concurrent reads/writes.
_payload_lock: asyncio.Lock = asyncio.Lock()

#: Latest successfully generated and signed QR payload dict, or None.
_cached_payload: dict | None = None

# ---------------------------------------------------------------------------
# Retry / failure-tracking state (Task 3.9)
# ---------------------------------------------------------------------------

#: Counts consecutive signing failures; reset to 0 on any success.
_consecutive_failures: int = 0

#: Maximum retries before escalating to error state.
MAX_RETRIES: int = 5

#: Signing call timeout in seconds; operations exceeding this are aborted.
SIGNING_TIMEOUT: float = 3.0

#: Operations exceeding this threshold (seconds) emit a WARNING log.
SIGNING_WARN_THRESHOLD: float = 2.0


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def load_signing_key(path: str) -> Ed25519PrivateKey:
    """Load and validate an Ed25519 private key from a PEM file.

    Reads the file at *path*, parses it as a PEM-encoded Ed25519 private key
    (PKCS8, no password), and returns the loaded key object.

    On any failure — file not found, unreadable, wrong algorithm, or
    otherwise invalid key material — this function logs a CRITICAL message
    and calls ``sys.exit(1)``.  It never returns in an error case.

    Parameters
    ----------
    path:
        Filesystem path to the PEM-encoded Ed25519 private key file.

    Returns
    -------
    Ed25519PrivateKey
        The validated private key ready for signing.

    Requirements: 5.5, 5.6, 2.7
    """
    # --- Read file ---
    try:
        with open(path, "rb") as fh:
            pem_data = fh.read()
    except FileNotFoundError:
        logger.critical(
            "Private key file not found: %s — cannot start signing service.", path
        )
        sys.exit(1)
    except OSError as exc:
        logger.critical(
            "Failed to read private key file %s: %s — cannot start signing service.",
            path,
            exc,
        )
        sys.exit(1)

    # --- Parse and validate ---
    try:
        key = load_pem_private_key(pem_data, password=None)
    except (ValueError, UnsupportedAlgorithm) as exc:
        logger.critical(
            "Invalid or unsupported key material in %s: %s — cannot start signing service.",
            path,
            exc,
        )
        sys.exit(1)

    # Reject non-Ed25519 keys even if they parsed successfully (e.g. RSA).
    if not isinstance(key, Ed25519PrivateKey):
        logger.critical(
            "Key at %s is not an Ed25519 private key (got %s) — "
            "cannot start signing service.",
            path,
            type(key).__name__,
        )
        sys.exit(1)

    logger.info("Ed25519 private key loaded successfully from %s.", path)
    return key  # type: ignore[return-value]  # narrowed above


def initialize(
    key_path: str | None = None,
    reader_id: str | None = None,
) -> tuple[Ed25519PrivateKey, str]:
    """Load the signing key and reader ID, populating module-level singletons.

    Parameters default to the environment variables ``KIOSK_PRIVATE_KEY_PATH``
    and ``READER_ID`` when not supplied explicitly.  Explicit arguments are
    intended for use in tests so that importing the module does not cause
    side effects.

    On success, sets the module globals ``SIGNING_KEY`` and ``READER_ID`` and
    returns them as a tuple.  On any failure, logs a CRITICAL message and
    calls ``sys.exit(1)``.

    Parameters
    ----------
    key_path:
        Path to the PEM private key file.  Defaults to
        ``os.environ["KIOSK_PRIVATE_KEY_PATH"]``.
    reader_id:
        Kiosk identifier string.  Defaults to ``os.environ["READER_ID"]``.

    Returns
    -------
    (Ed25519PrivateKey, str)
        The loaded signing key and the reader ID string.

    Requirements: 2.7, 5.5, 5.6
    """
    global SIGNING_KEY, READER_ID  # noqa: PLW0603

    # --- Resolve key path ---
    if key_path is None:
        key_path = os.environ.get("KIOSK_PRIVATE_KEY_PATH")
        if not key_path:
            logger.critical(
                "Environment variable KIOSK_PRIVATE_KEY_PATH is not set — "
                "cannot start signing service."
            )
            sys.exit(1)

    # --- Resolve reader ID ---
    if reader_id is None:
        reader_id = os.environ.get("READER_ID")
        if not reader_id:
            logger.critical(
                "Environment variable READER_ID is not set — "
                "cannot start signing service."
            )
            sys.exit(1)

    # --- Load and validate key ---
    signing_key = load_signing_key(key_path)

    # --- Publish singletons ---
    SIGNING_KEY = signing_key
    READER_ID = reader_id

    logger.info(
        "Signing service initialised: reader_id=%s, key_path=%s.", reader_id, key_path
    )
    return signing_key, reader_id


# ---------------------------------------------------------------------------
# QR payload construction and signing
# ---------------------------------------------------------------------------


def build_qr_payload(reader_id: str, items: list[str]) -> QRPayload:
    """Build a new QRPayload with a fresh nonce and current timestamp.

    Parameters
    ----------
    reader_id:
        Kiosk identifier string (e.g. ``"kiosk-01"``).
    items:
        List of deduplicated 5-digit Book_ID strings to include in the payload.
        May be empty.

    Returns
    -------
    QRPayload
        A new payload with:
        - ``version`` = 1
        - ``reader_id`` = the supplied reader ID
        - ``items`` = the supplied items list
        - ``issued_at`` = current Unix timestamp (seconds, integer)
        - ``nonce`` = ``secrets.token_urlsafe(16)`` (≥22 base64url chars)
        - ``signature`` = empty string (populated by :func:`sign_payload`)

    Requirements: 2.3, 2.5
    """
    nonce = secrets.token_urlsafe(16)
    issued_at = int(time.time())
    # signature is a placeholder; will be filled in by sign_payload / sign_qr_payload
    return QRPayload(
        version=1,
        reader_id=reader_id,
        items=items,
        issued_at=issued_at,
        nonce=nonce,
        signature="",
    )


def sign_payload(payload: QRPayload, private_key: Ed25519PrivateKey) -> str:
    """Sign the payload canonically and return the base64url-encoded signature.

    Canonical serialization: ``json.dumps`` of all payload fields **except**
    ``signature``, with ``sort_keys=True`` and ``separators=(',', ':')``,
    encoded as UTF-8 bytes.

    The fields included in the canonical JSON are (in lexicographic key order):
    ``issued_at``, ``items``, ``nonce``, ``reader_id``, ``version``.

    Parameters
    ----------
    payload:
        A :class:`~backend.models.QRPayload` instance whose non-signature
        fields will be signed.
    private_key:
        The Ed25519 private key used to produce the signature.

    Returns
    -------
    str
        Base64url-encoded Ed25519 signature with no padding characters (``=``).

    Requirements: 2.4
    """
    payload_dict_no_sig = {
        "issued_at": payload.issued_at,
        "items": payload.items,
        "nonce": payload.nonce,
        "reader_id": payload.reader_id,
        "version": payload.version,
    }
    canonical_bytes = json.dumps(
        payload_dict_no_sig, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    sig_bytes = private_key.sign(canonical_bytes)
    return base64.urlsafe_b64encode(sig_bytes).rstrip(b"=").decode("ascii")


def sign_qr_payload(
    reader_id: str, items: list[str], private_key: Ed25519PrivateKey
) -> dict:
    """Convenience function: build, sign, and return a complete QR payload dict.

    1. Calls :func:`build_qr_payload` to create a fresh payload.
    2. Calls :func:`sign_payload` to compute the Ed25519 signature.
    3. Returns the full payload as a plain ``dict`` with all six fields.

    Parameters
    ----------
    reader_id:
        Kiosk identifier string.
    items:
        List of deduplicated 5-digit Book_ID strings.
    private_key:
        Ed25519 private key used for signing.

    Returns
    -------
    dict
        ``{"version": 1, "reader_id": ..., "items": [...], "issued_at": ...,
        "nonce": ..., "signature": ...}``

    Requirements: 2.3, 2.4, 2.5
    """
    payload = build_qr_payload(reader_id, items)
    signature = sign_payload(payload, private_key)
    log_signing_service_payload(
        reader_id=reader_id,
        nonce=payload.nonce,
        item_count=len(items),
    )
    return {
        "version": payload.version,
        "reader_id": payload.reader_id,
        "items": payload.items,
        "issued_at": payload.issued_at,
        "nonce": payload.nonce,
        "signature": signature,
        "qr_interval": QR_INTERVAL,
    }


# ---------------------------------------------------------------------------
# Retry and timeout logic (Task 3.9)
# ---------------------------------------------------------------------------


async def sign_with_retry(
    reader_id: str,
    items: list[str],
    signing_key: Ed25519PrivateKey,
) -> dict:
    """Attempt to sign a QR payload with up to 5 retries and a 3-second timeout.

    Each attempt wraps :func:`sign_qr_payload` in ``asyncio.wait_for`` with a
    3-second timeout.  If the operation takes longer than 2 seconds, a WARNING
    is logged even if it ultimately succeeds.  On timeout or any other
    exception, the attempt counts as a failure.

    After a successful attempt the consecutive-failure counter is reset to 0
    and ``_cached_payload`` is updated.  After 5 consecutive failures (across
    any combination of calls to this function) the error dict is returned
    immediately without further retries.

    Parameters
    ----------
    reader_id:
        Kiosk identifier included in the payload.
    items:
        List of deduplicated 5-digit Book_ID strings.
    signing_key:
        Ed25519 private key used for signing.

    Returns
    -------
    dict
        On success: the full signed QR payload dict.
        On failure: ``{"error": "signing_service_unavailable", "detail": "<reason>"}``.

    Requirements: 8.1, 8.2, 8.8, 8.9
    """
    global _consecutive_failures, _cached_payload  # noqa: PLW0603

    for attempt in range(1, MAX_RETRIES + 1):
        start = time.monotonic()
        try:
            new_payload = await asyncio.wait_for(
                asyncio.get_event_loop().run_in_executor(
                    None, sign_qr_payload, reader_id, items, signing_key
                ),
                timeout=SIGNING_TIMEOUT,
            )
            elapsed = time.monotonic() - start
            if elapsed > SIGNING_WARN_THRESHOLD:
                logger.warning(
                    "sign_with_retry: signing took %.3f s (> %.1f s threshold) on attempt %d.",
                    elapsed,
                    SIGNING_WARN_THRESHOLD,
                    attempt,
                )
            # Success — reset failure counter and update cache.
            _consecutive_failures = 0
            async with _payload_lock:
                _cached_payload = new_payload
            logger.debug(
                "sign_with_retry: success on attempt %d, nonce=%s.",
                attempt,
                new_payload.get("nonce"),
            )
            return new_payload

        except asyncio.TimeoutError:
            elapsed = time.monotonic() - start
            _consecutive_failures += 1
            logger.error(
                "sign_with_retry: attempt %d timed out after %.3f s "
                "(consecutive_failures=%d).",
                attempt,
                elapsed,
                _consecutive_failures,
            )
        except Exception as exc:  # noqa: BLE001
            elapsed = time.monotonic() - start
            _consecutive_failures += 1
            logger.error(
                "sign_with_retry: attempt %d failed after %.3f s: %s "
                "(consecutive_failures=%d).",
                attempt,
                elapsed,
                exc,
                _consecutive_failures,
            )

        if _consecutive_failures >= MAX_RETRIES:
            logger.error(
                "sign_with_retry: reached %d consecutive failures — "
                "returning error response.",
                _consecutive_failures,
            )
            return {
                "error": "signing_service_unavailable",
                "detail": f"Failed after {MAX_RETRIES} retries",
            }

        # Wait 1 second before next retry (unless this was the last attempt).
        if attempt < MAX_RETRIES:
            await asyncio.sleep(1.0)

    # Exhausted all retries without hitting the consecutive threshold reset above.
    logger.error(
        "sign_with_retry: exhausted %d retries — returning error response.",
        MAX_RETRIES,
    )
    return {
        "error": "signing_service_unavailable",
        "detail": f"Failed after {MAX_RETRIES} retries",
    }


# ---------------------------------------------------------------------------
# Polling loop — transition detection and QR scheduling (Task 3.7)
# ---------------------------------------------------------------------------


def detect_transition(previous: list[str], current: list[str]) -> bool:
    """Return True when the book list crosses the empty↔non-empty boundary.

    Returns True iff exactly one of the two lists is empty (XOR).  Both empty
    or both non-empty → False (no transition); empty→non-empty or
    non-empty→empty → True (transition).

    Parameters
    ----------
    previous:
        Book list from the prior polling cycle.
    current:
        Book list from the current polling cycle.

    Returns
    -------
    bool
        True when a transition occurred; False otherwise.

    Requirements: 2.2
    """
    return bool(previous) != bool(current)


async def polling_loop(
    active_books_path: str,
    signing_key: Ed25519PrivateKey,
    reader_id: str,
) -> None:
    """Background asyncio task: poll active_books.json and maintain a fresh QR payload.

    Behaviour
    ---------
    - Polls ``parse_active_books(active_books_path)`` every ``POLL_INTERVAL`` seconds.
    - Regenerates the QR payload immediately when ``detect_transition`` returns True.
    - Also regenerates the QR payload every 5 seconds on a time-based scheduler.
    - On each regeneration, calls ``sign_qr_payload``, then acquires ``_payload_lock``
      and writes the result to ``_cached_payload``.
    - On ``IOError``, ``OSError``, or ``json.JSONDecodeError`` the cycle is skipped
      and the previous item list is kept unchanged (graceful degradation).
    - Runs indefinitely; designed to be cancelled by the caller (e.g., on shutdown).

    Parameters
    ----------
    active_books_path:
        Filesystem path to ``active_books.json``.
    signing_key:
        Ed25519 private key used to sign each payload.
    reader_id:
        Kiosk identifier included in every payload.

    Requirements: 1.8, 2.1, 2.2, 8.5
    """
    global _cached_payload  # noqa: PLW0603

    previous_items: list[str] = []
    last_generated_at: float = 0.0  # epoch seconds of most recent QR generation

    while True:
        await asyncio.sleep(POLL_INTERVAL)

        # --- Read current book list; fall back to previous on errors ---
        try:
            current_items = parse_active_books(active_books_path)
        except (IOError, OSError, json.JSONDecodeError) as exc:
            logger.warning(
                "polling_loop: error reading %s: %s — using last known items.",
                active_books_path,
                exc,
            )
            current_items = previous_items

        now = time.monotonic()

        # --- Decide whether to regenerate ---
        transition = detect_transition(previous_items, current_items)
        scheduled = (now - last_generated_at) >= QR_INTERVAL

        if transition or scheduled:
            reason = "transition" if transition else "scheduled"
            logger.debug(
                "polling_loop: regenerating QR payload (%s), items=%r",
                reason,
                current_items,
            )
            try:
                new_payload = await sign_with_retry(reader_id, current_items, signing_key)
                # Only cache the payload if it is a valid signed payload (not an error dict).
                if "error" not in new_payload:
                    async with _payload_lock:
                        _cached_payload = new_payload
                    last_generated_at = now
                    logger.debug(
                        "polling_loop: cached new payload nonce=%s item_count=%d",
                        new_payload.get("nonce"),
                        len(current_items),
                    )
                else:
                    logger.error(
                        "polling_loop: sign_with_retry returned error: %s",
                        new_payload.get("detail"),
                    )
            except Exception as exc:  # noqa: BLE001
                logger.error(
                    "polling_loop: failed to generate QR payload: %s", exc
                )

        previous_items = current_items


async def get_cached_payload() -> dict | None:
    """Return the most recently cached QR payload, or None if none has been generated yet.

    Acquires ``_payload_lock`` to ensure a consistent read even if the polling
    loop is concurrently updating the cache.

    Returns
    -------
    dict | None
        The latest signed QR payload dict, or None.

    Requirements: 2.1
    """
    async with _payload_lock:
        return _cached_payload


# ---------------------------------------------------------------------------
# FastAPI application — QR payload endpoint (Task 3.12)
# ---------------------------------------------------------------------------


@asynccontextmanager
async def _lifespan(app: FastAPI):
    """Lifespan context: start the polling loop on startup, cancel on shutdown."""
    active_books_path = os.environ.get("ACTIVE_BOOKS_PATH", "active_books.json")
    if SIGNING_KEY is not None and READER_ID is not None:
        task = asyncio.create_task(
            polling_loop(active_books_path, SIGNING_KEY, READER_ID)
        )
        logger.info(
            "signing_app: polling loop started (active_books_path=%s).",
            active_books_path,
        )
        try:
            yield
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            logger.info("signing_app: polling loop stopped.")
    else:
        # During testing the singletons may not be set; skip the polling loop.
        yield


signing_app = FastAPI(lifespan=_lifespan)

signing_app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_methods=["GET"],
    allow_headers=["*"],
)


async def _wait_for_payload(
    timeout: float = 5.0,
    poll_interval: float = 0.1,
) -> dict | None:
    """Wait up to *timeout* seconds for a cached payload to become available.

    Polls ``get_cached_payload()`` every *poll_interval* seconds.  Returns the
    payload as soon as one is available, or ``None`` if the timeout elapses.

    Both *timeout* and *poll_interval* are injectable for testing.

    Parameters
    ----------
    timeout:
        Maximum number of seconds to wait.
    poll_interval:
        How often to re-check the cache (seconds).

    Requirements: 2.8, 8.2
    """
    payload = await get_cached_payload()
    if payload is not None:
        return payload

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        await asyncio.sleep(poll_interval)
        payload = await get_cached_payload()
        if payload is not None:
            return payload

    return None


@signing_app.get("/api/qr-payload")
async def get_qr_payload() -> JSONResponse:
    """Return the latest signed QR payload cached by the polling loop.

    If no payload is available yet, waits up to 5 seconds (polling every
    0.1 s) before giving up.  Binds exclusively to ``127.0.0.1:8001`` via
    the ``uvicorn.run`` call in ``__main__`` — never exposed externally.

    Returns
    -------
    JSONResponse
        200 with the signed QR payload dict on success; 503 with an error
        body when no payload becomes available within 5 seconds.

    Requirements: 2.8, 8.2
    """
    payload = await _wait_for_payload()

    if payload is None:
        logger.warning("get_qr_payload: no payload available within 5 seconds.")
        return JSONResponse(
            status_code=503,
            content={
                "error": "signing_service_unavailable",
                "detail": "No payload available",
            },
        )

    return JSONResponse(content=payload)


# ---------------------------------------------------------------------------
# Entry point — guards module-level init so imports are side-effect-free
# ---------------------------------------------------------------------------

if __name__ == "__main__":  # pragma: no cover
    import uvicorn

    initialize()
    uvicorn.run(signing_app, host="127.0.0.1", port=8001)
