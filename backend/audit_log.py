"""
Structured audit logging for the Secure RFID Library Kiosk backend.

Provides four logging functions that emit JSON-formatted log entries to a
dedicated audit logger. Each entry omits sensitive material as specified:
  - raw Ed25519 signatures are never included
  - plaintext student credentials are never included
  - individual Book_IDs are omitted from signing-service log entries

Functions
---------
log_qr_verification   -- QR verification attempt (success or failure)
log_koha_checkout     -- Koha checkout call with hashed student identifier
log_replay_detected   -- Replay attack detected (WARNING severity)
log_signing_service_payload -- Signing Service QR generation event

Requirements: 7.1, 7.2, 7.3, 7.4, 7.5
"""

from __future__ import annotations

import hashlib
import json
import logging
import logging.handlers
import sys
from datetime import datetime, timezone
from typing import Optional


# ---------------------------------------------------------------------------
# Logger setup
# ---------------------------------------------------------------------------

def _build_audit_logger() -> logging.Logger:
    """Create and configure the audit logger with a JSON stream handler.

    Emits to stderr by default so that log consumers can capture structured
    output without interfering with normal stdout application output.  The
    JSON formatting is applied by a custom :class:`_JsonFormatter` so that
    every audit record is a self-contained JSON object on a single line.

    Returns
    -------
    logging.Logger
        The configured audit logger.
    """
    logger = logging.getLogger("audit")
    if logger.handlers:
        # Already configured — avoid adding duplicate handlers on re-import.
        return logger

    logger.setLevel(logging.DEBUG)
    logger.propagate = False  # don't double-emit to root logger

    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_JsonFormatter())
    logger.addHandler(handler)

    return logger


class _JsonFormatter(logging.Formatter):
    """Format a LogRecord as a single-line JSON string.

    The ``message`` field of the LogRecord must already be a ``dict`` (passed
    via the ``extra`` mechanism or as the ``msg`` argument of the log call).
    The formatter merges the dict into the output alongside the ``levelname``.
    """

    def format(self, record: logging.LogRecord) -> str:  # noqa: D102
        # record.msg is expected to be a dict (the structured entry).
        if isinstance(record.msg, dict):
            entry = dict(record.msg)
        else:
            entry = {"message": record.getMessage()}

        # Inject the Python log level for consumers that want it.
        # (Some entries already carry a 'severity' key — keep it; don't overwrite.)
        if "severity" not in entry:
            entry["_level"] = record.levelname

        return json.dumps(entry, default=str)


_audit_logger = _build_audit_logger()


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    """Return the current UTC time as an ISO 8601 string with 'Z' suffix."""
    return datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_hex(value: str) -> str:
    """Return the SHA-256 hex digest of *value* encoded as UTF-8."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

#: Valid result codes for QR verification log entries.
QR_RESULT_CODES = frozenset({
    "success",
    "invalid_signature",
    "qr_expired",
    "replay_detected",
    "unknown_kiosk",
    "unsupported_version",
    "missing_fields",
    "no_items",
})

#: Valid outcome codes for Koha checkout log entries.
KOHA_OUTCOMES = frozenset({"success", "partial_success", "failure"})


def log_qr_verification(
    reader_id: str,
    nonce: str,
    issued_at: int,
    result: str,
    reject_reason: Optional[str] = None,
) -> None:
    """Emit a structured JSON log entry for a QR verification attempt.

    The entry contains all mandatory fields required by Requirement 7.1 and
    NEVER includes the raw Ed25519 signature or plaintext student credentials
    (Requirement 7.4).

    Parameters
    ----------
    reader_id:
        Kiosk identifier from the QR payload.
    nonce:
        Nonce value from the QR payload.
    issued_at:
        ``issued_at`` Unix timestamp from the QR payload (integer seconds).
    result:
        Verification outcome — must be one of the values in
        :data:`QR_RESULT_CODES`.
    reject_reason:
        Human-readable explanation when ``result`` is not ``"success"``;
        ``None`` on success.

    Requirements: 7.1, 7.4
    """
    entry: dict = {
        "event": "qr_verification",
        "timestamp": _now_iso(),
        "reader_id": reader_id,
        "nonce": nonce,
        "issued_at": issued_at,
        "result": result,
        "reject_reason": reject_reason,
    }
    # NOTE: 'signature' is intentionally excluded to satisfy Requirement 7.4.
    _audit_logger.info(entry)


def log_koha_checkout(
    student_id: str,
    reader_id: str,
    book_ids: list[str],
    outcome: str,
) -> None:
    """Emit a structured JSON log entry for a Koha checkout call.

    The ``student_id`` is irreversibly hashed with SHA-256 before logging so
    that plaintext student credentials are never written to the audit log
    (Requirement 7.4).

    Parameters
    ----------
    student_id:
        The student's identifier (e.g. username or patron barcode).  It is
        hashed with SHA-256 before inclusion in the log entry.
    reader_id:
        Kiosk identifier from the QR payload.
    book_ids:
        List of Book_ID strings that were checked out (or attempted).
    outcome:
        Checkout result — one of ``"success"``, ``"partial_success"``,
        or ``"failure"``.

    Requirements: 7.2, 7.4
    """
    entry: dict = {
        "event": "koha_checkout",
        "timestamp": _now_iso(),
        "student_id_hash": _sha256_hex(student_id),
        "reader_id": reader_id,
        "book_ids": list(book_ids),
        "outcome": outcome,
    }
    _audit_logger.info(entry)


def log_replay_detected(
    nonce: str,
    source_ip: str,
) -> None:
    """Emit a WARNING-severity structured JSON log entry for a replay attack.

    Logs at WARNING level as required by Requirement 7.3.  The entry includes
    a ``"severity": "WARNING"`` field so that log consumers that parse only
    the JSON payload (rather than the Python log level) can detect the
    elevated severity.

    Parameters
    ----------
    nonce:
        The offending nonce that was already present in the Nonce_Store.
    source_ip:
        The IP address of the client that submitted the replayed payload.

    Requirements: 7.3
    """
    entry: dict = {
        "event": "replay_detected",
        "severity": "WARNING",
        "timestamp": _now_iso(),
        "nonce": nonce,
        "source_ip": source_ip,
    }
    _audit_logger.warning(entry)


def log_signing_service_payload(
    reader_id: str,
    nonce: str,
    item_count: int,
) -> None:
    """Emit a structured JSON log entry for a Signing Service QR generation event.

    Logs only the item *count* (an integer), never the individual Book_IDs,
    to limit the sensitivity of the log data (Requirement 7.5).  The raw
    signature is also excluded (Requirement 7.4).

    Parameters
    ----------
    reader_id:
        Kiosk identifier included in the generated payload.
    nonce:
        Nonce of the generated payload.
    item_count:
        Number of items in the generated payload (integer).

    Requirements: 7.5, 7.4
    """
    entry: dict = {
        "event": "signing_service_payload",
        "timestamp": _now_iso(),
        "reader_id": reader_id,
        "nonce": nonce,
        "item_count": int(item_count),
    }
    _audit_logger.info(entry)
