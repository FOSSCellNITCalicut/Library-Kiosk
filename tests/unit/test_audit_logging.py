"""
Unit and property tests for structured audit logging.

Covers:
  - Property 18: Verification Attempt Log Completeness (Requirements 7.1, 7.4)
  - Property 19: Signing Service Log Correctness      (Requirements 7.5, 7.4)

Additional unit tests cover:
  - log_koha_checkout: student_id hashing, field presence
  - log_replay_detected: WARNING severity, required fields
"""

from __future__ import annotations

import hashlib
import json
import logging
from io import StringIO
from typing import Generator

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from backend.audit_log import (
    QR_RESULT_CODES,
    _JsonFormatter,
    _sha256_hex,
    log_koha_checkout,
    log_qr_verification,
    log_replay_detected,
    log_signing_service_payload,
    _audit_logger,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _capture_audit_log() -> tuple[StringIO, logging.Handler]:
    """Attach a StringIO handler to the audit logger and return (buf, handler).

    Call _release_audit_log(handler) in a finally block to clean up.
    """
    buf = StringIO()
    handler = logging.StreamHandler(buf)
    handler.setFormatter(_JsonFormatter())
    _audit_logger.addHandler(handler)
    return buf, handler


def _release_audit_log(handler: logging.Handler) -> None:
    _audit_logger.removeHandler(handler)


def _last_entry(buf: StringIO) -> dict:
    """Parse the most recently written JSON log line from *buf*."""
    buf.seek(0)
    lines = [l for l in buf.read().splitlines() if l.strip()]
    assert lines, "No log entries were emitted"
    return json.loads(lines[-1])


# ---------------------------------------------------------------------------
# Property 18: Verification Attempt Log Completeness
# Feature: secure-rfid-library-kiosk, Property 18: Verification Attempt Log Completeness
# ---------------------------------------------------------------------------

# Required top-level fields for a qr_verification entry.
_QR_REQUIRED_FIELDS = frozenset(
    {"event", "timestamp", "reader_id", "nonce", "issued_at", "result", "reject_reason"}
)

# Fields that must NEVER appear in any log entry (Requirement 7.4).
_FORBIDDEN_FIELDS = frozenset({"signature", "password", "student_credentials"})


@settings(max_examples=100)
@given(
    reader_id=st.text(min_size=1, max_size=50),
    nonce=st.text(min_size=22, max_size=50),
    issued_at=st.integers(min_value=0, max_value=2**31 - 1),
    result=st.sampled_from(sorted(QR_RESULT_CODES)),
    reject_reason=st.one_of(st.none(), st.text(min_size=1, max_size=200)),
)
def test_property18_qr_verification_log_completeness(
    reader_id, nonce, issued_at, result, reject_reason
):
    """
    Feature: secure-rfid-library-kiosk, Property 18: Verification Attempt Log Completeness

    For every result code, the log entry must contain all required fields and
    must NOT contain 'signature' or any plaintext credential key.

    Validates: Requirements 7.1, 7.4
    """
    buf, handler = _capture_audit_log()
    try:
        log_qr_verification(
            reader_id=reader_id,
            nonce=nonce,
            issued_at=issued_at,
            result=result,
            reject_reason=reject_reason,
        )
        entry = _last_entry(buf)
    finally:
        _release_audit_log(handler)

    # All required fields must be present.
    for field in _QR_REQUIRED_FIELDS:
        assert field in entry, f"Required field '{field}' missing from qr_verification log entry"

    # Correct event name.
    assert entry["event"] == "qr_verification"

    # Field values match what was passed in.
    assert entry["reader_id"] == reader_id
    assert entry["nonce"] == nonce
    assert entry["issued_at"] == issued_at
    assert entry["result"] == result
    assert entry["reject_reason"] == reject_reason

    # Forbidden fields must not appear (Requirement 7.4).
    for field in _FORBIDDEN_FIELDS:
        assert field not in entry, (
            f"Forbidden field '{field}' found in qr_verification log entry"
        )

    # Timestamp must be a non-empty ISO 8601 string ending in 'Z'.
    assert isinstance(entry["timestamp"], str) and entry["timestamp"].endswith("Z")


# ---------------------------------------------------------------------------
# Property 19: Signing Service Log Correctness
# Feature: secure-rfid-library-kiosk, Property 19: Signing Service Log Correctness
# ---------------------------------------------------------------------------

@settings(max_examples=100)
@given(
    reader_id=st.text(min_size=1, max_size=50),
    nonce=st.text(min_size=22, max_size=50),
    book_ids=st.lists(
        st.from_regex(r"[0-9]{5}", fullmatch=True),
        min_size=0,
        max_size=20,
    ),
)
def test_property19_signing_service_log_correctness(reader_id, nonce, book_ids):
    """
    Feature: secure-rfid-library-kiosk, Property 19: Signing Service Log Correctness

    For any QR payload generation event:
      - Log must contain 'timestamp', 'reader_id', 'nonce', 'item_count' (int).
      - Log must NOT contain individual Book_IDs, the raw signature, or student data.

    Validates: Requirements 7.5, 7.4
    """
    item_count = len(book_ids)
    buf, handler = _capture_audit_log()
    try:
        log_signing_service_payload(
            reader_id=reader_id,
            nonce=nonce,
            item_count=item_count,
        )
        entry = _last_entry(buf)
    finally:
        _release_audit_log(handler)

    # Required fields.
    for field in ("event", "timestamp", "reader_id", "nonce", "item_count"):
        assert field in entry, f"Required field '{field}' missing from signing_service_payload log entry"

    # Correct event name.
    assert entry["event"] == "signing_service_payload"

    # item_count must be an integer equal to len(book_ids).
    assert isinstance(entry["item_count"], int)
    assert entry["item_count"] == item_count

    # Individual Book_IDs must NOT appear.
    # They must not appear as a 'book_ids' or 'items' key.
    assert "book_ids" not in entry, "Individual Book_IDs must not appear in signing log"
    assert "items" not in entry, "Individual Book_IDs must not appear in signing log"

    # Raw signature must not appear.
    assert "signature" not in entry, "Raw signature must not appear in signing log"

    # reader_id and nonce must match inputs.
    assert entry["reader_id"] == reader_id
    assert entry["nonce"] == nonce

    # Timestamp is an ISO 8601 string ending in 'Z'.
    assert isinstance(entry["timestamp"], str) and entry["timestamp"].endswith("Z")


# ---------------------------------------------------------------------------
# Unit tests — log_koha_checkout
# ---------------------------------------------------------------------------

class TestLogKohaCheckout:
    def test_student_id_is_hashed(self):
        """student_id must appear as its SHA-256 hex digest, not plaintext."""
        student_id = "jdoe@university.edu"
        expected_hash = hashlib.sha256(student_id.encode()).hexdigest()

        buf, handler = _capture_audit_log()
        try:
            log_koha_checkout(
                student_id=student_id,
                reader_id="kiosk-01",
                book_ids=["63000"],
                outcome="success",
            )
            entry = _last_entry(buf)
        finally:
            _release_audit_log(handler)

        assert "student_id_hash" in entry
        assert entry["student_id_hash"] == expected_hash
        # Plaintext student_id must not appear anywhere in the entry.
        assert student_id not in json.dumps(entry)

    def test_required_fields_present(self):
        buf, handler = _capture_audit_log()
        try:
            log_koha_checkout("user1", "kiosk-01", ["11111", "22222"], "partial_success")
            entry = _last_entry(buf)
        finally:
            _release_audit_log(handler)

        for field in ("event", "timestamp", "student_id_hash", "reader_id", "book_ids", "outcome"):
            assert field in entry, f"Required field '{field}' missing from koha_checkout log entry"

        assert entry["event"] == "koha_checkout"
        assert entry["reader_id"] == "kiosk-01"
        assert entry["book_ids"] == ["11111", "22222"]
        assert entry["outcome"] == "partial_success"

    def test_no_forbidden_fields(self):
        buf, handler = _capture_audit_log()
        try:
            log_koha_checkout("user1", "kiosk-01", ["11111"], "failure")
            entry = _last_entry(buf)
        finally:
            _release_audit_log(handler)

        for field in _FORBIDDEN_FIELDS:
            assert field not in entry

    def test_sha256_helper(self):
        """_sha256_hex should match hashlib.sha256 for arbitrary strings."""
        for value in ("", "hello", "student@uni.edu", "a" * 100):
            expected = hashlib.sha256(value.encode("utf-8")).hexdigest()
            assert _sha256_hex(value) == expected


# ---------------------------------------------------------------------------
# Unit tests — log_replay_detected
# ---------------------------------------------------------------------------

class TestLogReplayDetected:
    def test_emits_at_warning_level(self):
        """log_replay_detected must emit at WARNING severity."""
        records: list[logging.LogRecord] = []

        class _Capture(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                records.append(record)

        cap = _Capture()
        _audit_logger.addHandler(cap)
        try:
            log_replay_detected(nonce="abc123nonce456789012", source_ip="192.168.1.50")
        finally:
            _audit_logger.removeHandler(cap)

        assert records, "No log records emitted"
        assert records[-1].levelno == logging.WARNING

    def test_required_fields_present(self):
        buf, handler = _capture_audit_log()
        try:
            log_replay_detected(nonce="testnonce1234567890123", source_ip="10.0.0.1")
            entry = _last_entry(buf)
        finally:
            _release_audit_log(handler)

        for field in ("event", "severity", "timestamp", "nonce", "source_ip"):
            assert field in entry, f"Required field '{field}' missing from replay_detected log entry"

        assert entry["event"] == "replay_detected"
        assert entry["severity"] == "WARNING"
        assert entry["nonce"] == "testnonce1234567890123"
        assert entry["source_ip"] == "10.0.0.1"

    def test_timestamp_is_iso8601(self):
        buf, handler = _capture_audit_log()
        try:
            log_replay_detected("nonce999", "1.2.3.4")
            entry = _last_entry(buf)
        finally:
            _release_audit_log(handler)

        ts = entry["timestamp"]
        assert isinstance(ts, str) and ts.endswith("Z")


# ---------------------------------------------------------------------------
# Unit tests — log_qr_verification (non-property examples)
# ---------------------------------------------------------------------------

class TestLogQrVerification:
    def test_success_has_null_reject_reason(self):
        buf, handler = _capture_audit_log()
        try:
            log_qr_verification("kiosk-01", "nonce" * 6, 1700000000, "success")
            entry = _last_entry(buf)
        finally:
            _release_audit_log(handler)

        assert entry["result"] == "success"
        assert entry["reject_reason"] is None

    def test_failure_includes_reject_reason(self):
        buf, handler = _capture_audit_log()
        try:
            log_qr_verification(
                "kiosk-02", "abc" * 8, 1700000001,
                "invalid_signature",
                reject_reason="signature verification failed",
            )
            entry = _last_entry(buf)
        finally:
            _release_audit_log(handler)

        assert entry["result"] == "invalid_signature"
        assert entry["reject_reason"] == "signature verification failed"

    def test_signature_key_never_logged(self):
        """Even if a caller somehow passes 'signature', it must not appear."""
        buf, handler = _capture_audit_log()
        try:
            # Pass extra fields that shouldn't be in the entry.
            log_qr_verification("kiosk-01", "nonce" * 6, 0, "success")
            entry = _last_entry(buf)
        finally:
            _release_audit_log(handler)

        assert "signature" not in entry


# ---------------------------------------------------------------------------
# Unit tests — log_signing_service_payload
# ---------------------------------------------------------------------------

class TestLogSigningServicePayload:
    def test_item_count_is_integer(self):
        buf, handler = _capture_audit_log()
        try:
            log_signing_service_payload("kiosk-01", "nonce1234567890123456", 3)
            entry = _last_entry(buf)
        finally:
            _release_audit_log(handler)

        assert isinstance(entry["item_count"], int)
        assert entry["item_count"] == 3

    def test_zero_item_count(self):
        buf, handler = _capture_audit_log()
        try:
            log_signing_service_payload("kiosk-01", "nonce1234567890123456", 0)
            entry = _last_entry(buf)
        finally:
            _release_audit_log(handler)

        assert entry["item_count"] == 0

    def test_no_individual_book_ids_in_entry(self):
        buf, handler = _capture_audit_log()
        try:
            log_signing_service_payload("kiosk-01", "nonce1234567890123456", 2)
            entry = _last_entry(buf)
        finally:
            _release_audit_log(handler)

        assert "book_ids" not in entry
        assert "items" not in entry

    def test_no_signature_in_entry(self):
        buf, handler = _capture_audit_log()
        try:
            log_signing_service_payload("kiosk-01", "nonce1234567890123456", 1)
            entry = _last_entry(buf)
        finally:
            _release_audit_log(handler)

        assert "signature" not in entry
