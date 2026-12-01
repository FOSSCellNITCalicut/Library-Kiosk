"""
Unit and property tests for Book_ID validation and active_books.json parsing.

Covers:
  - Property 1: Book_ID Deduplication and Validation
  - Property 2: Empty List on Parse Failure
"""

# Feature: secure-rfid-library-kiosk, Property 1: Book_ID Deduplication and Validation

import json
import re
import tempfile
import os

from hypothesis import given, settings
from hypothesis import strategies as st

from backend.book_parser import parse_active_books

_BOOK_ID_PATTERN = re.compile(r'^\d{5}$')


# ---------------------------------------------------------------------------
# Feature: secure-rfid-library-kiosk, Property 2: Empty List on Parse Failure
# ---------------------------------------------------------------------------

@settings(max_examples=100)
@given(st.binary() | st.text())
def test_property2_empty_list_on_parse_failure(content):
    """**Validates: Requirements 1.5**

    Property 2: Empty List on Parse Failure

    For any arbitrary byte sequence or text string that does not constitute a
    conforming active_books document (a JSON object with a "books" key whose
    value is a list), ``parse_active_books`` must return [].
    """
    # Write content to a temp file
    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        tmp_path = tmp.name
        if isinstance(content, bytes):
            tmp.write(content)
        else:
            tmp.write(content.encode("utf-8", errors="replace"))

    try:
        # Determine whether the content is a conforming active_books document.
        # A conforming document is a JSON object whose "books" key is a list —
        # only that case is excluded from the "must return []" assertion.
        is_conforming = False
        if isinstance(content, str):
            try:
                parsed = json.loads(content)
                if isinstance(parsed, dict) and isinstance(parsed.get("books"), list):
                    is_conforming = True
            except (json.JSONDecodeError, ValueError):
                pass

        result = parse_active_books(tmp_path)

        if not is_conforming:
            assert result == [], (
                f"Expected [] for non-conforming input, got {result!r}"
            )
    finally:
        os.unlink(tmp_path)


@settings(max_examples=100)
@given(st.lists(st.text()))
def test_property1_book_id_deduplication_and_validation(entries):
    """**Validates: Requirements 1.3, 1.4**

    Property 1: Book_ID Deduplication and Validation

    For any list of text entries written to active_books.json:
    - Each valid 5-digit numeric string appears in the output exactly once.
    - Invalid entries (non-5-digit, non-numeric, or non-string) are excluded.
    - The output preserves first-seen order for valid IDs.
    """
    # Build a temporary active_books.json with the given entries
    with tempfile.NamedTemporaryFile(
        mode='w', suffix='.json', delete=False, encoding='utf-8'
    ) as f:
        json.dump({"books": entries}, f)
        path = f.name

    try:
        result = parse_active_books(path)
    finally:
        os.unlink(path)

    valid_ids = [e for e in entries if isinstance(e, str) and _BOOK_ID_PATTERN.match(e)]

    # Each valid 5-digit ID must appear in the output exactly once
    for book_id in valid_ids:
        assert result.count(book_id) == 1, (
            f"Expected {book_id!r} exactly once in output, got {result.count(book_id)}"
        )

    # Output must contain only valid 5-digit IDs
    for book_id in result:
        assert _BOOK_ID_PATTERN.match(book_id), (
            f"Output contains invalid Book_ID: {book_id!r}"
        )

    # Output must not contain any ID that wasn't in the input
    input_set = set(valid_ids)
    for book_id in result:
        assert book_id in input_set, (
            f"Output contains Book_ID {book_id!r} not present in input"
        )

    # Output length equals the number of distinct valid IDs in the input
    expected_unique_valid = list(dict.fromkeys(valid_ids))  # preserves order, deduplicates
    assert result == expected_unique_valid, (
        f"Expected {expected_unique_valid}, got {result}"
    )

import json
import logging
import os
import tempfile

import pytest

from backend.book_parser import parse_active_books


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _write_tmp(content: bytes) -> str:
    """Write *content* to a named temp file and return its path."""
    fd, path = tempfile.mkstemp(suffix=".json")
    try:
        os.write(fd, content)
    finally:
        os.close(fd)
    return path


# ---------------------------------------------------------------------------
# Task 2.4 — specific-path unit tests (Requirements 1.4, 1.5)
# ---------------------------------------------------------------------------

class TestParseActiveBooksFilePaths:
    """Tests for file-level error paths (Requirement 1.5)."""

    def test_missing_file_returns_empty_list(self):
        """parse_active_books returns [] when the file does not exist."""
        result = parse_active_books("/tmp/this_file_does_not_exist_xyzzy.json")
        assert result == []

    def test_malformed_json_returns_empty_list(self):
        """parse_active_books returns [] on JSONDecodeError (Req 1.5)."""
        path = _write_tmp(b"{not valid json}")
        try:
            result = parse_active_books(path)
        finally:
            os.unlink(path)
        assert result == []

    def test_books_key_absent_returns_empty_list(self):
        """parse_active_books returns [] when the 'books' key is missing."""
        payload = json.dumps({"other_key": ["12345"]}).encode()
        path = _write_tmp(payload)
        try:
            result = parse_active_books(path)
        finally:
            os.unlink(path)
        assert result == []

    def test_books_is_not_a_list_returns_empty_list(self):
        """parse_active_books returns [] when 'books' is not a list."""
        for bad_value in (None, 42, "12345", {"nested": True}):
            payload = json.dumps({"books": bad_value}).encode()
            path = _write_tmp(payload)
            try:
                result = parse_active_books(path)
            finally:
                os.unlink(path)
            assert result == [], f"Expected [] for books={bad_value!r}, got {result}"


class TestParseActiveBooksWarnings:
    """Tests for warning-count accuracy on mixed valid/invalid entries (Req 1.4)."""

    def test_no_warnings_for_all_valid_entries(self, caplog):
        """Zero warnings emitted when all Book_IDs are valid."""
        payload = json.dumps({"books": ["12345", "67890", "00000"]}).encode()
        path = _write_tmp(payload)
        try:
            with caplog.at_level(logging.WARNING, logger="backend.book_parser"):
                result = parse_active_books(path)
        finally:
            os.unlink(path)
        assert result == ["12345", "67890", "00000"]
        assert len(caplog.records) == 0

    def test_exactly_one_warning_for_one_invalid_entry(self, caplog):
        """Exactly one warning is emitted for one invalid Book_ID."""
        payload = json.dumps({"books": ["12345", "BADID", "67890"]}).encode()
        path = _write_tmp(payload)
        try:
            with caplog.at_level(logging.WARNING, logger="backend.book_parser"):
                result = parse_active_books(path)
        finally:
            os.unlink(path)
        assert result == ["12345", "67890"]
        assert len(caplog.records) == 1
        assert "BADID" in caplog.records[0].message

    def test_warning_count_matches_invalid_entry_count(self, caplog):
        """Warning count equals exactly the number of invalid Book_IDs."""
        valid_ids = ["11111", "22222", "33333"]
        invalid_ids = ["abc", "1234", "123456", ""]   # 4 invalid entries
        mixed = valid_ids + invalid_ids
        payload = json.dumps({"books": mixed}).encode()
        path = _write_tmp(payload)
        try:
            with caplog.at_level(logging.WARNING, logger="backend.book_parser"):
                result = parse_active_books(path)
        finally:
            os.unlink(path)
        assert result == valid_ids
        assert len(caplog.records) == len(invalid_ids)

    def test_duplicate_valid_entries_do_not_produce_warnings(self, caplog):
        """Duplicate valid Book_IDs are silently deduplicated — no warnings."""
        payload = json.dumps({"books": ["12345", "12345", "67890", "67890"]}).encode()
        path = _write_tmp(payload)
        try:
            with caplog.at_level(logging.WARNING, logger="backend.book_parser"):
                result = parse_active_books(path)
        finally:
            os.unlink(path)
        assert result == ["12345", "67890"]
        assert len(caplog.records) == 0

    def test_non_string_entries_each_produce_a_warning(self, caplog):
        """Non-string entries (ints, None, lists) each count as one invalid entry."""
        non_strings = [123, None, ["12345"]]  # 3 non-string invalid entries
        payload = json.dumps({"books": ["12345"] + non_strings}).encode()
        path = _write_tmp(payload)
        try:
            with caplog.at_level(logging.WARNING, logger="backend.book_parser"):
                result = parse_active_books(path)
        finally:
            os.unlink(path)
        assert result == ["12345"]
        assert len(caplog.records) == len(non_strings)
