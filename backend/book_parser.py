"""
Book ID parser for the Secure RFID Library Kiosk.

Reads active_books.json and returns a deduplicated, validated list of Book_IDs.
"""

import json
import logging
import re

logger = logging.getLogger(__name__)

_BOOK_ID_PATTERN = re.compile(r'^\d{5}$')


def parse_active_books(path: str) -> list[str]:
    """Read and parse active_books.json, returning a deduplicated list of valid Book_IDs.

    A valid Book_ID is a 5-digit numeric string matching r'^\\d{5}$'.
    Invalid entries are logged at WARNING level. Duplicates are removed while
    preserving first-seen order. Returns an empty list on any file read or JSON
    parse error (IOError, OSError, JSONDecodeError).

    Args:
        path: Filesystem path to active_books.json.

    Returns:
        Ordered, deduplicated list of valid 5-digit Book_ID strings.
    """
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except (IOError, OSError, json.JSONDecodeError, UnicodeDecodeError):
        return []

    books = data.get('books') if isinstance(data, dict) else None
    if not isinstance(books, list):
        return []

    seen: set[str] = set()
    result: list[str] = []

    for entry in books:
        if not isinstance(entry, str) or not _BOOK_ID_PATTERN.match(entry):
            logger.warning("Invalid Book_ID ignored: %r", entry)
            continue
        if entry not in seen:
            seen.add(entry)
            result.append(entry)

    return result
