"""
Integration tests for the active_books.json polling timing SLA.

Covers:
  - A change to active_books.json must propagate to the cached QR payload within 2 seconds.

Requirements: 1.1, 1.2
"""

import asyncio
import json
import os
import time

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)

import backend.signing_service as svc


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _write_active_books(path: str, books: list[str]) -> None:
    data = {
        "time_window": int(time.time()) // 5,
        "timestamp": int(time.time()),
        "books": books,
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f)


def _make_signing_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_payload_appears_within_2_seconds(tmp_path):
    """Writing a valid active_books.json causes a cached payload to appear within 2 s."""
    active_books_path = str(tmp_path / "active_books.json")
    _write_active_books(active_books_path, ["12345"])

    private_key = _make_signing_key()
    reader_id = "kiosk-poll-test"

    async def _run():
        # Reset module-level state so a stale cached payload doesn't interfere
        async with svc._payload_lock:
            svc._cached_payload = None
        svc._consecutive_failures = 0

        # Start the polling loop as a background task
        task = asyncio.create_task(
            svc.polling_loop(active_books_path, private_key, reader_id)
        )

        try:
            deadline = time.monotonic() + 2.0
            payload = None
            while time.monotonic() < deadline:
                payload = await svc.get_cached_payload()
                if payload is not None:
                    break
                await asyncio.sleep(0.05)

            assert payload is not None, (
                "Cached payload did not appear within 2 seconds after writing active_books.json"
            )
            assert payload["reader_id"] == reader_id
            assert "12345" in payload["items"]
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    asyncio.run(_run())
