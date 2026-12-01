"""
Unit and property tests for the in-memory Nonce Store.

Covers:
  - Property 10: Nonce Replay Prevention
  - Property 11: Nonce Recording on Successful Checkout
  - Property 22: Nonce Store Eviction Before Overflow
"""

import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from backend.nonce_store import NonceStore, NonceStoreFullError


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# A strategy for valid-looking nonce strings (at least 22 chars, URL-safe base64).
nonce_strategy = st.text(
    alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
    min_size=22,
)


# ---------------------------------------------------------------------------
# Unit tests — specific examples
# ---------------------------------------------------------------------------


class TestRecordAndContainsBasics:
    def test_contains_returns_false_for_unknown_nonce(self):
        store = NonceStore()
        assert store.contains("some-unknown-nonce-xxxxxxxx") is False

    def test_contains_returns_true_immediately_after_record(self):
        store = NonceStore()
        store.record("test-nonce-aaaaaaaaaaaaaaaa")
        assert store.contains("test-nonce-aaaaaaaaaaaaaaaa") is True

    def test_contains_returns_false_after_ttl_expires(self):
        store = NonceStore()
        # Record with a very short TTL (already expired)
        store.record("expired-nonce-aaaaaaaaaaaaa", ttl=-1)
        assert store.contains("expired-nonce-aaaaaaaaaaaaa") is False

    def test_different_nonces_are_independent(self):
        store = NonceStore()
        store.record("nonce-aaaaaaaaaaaaaaaaaaaaa")
        assert store.contains("nonce-aaaaaaaaaaaaaaaaaaaaa") is True
        assert store.contains("nonce-bbbbbbbbbbbbbbbbbbbbb") is False

    def test_record_same_nonce_twice_overwrites(self):
        store = NonceStore()
        store.record("nonce-aaaaaaaaaaaaaaaaaaaaa", ttl=-1)
        # Overwrite with a fresh TTL
        store.record("nonce-aaaaaaaaaaaaaaaaaaaaa", ttl=60)
        assert store.contains("nonce-aaaaaaaaaaaaaaaaaaaaa") is True


class TestEvictExpired:
    def test_evict_removes_expired_entries(self):
        store = NonceStore()
        store._store["old-nonce-aaaaaaaaaaaaaaa"] = time.time() - 1  # expired
        store._store["new-nonce-aaaaaaaaaaaaaaa"] = time.time() + 60  # valid

        store.evict_expired()

        assert "old-nonce-aaaaaaaaaaaaaaa" not in store._store
        assert "new-nonce-aaaaaaaaaaaaaaa" in store._store

    def test_evict_does_nothing_when_all_entries_are_fresh(self):
        store = NonceStore()
        store.record("nonce-1-aaaaaaaaaaaaaaaaaaa")
        store.record("nonce-2-aaaaaaaaaaaaaaaaaaa")
        store.evict_expired()
        assert store.contains("nonce-1-aaaaaaaaaaaaaaaaaaa") is True
        assert store.contains("nonce-2-aaaaaaaaaaaaaaaaaaa") is True

    def test_evict_does_nothing_on_empty_store(self):
        store = NonceStore()
        store.evict_expired()  # should not raise
        assert len(store._store) == 0


class TestNonceStoreFullError:
    def test_raises_when_at_capacity_with_no_expired_entries(self):
        store = NonceStore()
        # Fill to exactly 10,001 entries, all with long TTLs
        for i in range(10_001):
            store._store[f"nonce-{i:06d}-aaaaaaaaaaaaa"] = time.time() + 3600
        with pytest.raises(NonceStoreFullError):
            store.record("overflow-nonce-aaaaaaaaaaaaa")

    def test_no_error_when_expired_entries_free_space(self):
        store = NonceStore()
        # Fill to 10,001 entries with expired TTLs
        for i in range(10_001):
            store._store[f"nonce-{i:06d}-aaaaaaaaaaaaa"] = time.time() - 1
        # Should succeed: eviction frees the space
        store.record("new-nonce-aaaaaaaaaaaaaaaaaaa")
        assert store.contains("new-nonce-aaaaaaaaaaaaaaaaaaa") is True

    def test_size_after_eviction_and_record_does_not_exceed_capacity(self):
        store = NonceStore()
        # Half expired, half fresh — total 10,001
        for i in range(5_001):
            store._store[f"expired-{i:06d}-aaaaaaaaaaaa"] = time.time() - 1
        for i in range(5_000):
            store._store[f"fresh--{i:06d}-aaaaaaaaaaaa"] = time.time() + 3600
        store.record("final-nonce-aaaaaaaaaaaaaaaa")
        assert len(store._store) <= NonceStore._CAPACITY


# ---------------------------------------------------------------------------
# Property tests (Hypothesis)
# ---------------------------------------------------------------------------


# Feature: secure-rfid-library-kiosk, Property 10: Nonce Replay Prevention
@settings(max_examples=100)
@given(nonce=st.text(min_size=1))
def test_property_10_nonce_replay_prevention(nonce: str) -> None:
    """
    **Validates: Requirements 4.4**

    For any non-empty nonce string recorded in the store, a subsequent call to
    contains() must return True — confirming the nonce is detected as a replay.
    This mirrors the backend behaviour where a duplicate nonce would trigger a
    409 Conflict response.
    """
    store = NonceStore()
    store.record(nonce, ttl=60)
    # First contains() — nonce is present and unexpired → replay detected
    assert store.contains(nonce) is True


# Feature: secure-rfid-library-kiosk, Property 11: Nonce Recording on Successful Checkout
@settings(max_examples=100)
@given(nonce=nonce_strategy)
def test_property_11_nonce_recorded_with_60s_expiry(nonce: str) -> None:
    """
    For any nonce recorded with the default TTL, the expiry timestamp stored in
    the dict should be within [now+59, now+61] seconds (allowing for a small
    execution time delta).

    Validates: Requirements 4.5
    """
    store = NonceStore()
    before = time.time()
    store.record(nonce)  # default ttl=60
    after = time.time()

    expires_at = store._store[nonce]
    assert before + 59 <= expires_at <= after + 61


# Feature: secure-rfid-library-kiosk, Property 22: Nonce Store Eviction Before Overflow
@settings(max_examples=50)
@given(
    n_expired=st.integers(min_value=1, max_value=500),
    n_fresh=st.integers(min_value=0, max_value=9_500),
)
def test_property_22_eviction_before_overflow(n_expired: int, n_fresh: int) -> None:
    """
    For any Nonce_Store state that exceeds 10,000 total entries and contains at
    least one expired entry, recording a new nonce SHALL first evict all expired
    entries so that the store size after recording is ≤ 10,000.

    Validates: Requirements 8.6
    """
    store = NonceStore()

    # Populate the store so it exceeds capacity (> 10,000)
    total = n_expired + n_fresh
    # Ensure we cross the 10,001 threshold that triggers eviction
    extra = max(0, 10_001 - total)
    n_expired_actual = n_expired + extra  # add extra expired entries

    for i in range(n_expired_actual):
        store._store[f"exp-{i:07d}"] = time.time() - 1  # already expired
    for i in range(n_fresh):
        store._store[f"fresh-{i:07d}"] = time.time() + 3600

    assert len(store._store) > NonceStore._CAPACITY

    store.record("brand-new-nonce-aaaaaaaaa", ttl=60)

    # After eviction + record, all expired entries are gone and total ≤ capacity
    assert len(store._store) <= NonceStore._CAPACITY
    # The new nonce must be present
    assert store.contains("brand-new-nonce-aaaaaaaaa") is True
    # No expired entries remain
    now = time.time()
    for expires_at in store._store.values():
        assert expires_at > now
