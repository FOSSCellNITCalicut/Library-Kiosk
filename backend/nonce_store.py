"""
Nonce store for replay attack prevention.

Tracks recently used nonces with TTL-based expiry. Used by the backend to
ensure each QR payload nonce is accepted at most once.
"""

import time


class NonceStoreFullError(Exception):
    """Raised when the nonce store is at capacity with no expired entries to evict."""


class NonceStore:
    """
    In-memory nonce store backed by a dict mapping nonce -> expires_at.

    Eviction is triggered lazily when the store exceeds 10,000 entries.
    If the store is still at capacity after eviction, NonceStoreFullError is raised.
    """

    _CAPACITY = 10_000

    def __init__(self) -> None:
        self._store: dict[str, float] = {}

    def record(self, nonce: str, ttl: float = 60) -> None:
        """
        Record a nonce with the given time-to-live (seconds).

        If the store size exceeds the capacity limit, expired entries are evicted
        first. If still over capacity after eviction, NonceStoreFullError is raised.

        Args:
            nonce: The nonce string to record.
            ttl: Seconds until this nonce expires (default 60).

        Raises:
            NonceStoreFullError: When the store is at capacity with no expired
                entries available to evict.
        """
        if len(self._store) > self._CAPACITY:
            self.evict_expired()
            if len(self._store) > self._CAPACITY:
                raise NonceStoreFullError(
                    f"Nonce store is at capacity ({self._CAPACITY} entries) "
                    "with no expired entries to evict."
                )

        self._store[nonce] = time.time() + ttl

    def contains(self, nonce: str) -> bool:
        """
        Return True if the nonce is present and has not yet expired.

        Args:
            nonce: The nonce string to check.

        Returns:
            True if the nonce exists and expires_at > current time, False otherwise.
        """
        expires_at = self._store.get(nonce)
        if expires_at is None:
            return False
        return time.time() < expires_at

    def evict_expired(self) -> None:
        """Remove all entries whose expires_at is at or before the current time."""
        now = time.time()
        expired_keys = [
            nonce for nonce, expires_at in self._store.items() if expires_at <= now
        ]
        for key in expired_keys:
            del self._store[key]
