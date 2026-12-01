"""
Data models for the Secure RFID Library Kiosk.
"""

from dataclasses import dataclass
from datetime import datetime


@dataclass
class QRPayload:
    """Signed QR payload produced by the Signing Service and verified by the backend."""

    version: int        # Always 1
    reader_id: str      # Kiosk identifier (e.g., "kiosk-01")
    items: list         # Deduplicated 5-digit Book_IDs; may be empty
    issued_at: int      # Unix timestamp (seconds)
    nonce: str          # Base64url string, ≥22 chars (≥16 bytes entropy)
    signature: str      # Base64url Ed25519 signature over canonical JSON

    def __post_init__(self) -> None:
        if len(self.nonce) < 22:
            raise ValueError(
                f"nonce must be at least 22 characters, got {len(self.nonce)}"
            )


@dataclass
class ActiveBooksFile:
    """Representation of the active_books.json file written by rfid.py."""

    time_window: int    # 5-second epoch bucket (current_time // 5)
    timestamp: int      # Unix timestamp of last write
    books: list         # Raw EPC/Book_ID strings from RFID reader


@dataclass
class KioskEntry:
    """Registry entry for a known kiosk and its Ed25519 public key."""

    reader_id: str          # Unique kiosk identifier
    public_key_pem: str     # Ed25519 public key in PEM format
    registered_at: datetime  # Registration timestamp


@dataclass
class NonceEntry:
    """Nonce store entry used for replay prevention."""

    nonce: str          # The base64url nonce string
    expires_at: float   # Unix timestamp after which this entry is eligible for eviction
