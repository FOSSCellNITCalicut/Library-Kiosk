"""
Smoke tests for static configuration correctness.

Covers:
  - POLL_INTERVAL constant is at most 1.0 second (Requirement 1.8)
  - Private key file written by generate_keypair() has file mode 0o600 (Requirement 5.1)
"""

import os
import stat


def test_poll_interval_at_most_1_second():
    """POLL_INTERVAL must be <= 1.0 second."""
    from backend.signing_service import POLL_INTERVAL

    assert POLL_INTERVAL <= 1.0, (
        f"POLL_INTERVAL is {POLL_INTERVAL}s, must be <= 1.0s (Requirement 1.8)"
    )


def test_private_key_file_mode_600(tmp_path):
    """generate_keypair() must write kiosk_private.pem with mode 0o600."""
    from scripts.manage_keys import generate_keypair

    private_key_path, _public_key_path = generate_keypair(str(tmp_path))

    mode = stat.S_IMODE(os.stat(private_key_path).st_mode)
    assert mode == 0o600, (
        f"kiosk_private.pem has mode {oct(mode)}, expected 0o600 (Requirement 5.1)"
    )
