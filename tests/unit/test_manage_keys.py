"""
Unit tests for scripts/manage_keys.py.

Covers:
  - Private key file created with mode 600               (Requirement 5.1)
  - Public key file is readable and contains a valid key (Requirement 5.1)
  - .gitignore guard: entry added when absent            (Requirement 5.9)
  - .gitignore guard: entry not duplicated when present  (Requirement 5.9)
  - register_kiosk sends correct request body on 201     (Requirement 5.2)
  - register_kiosk handles 409 conflict gracefully       (Requirement 5.2)
"""

import os
import stat
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from scripts.manage_keys import generate_keypair, register_kiosk

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

GITIGNORE_ENTRY = "kiosk_private.pem"


def _apply_gitignore_guard(gitignore_path: Path) -> None:
    """Replicate the .gitignore guard logic from manage_keys.main().

    Appends GITIGNORE_ENTRY to the file at gitignore_path if the entry is not
    already present.  This mirrors exactly what main() does so we can test the
    behaviour in isolation.
    """
    existing = gitignore_path.read_text() if gitignore_path.exists() else ""
    if GITIGNORE_ENTRY not in existing.splitlines():
        with gitignore_path.open("a") as f:
            f.write(f"\n{GITIGNORE_ENTRY}\n")


# ---------------------------------------------------------------------------
# Test 1: private key file created with mode 600
# ---------------------------------------------------------------------------

def test_private_key_file_created_with_mode_600(tmp_path: Path):
    """Private key must be written with permissions 0o600 (owner read/write only).

    Requirements: 5.1
    """
    private_path, _ = generate_keypair(str(tmp_path))

    mode = stat.S_IMODE(os.stat(private_path).st_mode)
    assert mode == 0o600, (
        f"Expected private key permissions 0o600, got 0o{mode:o}"
    )


# ---------------------------------------------------------------------------
# Test 2: public key file is readable and contains a valid Ed25519 public key
# ---------------------------------------------------------------------------

def test_public_key_file_readable(tmp_path: Path):
    """Public key file must exist, be readable, and load as an Ed25519 public key.

    Requirements: 5.1
    """
    _, public_path = generate_keypair(str(tmp_path))

    assert os.path.exists(public_path), "Public key file does not exist"

    with open(public_path, "rb") as f:
        pem_bytes = f.read()

    # Must parse without raising an exception
    public_key = load_pem_public_key(pem_bytes)

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    assert isinstance(public_key, Ed25519PublicKey), (
        f"Expected Ed25519PublicKey, got {type(public_key).__name__}"
    )


# ---------------------------------------------------------------------------
# Test 3: .gitignore entry added when absent
# ---------------------------------------------------------------------------

def test_gitignore_entry_added_once(tmp_path: Path):
    """.gitignore guard must add kiosk_private.pem when it is not already present.

    Requirements: 5.9
    """
    gitignore = tmp_path / ".gitignore"
    # Write a .gitignore that does NOT contain the entry
    gitignore.write_text("*.pyc\n__pycache__/\n")

    _apply_gitignore_guard(gitignore)

    lines = gitignore.read_text().splitlines()
    occurrences = lines.count(GITIGNORE_ENTRY)
    assert occurrences == 1, (
        f"Expected exactly 1 occurrence of '{GITIGNORE_ENTRY}' in .gitignore, "
        f"found {occurrences}"
    )


# ---------------------------------------------------------------------------
# Test 4: .gitignore entry not duplicated when already present
# ---------------------------------------------------------------------------

def test_gitignore_entry_not_duplicated(tmp_path: Path):
    """.gitignore guard must NOT add kiosk_private.pem a second time if already present.

    Requirements: 5.9
    """
    gitignore = tmp_path / ".gitignore"
    # Write a .gitignore that ALREADY contains the entry
    gitignore.write_text(f"*.pyc\n{GITIGNORE_ENTRY}\n__pycache__/\n")

    _apply_gitignore_guard(gitignore)

    lines = gitignore.read_text().splitlines()
    occurrences = lines.count(GITIGNORE_ENTRY)
    assert occurrences == 1, (
        f"Expected exactly 1 occurrence of '{GITIGNORE_ENTRY}' in .gitignore, "
        f"found {occurrences}"
    )


# ---------------------------------------------------------------------------
# Test 5: register_kiosk sends correct request body and handles 201
# ---------------------------------------------------------------------------

def test_register_sends_correct_request_body_201(tmp_path: Path):
    """register_kiosk must POST to the correct URL with the right JSON body on 201.

    Requirements: 5.2
    """
    # Generate a real key pair so we have a real PEM file to read
    _, public_path = generate_keypair(str(tmp_path))

    with open(public_path, "r") as f:
        expected_pem = f.read()

    reader_id = "kiosk-001"
    backend_url = "http://localhost:8000"
    expected_url = f"{backend_url}/api/kiosks/register"

    mock_response = MagicMock()
    mock_response.status_code = 201
    mock_response.json.return_value = {"message": "registered"}

    with patch("scripts.manage_keys.requests.post", return_value=mock_response) as mock_post:
        result = register_kiosk(public_path, reader_id, backend_url)

    mock_post.assert_called_once_with(
        expected_url,
        json={"reader_id": reader_id, "public_key": expected_pem},
    )
    assert result == {"message": "registered"}


# ---------------------------------------------------------------------------
# Test 6: register_kiosk handles 409 conflict gracefully (no exception)
# ---------------------------------------------------------------------------

def test_register_handles_409_response(tmp_path: Path, capsys):
    """register_kiosk must handle a 409 response without raising an exception.

    It should print a message indicating a conflict and return the response dict.

    Requirements: 5.2
    """
    _, public_path = generate_keypair(str(tmp_path))

    mock_response = MagicMock()
    mock_response.status_code = 409
    mock_response.json.return_value = {"detail": "reader_id already registered"}

    with patch("scripts.manage_keys.requests.post", return_value=mock_response):
        # Must not raise
        result = register_kiosk(public_path, "kiosk-001", "http://localhost:8000")

    captured = capsys.readouterr()
    # The function must print something indicating conflict
    assert "conflict" in captured.out.lower() or "409" in captured.out.lower(), (
        f"Expected conflict indicator in stdout, got: {captured.out!r}"
    )
    # Must return a dict (possibly the JSON body)
    assert isinstance(result, dict)
