"""
Key management utility for the Secure RFID Library Kiosk.

Task 9.1: generate_keypair(output_dir) - writes kiosk_private.pem (mode 600)
and kiosk_public.pem to the specified directory.

Task 9.2: register_kiosk(public_key_path, reader_id, backend_url) - reads the
public key and POSTs to the backend registration endpoint.
"""

import argparse
import os

import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)


def generate_keypair(output_dir: str) -> tuple[str, str]:
    """Generate an Ed25519 key pair and write both keys to output_dir.

    Writes:
      - kiosk_private.pem  (PEM, PKCS8, no encryption) with permissions 0o600
      - kiosk_public.pem   (PEM, SubjectPublicKeyInfo) with default permissions

    Returns:
        (private_key_path, public_key_path)

    Requirements: 5.1, 5.7, 5.8
    """
    private_key: Ed25519PrivateKey = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_pem: bytes = private_key.private_bytes(
        encoding=Encoding.PEM,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=NoEncryption(),
    )

    public_pem: bytes = public_key.public_bytes(
        encoding=Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo,
    )

    private_key_path = os.path.join(output_dir, "kiosk_private.pem")
    public_key_path = os.path.join(output_dir, "kiosk_public.pem")

    with open(private_key_path, "wb") as f:
        f.write(private_pem)
    # Restrict private key to owner read/write only immediately after writing.
    os.chmod(private_key_path, 0o600)

    with open(public_key_path, "wb") as f:
        f.write(public_pem)

    return private_key_path, public_key_path


def register_kiosk(public_key_path: str, reader_id: str, backend_url: str) -> dict:
    """Read the public key PEM and register the kiosk with the backend.

    POSTs to {backend_url}/api/kiosks/register with JSON body:
        {"reader_id": reader_id, "public_key": "<pem content>"}

    Prints a human-readable result:
        - "Registered successfully" on HTTP 201
        - "Conflict: reader_id already registered" on HTTP 409
        - "Error: <status_code>" for any other status

    Returns:
        The parsed JSON response dict (or an empty dict if the response has
        no JSON body).

    Requirements: 5.2
    """
    with open(public_key_path, "r") as f:
        public_key_pem = f.read()

    url = f"{backend_url.rstrip('/')}/api/kiosks/register"
    payload = {"reader_id": reader_id, "public_key": public_key_pem}

    response = requests.post(url, json=payload)

    if response.status_code == 201:
        print("Registered successfully")
    elif response.status_code == 409:
        print("Conflict: reader_id already registered")
    else:
        print(f"Error: {response.status_code}")

    try:
        return response.json()
    except Exception:
        return {}


def main() -> None:
    """CLI entry point for key management operations."""
    parser = argparse.ArgumentParser(
        description="Manage Ed25519 keys for the Secure RFID Library Kiosk."
    )

    parser.add_argument(
        "--generate",
        action="store_true",
        help="Generate a new Ed25519 key pair.",
    )
    parser.add_argument(
        "--output-dir",
        default=".",
        help="Directory to write generated keys (default: current directory).",
    )
    parser.add_argument(
        "--register",
        action="store_true",
        help="Register this kiosk's public key with the backend.",
    )
    parser.add_argument(
        "--public-key",
        default="kiosk_public.pem",
        help="Path to kiosk_public.pem (default: kiosk_public.pem).",
    )
    parser.add_argument(
        "--backend-url",
        default="http://localhost:8000",
        help="Backend base URL (default: http://localhost:8000).",
    )
    parser.add_argument(
        "--reader-id",
        help="Kiosk reader ID (required when --register is used).",
    )

    args = parser.parse_args()

    if args.generate:
        private_path, public_path = generate_keypair(args.output_dir)
        print(f"Private key: {private_path}")
        print(f"Public key:  {public_path}")

    if args.register:
        if not args.reader_id:
            parser.error("--reader-id is required when --register is used.")
        register_kiosk(
            public_key_path=args.public_key,
            reader_id=args.reader_id,
            backend_url=args.backend_url,
        )


if __name__ == "__main__":
    main()
