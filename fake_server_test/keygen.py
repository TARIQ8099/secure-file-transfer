from __future__ import annotations

import argparse
import hashlib
from getpass import getpass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


PROJECT_DIR = Path(__file__).resolve().parent
KEY_DIR = PROJECT_DIR / "keys"

KEY_FILES = [
    KEY_DIR / "server_private.pem",
    KEY_DIR / "server_public.pem",
    KEY_DIR / "client_private.pem",
    KEY_DIR / "client_public.pem",
]


def read_passphrase(identity: str) -> str:
    """Request a confirmed, non-trivial private-key passphrase."""
    for _ in range(3):
        password = getpass(
            f"Enter a passphrase for the {identity} private key "
            "(at least 12 characters): "
        )

        if len(password) < 12:
            print("Passphrase must contain at least 12 characters.")
            continue

        confirmation = getpass("Confirm passphrase: ")

        if password != confirmation:
            print("Passphrases do not match. Try again.")
            continue

        return password

    raise SystemExit("Too many unsuccessful attempts.")


def generate_key_pair(identity: str, password: str) -> None:
    """Generate an RSA-3072 key pair and save its PEM files."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072,
    )

    public_key = private_key.public_key()

    encrypted_private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            password.encode("utf-8")
        ),
    )

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # Verify that the encrypted private key can be loaded again.
    loaded_private_key = serialization.load_pem_private_key(
        encrypted_private_pem,
        password=password.encode("utf-8"),
    )

    if (
        loaded_private_key.public_key().public_numbers()
        != public_key.public_numbers()
    ):
        raise RuntimeError(f"{identity} key-pair verification failed.")

    private_path = KEY_DIR / f"{identity}_private.pem"
    public_path = KEY_DIR / f"{identity}_public.pem"

    private_path.write_bytes(encrypted_private_pem)
    public_path.write_bytes(public_pem)

    public_der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fingerprint = hashlib.sha256(public_der).hexdigest()

    print(f"\n{identity.capitalize()} key pair generated successfully.")
    print(f"  Private key: {private_path.relative_to(PROJECT_DIR)}")
    print(f"  Public key:  {public_path.relative_to(PROJECT_DIR)}")
    print(f"  RSA size:    {public_key.key_size} bits")
    print(f"  SHA-256 public-key fingerprint: {fingerprint}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate RSA-3072 keys for the file-transfer project."
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Replace existing key files. This invalidates the old key pairs.",
    )
    args = parser.parse_args()

    KEY_DIR.mkdir(parents=True, exist_ok=True)

    existing_files = [path for path in KEY_FILES if path.exists()]

    if existing_files and not args.force:
        print("Refusing to overwrite existing key files:")
        for path in existing_files:
            print(f"  {path.relative_to(PROJECT_DIR)}")
        print("Back up existing keys before deliberately replacing them.")
        print("Use --force only when you intend to rotate all existing keys.")
        return 2

    print("Secure File Transfer System — RSA key generation")
    print("Private-key files will be encrypted with your passphrases.")
    print("Do not share your passphrases or private-key files.")

    server_password = read_passphrase("server")
    client_password = read_passphrase("client")

    generate_key_pair("server", server_password)
    generate_key_pair("client", client_password)

    print("\nKey generation and verification completed.")
    print("Keep both private-key passphrases safe.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
