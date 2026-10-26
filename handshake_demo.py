"""Run a local handshake smoke test using the project's existing PEM key files.

This runs both handshake roles over a local socket pair. It does not transfer a
file and does not replace the plaintext client.py/server.py programs yet.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from getpass import getpass
from pathlib import Path
import socket

from handshake import (
    HandshakeError,
    client_handshake,
    load_private_key,
    load_public_key,
    public_keys_match,
    server_handshake,
)

ROOT = Path(__file__).resolve().parent
KEYS = ROOT / "keys"


def main() -> int:
    required = [
        KEYS / "server_private.pem",
        KEYS / "server_public.pem",
        KEYS / "client_private.pem",
        KEYS / "client_public.pem",
    ]
    missing = [path for path in required if not path.is_file()]
    if missing:
        print("Required key files are missing:")
        for path in missing:
            print(f"  {path}")
        print("Generate the keys with your existing keygen.py first.")
        return 1

    print("Local authenticated-handshake test")
    print("Passphrases are read locally and are not printed or saved by this script.")
    server_password = getpass("Server private-key passphrase: ")
    client_password = getpass("Client private-key passphrase: ")

    try:
        server_private = load_private_key(KEYS / "server_private.pem", server_password)
        client_private = load_private_key(KEYS / "client_private.pem", client_password)
        server_public = load_public_key(KEYS / "server_public.pem")
        client_public = load_public_key(KEYS / "client_public.pem")

        if not public_keys_match(server_private, server_public):
            raise HandshakeError("server private key does not match server public key")
        if not public_keys_match(client_private, client_public):
            raise HandshakeError("client private key does not match client public key")

        client_sock, server_sock = socket.socketpair()
        client_sock.settimeout(10)
        server_sock.settimeout(10)
        with client_sock, server_sock, ThreadPoolExecutor(max_workers=1) as pool:
            server_future = pool.submit(server_handshake, server_sock, server_private, client_public)
            client_keys = client_handshake(client_sock, server_public, client_private)
            server_keys = server_future.result(timeout=12)

        if client_keys.encryption_key != server_keys.encryption_key:
            raise HandshakeError("client/server encryption keys differ")
        if client_keys.mac_key != server_keys.mac_key:
            raise HandshakeError("client/server MAC keys differ")
        if client_keys.nonce_server != server_keys.nonce_server:
            raise HandshakeError("client/server server nonces differ")
        if client_keys.nonce_client != server_keys.nonce_client:
            raise HandshakeError("client/server client nonces differ")

    except (HandshakeError, OSError, TimeoutError, ValueError) as exc:
        print(f"Handshake test FAILED: {exc}")
        return 1

    print("\nHandshake test PASSED.")
    print("  RSA-OAEP session-secret encryption: OK")
    print("  RSA-PSS client signature verification: OK")
    print("  HKDF-SHA256 key agreement: OK")
    print("  Server Finished HMAC verification: OK")
    print("  Client/server derived keys match: OK")
    print("No derived key material was displayed.")
    print("Note: this is a local handshake test; file transfer is not yet using it.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
