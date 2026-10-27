"""Secure-mode sender for the educational secure file-transfer project."""

from __future__ import annotations

import argparse
import hashlib
import json
import socket
from getpass import getpass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import rsa

from handshake import (
    HandshakeError,
    client_handshake,
    load_private_key,
    load_public_key,
)
from protocol import ProtocolError
from secure_records import (
    CLIENT_TO_SERVER,
    SERVER_TO_CLIENT,
    MAX_PLAINTEXT_SIZE,
    RECORD_DATA,
    RECORD_EOF,
    RECORD_ERROR,
    RECORD_METADATA,
    RECORD_RESPONSE,
    RECORD_RESULT,
    SecureChannel,
    SecureRecordError,
)

PROJECT_DIR = Path(__file__).resolve().parent
KEY_DIR = PROJECT_DIR / "keys"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5002
CHUNK_SIZE = MAX_PLAINTEXT_SIZE


def _json_bytes(value: dict[str, Any]) -> bytes:
    try:
        encoded = json.dumps(
            value, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ProtocolError(f"could not encode JSON message: {exc}") from exc
    if len(encoded) > CHUNK_SIZE:
        raise ProtocolError("JSON message exceeds the record size limit")
    return encoded


def _parse_json(data: bytes) -> dict[str, Any]:
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("server returned malformed JSON") from exc
    if not isinstance(value, dict):
        raise ProtocolError("server response must be a JSON object")
    return value


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def send_file(
    file_path: str | Path,
    host: str,
    port: int,
    server_public_key: rsa.RSAPublicKey,
    client_private_key: rsa.RSAPrivateKey,
    timeout: float = 120.0,
) -> dict[str, Any]:
    """Send one file using the authenticated handshake and secure records."""
    source_path = Path(file_path)
    if not source_path.is_file():
        raise FileNotFoundError(f"file not found: {source_path}")

    file_size = source_path.stat().st_size
    metadata = {
        "file_name": source_path.name,
        "size": file_size,
        "sha256": sha256_file(source_path),
    }

    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        keys = client_handshake(sock, server_public_key, client_private_key)
        channel = SecureChannel(
            sock,
            keys.encryption_key,
            keys.mac_key,
            send_direction=CLIENT_TO_SERVER,
            receive_direction=SERVER_TO_CLIENT,
        )

        channel.send_record(RECORD_METADATA, _json_bytes(metadata))
        ready = channel.receive_record()
        if ready.record_type == RECORD_ERROR:
            message = _parse_json(ready.plaintext).get("message", "server rejected metadata")
            raise ProtocolError(str(message))
        if ready.record_type != RECORD_RESPONSE:
            raise ProtocolError("expected secure server readiness response")
        ready_message = _parse_json(ready.plaintext)
        if ready_message.get("status") != "ready":
            raise ProtocolError("server did not accept file metadata")

        sent = 0
        with source_path.open("rb") as source:
            while True:
                chunk = source.read(CHUNK_SIZE)
                if not chunk:
                    break
                channel.send_record(RECORD_DATA, chunk)
                sent += len(chunk)

        if sent != file_size:
            raise ProtocolError(
                f"source file changed during transfer (expected {file_size} bytes, read {sent})"
            )

        channel.send_record(RECORD_EOF, b"")
        response = channel.receive_record()
        message = _parse_json(response.plaintext)
        if response.record_type == RECORD_ERROR:
            raise ProtocolError(str(message.get("message", "secure transfer rejected")))
        if response.record_type != RECORD_RESULT or message.get("status") != "ok":
            raise ProtocolError("server returned an invalid transfer result")
        return message


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Send a file using the project's authenticated secure mode"
    )
    parser.add_argument("file", help="path to the file to send")
    parser.add_argument("--host", default=DEFAULT_HOST, help="server host (default: loopback)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="server port (default: 5002)")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be in the range 1..65535")

    try:
        server_public = load_public_key(KEY_DIR / "server_public.pem")
        client_password = getpass("Client private-key passphrase: ")
        client_private = load_private_key(KEY_DIR / "client_private.pem", client_password)
        result = send_file(
            args.file, args.host, args.port, server_public, client_private
        )
    except (OSError, ValueError, HandshakeError, ProtocolError, SecureRecordError) as exc:
        parser.exit(1, f"Secure transfer failed: {exc}\n")

    print("Secure transfer completed successfully.")
    print(f"Saved as: {result['file_name']}")
    print(f"Size: {result['size']} bytes")
    print(f"SHA-256: {result['sha256']}")
    print("Handshake verified and file records were encrypted and authenticated.")


if __name__ == "__main__":
    main()
