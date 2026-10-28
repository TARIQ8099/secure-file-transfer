"""Secure-mode receiver for the educational secure file-transfer project."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import logging
import os
import re
import socket
import uuid
from getpass import getpass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import rsa

from handshake import (
    HandshakeError,
    load_private_key,
    load_public_key,
    public_keys_match,
    server_handshake,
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
DEFAULT_MAX_FILE_SIZE = 1024 * 1024 * 1024  # 1 GiB
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
# ":" also blocks drive-relative names such as "D:evil.txt", which escape the output folder.
WINDOWS_BAD_CHARS = set('<>:"|?*')

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
LOG = logging.getLogger("secure-file-transfer-server")


def _json_bytes(value: dict[str, Any]) -> bytes:
    try:
        encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ProtocolError(f"could not encode JSON message: {exc}") from exc
    if len(encoded) > MAX_PLAINTEXT_SIZE:
        raise ProtocolError("JSON message exceeds the record size limit")
    return encoded


def _parse_json(data: bytes) -> dict[str, Any]:
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("metadata is not valid JSON") from exc
    if not isinstance(value, dict):
        raise ProtocolError("metadata must be a JSON object")
    return value


def validate_metadata(metadata: dict[str, Any], max_file_size: int) -> tuple[str, int, str]:
    filename = metadata.get("file_name")
    size = metadata.get("size")
    digest = metadata.get("sha256")

    if not isinstance(filename, str) or not filename or len(filename) > 255:
        raise ValueError("invalid file name")
    if filename in {".", ".."} or "/" in filename or "\\" in filename:
        raise ValueError("file name must not contain a path")
    if WINDOWS_BAD_CHARS & set(filename):
        raise ValueError("file name contains a character Windows does not allow")
    if os.name == "nt" and os.path.isreserved(filename):
        raise ValueError("file name is reserved on Windows")
    if any(ord(character) < 32 for character in filename):
        raise ValueError("file name contains control characters")
    if type(size) is not int or size < 0 or size > max_file_size:
        raise ValueError(f"file size must be between 0 and {max_file_size} bytes")
    if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
        raise ValueError("invalid SHA-256 value")
    return filename, size, digest.lower()


def choose_destination(output_dir: Path, filename: str) -> Path:
    candidate = output_dir / filename
    if not candidate.exists():
        return candidate
    original = Path(filename)
    index = 1
    while True:
        candidate = output_dir / f"{original.stem} ({index}){original.suffix}"
        if not candidate.exists():
            return candidate
        index += 1


def _send_error(channel: SecureChannel, message: str) -> None:
    """Send a generic encrypted error if the authenticated channel is usable."""
    try:
        channel.send_record(RECORD_ERROR, _json_bytes({"status": "error", "message": message}))
    except (OSError, ProtocolError, SecureRecordError, ValueError):
        pass


def handle_client(
    conn: socket.socket,
    address,
    output_dir: str | Path,
    server_private_key: rsa.RSAPrivateKey,
    trusted_client_public_key: rsa.RSAPublicKey,
    max_file_size: int = DEFAULT_MAX_FILE_SIZE,
) -> None:
    """Run handshake and receive one authenticated file over a TCP connection."""
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    temp_path: Path | None = None
    channel: SecureChannel | None = None

    try:
        keys = server_handshake(conn, server_private_key, trusted_client_public_key)
        channel = SecureChannel(
            conn,
            keys.encryption_key,
            keys.mac_key,
            send_direction=SERVER_TO_CLIENT,
            receive_direction=CLIENT_TO_SERVER,
        )

        record = channel.receive_record()
        if record.record_type != RECORD_METADATA:
            raise ValueError("first secure record must contain file metadata")
        metadata = _parse_json(record.plaintext)
        filename, expected_size, expected_digest = validate_metadata(metadata, max_file_size)
        destination = choose_destination(output_path, filename)
        if destination.resolve().parent != output_path.resolve():
            raise ValueError("file name must not contain a path")

        temp_path = output_path / f".{uuid.uuid4().hex}.part"
        channel.send_record(
            RECORD_RESPONSE,
            _json_bytes({"status": "ready", "message": "metadata accepted"}),
        )

        digest = hashlib.sha256()
        received = 0
        with temp_path.open("xb") as output_file:
            while True:
                incoming = channel.receive_record()
                if incoming.record_type == RECORD_DATA:
                    if not incoming.plaintext:
                        raise ValueError("empty data record is not allowed")
                    if len(incoming.plaintext) > MAX_PLAINTEXT_SIZE:
                        raise ValueError("data record exceeds chunk limit")
                    if received + len(incoming.plaintext) > expected_size:
                        raise ValueError("received more bytes than the announced file size")
                    output_file.write(incoming.plaintext)
                    digest.update(incoming.plaintext)
                    received += len(incoming.plaintext)
                elif incoming.record_type == RECORD_EOF:
                    if incoming.plaintext:
                        raise ValueError("EOF record must have an empty payload")
                    break
                else:
                    raise ValueError("unexpected secure record type during file transfer")

        actual_digest = digest.hexdigest()
        if received != expected_size:
            raise ValueError(
                f"file size mismatch: expected {expected_size}, received {received}"
            )
        if actual_digest != expected_digest:
            raise ValueError("SHA-256 mismatch: received bytes do not match metadata")

        # On the target Windows environment, Path.replace atomically moves the
        # completed temp file to the selected destination on the same volume.
        # Destination naming avoids overwriting pre-existing files in normal use.
        temp_path.replace(destination)
        temp_path = None
        channel.send_record(
            RECORD_RESULT,
            _json_bytes({
                "status": "ok",
                "file_name": destination.name,
                "size": received,
                "sha256": actual_digest,
            }),
        )
        LOG.info(
            "Securely received %s bytes from %s; saved as %s",
            received,
            address,
            destination,
        )
    except (HandshakeError, SecureRecordError, ProtocolError, ValueError, OSError) as exc:
        LOG.warning("Secure transfer from %s rejected/failed: %s", address, exc)
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
        if channel is not None and isinstance(exc, (ValueError, ProtocolError)):
            # Authenticated application-level errors receive an encrypted reply.
            # Record-authentication/sequence failures are only logged and closed.
            _send_error(channel, "The secure transfer was rejected. Check the client and file metadata.")


def run_server(
    host: str,
    port: int,
    output_dir: str | Path,
    server_private_key: rsa.RSAPrivateKey,
    trusted_client_public_key: rsa.RSAPublicKey,
    max_file_size: int = DEFAULT_MAX_FILE_SIZE,
) -> None:
    if not ipaddress.ip_address(host).is_loopback:
        raise ValueError("this educational server is restricted to a loopback address")
    if not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    if max_file_size < 0:
        raise ValueError("maximum file size must not be negative")

    Path(output_dir).mkdir(parents=True, exist_ok=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
        listener.listen(5)
        LOG.info("Secure-mode server listening on %s:%s", host, port)
        LOG.info("Received files will be saved in: %s", Path(output_dir).resolve())
        LOG.warning("Educational custom protocol; loopback testing only, not a TLS replacement")
        while True:
            try:
                conn, address = listener.accept()
            except KeyboardInterrupt:
                LOG.info("Secure server stopped by user")
                break
            with conn:
                conn.settimeout(120.0)
                handle_client(
                    conn, address, output_dir, server_private_key,
                    trusted_client_public_key, max_file_size,
                )


def main() -> None:
    parser = argparse.ArgumentParser(description="Receive files using the project's secure mode")
    parser.add_argument("--host", default=DEFAULT_HOST, help="bind host (loopback only)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="TCP port (default: 5002)")
    parser.add_argument("--output-dir", default="received_files", help="file destination folder")
    parser.add_argument(
        "--max-file-size", type=int, default=DEFAULT_MAX_FILE_SIZE,
        help="maximum accepted file size in bytes (default: 1 GiB)",
    )
    args = parser.parse_args()
    if not ipaddress.ip_address(args.host).is_loopback:
        parser.error("only a loopback bind address is allowed in this educational version")
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if args.max_file_size < 0:
        parser.error("--max-file-size must not be negative")

    try:
        server_password = getpass("Server private-key passphrase: ")
        server_private = load_private_key(KEY_DIR / "server_private.pem", server_password)
        trusted_client = load_public_key(KEY_DIR / "client_public.pem")
        server_public = load_public_key(KEY_DIR / "server_public.pem")
        if not public_keys_match(server_private, server_public):
            parser.exit(1, "Server private/public key files do not match.\n")
        run_server(
            args.host, args.port, args.output_dir, server_private,
            trusted_client, args.max_file_size,
        )
    except (OSError, ValueError, HandshakeError) as exc:
        parser.exit(1, f"Could not start secure server: {exc}\n")


if __name__ == "__main__":
    main()
