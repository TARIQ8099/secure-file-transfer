"""Plain-mode sender for Milestone 1 of the secure file-transfer project.

Use only with the local test server during this milestone. File contents and
metadata are transmitted in plaintext.
"""

from __future__ import annotations

import argparse
import hashlib
import socket
from pathlib import Path

from protocol import ProtocolError, recv_json, send_json

HOST = "127.0.0.1"
PORT = 5001
CHUNK_SIZE = 64 * 1024


def sha256_file(path: Path) -> str:
    """Return the SHA-256 digest of a file without loading it all into memory."""
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def send_file(
    file_path: str | Path,
    host: str = HOST,
    port: int = PORT,
    timeout: float = 30.0,
) -> dict:
    """Send one file and return the server's final result message."""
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
        send_json(sock, metadata)
        response = recv_json(sock)
        if response.get("status") != "ready":
            raise ProtocolError(response.get("message", "server rejected metadata"))

        sent = 0
        with source_path.open("rb") as source:
            while True:
                chunk = source.read(CHUNK_SIZE)
                if not chunk:
                    break
                sock.sendall(chunk)
                sent += len(chunk)

        if sent != file_size:
            raise ProtocolError(
                f"source file changed during transfer (expected {file_size} bytes, read {sent})"
            )

        result = recv_json(sock)
        if result.get("status") != "ok":
            raise ProtocolError(result.get("message", "server reported transfer failure"))
        return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Send one file to the local plain-mode server")
    parser.add_argument("file", help="path of the file to transfer")
    parser.add_argument("--host", default=HOST, help="receiver host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=PORT, help="receiver port (default: 5001)")
    args = parser.parse_args()

    if not 1 <= args.port <= 65535:
        parser.error("--port must be in the range 1..65535")

    try:
        result = send_file(args.file, args.host, args.port)
    except (OSError, ProtocolError) as exc:
        parser.exit(1, f"Transfer failed: {exc}\n")

    print("Transfer completed successfully.")
    print(f"Saved as: {result['file_name']}")
    print(f"Size: {result['size']} bytes")
    print(f"SHA-256: {result['sha256']}")
    print("Note: plain mode has no encryption or authenticated integrity protection.")


if __name__ == "__main__":
    main()
