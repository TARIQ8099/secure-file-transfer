"""Plain-mode receiver for Milestone 1 of the secure file-transfer project.

The server binds only to 127.0.0.1, so this version is intended for local
loopback experiments. The later secure milestone will add authenticated
cryptographic protection; this plaintext baseline is not secure.
"""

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
from pathlib import Path

from protocol import ProtocolError, recv_exact, recv_json, send_json

HOST = "127.0.0.1"
PORT = 5001
CHUNK_SIZE = 64 * 1024
DEFAULT_MAX_FILE_SIZE = 1024 * 1024 * 1024  # 1 GiB
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
# ":" also blocks drive-relative names such as "D:evil.txt", which escape the output folder.
WINDOWS_BAD_CHARS = set('<>:"|?*')

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
LOG = logging.getLogger("file-transfer-server")


def validate_metadata(metadata: dict, max_file_size: int) -> tuple[str, int, str]:
    """Validate untrusted metadata before creating a destination file."""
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
    """Choose a destination without overwriting an existing received file."""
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


def handle_client(
    conn: socket.socket,
    address,
    output_dir: str | Path,
    max_file_size: int = DEFAULT_MAX_FILE_SIZE,
) -> None:
    """Receive one file from an already accepted TCP connection."""
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None

    try:
        metadata = recv_json(conn)
        filename, expected_size, expected_digest = validate_metadata(
            metadata, max_file_size
        )
        destination = choose_destination(output_path, filename)
        if destination.resolve().parent != output_path.resolve():
            raise ValueError("file name must not contain a path")
        send_json(conn, {"status": "ready", "message": "metadata accepted"})
    except (ProtocolError, ValueError, OSError) as exc:
        LOG.warning("Rejected connection from %s: %s", address, exc)
        try:
            send_json(conn, {"status": "error", "message": str(exc)})
        except (ProtocolError, OSError):
            pass
        return

    temporary_path = output_path / f".{uuid.uuid4().hex}.part"
    digest = hashlib.sha256()
    received = 0

    try:
        with temporary_path.open("xb") as output_file:
            while received < expected_size:
                amount = min(CHUNK_SIZE, expected_size - received)
                chunk = recv_exact(conn, amount)
                output_file.write(chunk)
                digest.update(chunk)
                received += len(chunk)

        actual_digest = digest.hexdigest()
        if actual_digest != expected_digest:
            raise ValueError("SHA-256 mismatch: received bytes do not match metadata")

        # The temporary file is in the same directory, making replacement atomic
        # on the same filesystem. Destination names are selected not to overwrite.
        temporary_path.replace(destination)
        temporary_path = None
        send_json(
            conn,
            {
                "status": "ok",
                "file_name": destination.name,
                "size": received,
                "sha256": actual_digest,
            },
        )
        LOG.info(
            "Received %s bytes from %s; saved as %s",
            received,
            address,
            destination,
        )
    except (ProtocolError, OSError, ValueError) as exc:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
        LOG.warning("Transfer from %s failed: %s", address, exc)
        try:
            send_json(conn, {"status": "error", "message": str(exc)})
        except (ProtocolError, OSError):
            pass


def run_server(
    port: int = PORT,
    output_dir: str | Path = "received_files",
    max_file_size: int = DEFAULT_MAX_FILE_SIZE,
) -> None:
    """Run a sequential server bound only to the local loopback interface."""
    # Validate the bind IP even though this milestone deliberately fixes it to loopback.
    if not ipaddress.ip_address(HOST).is_loopback:
        raise RuntimeError("this educational baseline must bind to loopback only")

    Path(output_dir).mkdir(parents=True, exist_ok=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((HOST, port))
        listener.listen(5)
        LOG.info("Plain-mode server listening on %s:%s", HOST, port)
        LOG.info("Received files will be saved in: %s", Path(output_dir).resolve())
        LOG.warning("PLAINTEXT BASELINE: do not send sensitive files")

        while True:
            try:
                conn, address = listener.accept()
            except KeyboardInterrupt:
                LOG.info("Server stopped by user")
                break
            with conn:
                conn.settimeout(60)
                handle_client(conn, address, output_dir, max_file_size)


def main() -> None:
    parser = argparse.ArgumentParser(description="Plain-mode local file receiver")
    parser.add_argument("--port", type=int, default=PORT, help="TCP port (default: 5001)")
    parser.add_argument(
        "--output-dir", default="received_files", help="destination folder"
    )
    parser.add_argument(
        "--max-file-size",
        type=int,
        default=DEFAULT_MAX_FILE_SIZE,
        help="maximum accepted size in bytes (default: 1 GiB)",
    )
    args = parser.parse_args()

    if not 1 <= args.port <= 65535:
        parser.error("--port must be in the range 1..65535")
    if args.max_file_size < 0:
        parser.error("--max-file-size must not be negative")

    try:
        run_server(args.port, args.output_dir, args.max_file_size)
    except OSError as exc:
        parser.exit(1, f"Server could not start: {exc}\n")


if __name__ == "__main__":
    main()
