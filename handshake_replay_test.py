"""Loopback test for T3: replaying a recorded handshake into a new session.

The script passes one genuine secure_client.py session through to the secure
server unchanged and keeps a copy of the client's client_key_exchange message.
It then opens a new connection to the server, receives a fresh server_hello and
sends the recorded message again. The script holds no keys and imports no
cryptographic code. Because the client signature covers the server's nonce, a
correct server must close the second connection without sending
server_finished.

Usage, from the project folder with secure_server.py running:

    .\\.venv\\Scripts\\python.exe handshake_replay_test.py --port 5007

then, in another terminal:

    .\\.venv\\Scripts\\python.exe secure_client.py .\\sample_files\\hello.txt --port 5007

For this project's own local test traffic only.
"""

from __future__ import annotations

import argparse
import base64
import json
import logging
import socket
import struct
import sys
import threading
from pathlib import Path

HOST = "127.0.0.1"
MAX_FRAME_SIZE = 1024 * 1024
LOG = logging.getLogger("handshake-replay-test")


def read_frame(sock: socket.socket) -> bytes | None:
    """Read one length-prefixed frame; return None on a clean close between frames."""
    prefix = b""
    while len(prefix) < 4:
        chunk = sock.recv(4 - len(prefix))
        if not chunk:
            if prefix:
                raise ConnectionError("peer closed in the middle of a frame")
            return None
        prefix += chunk
    (length,) = struct.unpack("!I", prefix)
    if not 1 <= length <= MAX_FRAME_SIZE:
        raise ConnectionError(f"frame length {length} is outside allowed bounds")
    body = b""
    while len(body) < length:
        chunk = sock.recv(length - len(body))
        if not chunk:
            raise ConnectionError("peer closed in the middle of a frame")
        body += chunk
    return prefix + body


def message_type(frame: bytes) -> str | None:
    """Return the type of a JSON handshake frame, or None for an encrypted record."""
    body = frame[4:]
    if not body.startswith(b"{"):
        return None
    try:
        return json.loads(body).get("type")
    except ValueError:
        return None


def nonce_prefix(frame: bytes, field: str) -> str:
    """First 8 bytes of a Base64 nonce field as hex, enough to compare sessions in the log."""
    return base64.b64decode(json.loads(frame[4:])[field])[:8].hex()


class FirstSession:
    """What the pass-through session saw."""

    def __init__(self) -> None:
        self.key_exchange: bytes | None = None
        self.server_nonce: str | None = None
        self.server_finished = False
        self.frames = {"client-to-server": 0, "server-to-client": 0}


def pipe(source: socket.socket, destination: socket.socket, direction: str, seen: FirstSession) -> None:
    """Forward frames unchanged in one direction and note the handshake messages."""
    try:
        while (frame := read_frame(source)) is not None:
            seen.frames[direction] += 1
            kind = message_type(frame)
            if kind == "server_hello":
                seen.server_nonce = nonce_prefix(frame, "nonce_s")
                LOG.info("Session 1: server_hello, Ns starts %s", seen.server_nonce)
            elif kind == "client_key_exchange" and seen.key_exchange is None:
                seen.key_exchange = frame
                LOG.info("Session 1: captured client_key_exchange (%d bytes, Nc starts %s)",
                         len(frame), nonce_prefix(frame, "nonce_c"))
            elif kind == "server_finished":
                seen.server_finished = True
                LOG.info("Session 1: server_finished received, so the server accepted this key exchange")
            destination.sendall(frame)
    except OSError as exc:
        LOG.info("Session 1: %s forwarding ended: %s", direction, exc)
    finally:
        try:
            destination.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def run(port: int, upstream_port: int) -> int:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        # Windows: never share the port with another process (relay.py uses SO_REUSEADDR).
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    try:
        listener.bind((HOST, port))
    except OSError as exc:
        LOG.error("Could not listen on %s:%d: %s", HOST, port, exc)
        return 2
    listener.listen(1)
    LOG.info("Handshake replay test listening on %s:%d -> %s:%d", HOST, port, HOST, upstream_port)
    LOG.warning("For this project's own local test traffic only")

    # Session 1: one genuine transfer, passed through unchanged.
    client, address = listener.accept()
    listener.close()
    LOG.info("Session 1: accepted client %s", address)
    upstream = socket.create_connection((HOST, upstream_port), timeout=10)
    LOG.info("Session 1: connected to the server from local port %d", upstream.getsockname()[1])
    client.settimeout(120)
    upstream.settimeout(120)
    seen = FirstSession()
    threads = [
        threading.Thread(target=pipe, args=(client, upstream, "client-to-server", seen)),
        threading.Thread(target=pipe, args=(upstream, client, "server-to-client", seen)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    client.close()
    upstream.close()
    LOG.info("Session 1: finished; forwarded %d client frames and %d server frames",
             seen.frames["client-to-server"], seen.frames["server-to-client"])
    if seen.key_exchange is None or not seen.server_finished:
        LOG.error("RESULT: NOT RUN: session 1 did not complete a handshake, so there is nothing valid to replay")
        return 2

    # Session 2: a new connection that receives a fresh nonce, answered with the old message.
    with socket.create_connection((HOST, upstream_port), timeout=15) as replay:
        LOG.info("Session 2: connected to the server from local port %d", replay.getsockname()[1])
        hello = read_frame(replay)
        if hello is None or message_type(hello) != "server_hello":
            LOG.error("RESULT: INCONCLUSIVE: the server sent no server_hello in session 2")
            return 2
        new_nonce = nonce_prefix(hello, "nonce_s")
        LOG.info("Session 2: server_hello, Ns starts %s (session 1: %s, different: %s)",
                 new_nonce, seen.server_nonce, new_nonce != seen.server_nonce)
        replay.sendall(seen.key_exchange)
        LOG.info("Session 2: sent the captured client_key_exchange unchanged (%d bytes)", len(seen.key_exchange))
        try:
            answer = read_frame(replay)
        except TimeoutError:
            LOG.error("RESULT: INCONCLUSIVE: the server neither answered nor closed within 15 s")
            return 2
        except OSError as exc:
            LOG.info("Session 2: connection ended: %s", exc)
            answer = None

    if answer is None:
        LOG.info("Session 2: the server closed the connection without sending server_finished")
        LOG.info("RESULT: PASS: the replayed key exchange was rejected; "
                 "the server log should show 'client handshake signature is invalid'")
        return 0
    LOG.error("RESULT: FAIL: the server answered the replayed key exchange with %s",
              message_type(answer) or "an encrypted record")
    return 1


def main() -> None:
    parser = argparse.ArgumentParser(description="Loopback test: replay a recorded handshake into a new session (T3)")
    parser.add_argument("--port", type=int, default=5007, help="loopback port for the client (default 5007)")
    parser.add_argument("--upstream-port", type=int, default=5002, help="secure server port (default 5002)")
    args = parser.parse_args()
    for name, value in (("--port", args.port), ("--upstream-port", args.upstream_port)):
        if not 1 <= value <= 65535:
            parser.error(f"{name} must be in the range 1..65535")

    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    if Path("logs").is_dir():
        handlers.append(logging.FileHandler(Path("logs") / "T3_Handshake_Replay.log", encoding="utf-8"))
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", handlers=handlers)
    sys.exit(run(args.port, args.upstream_port))


if __name__ == "__main__":
    main()
