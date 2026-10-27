"""Loopback-only, frame-aware relay for controlled security demonstrations.

Attack modes are restricted to traffic between this project's own local client
and server. The relay forwards the JSON handshake unchanged and can modify,
repeat, or drop authenticated record frames to demonstrate receiver defenses.
This educational tool is not intended for use against third-party systems.
"""
from __future__ import annotations

import argparse
import logging
import socket
import struct
import threading
from dataclasses import dataclass, field
from typing import Literal

from protocol import ProtocolError
from secure_records import (
    CLIENT_TO_SERVER,
    MAX_RECORD_SIZE,
    RECORD_DATA,
    SERVER_TO_CLIENT,
)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_LISTEN_PORT = 5003
DEFAULT_UPSTREAM_PORT = 5002
PREFIX_SIZE = 4
HEADER_SIZE = 10  # uint64 sequence + uint8 direction + uint8 record type
IV_SIZE = 16
TAG_SIZE = 32
MIN_SECURE_BODY_SIZE = HEADER_SIZE + IV_SIZE + 16 + TAG_SIZE
LOG = logging.getLogger("secure-file-transfer-relay")

AttackMode = Literal[
    "none", "tamper-header", "tamper-iv", "tamper-ciphertext",
    "tamper-tag", "replay", "drop-data", "reorder",
]
Direction = Literal["client-to-server", "server-to-client"]


class RelayError(Exception):
    """Raised when the relay encounters an invalid frame or socket failure."""


def _recv_exact(sock: socket.socket, size: int, *, allow_initial_eof: bool = False) -> bytes | None:
    """Read an exact amount; return None only for clean EOF before any bytes."""
    result = bytearray()
    while len(result) < size:
        try:
            chunk = sock.recv(size - len(result))
        except OSError as exc:
            raise RelayError(f"socket read failed: {exc}") from exc
        if not chunk:
            if allow_initial_eof and not result:
                return None
            raise RelayError("peer closed in the middle of a frame")
        result.extend(chunk)
    return bytes(result)


def read_frame(sock: socket.socket) -> bytes | None:
    """Read one length-prefixed control message or secure record."""
    prefix = _recv_exact(sock, PREFIX_SIZE, allow_initial_eof=True)
    if prefix is None:
        return None
    (body_length,) = struct.unpack("!I", prefix)
    if body_length < 1 or body_length > MAX_RECORD_SIZE:
        raise RelayError(f"frame length {body_length} is outside allowed bounds")
    body = _recv_exact(sock, body_length)
    assert body is not None
    return prefix + body


def _is_secure_record(frame: bytes) -> bool:
    """Distinguish this protocol's JSON handshake frames from binary records."""
    if len(frame) < PREFIX_SIZE + MIN_SECURE_BODY_SIZE:
        return False
    body = frame[PREFIX_SIZE:]
    if body.startswith(b"{"):
        return False
    direction = body[8]
    record_type = body[9]
    return direction in (CLIENT_TO_SERVER, SERVER_TO_CLIENT) and 1 <= record_type <= 6


@dataclass
class AttackController:
    """Apply at most one attack to a matching secure record in each connection."""

    mode: AttackMode = "none"
    done: bool = False
    pending_reorder_frame: bytes | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def process(self, frame: bytes, direction: Direction) -> bytes | None:
        """Return forwarded bytes, duplicated bytes, or None to drop a frame."""
        if self.mode == "none" or self.done or direction != "client-to-server":
            return frame
        if not _is_secure_record(frame):
            return frame

        body = frame[PREFIX_SIZE:]
        record_type = body[9]
        if self.mode == "reorder":
            if record_type != RECORD_DATA:
                return frame

            with self._lock:
                if self.done:
                    return frame

                if self.pending_reorder_frame is None:
                    self.pending_reorder_frame = frame
                    sequence = struct.unpack("!Q", body[:8])[0]
                    LOG.warning(
                        "ATTACK reorder: buffered client data record sequence=%d",
                        sequence,
                    )
                    return None

                first_frame = self.pending_reorder_frame
                first_body = first_frame[PREFIX_SIZE:]
                first_sequence = struct.unpack("!Q", first_body[:8])[0]
                second_sequence = struct.unpack("!Q", body[:8])[0]

                self.pending_reorder_frame = None
                self.done = True

                LOG.warning(
                    "ATTACK reorder: swapped record order; "
                    "forwarded sequence=%d then sequence=%d",
                    second_sequence,
                    first_sequence,
                )
                return frame + first_frame
        # Serialize the state change even if the function is later reused by
        # additional forwarding threads.
        with self._lock:
            if self.done:
                return frame
            if self.mode == "drop-data" and record_type != RECORD_DATA:
                return frame
            self.done = True

            if self.mode.startswith("tamper-"):
                changed = bytearray(frame)
                if self.mode == "tamper-header":
                    index = PREFIX_SIZE + HEADER_SIZE - 1  # record-type header byte
                elif self.mode == "tamper-iv":
                    index = PREFIX_SIZE + HEADER_SIZE
                elif self.mode == "tamper-ciphertext":
                    index = PREFIX_SIZE + HEADER_SIZE + IV_SIZE
                elif self.mode == "tamper-tag":
                    index = len(changed) - 1
                else:  # guard against a future unsupported spelling
                    raise RelayError(f"unsupported attack mode: {self.mode}")
                changed[index] ^= 0x01
                LOG.warning("ATTACK %s: flipped one bit in the first eligible record", self.mode)
                return bytes(changed)

            if self.mode == "replay":
                LOG.warning("ATTACK replay: duplicated the first client secure record")
                return frame + frame

            if self.mode == "drop-data":
                sequence = struct.unpack("!Q", body[:8])[0]
                LOG.warning("ATTACK drop-data: dropped client data record sequence=%d", sequence)
                return None

            raise RelayError(f"unsupported attack mode: {self.mode}")


def _pipe(
    source: socket.socket,
    destination: socket.socket,
    direction: Direction,
    controller: AttackController,
) -> None:
    try:
        while True:
            frame = read_frame(source)
            if frame is None:
                break
            forwarded = controller.process(frame, direction)
            if forwarded is None:
                continue
            destination.sendall(forwarded)
    except (RelayError, OSError, ProtocolError) as exc:
        LOG.info("%s forwarding ended: %s", direction, exc)
    finally:
        try:
            destination.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def serve(host: str, listen_port: int, upstream_host: str, upstream_port: int, attack: AttackMode) -> None:
    # The educational relay intentionally refuses non-loopback endpoints.
    import ipaddress

    if not ipaddress.ip_address(host).is_loopback:
        raise ValueError("relay listen host must be a loopback address")
    if not ipaddress.ip_address(upstream_host).is_loopback:
        raise ValueError("relay upstream host must be a loopback address")
    for name, value in (("listen port", listen_port), ("upstream port", upstream_port)):
        if not 1 <= value <= 65535:
            raise ValueError(f"{name} must be in the range 1..65535")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, listen_port))
        listener.listen(5)
        LOG.info("Loopback relay listening on %s:%d -> %s:%d", host, listen_port, upstream_host, upstream_port)
        LOG.info("Attack mode: %s", attack)
        LOG.warning("For this project's own local test traffic only")

        while True:
            try:
                client_sock, client_addr = listener.accept()
            except KeyboardInterrupt:
                LOG.info("Relay stopped by user")
                break
            LOG.info("Accepted local client %s", client_addr)
            try:
                server_sock = socket.create_connection((upstream_host, upstream_port), timeout=10.0)
            except OSError as exc:
                LOG.error("Could not connect to upstream secure server: %s", exc)
                client_sock.close()
                continue

            client_sock.settimeout(120.0)
            server_sock.settimeout(120.0)
            controller = AttackController(mode=attack)
            threads = [
                threading.Thread(target=_pipe, args=(client_sock, server_sock, "client-to-server", controller), daemon=True),
                threading.Thread(target=_pipe, args=(server_sock, client_sock, "server-to-client", controller), daemon=True),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            client_sock.close()
            server_sock.close()
            LOG.info("Local client connection finished")


def main() -> None:
    parser = argparse.ArgumentParser(description="Loopback-only attack relay for secure-transfer testing")
    parser.add_argument("--host", default=DEFAULT_HOST, help="loopback listener address (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_LISTEN_PORT, help="relay listening port (default 5003)")
    parser.add_argument("--upstream-host", default=DEFAULT_HOST, help="loopback secure-server address")
    parser.add_argument("--upstream-port", type=int, default=DEFAULT_UPSTREAM_PORT, help="secure-server port (default 5002)")
    parser.add_argument(
                "--attack", choices=("none", "tamper-header", "tamper-iv", "tamper-ciphertext", "tamper-tag", "replay", "drop-data", "reorder"),
        default="none", help="attack to apply to one eligible client record per connection",
    )
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        serve(args.host, args.port, args.upstream_host, args.upstream_port, args.attack)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Relay could not start: {exc}\n")


if __name__ == "__main__":
    main()
