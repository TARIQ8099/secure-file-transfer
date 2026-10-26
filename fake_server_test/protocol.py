"""Length-prefixed JSON control messages for the educational file-transfer project.

This milestone deliberately sends file contents in plaintext. Do not use it for
sensitive data or across an untrusted network.
"""

from __future__ import annotations

import json
import socket
import struct
from typing import Any

MAX_CONTROL_MESSAGE_BYTES = 64 * 1024


class ProtocolError(Exception):
    """Raised when a peer sends malformed or incomplete protocol data."""


def recv_exact(sock: socket.socket, size: int) -> bytes:
    """Read exactly *size* bytes from a TCP stream or raise ProtocolError."""
    if size < 0:
        raise ValueError("size must not be negative")
    chunks = bytearray()
    while len(chunks) < size:
        try:
            chunk = sock.recv(size - len(chunks))
        except OSError as exc:
            raise ProtocolError(f"socket receive failed: {exc}") from exc
        if not chunk:
            raise ProtocolError("connection closed before the expected bytes arrived")
        chunks.extend(chunk)
    return bytes(chunks)


def send_json(sock: socket.socket, message: dict[str, Any]) -> None:
    """Send one JSON object preceded by a 4-byte unsigned big-endian length."""
    try:
        payload = json.dumps(
            message, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ProtocolError(f"message is not JSON serializable: {exc}") from exc

    if not payload or len(payload) > MAX_CONTROL_MESSAGE_BYTES:
        raise ProtocolError("control message length is outside the allowed range")

    sock.sendall(struct.pack("!I", len(payload)) + payload)


def recv_json(sock: socket.socket) -> dict[str, Any]:
    """Receive and decode one length-prefixed JSON object."""
    header = recv_exact(sock, 4)
    (payload_length,) = struct.unpack("!I", header)
    if payload_length == 0 or payload_length > MAX_CONTROL_MESSAGE_BYTES:
        raise ProtocolError("invalid control message length")

    payload = recv_exact(sock, payload_length)
    try:
        message = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"invalid JSON control message: {exc}") from exc

    if not isinstance(message, dict):
        raise ProtocolError("control message must be a JSON object")
    return message
