"""Authenticated encrypted records for the educational secure-transfer protocol.

Records use AES-256-CBC with PKCS#7 padding and encrypt-then-MAC HMAC-SHA256.
This follows the course proposal for demonstration. A custom protocol like this
is not a replacement for TLS in production applications.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import socket
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from protocol import ProtocolError, recv_exact

# One record carries one type and one plaintext payload. File chunks are 64 KiB.
MAX_PLAINTEXT_SIZE = 64 * 1024
MAX_RECORD_SIZE = 1024 * 1024
TAG_SIZE = 32
IV_SIZE = 16
BLOCK_SIZE_BITS = 128
MAX_SEQUENCE = (1 << 64) - 1

CLIENT_TO_SERVER = 0
SERVER_TO_CLIENT = 1

RECORD_METADATA = 1
RECORD_DATA = 2
RECORD_EOF = 3
RECORD_RESULT = 4
RECORD_RESPONSE = 5
RECORD_ERROR = 6

_LENGTH = struct.Struct("!I")
_HEADER = struct.Struct("!QBB")  # sequence, direction, record type
_MIN_BODY_SIZE = _HEADER.size + IV_SIZE + 16 + TAG_SIZE  # one AES block


class SecureRecordError(Exception):
    """Raised when a secure record is invalid or cannot be processed."""


@dataclass(frozen=True)
class SecureRecord:
    sequence: int
    direction: int
    record_type: int
    plaintext: bytes


class SecureChannel:
    """A sequenced, direction-bound authenticated channel over a TCP socket.

    The key pair must come from the authenticated handshake. The same pair of
    session keys is used in both directions, matching the course proposal; the
    authenticated direction byte prevents a received record being reflected.
    """

    def __init__(
        self,
        sock: socket.socket,
        encryption_key: bytes,
        mac_key: bytes,
        send_direction: int,
        receive_direction: int,
    ) -> None:
        if len(encryption_key) != 32 or len(mac_key) != 32:
            raise ValueError("AES and HMAC session keys must each be 32 bytes")
        if send_direction not in (CLIENT_TO_SERVER, SERVER_TO_CLIENT):
            raise ValueError("invalid send direction")
        if receive_direction not in (CLIENT_TO_SERVER, SERVER_TO_CLIENT):
            raise ValueError("invalid receive direction")
        if send_direction == receive_direction:
            raise ValueError("send and receive directions must differ")

        self.sock = sock
        self._encryption_key = bytes(encryption_key)
        self._mac_key = bytes(mac_key)
        self.send_direction = send_direction
        self.receive_direction = receive_direction
        self.send_sequence = 0
        self.receive_sequence = 0

    def send_record(self, record_type: int, plaintext: bytes) -> None:
        """Encrypt, authenticate, and send one record."""
        if type(record_type) is not int or not 0 <= record_type <= 255:
            raise ValueError("record type must be an integer from 0 to 255")
        if not isinstance(plaintext, bytes):
            raise TypeError("record plaintext must be bytes")
        if len(plaintext) > MAX_PLAINTEXT_SIZE:
            raise SecureRecordError(
                f"record plaintext exceeds {MAX_PLAINTEXT_SIZE} bytes"
            )
        if self.send_sequence > MAX_SEQUENCE:
            raise SecureRecordError("send sequence number exhausted")

        iv = os.urandom(IV_SIZE)
        padder = sym_padding.PKCS7(BLOCK_SIZE_BITS).padder()
        padded = padder.update(plaintext) + padder.finalize()
        encryptor = Cipher(
            algorithms.AES(self._encryption_key), modes.CBC(iv)
        ).encryptor()
        ciphertext = encryptor.update(padded) + encryptor.finalize()

        fields = _HEADER.pack(
            self.send_sequence, self.send_direction, record_type
        ) + iv + ciphertext
        body_length = len(fields) + TAG_SIZE
        if body_length > MAX_RECORD_SIZE:
            raise SecureRecordError("encrypted record exceeds the maximum size")
        length_prefix = _LENGTH.pack(body_length)
        tag = hmac.new(
            self._mac_key, length_prefix + fields, hashlib.sha256
        ).digest()
        try:
            self.sock.sendall(length_prefix + fields + tag)
        except OSError as exc:
            raise SecureRecordError(f"could not send secure record: {exc}") from exc
        self.send_sequence += 1

    def receive_record(self) -> SecureRecord:
        """Read a record, verify its MAC and sequence, then decrypt it."""
        try:
            length_prefix = recv_exact(self.sock, _LENGTH.size)
            (body_length,) = _LENGTH.unpack(length_prefix)
            if body_length < _MIN_BODY_SIZE or body_length > MAX_RECORD_SIZE:
                raise SecureRecordError("secure record length is outside allowed bounds")
            body = recv_exact(self.sock, body_length)
        except ProtocolError as exc:
            raise SecureRecordError(f"incomplete secure record: {exc}") from exc

        fields, received_tag = body[:-TAG_SIZE], body[-TAG_SIZE:]
        expected_tag = hmac.new(
            self._mac_key, length_prefix + fields, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(received_tag, expected_tag):
            raise SecureRecordError("record authentication failed")

        # Parse the header only after authenticating it.
        header_size = _HEADER.size
        sequence, direction, record_type = _HEADER.unpack(fields[:header_size])
        iv = fields[header_size : header_size + IV_SIZE]
        ciphertext = fields[header_size + IV_SIZE :]

        if direction != self.receive_direction:
            raise SecureRecordError("unexpected record direction")
        if sequence != self.receive_sequence:
            raise SecureRecordError(
                f"unexpected sequence number: expected {self.receive_sequence}, got {sequence}"
            )
        if not ciphertext or len(ciphertext) % IV_SIZE != 0:
            raise SecureRecordError("ciphertext has an invalid length")

        try:
            decryptor = Cipher(
                algorithms.AES(self._encryption_key), modes.CBC(iv)
            ).decryptor()
            padded = decryptor.update(ciphertext) + decryptor.finalize()
            unpadder = sym_padding.PKCS7(BLOCK_SIZE_BITS).unpadder()
            plaintext = unpadder.update(padded) + unpadder.finalize()
        except ValueError as exc:
            # Because the MAC was checked first, this should normally mean a
            # malformed record or a programming/configuration error.
            raise SecureRecordError("authenticated record has invalid padding") from exc

        if len(plaintext) > MAX_PLAINTEXT_SIZE:
            raise SecureRecordError("decrypted record exceeds allowed plaintext size")
        if self.receive_sequence == MAX_SEQUENCE:
            # The last sequence value may be used once, but this channel cannot
            # accept another record afterward.
            self.receive_sequence += 1
        else:
            self.receive_sequence += 1

        return SecureRecord(sequence, direction, record_type, plaintext)
