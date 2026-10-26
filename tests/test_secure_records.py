from __future__ import annotations

import socket
import struct
import unittest

from protocol import recv_exact
from secure_records import (
    CLIENT_TO_SERVER,
    SERVER_TO_CLIENT,
    RECORD_DATA,
    SecureChannel,
    SecureRecordError,
)


ENC_KEY = b"E" * 32
MAC_KEY = b"M" * 32


def make_frame(direction: int, record_type: int = RECORD_DATA, plaintext: bytes = b"example") -> bytes:
    sender_sock, capture_sock = socket.socketpair()
    try:
        sender = SecureChannel(
            sender_sock, ENC_KEY, MAC_KEY,
            send_direction=direction,
            receive_direction=SERVER_TO_CLIENT if direction == CLIENT_TO_SERVER else CLIENT_TO_SERVER,
        )
        sender.send_record(record_type, plaintext)
        length_prefix = recv_exact(capture_sock, 4)
        length = struct.unpack("!I", length_prefix)[0]
        return length_prefix + recv_exact(capture_sock, length)
    finally:
        sender_sock.close()
        capture_sock.close()


class SecureRecordTests(unittest.TestCase):
    def setUp(self) -> None:
        self.receiver_sock, self.peer_sock = socket.socketpair()
        self.receiver = SecureChannel(
            self.receiver_sock, ENC_KEY, MAC_KEY,
            send_direction=SERVER_TO_CLIENT,
            receive_direction=CLIENT_TO_SERVER,
        )

    def tearDown(self) -> None:
        self.receiver_sock.close()
        self.peer_sock.close()

    def test_valid_record_round_trip(self) -> None:
        frame = make_frame(CLIENT_TO_SERVER, RECORD_DATA, b"binary\x00payload\xff")
        self.peer_sock.sendall(frame)
        record = self.receiver.receive_record()
        self.assertEqual(record.sequence, 0)
        self.assertEqual(record.direction, CLIENT_TO_SERVER)
        self.assertEqual(record.record_type, RECORD_DATA)
        self.assertEqual(record.plaintext, b"binary\x00payload\xff")

    def test_tampered_ciphertext_is_rejected_before_decryption(self) -> None:
        frame = bytearray(make_frame(CLIENT_TO_SERVER))
        # 4-byte length + 10-byte record header + 16-byte IV = ciphertext start.
        frame[4 + 10 + 16] ^= 0x01
        self.peer_sock.sendall(frame)
        with self.assertRaisesRegex(SecureRecordError, "authentication failed"):
            self.receiver.receive_record()

    def test_replayed_record_is_rejected_by_sequence_number(self) -> None:
        frame = make_frame(CLIENT_TO_SERVER)
        self.peer_sock.sendall(frame + frame)
        first = self.receiver.receive_record()
        self.assertEqual(first.sequence, 0)
        with self.assertRaisesRegex(SecureRecordError, "unexpected sequence"):
            self.receiver.receive_record()

    def test_wrong_direction_is_rejected(self) -> None:
        frame = make_frame(SERVER_TO_CLIENT)
        self.peer_sock.sendall(frame)
        with self.assertRaisesRegex(SecureRecordError, "unexpected record direction"):
            self.receiver.receive_record()

    def test_send_rejects_oversized_plaintext(self) -> None:
        sender = SecureChannel(
            self.peer_sock, ENC_KEY, MAC_KEY,
            send_direction=CLIENT_TO_SERVER,
            receive_direction=SERVER_TO_CLIENT,
        )
        with self.assertRaisesRegex(SecureRecordError, "exceeds"):
            sender.send_record(RECORD_DATA, b"x" * (64 * 1024 + 1))


if __name__ == "__main__":
    unittest.main()
