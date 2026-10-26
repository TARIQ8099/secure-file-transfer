from __future__ import annotations

import socket
import threading
import unittest

from protocol import ProtocolError, recv_exact, recv_json, send_json


class ProtocolTests(unittest.TestCase):
    def test_json_message_round_trip(self) -> None:
        left, right = socket.socketpair()
        try:
            message = {"status": "ready", "size": 123, "name": "example.txt"}
            sender = threading.Thread(target=send_json, args=(left, message))
            sender.start()
            self.assertEqual(recv_json(right), message)
            sender.join(timeout=2)
            self.assertFalse(sender.is_alive())
        finally:
            left.close()
            right.close()

    def test_recv_exact_reads_expected_bytes(self) -> None:
        left, right = socket.socketpair()
        try:
            left.sendall(b"abc")
            left.sendall(b"def")
            self.assertEqual(recv_exact(right, 6), b"abcdef")
        finally:
            left.close()
            right.close()

    def test_recv_exact_rejects_early_close(self) -> None:
        left, right = socket.socketpair()
        try:
            left.sendall(b"xy")
            left.close()
            with self.assertRaises(ProtocolError):
                recv_exact(right, 3)
        finally:
            right.close()


if __name__ == "__main__":
    unittest.main()
