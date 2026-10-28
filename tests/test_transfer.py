from __future__ import annotations

import hashlib
import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from client import send_file
from protocol import recv_json, send_json
from secure_server import validate_metadata as secure_validate_metadata
from server import handle_client, validate_metadata


class TransferIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.source_dir = self.root / "source"
        self.output_dir = self.root / "received"
        self.source_dir.mkdir()
        self.output_dir.mkdir()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def transfer_with_local_server(self, source: Path) -> dict:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]

            errors: list[BaseException] = []

            def serve_once() -> None:
                try:
                    conn, address = listener.accept()
                    with conn:
                        conn.settimeout(5)
                        handle_client(conn, address, self.output_dir, max_file_size=2_000_000)
                except BaseException as exc:  # surfaced to the test thread below
                    errors.append(exc)

            thread = threading.Thread(target=serve_once, daemon=True)
            thread.start()
            result = send_file(source, "127.0.0.1", port, timeout=5)
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive(), "server thread did not finish")
            self.assertEqual(errors, [])
            return result

    def test_binary_file_round_trip(self) -> None:
        source = self.source_dir / "binary sample.bin"
        payload = bytes(range(256)) * 1024  # includes every byte value, repeated
        source.write_bytes(payload)

        result = self.transfer_with_local_server(source)
        received = self.output_dir / result["file_name"]

        self.assertTrue(received.exists())
        self.assertEqual(received.read_bytes(), payload)
        self.assertEqual(result["size"], len(payload))
        self.assertEqual(result["sha256"], hashlib.sha256(payload).hexdigest())

    def test_empty_file_round_trip(self) -> None:
        source = self.source_dir / "empty.txt"
        source.write_bytes(b"")

        result = self.transfer_with_local_server(source)
        received = self.output_dir / result["file_name"]

        self.assertEqual(received.read_bytes(), b"")
        self.assertEqual(result["size"], 0)
        self.assertEqual(result["sha256"], hashlib.sha256(b"").hexdigest())

    def test_duplicate_filename_does_not_overwrite(self) -> None:
        (self.output_dir / "notes.txt").write_text("first copy", encoding="utf-8")
        source = self.source_dir / "notes.txt"
        source.write_text("second copy", encoding="utf-8")

        result = self.transfer_with_local_server(source)

        self.assertEqual(result["file_name"], "notes (1).txt")
        self.assertEqual((self.output_dir / "notes.txt").read_text(encoding="utf-8"), "first copy")
        self.assertEqual((self.output_dir / "notes (1).txt").read_text(encoding="utf-8"), "second copy")

    def test_server_rejects_hash_mismatch_and_removes_partial_file(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]

            errors: list[BaseException] = []

            def serve_once() -> None:
                try:
                    conn, address = listener.accept()
                    with conn:
                        conn.settimeout(5)
                        handle_client(conn, address, self.output_dir, max_file_size=1024)
                except BaseException as exc:
                    errors.append(exc)

            thread = threading.Thread(target=serve_once, daemon=True)
            thread.start()
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.settimeout(5)
                send_json(sock, {
                    "file_name": "tampered.txt",
                    "size": len(b"wrong data"),
                    "sha256": hashlib.sha256(b"expected data").hexdigest(),
                })
                self.assertEqual(recv_json(sock)["status"], "ready")
                sock.sendall(b"wrong data")
                result = recv_json(sock)
                self.assertEqual(result["status"], "error")
                self.assertIn("SHA-256 mismatch", result["message"])
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive(), "server thread did not finish")
            self.assertEqual(errors, [])
            self.assertEqual(list(self.output_dir.iterdir()), [])

    def test_metadata_rejects_path_traversal(self) -> None:
        metadata = {
            "file_name": "../outside.txt",
            "size": 0,
            "sha256": hashlib.sha256(b"").hexdigest(),
        }
        with self.assertRaisesRegex(ValueError, "must not contain a path"):
            validate_metadata(metadata, max_file_size=1024)

    def test_metadata_rejects_unsafe_windows_names(self) -> None:
        unsafe = ["D:evil.txt", "C:evil.txt", "ab:stream", "a<b.txt"]
        if os.name == "nt":  # reserved names are only checked on Windows
            unsafe += ["CON", "NUL", "notes.txt ", "notes.txt."]
        safe = ["hello.txt", "100MB.bin", "one-MB.txt", "hello (1).txt"]
        digest = hashlib.sha256(b"").hexdigest()
        for validate in (validate_metadata, secure_validate_metadata):
            for name in unsafe:
                with self.subTest(server=validate.__module__, name=name):
                    with self.assertRaises(ValueError):
                        validate({"file_name": name, "size": 0, "sha256": digest}, max_file_size=1024)
            for name in safe:
                with self.subTest(server=validate.__module__, name=name):
                    result = validate({"file_name": name, "size": 0, "sha256": digest}, max_file_size=1024)
                    self.assertEqual(result[0], name)


if __name__ == "__main__":
    unittest.main()
