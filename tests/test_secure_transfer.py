from __future__ import annotations

import hashlib
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa

from secure_client import send_file
from secure_server import handle_client


class SecureTransferIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # Test-only in-memory keys; these are not the user's project keys and
        # are never written to disk or printed.
        cls.server_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.client_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.server_public = cls.server_private.public_key()
        cls.client_public = cls.client_private.public_key()

    def _run_transfer(self, content: bytes, filename: str) -> tuple[dict, Path, Path]:
        root = Path(self.temp.name)
        source_dir = root / "source"
        output_dir = root / "received"
        source_dir.mkdir(parents=True, exist_ok=True)
        output_dir.mkdir(parents=True, exist_ok=True)
        source = source_dir / filename
        source.write_bytes(content)

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        host, port = listener.getsockname()
        server_errors: list[BaseException] = []

        def serve_once() -> None:
            try:
                conn, address = listener.accept()
                with conn:
                    conn.settimeout(5)
                    handle_client(
                        conn, address, output_dir,
                        self.server_private, self.client_public,
                        max_file_size=10 * 1024 * 1024,
                    )
            except BaseException as exc:  # surface background-thread failures to the test
                server_errors.append(exc)
            finally:
                listener.close()

        thread = threading.Thread(target=serve_once, daemon=True)
        thread.start()
        try:
            result = send_file(
                source, host, port, self.server_public, self.client_private, timeout=5
            )
        finally:
            thread.join(timeout=10)
            if thread.is_alive():
                listener.close()
                self.fail("secure server thread did not finish")
        if server_errors:
            raise server_errors[0]
        received = output_dir / result["file_name"]
        return result, source, received

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_secure_binary_file_transfer(self) -> None:
        content = bytes(range(256)) * 1024 + b"\x00\xffend"
        result, source, received = self._run_transfer(content, "sample.bin")
        self.assertEqual(received.read_bytes(), source.read_bytes())
        self.assertEqual(result["size"], len(content))
        self.assertEqual(result["sha256"], hashlib.sha256(content).hexdigest())

    def test_secure_empty_file_transfer(self) -> None:
        result, source, received = self._run_transfer(b"", "empty.dat")
        self.assertEqual(received.read_bytes(), b"")
        self.assertEqual(result["size"], 0)
        self.assertEqual(result["sha256"], hashlib.sha256(b"").hexdigest())


if __name__ == "__main__":
    unittest.main()
