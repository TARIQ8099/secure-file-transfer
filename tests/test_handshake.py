from __future__ import annotations

import base64
import socket
import threading
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from handshake import (
    HandshakeError,
    _derive_keys,
    _finished_mac,
    _signature_input,
    client_handshake,
    server_handshake,
)
from protocol import recv_json, send_json


class HandshakeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # Use temporary in-memory keys for tests so the user's real keys are never
        # touched, replaced, or required for the automated test suite.
        cls.server_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.client_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.untrusted_client_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def _run_handshake(self, client_private=None, trusted_client_public=None):
        client_private = client_private or self.client_private
        trusted_client_public = trusted_client_public or self.client_private.public_key()
        left, right = socket.socketpair()
        left.settimeout(4)
        right.settimeout(4)
        server_result = {}

        def server_worker():
            try:
                server_result["keys"] = server_handshake(
                    right, self.server_private, trusted_client_public
                )
            except BaseException as exc:  # captured so the test can assert on it
                server_result["error"] = exc
            finally:
                right.close()

        worker = threading.Thread(target=server_worker, daemon=True)
        worker.start()
        try:
            client_keys = client_handshake(left, self.server_private.public_key(), client_private)
        finally:
            left.close()
        worker.join(timeout=5)
        self.assertFalse(worker.is_alive(), "server handshake thread did not finish")
        return client_keys, server_result

    def test_successful_handshake_derives_matching_keys(self):
        client_keys, server_result = self._run_handshake()
        self.assertNotIn("error", server_result)
        server_keys = server_result["keys"]
        self.assertEqual(client_keys.encryption_key, server_keys.encryption_key)
        self.assertEqual(client_keys.mac_key, server_keys.mac_key)
        self.assertEqual(client_keys.nonce_server, server_keys.nonce_server)
        self.assertEqual(client_keys.nonce_client, server_keys.nonce_client)
        self.assertEqual(len(client_keys.encryption_key), 32)
        self.assertEqual(len(client_keys.mac_key), 32)

    def test_unknown_client_is_rejected(self):
        with self.assertRaises(HandshakeError):
            self._run_handshake(
                client_private=self.untrusted_client_private,
                trusted_client_public=self.client_private.public_key(),
            )

    def test_finished_mac_changes_when_nonce_changes(self):
        mac_key = b"m" * 32
        nonce_server = b"s" * 32
        nonce_client = b"c" * 32
        original = _finished_mac(mac_key, nonce_server, nonce_client)
        changed = _finished_mac(mac_key, nonce_server, b"d" * 32)
        self.assertNotEqual(original, changed)

    def test_hkdf_outputs_separate_32_byte_keys(self):
        encryption_key, mac_key = _derive_keys(b"x" * 32, b"s" * 32, b"c" * 32)
        self.assertEqual(len(encryption_key), 32)
        self.assertEqual(len(mac_key), 32)
        self.assertNotEqual(encryption_key, mac_key)

    def test_client_rejects_invalid_server_finished(self):
        left, right = socket.socketpair()
        left.settimeout(4)
        right.settimeout(4)

        def fake_server():
            try:
                nonce_server = b"n" * 32
                send_json(right, {
                    "type": "server_hello",
                    "version": 1,
                    "nonce_s": base64.b64encode(nonce_server).decode("ascii"),
                })
                # Drain the client key exchange but deliberately send a bad MAC.
                recv_json(right)
                send_json(right, {
                    "type": "server_finished",
                    "version": 1,
                    "verify_data": base64.b64encode(b"\x00" * 32).decode("ascii"),
                })
            finally:
                right.close()

        worker = threading.Thread(target=fake_server, daemon=True)
        worker.start()
        try:
            with self.assertRaisesRegex(HandshakeError, "Finished verification failed"):
                client_handshake(left, self.server_private.public_key(), self.client_private)
        finally:
            left.close()
        worker.join(timeout=5)
        self.assertFalse(worker.is_alive())

    def test_signature_covers_both_nonces_and_ciphertext(self):
        nonce_server = b"s" * 32
        nonce_client = b"c" * 32
        encrypted_secret = b"ciphertext"
        signed = _signature_input(nonce_server, nonce_client, encrypted_secret)
        signature = self.client_private.sign(
            signed,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        self.client_private.public_key().verify(
            signature,
            signed,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        with self.assertRaises(InvalidSignature):
            self.client_private.public_key().verify(
                signature,
                _signature_input(nonce_server, b"z" * 32, encrypted_secret),
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256(),
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
