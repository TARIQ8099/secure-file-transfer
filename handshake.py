"""Authenticated RSA/HKDF handshake for the secure file-transfer project.

This module implements the handshake from the course proposal as a standalone,
testable component. It does not yet encrypt file records or replace client.py
and server.py. Use it only for the local educational project until the full
protocol has been reviewed and integrated.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
from dataclasses import dataclass
from pathlib import Path
import socket
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from protocol import ProtocolError, recv_json, send_json

PROTOCOL_VERSION = 1
NONCE_SIZE = 32
SESSION_SECRET_SIZE = 32
SESSION_KEY_SIZE = 32
SIGNATURE_SIZE_RSA3072 = 384

# Domain-separation labels prevent a signature or HMAC from being confused with
# another use of the same key or transcript bytes.
OAEP_LABEL = b"ZZU-SFT-v1 RSA-OAEP session secret"
SIGNATURE_CONTEXT = b"ZZU-SFT-v1 client key exchange signature\x00"
HKDF_INFO = b"ZZU-SFT-v1 AES-256-CBC and HMAC-SHA256 keys"
FINISHED_CONTEXT = b"ZZU-SFT-v1 server finished\x00"


class HandshakeError(Exception):
    """Raised when a peer fails the handshake or sends invalid handshake data."""


@dataclass(frozen=True)
class SessionKeys:
    """Keys derived by both peers; never print or log these values."""

    encryption_key: bytes
    mac_key: bytes
    nonce_server: bytes
    nonce_client: bytes


def load_private_key(path: str | Path, passphrase: str) -> rsa.RSAPrivateKey:
    """Load an encrypted RSA private key from a PEM file."""
    try:
        key = serialization.load_pem_private_key(
            Path(path).read_bytes(), password=passphrase.encode("utf-8")
        )
    except (OSError, ValueError, TypeError) as exc:
        raise HandshakeError(f"could not load encrypted private key {path}: {exc}") from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise HandshakeError(f"{path} is not an RSA private key")
    if key.key_size < 2048:
        raise HandshakeError("RSA keys smaller than 2048 bits are not accepted")
    return key


def load_public_key(path: str | Path) -> rsa.RSAPublicKey:
    """Load an RSA public key from a PEM file."""
    try:
        key = serialization.load_pem_public_key(Path(path).read_bytes())
    except (OSError, ValueError, TypeError) as exc:
        raise HandshakeError(f"could not load public key {path}: {exc}") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise HandshakeError(f"{path} is not an RSA public key")
    if key.key_size < 2048:
        raise HandshakeError("RSA keys smaller than 2048 bits are not accepted")
    return key


def public_keys_match(private_key: rsa.RSAPrivateKey, public_key: rsa.RSAPublicKey) -> bool:
    """Return whether a private key corresponds to the supplied public key."""
    return private_key.public_key().public_numbers() == public_key.public_numbers()


def _b64encode(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _b64decode_field(message: dict[str, Any], field: str, expected_length: int | None = None) -> bytes:
    value = message.get(field)
    if not isinstance(value, str):
        raise HandshakeError(f"handshake field {field!r} must be a Base64 string")
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise HandshakeError(f"handshake field {field!r} is not valid Base64") from exc
    if expected_length is not None and len(raw) != expected_length:
        raise HandshakeError(
            f"handshake field {field!r} must decode to {expected_length} bytes"
        )
    return raw


def _check_message_type(message: dict[str, Any], expected_type: str) -> None:
    if message.get("type") != expected_type:
        raise HandshakeError(f"expected {expected_type!r} handshake message")
    version = message.get("version")
    if type(version) is not int or version != PROTOCOL_VERSION:
        raise HandshakeError("unsupported handshake protocol version")


def _signature_input(nonce_server: bytes, nonce_client: bytes, encrypted_secret: bytes) -> bytes:
    """Build an unambiguous, role-bound signature transcript."""
    if len(encrypted_secret) > 0xFFFFFFFF:
        raise HandshakeError("encrypted secret is too large")
    return (
        SIGNATURE_CONTEXT
        + nonce_server
        + nonce_client
        + len(encrypted_secret).to_bytes(4, "big")
        + encrypted_secret
    )


def _derive_keys(secret: bytes, nonce_server: bytes, nonce_client: bytes) -> tuple[bytes, bytes]:
    if len(secret) != SESSION_SECRET_SIZE:
        raise HandshakeError("session secret must be exactly 32 bytes")
    if len(nonce_server) != NONCE_SIZE or len(nonce_client) != NONCE_SIZE:
        raise HandshakeError("handshake nonces must be exactly 32 bytes")

    material = HKDF(
        algorithm=hashes.SHA256(),
        length=SESSION_KEY_SIZE * 2,
        salt=nonce_server + nonce_client,
        info=HKDF_INFO,
    ).derive(secret)
    return material[:SESSION_KEY_SIZE], material[SESSION_KEY_SIZE:]


def _finished_mac(mac_key: bytes, nonce_server: bytes, nonce_client: bytes) -> bytes:
    # The nonces are the authenticated transcript agreed in the proposal.
    transcript = FINISHED_CONTEXT + nonce_server + nonce_client
    return hmac.new(mac_key, transcript, hashlib.sha256).digest()


def client_handshake(
    sock: socket.socket,
    server_public_key: rsa.RSAPublicKey,
    client_private_key: rsa.RSAPrivateKey,
) -> SessionKeys:
    """Run the client side and verify the server Finished message before return.

    The caller must not send file data unless this function returns successfully.
    The supplied server public key must be pinned/trusted by the application.
    """
    try:
        hello = recv_json(sock)
        _check_message_type(hello, "server_hello")
        nonce_server = _b64decode_field(hello, "nonce_s", NONCE_SIZE)

        nonce_client = os.urandom(NONCE_SIZE)
        secret = os.urandom(SESSION_SECRET_SIZE)
        encrypted_secret = server_public_key.encrypt(
            secret,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=OAEP_LABEL,
            ),
        )
        transcript = _signature_input(nonce_server, nonce_client, encrypted_secret)
        signature = client_private_key.sign(
            transcript,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )

        send_json(
            sock,
            {
                "type": "client_key_exchange",
                "version": PROTOCOL_VERSION,
                "nonce_c": _b64encode(nonce_client),
                "encrypted_secret": _b64encode(encrypted_secret),
                "signature": _b64encode(signature),
            },
        )

        encryption_key, mac_key = _derive_keys(secret, nonce_server, nonce_client)
        finished = recv_json(sock)
        _check_message_type(finished, "server_finished")
        received_mac = _b64decode_field(finished, "verify_data", 32)
        expected_mac = _finished_mac(mac_key, nonce_server, nonce_client)
        if not hmac.compare_digest(received_mac, expected_mac):
            raise HandshakeError("server Finished verification failed")

        return SessionKeys(encryption_key, mac_key, nonce_server, nonce_client)
    except ProtocolError as exc:
        raise HandshakeError(f"handshake protocol error: {exc}") from exc


def server_handshake(
    sock: socket.socket,
    server_private_key: rsa.RSAPrivateKey,
    trusted_client_public_key: rsa.RSAPublicKey,
) -> SessionKeys:
    """Run the server side and authenticate the client before deriving keys.

    The trusted client public key is pinned locally; this function does not
    accept a client key supplied by the connecting peer.
    """
    nonce_server = os.urandom(NONCE_SIZE)
    try:
        send_json(
            sock,
            {
                "type": "server_hello",
                "version": PROTOCOL_VERSION,
                "nonce_s": _b64encode(nonce_server),
            },
        )
        key_exchange = recv_json(sock)
        _check_message_type(key_exchange, "client_key_exchange")
        nonce_client = _b64decode_field(key_exchange, "nonce_c", NONCE_SIZE)
        encrypted_secret = _b64decode_field(key_exchange, "encrypted_secret")
        signature = _b64decode_field(key_exchange, "signature")

        # Bound fields before doing cryptographic operations. For RSA, ciphertext
        # and signature sizes must match the configured keys' modulus lengths.
        expected_ciphertext_size = (server_private_key.key_size + 7) // 8
        expected_signature_size = (trusted_client_public_key.key_size + 7) // 8
        if len(encrypted_secret) != expected_ciphertext_size:
            raise HandshakeError("encrypted session secret has an unexpected length")
        if len(signature) != expected_signature_size:
            raise HandshakeError("client signature has an unexpected length")

        transcript = _signature_input(nonce_server, nonce_client, encrypted_secret)
        try:
            trusted_client_public_key.verify(
                signature,
                transcript,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
        except InvalidSignature as exc:
            raise HandshakeError("client handshake signature is invalid") from exc

        try:
            secret = server_private_key.decrypt(
                encrypted_secret,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=OAEP_LABEL,
                ),
            )
        except ValueError as exc:
            raise HandshakeError("could not decrypt session secret") from exc
        if len(secret) != SESSION_SECRET_SIZE:
            raise HandshakeError("decrypted session secret has an invalid length")

        encryption_key, mac_key = _derive_keys(secret, nonce_server, nonce_client)
        send_json(
            sock,
            {
                "type": "server_finished",
                "version": PROTOCOL_VERSION,
                "verify_data": _b64encode(_finished_mac(mac_key, nonce_server, nonce_client)),
            },
        )
        return SessionKeys(encryption_key, mac_key, nonce_server, nonce_client)
    except ProtocolError as exc:
        raise HandshakeError(f"handshake protocol error: {exc}") from exc
