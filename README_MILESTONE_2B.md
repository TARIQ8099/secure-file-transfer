# Milestone 2B — Standalone authenticated handshake

This adds a standalone implementation of the handshake described in the course proposal. It does not yet change `client.py` or `server.py` or send file records securely.

## Files added

- `handshake.py`: RSA-OAEP session-secret encryption, RSA-PSS client authentication, HKDF-SHA256 key derivation, and server Finished HMAC verification.
- `handshake_demo.py`: runs both handshake roles locally using the existing `keys/*.pem` files and prompts for private-key passphrases. Passphrases are not printed or saved.
- `tests/test_handshake.py`: isolated tests using temporary generated keys; the test suite does not replace or depend on the user's actual keys.

## Before running

From the project root, make sure the project virtual environment is active or invoke its Python directly. `cryptography` must be installed in `.venv`.

## Run automated tests

```powershell
.\.venv\Scripts\python.exe run_tests.py
```

The original eight Milestone 1 tests should still pass, together with six new handshake tests.

## Run with the current key files

```powershell
.\.venv\Scripts\python.exe handshake_demo.py
```

Enter the server and client private-key passphrases at the prompts. Input is hidden. The demo uses an in-process socket pair and does not transfer a file or modify the existing keys. Expected success messages confirm RSA-OAEP, RSA-PSS, HKDF, Finished HMAC verification, and that both sides derive matching keys. No key material is printed.

## Security and scope notes

- Keep `keys/*_private.pem` and passphrases private; never commit them to a repository.
- The client's server public key and server's trusted client public key are pinned from local PEM files. Their distribution and fingerprint verification must be handled securely.
- This is a teaching protocol, not a replacement for TLS. The proposal's AES-CBC/HMAC record layer, sequence checks, error logging, and relay tests have not yet been integrated.
- Only allow application file transfer after the client handshake returns successfully. The current plaintext baseline remains unchanged.
