# Milestone 3 — Secure file records and secure-mode transfer

This milestone adds a secure-mode sender and receiver without changing the
working plain-mode `client.py` and `server.py` baseline.

## New files

- `secure_records.py`: AES-256-CBC + PKCS#7 encryption, HMAC-SHA256 encrypt-then-MAC, a fresh IV per record, record direction and sequence validation.
- `secure_client.py`: authenticated handshake followed by encrypted transfer.
- `secure_server.py`: authenticated client verification, record validation, temporary-file handling and SHA-256 verification.
- `tests/test_secure_records.py`: record confidentiality/integrity/replay/direction tests.
- `tests/test_secure_transfer.py`: end-to-end secure transfer tests with temporary in-memory test keys.

## Run tests

From the project root in PowerShell:

```powershell
.\.venv\Scripts\python.exe run_tests.py
```

The tests use generated in-memory test keys and do not modify your existing keys.

## Run the secure-mode demonstration

Terminal 1: start the secure receiver. This prompts for the existing server private-key passphrase.

```powershell
.\.venv\Scripts\python.exe secure_server.py
```

Terminal 2: send a file. This prompts for the existing client private-key passphrase.

```powershell
.\.venv\Scripts\python.exe secure_client.py .\sample_files\hello.txt
```

The secure receiver defaults to `127.0.0.1:5002`, leaving the original plaintext
baseline on `127.0.0.1:5001` unchanged. Keep the demonstration on loopback.

## Protocol behavior

- The existing RSA/OAEP + RSA/PSS + HKDF handshake runs first.
- Client records are direction 0; server records are direction 1.
- Each direction uses its own monotonically increasing sequence counter starting at 0.
- Each record gets a new random 16-byte CBC IV.
- The HMAC covers the length prefix, sequence, direction, type, IV and ciphertext.
- The receiver authenticates the record before checking sequence and before decryption.
- The server writes into a `.part` file, validates the announced size and SHA-256, and only then publishes the completed file.

## Important limitation

This is a custom educational protocol built to match the course proposal. It is
not a substitute for TLS or a reviewed production protocol. The proposal's
RSA key transport does not provide forward secrecy. Keep the server bound to
loopback for this course demonstration, and use only synthetic test data.
