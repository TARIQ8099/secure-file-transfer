# Milestone 4 — Controlled relay attacks

This addition provides a frame-aware relay for testing only your own client and
server on loopback. It forwards handshake JSON unchanged and can alter, replay,
or drop an encrypted record so the receiver's checks can be observed.

## Add these files

Copy `relay.py` into the project root and `tests/test_relay.py` into the existing
`tests` directory. Do not overwrite any key files or existing client/server files.

## Automated tests

```powershell
.\.venv\Scripts\python.exe run_tests.py
```

The suite should now report 28 tests total (21 prior tests + 7 relay tests).

## Run a pass-through relay first

Terminal A — secure receiver:

```powershell
.\.venv\Scripts\python.exe secure_server.py
```

Terminal B — relay, with no attack:

```powershell
.\.venv\Scripts\python.exe relay.py --attack none
```

Terminal C — use port 5003 to connect to the relay:

```powershell
.\.venv\Scripts\python.exe secure_client.py .\sample_files\hello.txt --host 127.0.0.1 --port 5003
```

A pass-through transfer should succeed. The secure server remains on port 5002;
the relay listens on 5003 and forwards to 5002.

## Run attacks (one at a time)

Stop the relay with Ctrl+C, then restart it with one mode from this list:

- `tamper-header` — flips one bit in the clear record header; HMAC should fail.
- `tamper-iv` — flips one bit in the IV; HMAC should fail.
- `tamper-ciphertext` — flips one bit in ciphertext; HMAC should fail.
- `tamper-tag` — flips one bit in the authentication tag; HMAC should fail.
- `replay` — repeats the first client secure record; the server should reject its sequence number.
- `drop-data` — drops the first encrypted file-data record; the server should reject a sequence gap or otherwise fail the transfer, and should not publish a completed file.

For example:

```powershell
.\.venv\Scripts\python.exe relay.py --attack tamper-ciphertext
```

In another terminal, run the same `secure_client.py` command shown above.
Record both the relay output and the secure server's rejection log. Because attack
modes intentionally break the transfer, a client-side error is an expected outcome;
the key evidence is that the server rejects the record and does not publish a partial
file as a completed file.

Restart the relay separately for each attack. Use only loopback and synthetic files.

## Notes

- The relay is deliberately restricted to loopback host addresses.
- It forwards protocol control messages unchanged and attacks the first matching
  encrypted record for that connection.
- An attack can close the connection early, so capture evidence from the relay,
  client, and server rather than relying only on the client error.
- This is a teaching tool for this custom educational protocol, not a production
  network proxy or a replacement for TLS.
