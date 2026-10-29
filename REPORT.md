# Secure File Transfer System Using AES and HMAC with RSA Key Exchange

**Final project report, Network Security course**

| Item | Detail |
|---|---|
| Project | Course project No. 5, "Secure File Transfer System (AES + HMAC)" |
| Course | Network Security |
| School | School of Computer Science and Artificial Intelligence, Zhengzhou University |
| Instructor | Kanwal Ahmed |
| Student | MD Tariq Uz Zaman, Software Engineering, student ID 202380090115 |
| Code version | Git commit `329df3f` on branch `main`, plus the test script `handshake_replay_test.py` added on 29 October 2026 |
| Report date | 29 October 2026 |

## Abstract

I designed and built a small file-transfer protocol in Python that protects a file in transit with AES-256-CBC encryption, HMAC-SHA256 authentication and an RSA-based handshake. The client sends a fresh 32-byte session secret encrypted with RSA-OAEP and signs the exchange with RSA-PSS. Both sides derive separate encryption and MAC keys with HKDF-SHA256, and the server proves that it holds its private key with a Finished HMAC. Each record then carries a sequence number and a direction byte under the HMAC, and the receiver checks the SHA-256 of the whole file before it saves anything. A plain mode without protection serves as the baseline.

I evaluated the system with 29 automated tests and eight manual tests (T1 to T8) on the loopback interface of one Windows 11 laptop, and all eight manual tests pass with saved evidence. A passive observer cannot read the file. The receiver rejects a record with one flipped bit in its header, IV, ciphertext or tag, as well as repeated, reordered and dropped records and a handshake message replayed into a new session. It refuses a fake server and an unknown client, and files from 0 bytes to 100 MB arrive intact in both modes. Over five 100 MB transfers per mode, secure mode took about 49.5% longer than plain mode on this machine. The report also discloses an old private key that remains in Git history, the lack of forward secrecy and the other limits of this educational protocol, which is not a replacement for TLS.

## Contents

- [1. Introduction](#1-introduction)
- [2. Technologies and Development Environment](#2-technologies-and-development-environment)
- [3. System Architecture](#3-system-architecture)
- [4. Protocol Design](#4-protocol-design)
- [5. Implementation](#5-implementation)
- [6. Threat Model and Security Assumptions](#6-threat-model-and-security-assumptions)
- [7. Testing Methodology](#7-testing-methodology)
- [8. Results](#8-results)
- [9. Performance Evaluation](#9-performance-evaluation)
- [10. Discussion](#10-discussion)
- [11. Ethical and Safe Testing Boundaries](#11-ethical-and-safe-testing-boundaries)
- [12. Conclusion](#12-conclusion)
- [13. Future Improvements](#13-future-improvements)
- [References](#references)
- [Appendix A. Reproducing the Tests](#appendix-a-reproducing-the-tests)
- [Appendix B. Selected Evidence Screenshots](#appendix-b-selected-evidence-screenshots)

Evidence items are cited as E01 to E77 and missing items as M1 to M10; E59 to E77 come from test runs added later on 29 October 2026. `EVIDENCE_INDEX.md` lists every item with its path and how I inspected it.

## 1. Introduction

### 1.1 Background

Files often cross networks that their owner does not control, such as campus Wi-Fi, shared switches and the internet. If you send a file over a raw TCP socket or FTP, anyone who captures the traffic can read it, and anyone on the path can change it without the receiver noticing. ITU-T X.800 names these threats release of message contents, modification of messages and replay [1], and Stallings covers them in the course textbook [2]. TLS 1.3 solves them in practice [3], but a TLS library hides how. For this project I combined standard primitives from the Python `cryptography` library [7] into a small protocol of my own, so that I could test and explain each mechanism on its own.

### 1.2 Problem statement

The project needed a sender and a receiver that move one file over TCP with four guarantees:

- a passive observer cannot read the file;
- an attacker on the path cannot change, repeat, reorder or drop records without the receiver detecting it;
- a party without the right private key cannot pose as the server or as an allowed client;
- the receiver saves the file only when its size and SHA-256 match the values the sender announced.

The project also had to demonstrate these properties with packet captures and controlled attacks, and to measure what they cost.

### 1.3 Objectives

The proposal [14] set seven objectives:

1. Design a file-transfer protocol with a handshake and a record format, and write a threat table for it.
2. Implement a sender and a receiver with a plain mode and a secure mode.
3. Agree on session keys with RSA-OAEP and HKDF, and authenticate both sides with an RSA-PSS signature and an HMAC.
4. Protect every record with AES-256-CBC, HMAC-SHA256 (encrypt-then-MAC) and a sequence number.
5. Show with Wireshark that secure mode hides file content that plain mode exposes.
6. Show with a test relay that the receiver rejects changed, repeated, reordered and missing records, and logs each rejection.
7. Measure how much the protection slows the transfer down.

Section 12 reviews each objective against the evidence.

### 1.4 Scope and assumptions

- Everything runs on one Windows 11 laptop. Client, server, relay and Wireshark use the loopback interface, and the servers and the relay refuse to bind to a non-loopback address.
- One connection carries one file.
- Keys are distributed by copying PEM files. The client pins one server public key, and the server trusts one client public key.
- Both endpoints are trusted. As in the proposal, denial of service, theft of a private key and malware on either computer are out of scope.
- All test files contain synthetic data.
- The protocol is an educational design. It is not a replacement for TLS and is not suitable for protecting real data.

## 2. Technologies and Development Environment

| Component | Version or detail |
|---|---|
| Operating system | Windows 11 Pro, build 10.0.26200 |
| Language | Python 3.13.14 in the project virtual environment `.venv` |
| Cryptography | `cryptography` 50.0.2, with `cffi` 2.1.1 and `pycparser` 3.12, pinned in `requirements.txt` |
| Packet capture | Wireshark with the Npcap loopback adapter `\Device\NPF_Loopback` [8] |
| Checks | PowerShell, including `Get-FileHash` and `Get-ChildItem` |
| Editor | Visual Studio Code |
| Version control | Git, with a private GitHub repository |

The project needs Python 3.13 or newer because the file-name check calls `os.path.isreserved`, which Python added in version 3.13.

## 3. System Architecture

Figure 1 shows the components. In normal use the client connects straight to the server. In an attack test the client connects to the relay, which forwards the traffic to the server and changes one record on the way. Wireshark captures the loopback interface. Two copies of the secure server, each with its own keys, serve the fake-server and unknown-client tests.

![Figure 1. System architecture and test setup](figures/architecture.svg)

*Figure 1. System architecture and test setup.*

*Table 1. Programs and ports*

| Program | Role | Port |
|---|---|---|
| `client.py`, `server.py` | Plain-mode sender and receiver (baseline) | 5001 |
| `secure_client.py`, `secure_server.py` | Secure-mode sender and receiver | 5002 |
| `relay.py` | Attack relay with tamper, replay and drop modes | 5003 by default; on 29 October, 5006 in the replay and drop runs and 5007 in the IV and ciphertext runs |
| `relay_reorder_test.py` | Copy of `relay.py` with an added `reorder` mode | 5006 in the run of 27 October |
| `handshake_replay_test.py` | Passes one session through, then replays its key exchange into a new session (T3) | 5007 in the run of 29 October |
| `fake_server_test/secure_server.py` | Server copy started with a different server key pair (T5) | 5004 |
| `unknown_client_test/` | Server and client copies; the client key is not trusted (T6) | 5005 |

## 4. Protocol Design

### 4.1 Message flow

Figure 2 shows one secure-mode session. Three JSON messages form the handshake. After that, every message is an encrypted and authenticated record.

![Figure 2. Handshake and record exchange in secure mode](figures/handshake.svg)

*Figure 2. Handshake and record exchange in secure mode.*

### 4.2 RSA handshake and authentication

`handshake.py` implements the handshake. Each message is a JSON object with a type and protocol version 1, sent after a 4-byte big-endian length. `protocol.py` limits these messages to 64 KiB.

1. **server_hello.** The server sends a fresh 32-byte nonce `Ns` from `os.urandom`.
2. **client_key_exchange.** The client picks a random 32-byte secret `S` and a 32-byte nonce `Nc`. It encrypts `S` with the pinned server public key using RSA-OAEP with SHA-256, MGF1-SHA-256 and the label `ZZU-SFT-v1 RSA-OAEP session secret` [6]. It then signs a context label, `Ns`, `Nc`, the ciphertext length and the ciphertext `E` with RSA-PSS (SHA-256, MGF1-SHA-256, maximum salt length).
3. **Server checks.** The server first checks that `E` and the signature have the byte lengths of its RSA-3072 keys. Next it verifies the signature with the pinned client public key, and only after that does it decrypt `S`. A peer without the client's private key never reaches the decryption step, so the server cannot serve as a decryption oracle.
4. **server_finished.** Both sides derive the session keys (Section 4.3). The server sends an HMAC-SHA256 under `K_mac` of a context label, `Ns` and `Nc`. The client compares it with `hmac.compare_digest`, a constant-time comparison, and sends no file data unless the values match. Only a server that decrypted `S` can compute this value, so the check authenticates the server.

The signature covers the server's fresh nonce, so a recorded `client_key_exchange` does not verify in a later session. The OAEP encryption, the signature, the key derivation and the Finished MAC each use their own context label, so a value made for one step cannot pass as another.

### 4.3 Session-key derivation and management

`_derive_keys` runs HKDF-SHA256 [9] over `S` with the salt `Ns` followed by `Nc` and the info string `ZZU-SFT-v1 AES-256-CBC and HMAC-SHA256 keys`. It splits the 64-byte output into `K_enc` (32 bytes, for AES-256) and `K_mac` (32 bytes, for HMAC-SHA256). `S`, `Ns` and `Nc` are new in every session, so every session gets new keys.

The keys live only in memory. The `SessionKeys` class carries the instruction never to print or log them, and no code path writes them out. The same `K_enc` and `K_mac` protect both directions; Section 4.5 explains how the direction byte keeps the two directions apart.

### 4.4 Record protection with AES-256-CBC and HMAC-SHA256

`secure_records.py` protects each record in four steps:

1. Pad the plaintext with PKCS#7 to a multiple of 16 bytes.
2. Encrypt it with AES-256 [4] in CBC mode [11] under `K_enc`, with a new random 16-byte IV from `os.urandom`.
3. Compute HMAC-SHA256 [5] under `K_mac` over the length prefix, the clear-text header, the IV and the ciphertext.
4. Send the length, header, IV, ciphertext and 32-byte tag.

This order is encrypt-then-MAC, the generic composition that Bellare and Namprempre proved secure [10]. The receiver checks the tag before it parses the header or decrypts, so changed bytes never reach the CBC and padding code. That ordering also closes the padding-oracle attacks that affect CBC when the MAC is checked after decryption.

### 4.5 Record format, sequence numbers and direction

*Table 2. Record layout*

| Field | Size | Purpose |
|---|---|---|
| Length | 4 bytes | Size of the rest of the record |
| Sequence number | 8 bytes | Starts at 0 in each direction and increases by one per record |
| Direction | 1 byte | 0 for client to server, 1 for server to client |
| Type | 1 byte | 1 metadata, 2 data, 3 end of file, 4 result, 5 response, 6 error |
| IV | 16 bytes | New random value for every record |
| Ciphertext | variable | AES-256-CBC with PKCS#7 padding, at most 64 KiB of plaintext |
| Tag | 32 bytes | HMAC-SHA256 under `K_mac` over all the fields above |

`receive_record` checks each record in this order:

1. The length lies between 74 bytes (header, IV, one AES block and tag) and 1 MiB.
2. The tag matches, compared in constant time.
3. The direction byte is the one this side expects.
4. The sequence number equals the next expected value.
5. The ciphertext length is a non-zero multiple of 16.
6. Decryption and padding removal succeed, and the plaintext is at most 64 KiB.

Each side keeps one counter per direction, starting at 0. The sender refuses to use a number above 2^64 - 1, and the receiver advances its counter only after a record passes every check. A repeated record therefore carries an old number, a dropped record leaves a gap, and swapped records arrive out of order; all three fail check 4. A record reflected back to its sender fails check 3.

The length and the header (sequence number, direction and type) travel in clear text. The HMAC stops anyone from changing them, but an observer can read them (Section 8.2).

### 4.6 File-transfer workflow and integrity verification

1. The client computes the SHA-256 of the whole file and runs the handshake.
2. The client sends a metadata record (sequence 0) with the file name, size and SHA-256.
3. The server validates the metadata. The file name must be 1 to 255 characters and must not be `.` or `..`, contain `/` or `\`, contain any of `< > : " | ? *` or a control character, or be a Windows reserved name such as `CON` (checked when the server runs on Windows). The size must lie between 0 and 1 GiB, and the hash must be 64 hexadecimal characters.
4. The server picks a destination that does not overwrite an existing file (`name (1).ext`, `name (2).ext` and so on), confirms that the resolved destination lies inside the output folder, and replies with a `ready` response record.
5. The client sends the file in data records of up to 64 KiB (sequence 1 to n), then an empty end-of-file record.
6. The server writes the data to a temporary file named `.<random>.part`. It rejects empty data records, records over 64 KiB and any data beyond the announced size.
7. After the end-of-file record the server checks the byte count and the SHA-256, renames the `.part` file to the final name, and sends an encrypted result record.

If any step fails, the server deletes the `.part` file and logs a warning with the time, the peer address and the reason. Application errors, such as invalid metadata, also get a generic encrypted error record. Record-level failures, such as a bad tag or a wrong sequence number, are logged and the connection is closed without a reply.

### 4.7 Plain mode

`client.py` sends a length-prefixed JSON header with the file name, size and SHA-256. After the server replies `ready`, the client sends the raw file bytes. The server applies the same metadata validation, `.part` handling, size check and SHA-256 check as secure mode, then replies with a JSON result. Plain mode has no encryption and no authentication; it exists as the baseline for T1 and T8.

### 4.8 Network exposure

All servers and the relay bind to `127.0.0.1` and refuse other addresses. I also created a Windows Defender Firewall inbound rule named "ZZU Secure File Transfer - TCP 5002 Loopback Only", which allows TCP port 5002 with the local and remote addresses set to `127.0.0.1` (E53, E54). Windows Defender Firewall does not normally filter loopback connections, so the rule documents the intended scope. The binding to `127.0.0.1` is what keeps the servers off the network.

## 5. Implementation

### 5.1 Source files

*Table 3. Source files at commit 329df3f, plus the T3 test script*

| File | Lines | Purpose |
|---|---|---|
| `protocol.py` | 67 | Length-prefixed JSON messages and exact-length socket reads |
| `handshake.py` | 283 | Handshake, key loading and key derivation |
| `secure_records.py` | 178 | Record encryption, authentication and validation |
| `secure_client.py` | 168 | Secure-mode sender |
| `secure_server.py` | 287 | Secure-mode receiver |
| `client.py` | 98 | Plain-mode sender |
| `server.py` | 207 | Plain-mode receiver |
| `keygen.py` | 138 | RSA-3072 key generation |
| `handshake_demo.py` | 91 | Runs both handshake roles in one process (Milestone 2B) |
| `relay.py` | 235 | Loopback attack relay |
| `relay_reorder_test.py` | 268 | Copy of `relay.py` with the `reorder` mode |
| `handshake_replay_test.py` | 200 | Loopback test for the T3 handshake replay, added on 29 October 2026 |
| `run_tests.py` | 15 | Runs the `tests/` suite |
| `tests/` (6 files) | 614 | Automated unit and integration tests |

### 5.2 Key generation and storage

`keygen.py` creates an RSA-3072 key pair (public exponent 65537) for the server and one for the client in a single run. It asks for each private-key passphrase twice and requires at least 12 characters. It saves each private key as a PKCS#8 PEM file encrypted with that passphrase, saves the public keys as PEM files, and prints a SHA-256 fingerprint of each public key. It refuses to overwrite existing keys unless you pass `--force`, which replaces all four files. Both `load_private_key` and `load_public_key` reject keys smaller than 2048 bits. At startup `secure_server.py` checks that its private key matches `keys/server_public.pem`.

`.gitignore` excludes `keys/*` and every `*_private.pem` file under a `keys/` folder. Section 10.3 covers the private keys that reached Git history before that rule existed.

### 5.3 Error handling and logging

Both servers catch handshake, record, protocol, validation and operating-system errors for each connection. They delete any `.part` file and log a `WARNING` line with a timestamp, the peer address and the reason, then wait for the next connection. The proposal planned to write these lines to a `security.log` file. The implementation writes them to the server console only; no code creates a log file, and the `logs/` folder holds just a placeholder. The console screenshots in this report serve as the security log.

### 5.4 The attack relay

`relay.py` accepts the client on port 5003 by default, opens its own connection to the server and forwards frames in both directions. It reads whole frames using the 4-byte length, treats frames that start with `{` as handshake JSON, and forwards those unchanged. In each connection it attacks only the first matching client-to-server record:

| Mode | Change |
|---|---|
| `tamper-header` | Flips one bit in the record-type byte of the clear header |
| `tamper-iv` | Flips one bit in the first IV byte |
| `tamper-ciphertext` | Flips one bit in the first ciphertext byte |
| `tamper-tag` | Flips one bit in the last tag byte |
| `replay` | Sends the first client record twice |
| `drop-data` | Drops the first data record |
| `reorder` (`relay_reorder_test.py` only) | Holds the first data record and sends it after the second |

The first client record is the metadata record, so the tamper and replay modes act on it. Both relays refuse non-loopback addresses for the listener and the upstream server.

Both relays set `SO_REUSEADDR` on their listening socket. On Windows that option lets a second process bind a port that is already in use, so a relay left running from an earlier test can take connections meant for a new one. I found three such leftover relays on 29 October (Section 10.4). For the later runs I checked the listening ports and processes first and used a free port.

For the handshake replay in T3 I added a separate script, `handshake_replay_test.py`, because the relay forwards handshake messages unchanged. The script uses only the Python standard library, holds no keys and imports no cryptographic code. It listens on one loopback port with exclusive use (`SO_EXCLUSIVEADDRUSE`), passes one genuine client session through to the server unchanged and keeps a copy of the client's `client_key_exchange`. It then opens a new connection, receives a fresh `server_hello` and sends the copy unchanged. It replays only if the server accepted the message in the first session, which it confirms by seeing `server_finished`, so a rejection can come only from the new server nonce.

### 5.5 Copies for the negative tests

`fake_server_test/` and `unknown_client_test/` contain byte-identical copies of `handshake.py`, `protocol.py`, `secure_records.py` and `secure_server.py` (and, in `unknown_client_test/`, `secure_client.py`). I confirmed this with SHA-256 during the audit. Each folder loads keys from its own `keys/` folder, which is not in Git:

- the fake server has its own server key pair and trusts the real client public key, so it passes the signature check and then fails to decrypt;
- the unknown-client server holds the real server key and trusts the real client public key, while its client signs with a different key.

### 5.6 Changes made during the final review

| Commit | Date | Change |
|---|---|---|
| `f75baa7` | 28 Oct 2026 | Both servers and the two test-folder copies reject names that contain the characters Windows forbids (listed in Section 4.6) and, on Windows, reserved names such as `CON`. They also confirm that the resolved destination lies inside the output folder. New test `test_metadata_rejects_unsafe_windows_names`. |
| `5372aa4` | 28 Oct 2026 | Rotated all key pairs, stopped tracking private keys and added `**/keys/*_private.pem` to `.gitignore`. |
| `51d5f05` | 28 Oct 2026 | Added setup, running and academic-project sections to `README.md`. |
| `329df3f` | 28 Oct 2026 | Converted `requirements.txt` from UTF-16 to UTF-8 and replaced a duplicated `if/else` branch in the sequence update of the three `secure_records.py` copies with one statement. Behaviour unchanged. |

The file-name fix closed a real weakness. On Windows, joining the output folder with a name such as `D:evil.txt` produces a drive-relative path outside the folder, a colon can address an NTFS alternate data stream, and names such as `CON` refer to devices. Before the fix both servers accepted such names. In secure mode only a client holding the trusted key could send one; in plain mode, which has no authentication, any local process could. The regression test passes (E45), and transfers after the fix work in both modes (E46 to E49).

## 6. Threat Model and Security Assumptions

The tests assume three kinds of attacker, none of whom holds a private key:

- a **passive observer** who records all loopback traffic, played by Wireshark;
- an **active attacker on the path** who can change, repeat, drop or reorder client records, played by the relay;
- an **impersonator** who runs a server with another key pair or a client with an untrusted key.

*Table 4. Threats, defences and tests. The service column uses the X.800 names [1].*

| Threat | Example | Defence in the code | X.800 service | Test |
|---|---|---|---|---|
| Eavesdropping | Capture the file in transit | AES-256-CBC with new keys in every session | Data confidentiality | T1 |
| Modification | Flip one bit of a record | HMAC-SHA256 checked before parsing and decryption | Connection integrity without recovery | T2 |
| Replay | Send a record or an old handshake again | Sequence numbers; signature over the fresh server nonce | Connection integrity without recovery | T3 |
| Reordering or loss | Swap or drop records | Sequence numbers; whole-file SHA-256 | Connection integrity without recovery | T4 |
| Server impersonation | Client reaches a fake server | Pinned server key; only the real key decrypts `S`; Finished HMAC | Peer entity authentication | T5 |
| Client impersonation | Unknown sender uploads a file | RSA-PSS signature checked against the pinned client key | Peer entity and data origin authentication | T6 |
| Corrupted or truncated file | Wrong or missing bytes | Size and SHA-256 check before the `.part` file is renamed | Data integrity | T7 |
| Path escape | File name `../x` or `D:evil.txt` | Name validation and a resolved-path check | Access control (local) | Automated test |

X.800 defines connection integrity without recovery as detecting modification, insertion, deletion or replay of data on a connection without trying to repair it. That matches this design: the receiver closes the connection at the first bad record.

**Outside the threat model:** denial of service, theft of a private key or passphrase, malware on either endpoint, side channels, and attacks on the operating system or Python runtime. Section 10.2 describes what an attacker who steals the server key could do.

## 7. Testing Methodology

### 7.1 Environment and evidence

All tests ran on one Windows 11 laptop in the project folder. For the manual tests I kept separate terminals for the server, the relay and the client and saved screenshots of each. I compared files with PowerShell `Get-FileHash` and checked `received_files/` for leftover `.part` files with `Get-ChildItem`. The screenshots are in `evidence/screenshots/`, the two logs from the later runs are in `logs/`, and the two captures are in the repository root.

### 7.2 Automated tests

`run_tests.py` runs 29 tests. None of them use the real keys; tests that need keys generate temporary RSA keys in memory.

*Table 5. Automated tests*

| File | Tests | What they check |
|---|---|---|
| `tests/test_protocol.py` | 3 | JSON framing round trip; exact-length reads; early connection close |
| `tests/test_handshake.py` | 6 | Both sides derive the same keys; an unknown client is rejected; the Finished MAC depends on the nonces; HKDF yields two different 32-byte keys; the client rejects a wrong Finished; a signature fails when a nonce changes |
| `tests/test_secure_records.py` | 5 | Record round trip; changed ciphertext rejected before decryption; repeated record rejected by sequence number; wrong direction rejected; oversized plaintext refused |
| `tests/test_secure_transfer.py` | 2 | Secure transfer of a binary file and an empty file |
| `tests/test_relay.py` | 7 | Relay frame classification; each tamper mode flips one byte; tampering skips server records; replay duplicates one record; drop waits for a data record; the header stays readable |
| `tests/test_transfer.py` | 6 | Plain transfer of binary and empty files; no overwrite of an existing name; hash mismatch rejected and the partial file removed; path traversal rejected; unsafe Windows names rejected by both servers |

The suite reported 28 tests on 26 and 27 October (E43, E44), 29 tests after the file-name fix on 28 October (E24) and 29 tests, all passing in 0.410 s, when I ran it during this audit on 29 October (E56).

These tests check each defence in isolation. None of them runs an attack end to end through the relay and a live server, and the `reorder` mode has no automated test.

### 7.3 Manual tests T1 to T8

*Table 6. Manual tests as planned in the proposal [14]*

| Test | Planned method | Expected result |
|---|---|---|
| T1 Confidentiality | Send a file containing `ZZU-NS-2026-SECRET` in both modes while Wireshark captures; search both captures | Marker in the plain capture, absent from the secure capture |
| T2 Modification | Relay flips one bit in the header, the IV, the ciphertext and the tag, in four runs | Every run rejected as a bad tag; no partial file left |
| T3 Replay | Relay sends one record twice; in a second run, an old key exchange goes into a new session | Bad sequence number; the old handshake fails the signature check |
| T4 Reordering and loss | Relay swaps two records; in a second run it drops one | Both rejected as a bad sequence number |
| T5 Fake server | Client connects to a server started with a different key pair | Client stops and sends no file data |
| T6 Unknown client | Client signs with a key the server does not trust | Server rejects the handshake |
| T7 Correctness | Send 0 B, 1 B, 1 MB and 100 MB files, text and binary, in both modes | SHA-256 of sent and received files match |
| T8 Speed | Time five 100 MB transfers in each mode | Average speed of each mode and the extra cost of secure mode |

### 7.4 How I verified the evidence

I did not accept a result from a single screenshot or a client error alone. For each attack test I matched the relay log, the server log and the client output by time and port number. The relay connects to the server from a new port, normally one above the client's port, which makes the match direct. I also used six independent checks:

- I parsed both capture files with a small script that reassembles the project's TCP streams, searches them for the marker and lists the frames an observer can see. It counts traffic on other ports without decoding it.
- I verified the client signature recorded in `secure-mode.pcapng` against the public keys stored in Git history (Section 10.3).
- I re-hashed every file in `received_files/` and compared it with its source file in `sample_files/` (E55); after the later runs all 32 files still match.
- I read the text of the 52 screenshots from the first audit with the Windows built-in OCR engine and opened the key ones directly, and I opened each of the 17 screenshots added later directly. `EVIDENCE_INDEX.md` records which method applies to each item.
- I reran the automated suite (E56).
- Before each run added later on 29 October I checked which processes listened on ports 5001 to 5010, and afterwards I stopped my own test processes by their process IDs.

### 7.5 Status values

- **PASS**: the evidence verifies the test objective. For an attack test, PASS means the system detected and rejected the attack.
- **PARTIAL**: the evidence verifies part of the required coverage.
- **NOT VERIFIED**: the evidence is missing or insufficient.
- **FAIL**: the system did not meet the test objective.

## 8. Results

### 8.1 Summary

*Table 7. Results of T1 to T8*

| Test | Objective | Method | Expected | Observed | Evidence | Status | Limitations |
|---|---|---|---|---|---|---|---|
| T1 | Confidentiality | `hello.txt` with the marker, sent in both modes under capture | Marker visible only in plain mode | Marker once in the plain session, never in the secure session | E01, E02, E03 | PASS | No plain-mode screenshot (M1); record sizes and headers stay visible |
| T2 | Modification | Relay flips one bit in the header, IV, ciphertext or tag, one mode per run | Bad tag, no partial file | All four runs rejected with "record authentication failed"; no `.part` file | E04 to E10, E18, E55, E59 to E66 | PASS | Every mode altered the metadata record |
| T3 | Replay | Relay repeats the first record; a script replays a recorded key exchange into a new session | Bad sequence number; signature failure | Record replay rejected with "expected 1, got 0"; handshake replay rejected with "client handshake signature is invalid" | E11 to E14, E18, E73 to E77 | PASS | Handshake replay used a separate script, not the relay |
| T4 | Reordering and loss | Relay swaps two data records; drops one | Bad sequence number in both runs | Both rejected with "expected 1, got 2"; no `.part` file | E15 to E20 | PASS | Reorder run used a separate relay copy |
| T5 | Server impersonation | Client against a server with another key pair | Client sends no file data | Fake server failed to decrypt the secret; client stopped in the handshake | E21 to E24 | PASS | Failure occurs before the Finished check |
| T6 | Client impersonation | Client signs with an untrusted key | Handshake rejected | "client handshake signature is invalid" | E25 to E28 | PASS | One pinned client key, no revocation |
| T7 | Correctness | Six files from 0 B to 100 MB, in both modes | Hashes match | All twelve transfers match; re-hash of all received files confirms | E16, E29 to E42, E55, E67 to E72 | PASS | Five plain-mode hashes compared by a helper script (E72) |
| T8 | Speed | Five 100 MB transfers per mode | Average speed and overhead | Plain 0.206 s, secure 0.308 s; about 49.5% more time | E41, E42, E55 | PASS | Loopback only; timing script not saved (M6) |

### 8.2 T1: Confidentiality and packet capture

**Method.** `sample_files/hello.txt` (45 bytes) contains the line `ZZU-NS-2026-SECRET - plain-mode demonstration`. On 25 October 2026 I sent it once in each mode while Wireshark captured `\Device\NPF_Loopback`, and saved `plain-mode.pcapng` (E01) and `secure-mode.pcapng` (E02).

**Observed result.** My capture parser found one project session in each file:

*Table 8. Project sessions in the two captures*

| Capture | Recorded | Project session | Payload | Marker found |
|---|---|---|---|---|
| E01 `plain-mode.pcapng` | 25 Oct 2026, 22:14 to 22:46 | port 5001 at 22:20:45 | 160 bytes up, 185 bytes down | once, in the client-to-server stream |
| E02 `secure-mode.pcapng` | 25 Oct 2026, 22:52 to 22:55 | port 5002 at 22:54:23 | 1,526 bytes up, 531 bytes down | never |

The two sessions match the files they produced. `received_files/hello (4).txt` was saved at 22:20:45 and `hello (5).txt` at 22:54:23, and both have the SHA-256 of `hello.txt` (E55). In the plain session an observer reads the JSON header (`file_name` `hello.txt`, `size` 45) and the 45 file bytes in clear text. The secure session holds 2,057 bytes, the size Wireshark reports in E03, where a search for the marker in the Follow TCP Stream view finds nothing.

An observer of the secure session can still read the following frames:

```
server_hello (JSON, 92 bytes)
client_key_exchange (JSON, 1160 bytes)
server_finished (JSON, 99 bytes)
record seq=0 dir=0 type=metadata (170 bytes)
record seq=0 dir=1 type=response (122 bytes)
record seq=1 dir=0 type=data     (106 bytes)
record seq=2 dir=0 type=eof      (74 bytes)
record seq=1 dir=1 type=result   (202 bytes)
```

**What this shows.** Secure mode hides the file content, the file name and the hash from a passive observer, while plain mode exposes all three.

**What it does not show.** The marker's absence does not prove that every property of the protocol is secure. The clear-text headers and record sizes leak information. The 106-byte data record contains 48 bytes of ciphertext, which tells an observer that the file is 32 to 47 bytes long; `hello.txt` is 45 bytes. The observer also sees the record types, the number of records and the timing.

**Other notes.** The captures predate later commits, but the frames in E02 have the same layout as the current record format. About 46.8 MB of the payload in E01 and 6.6 MB in E02 belongs to other programs on the same loopback interface, mostly port 7890. I did not decode that traffic (Section 10.4). No screenshot shows the marker in the plain capture (M1); the capture file itself verifies that result.

**Status: PASS.**

### 8.3 T2: Record tampering

**Method.** With `secure_server.py` on port 5002, I sent `hello.txt` through `relay.py` once per tamper mode and then checked `received_files/` for `.part` files. The header and tag runs used the relay's default port 5003. Before the IV and ciphertext runs I found leftover relays from earlier tests still holding ports 5003 and 5006 (Section 10.4), so those two runs used the free port 5007.

**Header run (29 October).** The relay terminal (saved as `T2_Tamper_Header_Client.png`, E04) shows:

```
2026-10-29 10:03:07,867 INFO Loopback relay listening on 127.0.0.1:5003 -> 127.0.0.1:5002
2026-10-29 10:03:07,867 INFO Attack mode: tamper-header
2026-10-29 10:09:26,832 INFO Accepted local client ('127.0.0.1', 12433)
2026-10-29 10:09:26,892 WARNING ATTACK tamper-header: flipped one bit in the first eligible record
```

The server rejected the relay's upstream connection two milliseconds later (E05, E18):

```
2026-10-29 10:09:26,894 WARNING Secure transfer from ('127.0.0.1', 12434) rejected/failed: record authentication failed
```

The client terminal (saved as `T2_Tamper_Header_Relay.png`, E06) shows `Secure transfer failed: incomplete secure record: connection closed before the expected bytes arrived`, followed by `PASS: No .part files found in received_files.`

**Tag run (29 October).** The relay started at 12:02:24 and attacked one connection (E07):

```
2026-10-29 13:50:09,939 INFO Accepted local client ('127.0.0.1', 1448)
2026-10-29 13:50:09,967 WARNING ATTACK tamper-tag: flipped one bit in the first eligible record
```

The server log (E08, E18) shows `2026-10-29 13:50:09,968 ... ('127.0.0.1', 1449) rejected/failed: record authentication failed`. The client reported the same error as above (E09), and the `.part` check passed (E10).

**IV run (29 October).** The relay started at 16:50:41 on port 5007, as the only listener there (E59):

```
2026-10-29 16:54:09,301 INFO Accepted local client ('127.0.0.1', 3089)
2026-10-29 16:54:09,324 WARNING ATTACK tamper-iv: flipped one bit in the first eligible record
```

The server rejected the relay's upstream connection one millisecond later (E60): `2026-10-29 16:54:09,325 WARNING Secure transfer from ('127.0.0.1', 3090) rejected/failed: record authentication failed`. The client reported the same "incomplete secure record" error (E61), and the `.part` check passed (E62).

**Ciphertext run (29 October).** The relay started at 17:15:25 on port 5007, again as the only listener there (E63):

```
2026-10-29 18:29:39,034 INFO Accepted local client ('127.0.0.1', 12858)
2026-10-29 18:29:39,058 WARNING ATTACK tamper-ciphertext: flipped one bit in the first eligible record
```

The server logged the rejection in the same millisecond (E64): `2026-10-29 18:29:39,058 WARNING Secure transfer from ('127.0.0.1', 12859) rejected/failed: record authentication failed`. The client error (E65) and the passed `.part` check (E66) match the other runs.

**Unattributed rejections.** Between the header and tag runs, the server log of 29 October also records seven "record authentication failed" rejections (11:31:41, 11:44:44, 11:57:01, 12:03:25, 12:09:42, 12:12:38 and 13:31:56) and one handshake abort at 13:34:54. No saved relay log explains them, so I do not count them for any mode (M8). Section 10.4 gives the likely cause.

**What this shows.** A flipped bit in any of the four parts of a record (the clear header, the IV, the ciphertext or the tag) makes the HMAC check fail. The server rejects the record before it parses or decrypts it, writes no file and leaves no `.part` file. No file in `received_files/` dates from any of the four runs (E55).

**What it does not show.** Every tamper mode changes the first client record, the metadata record, so the runs do not exercise a tampered data record end to end. The HMAC covers every record type in the same way, and `test_tampered_ciphertext_is_rejected_before_decryption` checks a changed data record at the record layer.

**Status: PASS.**

### 8.4 T3: Replay

**Record replay (29 October).** `relay.py` ran with `--port 5006 --attack replay`, and the client connected to port 5006. The relay logged `ATTACK replay: duplicated the first client secure record` (E11). The server accepted the metadata record, replied `ready`, then received the copy (E12, E18):

```
2026-10-29 15:29:52,079 WARNING Secure transfer from ('127.0.0.1', 14225) rejected/failed: unexpected sequence number: expected 1, got 0
```

The client reported `Secure transfer failed: incomplete secure record: connection closed before the expected bytes arrived` (E13), and the `.part` check passed (E14).

**Handshake replay (29 October).** The relay forwards handshake messages unchanged, so it cannot replay one. The separate script `handshake_replay_test.py` (Section 5.4) listened on port 5007, passed one genuine session through to the server and then replayed that session's `client_key_exchange` in a new connection (E73, E77):

```
2026-10-29 23:10:09,054 INFO Session 1: connected to the server from local port 1947
2026-10-29 23:10:09,056 INFO Session 1: server_hello, Ns starts e1236a5f833b3304
2026-10-29 23:10:09,069 INFO Session 1: captured client_key_exchange (1164 bytes, Nc starts c27097c66256e718)
2026-10-29 23:10:09,073 INFO Session 1: server_finished received, so the server accepted this key exchange
2026-10-29 23:10:09,083 INFO Session 2: connected to the server from local port 1948
2026-10-29 23:10:09,084 INFO Session 2: server_hello, Ns starts 1e5a073dfa0a41fa (session 1: e1236a5f833b3304, different: True)
2026-10-29 23:10:09,085 INFO Session 2: sent the captured client_key_exchange unchanged (1164 bytes)
2026-10-29 23:10:09,089 INFO Session 2: the server closed the connection without sending server_finished
2026-10-29 23:10:09,091 INFO RESULT: PASS: the replayed key exchange was rejected; the server log should show 'client handshake signature is invalid'
```

The server log shows both sessions, on the same two ports (E74):

```
2026-10-29 23:10:09,079 INFO Securely received 45 bytes from ('127.0.0.1', 1947); saved as received_files\hello (9).txt
2026-10-29 23:10:09,089 WARNING Secure transfer from ('127.0.0.1', 1948) rejected/failed: client handshake signature is invalid
```

The client completed session 1 normally and saved `hello (9).txt` (E75), which matches `hello.txt` by SHA-256. The `.part` check passed (E76), and no other file appeared.

**What this shows.** The receiver detects a repeated record by its old sequence number. It also rejects a recorded key exchange in a new session, because the client's signature covers the server's earlier nonce. The same bytes were accepted in session 1, so the second rejection comes from the stale nonce and not from an untrusted key, which separates this result from T6. The server rejects the replay before any decryption or key derivation.

**What it does not show.** The handshake replay used a separate script rather than the relay, and it is not part of `run_tests.py`. The script replays only the client's first handshake message; a replayed whole session would fail at that same message, so its later records would never be read. The server keeps no record of used client nonces, so its protection rests entirely on the fresh server nonce.

**Status: PASS.**

### 8.5 T4: Reordering and loss

**Reorder run (27 October).** `relay_reorder_test.py` listened on port 5006 (E15):

```
2026-10-27 20:23:10,953 INFO Accepted local client ('127.0.0.1', 13864)
2026-10-27 20:23:10,974 WARNING ATTACK reorder: buffered client data record sequence=1
2026-10-27 20:23:10,974 WARNING ATTACK reorder: swapped record order; forwarded sequence=2 then sequence=1
```

The server rejected the record (E16): `2026-10-27 20:23:10,974 WARNING Secure transfer from ('127.0.0.1', 13865) rejected/failed: unexpected sequence number: expected 1, got 2`. An earlier connection through the same relay at 20:03:15 failed because I had stopped the server at that moment; it is not a test result.

**Drop run (29 October).** `relay.py` ran with `--port 5006 --attack drop-data` and logged `ATTACK drop-data: dropped client data record sequence=1` (E17). With `hello.txt` the client sends the metadata record (0), one data record (1) and the end-of-file record (2). The relay removed record 1, so record 2 arrived when the server expected 1 (E18):

```
2026-10-29 15:45:00,888 WARNING Secure transfer from ('127.0.0.1', 6422) rejected/failed: unexpected sequence number: expected 1, got 2
```

The client reported the same "incomplete secure record" error (E19), and the `.part` check passed (E20).

**What this shows.** The receiver detects both a swapped and a missing record from the sequence number alone, before decryption, and saves nothing. The whole-file SHA-256 would have been a second barrier.

**What it does not show.** The reorder mode lives in a separate copy of the relay and has no automated test. No client screenshot from the reorder run was saved, so the file used is not recorded; the relay log shows it had at least two data records (M9).

**Status: PASS.**

### 8.6 T5: Fake server

**Method.** I generated a new key pair in `fake_server_test/keys/`, copied the real client public key into that folder, and started `fake_server_test/secure_server.py` on port 5004. The client connected with the real pinned server public key.

**Observed result (26 October).** The fake server logged (E22):

```
2026-10-26 21:43:08,042 INFO Secure-mode server listening on 127.0.0.1:5004
2026-10-26 21:48:18,766 WARNING Secure transfer from ('127.0.0.1', 3676) rejected/failed: could not decrypt session secret
```

The client stopped with `Secure transfer failed: handshake protocol error: connection closed before the expected bytes arrived` (E21). I repeated the test after the key rotation on 28 October with the same outcome; the fake server, started at 20:13:40, logged "could not decrypt session secret" again (E23, E24).

**Where the attack failed.** The fake server trusted the real client key, so the signature check passed. It then failed at RSA-OAEP decryption, because the client had encrypted `S` for the real server's key. It closed the connection without sending `server_finished`. The client was waiting for that message and stopped with a protocol error. The client never compared a Finished value, and it never sent the metadata record or any file data.

**What this shows.** Pinning the server key stops a client from sending a file to a server that lacks the matching private key.

**What it does not show.** The run did not reach the client's Finished check. `test_client_rejects_invalid_server_finished` covers that check: a fake server sends a wrong Finished value and the client rejects it.

**Status: PASS.**

### 8.7 T6: Unknown client

**Observed result (27 October).** The server copy in `unknown_client_test/` listened on port 5005 (E26):

```
2026-10-27 17:04:52,920 INFO Secure-mode server listening on 127.0.0.1:5005
2026-10-27 17:07:24,277 WARNING Secure transfer from ('127.0.0.1', 1811) rejected/failed: client handshake signature is invalid
```

The client stopped with `handshake protocol error: connection closed before the expected bytes arrived` (E25). The repeat after the key rotation on 28 October gave the same server message (E27, E28).

**What this shows.** The server authenticates the client before it decrypts anything or accepts metadata, so a sender without the trusted key cannot upload a file.

**What it does not show.** The server trusts exactly one client key. There is no list of keys, no expiry and no revocation; replacing a client key means copying a new PEM file and restarting the server.

**Status: PASS.**

### 8.8 T7: File-transfer correctness

**Secure mode.** On 26 October I created the test files (E29, E33, E37), sent them and compared hashes with `Get-FileHash` (E32, E35, E36, E39, E40). The transfer screenshots for the empty, one-byte, 1 MB text and 100 MB text files show `secure_client.py` sending to port 5002. No screenshot recorded the mode of that day's `one-MB.bin` and `100MB.bin` transfers. The 100 MB binary file is covered by the five secure T8 runs (E16, E42). On 29 October at 22:45:52 I sent `one-MB.bin` again with `secure_client.py` to port 5002 (E69). The server logged `Securely received 1000000 bytes ... saved as received_files\one-MB (2).bin` (E70), and the hashes match (E71).

**Plain mode.** On 29 October, from 18:44:19 to 18:44:21, I ran the project's `client.py` against `server.py` on port 5001 once for each of the five files that had no plain-mode run. A helper script made the five calls and compared each received file with its source (E72). The server logged each receipt (E67), and the summary shows a match for all five (E68). The 100 MB binary file is covered by the five plain T8 runs (E41).

*Table 9. T7 results in both modes*

| File | Size (bytes) | SHA-256 (first 16 hex digits) | Secure mode | Plain mode |
|---|---|---|---|---|
| `empty.txt` | 0 | `e3b0c44298fc1c14` | `empty.txt`, 26 Oct (E30, E32) | `empty (1).txt`, 29 Oct (E67, E68, E72) |
| `one-byte.bin` | 1 | `559aead08264d579` | `one-byte.bin`, 26 Oct (E31, E32) | `one-byte (1).bin`, 29 Oct (E67, E68, E72) |
| `one-MB.txt` | 1,000,000 | `edb32c5926f41aae` | `one-MB.txt`, 26 Oct (E34, E35) | `one-MB (1).txt`, 29 Oct (E67, E68, E72) |
| `one-MB.bin` | 1,000,000 | `0a6464ae8abe08fc` | `one-MB (2).bin`, 29 Oct (E69, E70, E71) | `one-MB (1).bin`, 29 Oct (E67, E68, E72) |
| `100MB.txt` | 100,000,000 | `962e32f4ef649e2b` | `100MB.txt`, 26 Oct (E38, E39) | `100MB (1).txt`, 29 Oct (E67, E68, E72) |
| `100MB.bin` | 100,000,000 | `606d51a42643d9b3` | `100MB (6).bin` to `(10).bin`, 26 Oct (E16, E42) | `100MB (1).bin` to `(5).bin`, 26 Oct (E41) |

Every comparison matches. During the audit I re-hashed all 32 files in `received_files/`, and each matches its source (E55). No `.part` file remained after any run. The first `one-MB.bin` transfer on 26 October also arrived intact, but nothing records its mode, so the table uses the run of 29 October instead.

**What this shows.** Both modes deliver text and binary files from 0 bytes to 100 MB without a changed byte, and the receiver saves each file only after its size and SHA-256 match the announced values.

**What it does not show.** The plain-mode hashes for the five files of 29 October were compared by a helper script rather than by `Get-FileHash`; I checked them again with `sha256sum`. The helper script is not in the repository, but its full output is saved in `logs/T7_Plain_Transfers.log` (E72).

**Status: PASS.**

### 8.9 T8: Performance

Section 9 gives the method and calculations. Both modes have five recorded runs of a 100,000,000-byte file; plain mode averaged 0.206 s and secure mode 0.308 s.

**Status: PASS.**

### 8.10 Other verification

| Check | Result | Evidence |
|---|---|---|
| Automated suite during the audit, 29 Oct | 29 tests, OK, 0.410 s | E56 |
| File-name regression test, 28 Oct | 6 tests in `test_transfer.py`, OK | E45 |
| Plain and secure transfers after the fix, 28 Oct | `hello (6).txt` and `hello (7).txt`, 45 bytes each | E46 to E49 |
| Secure transfer after the key rotation, 29 Oct 01:00 | `hello (8).txt`, 45 bytes, SHA-256 `CE1D2823...CEC09FBA` on both sides | E50 to E52 |
| Re-hash of all 32 received files, 29 Oct | every file matches its source | E55 |

## 9. Performance Evaluation

### 9.1 Method

On 26 October 2026 I timed five transfers of `sample_files/100MB.bin` (100,000,000 bytes) in each mode. A short Python script, typed at the terminal and visible in E41 and E42, called `send_file()` in a loop and timed each call with `time.perf_counter()`. Each server ran in its own terminal on the same laptop. The plain-mode script appears in full in E41. In E42 the terminal collapsed part of the secure-mode script; the visible part shows the same loop calling the secure `send_file()` with the loaded keys, and the passphrase prompt appeared once, before the first run. The script itself was not saved in the repository (M6).

The plain server saved the five copies as `100MB (1).bin` to `100MB (5).bin` at 20:41:41, and the secure server saved `100MB (6).bin` to `100MB (10).bin` at 21:08:17 and 21:08:18. All ten match the source (E55).

### 9.2 Measurements

*Table 10. Raw timings in seconds, as printed by the script (rounded to milliseconds)*

| Run | Plain | Secure |
|---|---|---|
| 1 | 0.202 | 0.283 |
| 2 | 0.198 | 0.308 |
| 3 | 0.201 | 0.308 |
| 4 | 0.217 | 0.317 |
| 5 | 0.212 | 0.323 |

*Table 11. Summary statistics*

| Statistic | Plain | Secure |
|---|---|---|
| Mean of the printed times | 0.2060 s | 0.3078 s |
| Sample standard deviation | 0.0081 s (3.9% of the mean) | 0.0153 s (5.0% of the mean) |
| Fastest and slowest run | 0.198 s and 0.217 s | 0.283 s and 0.323 s |
| Throughput reported by the script | 485.96 MB/s | 324.95 MB/s |
| Throughput from the printed mean | 485.44 MB/s | 324.89 MB/s |

### 9.3 Calculations

Throughput equals 100 MB divided by the mean time, with 1 MB = 1,000,000 bytes. The script computed its means from unrounded timings, so its throughput figures differ slightly from those I recomputed from the rounded values; the unrounded means implied by its output are 0.20578 s and 0.30774 s.

- Extra time in secure mode: 0.30774 / 0.20578 - 1 = 49.5% (script values) or 0.3078 / 0.2060 - 1 = 49.4% (printed times).
- Throughput reduction: 1 - 324.95 / 485.96 = 33.1% (script values) or 1 - 0.2060 / 0.3078 = 33.1% (printed times).
- Absolute cost: about 0.102 s per 100 MB, or roughly 1.0 ms per MB.

Secure mode therefore took about 49.5% longer and delivered about 33.1% less throughput than plain mode on this laptop.

### 9.4 What the measurement includes and excludes

**Included in each timed call:** the client's SHA-256 of the whole file; the TCP connection over loopback; in secure mode, the RSA-3072 handshake and AES-CBC encryption and HMAC of each record on the client, with verification and decryption on the server; the server's write of the `.part` file, its SHA-256 check and rename; and the result reply.

**Excluded:** Python start-up and imports, loading and decrypting the private keys and typing the passphrase, and server start-up.

### 9.5 Threats to validity

- Client and server shared one CPU and one disk, and no network was involved. Over a real network, bandwidth and latency would usually dominate, and the relative cost of the cryptography would shrink.
- Each mode had five runs. I did not discard warm-up runs or control the operating-system file cache; the first secure run was the fastest of the five.
- I did not record CPU frequency, power settings or background load.
- The results show the relative cost of the protection on this machine. They do not predict performance on other hardware.

## 10. Discussion

### 10.1 Security strengths

- The server verifies the client's signature before any RSA decryption, which closes the decryption-oracle route.
- Encrypt-then-MAC with a constant-time tag check runs before any parsing or decryption, which closes padding-oracle attacks.
- Fresh nonces and a fresh secret give new keys in every session, and HKDF separates the encryption key from the MAC key.
- The authenticated direction byte and per-direction sequence numbers detect reflection, replay, reordering and loss.
- Files go to a `.part` file and become visible only after the size and SHA-256 checks pass; every failure path deletes the `.part` file.
- Metadata validation rejects path traversal, drive-relative names, alternate-data-stream names and reserved device names.
- The servers and the relay are restricted to loopback, private keys are encrypted at rest, and passphrases are read without echo.

### 10.2 Limitations and known weaknesses

I verified each item below in the code.

- **No forward secrecy.** RSA key transport means that anyone who later obtains the server's private key can decrypt the secret in any recorded handshake and read the whole session. Section 10.3 shows this is a practical concern for this repository.
- **No AEAD mode.** AES-CBC with HMAC is sound in the encrypt-then-MAC order used here, but an AEAD mode such as AES-GCM [12] needs less code to get right.
- **One key pair for both directions.** The same `K_enc` and `K_mac` protect both directions; only the direction byte separates them.
- **Readable headers.** Lengths, sequence numbers, directions and record types travel in clear text, and record sizes reveal the approximate file size (Section 8.2).
- **Short Finished transcript.** The Finished MAC covers the two nonces, not a hash of every handshake message as TLS does.
- **Simple trust model.** One pinned server key and one pinned client key, distributed by copying PEM files. There are no certificates, expiry dates or revocation, and you must compare the fingerprints from `keygen.py` by hand.
- **Availability.** Each server handles one connection at a time, with a timeout of 120 s in secure mode and 60 s in plain mode. A slow client blocks everyone else, nothing limits the connection rate, and nothing checks free disk space beyond the 1 GiB size limit.
- **Logging.** Rejections go to the console only; there is no `security.log` file.
- **Plain mode.** Plain mode has no authentication. Any local process can upload a file to port 5001.
- **Duplicated code.** The reorder attack lives in a copy of the relay, and the test folders hold copies of the server code. A fix must reach every copy, as the file-name fix did.
- **Test platform.** Tested only on Windows 11 with Python 3.13, over loopback.

### 10.3 Historical private-key exposure and remediation status

**What happened.** On 26 and 27 October 2026, private-key files under `fake_server_test/keys/` and `unknown_client_test/keys/` were committed to the repository in four commits: `b5521c4`, `4bbf0ea`, `f2cd4c0` and `7bb5439`. Every one of them is a passphrase-encrypted PKCS#8 file (`BEGIN ENCRYPTED PRIVATE KEY`). An earlier review found that `unknown_client_test/keys/server_private.pem` in commit `7bb5439` was a copy of the server private key that the main secure server used at the time.

**Link to the recorded session.** During this audit I checked which client key signed the handshake recorded in `secure-mode.pcapng` on 25 October. The signature verifies with the client public key committed on 26 October (`a03f53d`) and 27 October (`4d87607`), SHA-256 fingerprint `827e3692f0ead79e...`, and does not verify with the current keys. `keygen.py` always creates both key pairs together and will not replace existing keys without `--force`. No key generation therefore happened in `keys/` between the capture and 27 October, and the recorded session most likely used the server key whose encrypted copy sits in commit `7bb5439`. Both files sit in the same repository.

**What was done.** On 28 October 2026 (commit `5372aa4`) I generated new key pairs for the main project and both test folders, removed the private keys from version control, excluded them in `.gitignore` and updated the test-folder public keys. T5 and T6 passed again with the new keys (E23, E24, E27, E28), and a secure transfer worked after the rotation (E50 to E52).

**What was not done.** I did not rewrite the Git history. The old encrypted key files remain in earlier commits, and anyone who can read the repository can retrieve them. The GitHub repository was private on 29 October 2026.

**Implications.** An attacker with the old key file still needs its passphrase, but can guess passphrases offline, so the file's safety depends on how strong the passphrase is. With the passphrase, the attacker could:

- decrypt the session secret in `secure-mode.pcapng`, derive `K_enc` and `K_mac` from the nonces in the same capture, and read the transfer. The protocol has no forward secrecy, so rotation does not protect sessions recorded before it.
- impersonate the old server only to a client that still pins the old public key. After the rotation the clients pin the new key, so new sessions are not affected.

The recorded transfer contained only the synthetic marker file, so the practical damage is small; the case shows why forward secrecy matters.

*Table 12. Remediation status*

| Measure | Status |
|---|---|
| Current key pairs replaced | Done (28 Oct 2026) |
| Private keys removed from the current tree and ignored by Git | Done |
| Old keys removed from Git history | Not done |
| Old recorded session protected | Not possible without forward secrecy |
| Repository kept private | Yes, as of 29 Oct 2026 |

### 10.4 Repository and evidence hygiene

- **Large files.** The repository tracks `plain-mode.pcapng` (51,852,876 bytes), `secure-mode.pcapng` (7,119,048 bytes), `sample_files/100MB.bin` and `sample_files/100MB.txt` (100,000,000 bytes each), about 259 MB in total. The packed Git history is about 149 MiB, so every clone downloads at least that much. Each 100 MB file exceeds GitHub's 50 MiB warning size but stays under its 100 MiB limit. Deleting the files now would not shrink clones, because they remain in the history.
- **Unrelated traffic in the captures.** Most of the payload in both captures belongs to other programs on the loopback interface: about 46.8 MB in E01 and 6.6 MB in E02, mostly on port 7890, a port that local proxy software commonly uses. I counted it without decoding it. It may contain personal data, so the captures should be filtered to the project ports before the repository is shared.
- **Screenshots and logs outside Git.** `.gitignore` excludes `evidence/screenshots/*` and `logs/*`, so the 69 screenshots and the two test logs exist only on my laptop and must be submitted separately. The images in Appendix B display only where that folder is present.
- **Swapped file names.** `T2_Tamper_Header_Client.png` (E04) shows the relay terminal, and `T2_Tamper_Header_Relay.png` (E06) shows the client terminal. I left the files unchanged and cite them by their actual names.
- **Unattributed log lines and leftover relays.** The server log of 29 October contains seven "record authentication failed" lines and one handshake abort that no saved relay log explains (M8). At 16:49 that day I found three relays from earlier tests still running, two of them holding ports 5003 and 5006. Because the relays set `SO_REUSEADDR`, a newly started relay can share a port with an old one on Windows, and a connection can then reach either process. That is the likely cause of the unattributed lines, though the saved evidence cannot prove it. I stopped the leftover relays by process ID, and every later run used a port I had checked first.

### 10.5 Differences from the proposal

1. Plain and secure modes are separate programs rather than one program with a mode switch.
2. The server trusts a single pinned client key rather than a list, and the client key exchange carries no key ID.
3. Rejections are logged to the server console rather than to `security.log`.
4. Plain mode sends a JSON header and then raw bytes rather than using the secure record framing.
5. The reordering attack is a separate script, `relay_reorder_test.py`, rather than a mode of `relay.py`.
6. `run_tests.py` runs unit and integration tests rather than repeating T2 to T7 as end-to-end relay runs. The T3 handshake replay needed a separate script, `handshake_replay_test.py`, because the relay forwards handshake messages unchanged.
7. In T5 the fake server failed while decrypting the session secret and never sent a Finished message. The client stopped while waiting for it and sent no file data, which meets the proposal's requirement one step earlier than planned.
8. The proposal planned a short MLPS 2.0 checklist against GB/T 22239-2019. This report maps the threats to X.800 services (Table 4) but does not include that checklist.

## 11. Ethical and Safe Testing Boundaries

I tested only my own programs on my own laptop, over the loopback interface, with synthetic files. The relays and the handshake replay script touch only traffic between my own client and server, and all of them work only on 127.0.0.1. I did not capture traffic on the campus network or test any system I do not own. The captures also recorded unrelated loopback traffic from other programs on the laptop; I did not inspect its content, and Section 10.4 recommends filtering the captures before sharing them. No passphrase, private key or session key appears in this report or in the evidence.

## 12. Conclusion

The project delivers a working file-transfer system with a plain baseline and a secure mode that combines RSA-OAEP key transport, RSA-PSS client authentication, HKDF-SHA256 key derivation, a Finished HMAC and AES-256-CBC with HMAC-SHA256 records. Twenty-nine automated tests pass, and all eight manual tests pass with saved evidence. The secure mode hides file content from a passive observer, rejects tampered, repeated, reordered and dropped records and a replayed handshake, refuses a fake server and an unknown client, and delivers files from 0 bytes to 100 MB intact in both modes.

*Table 13. Objectives and outcome*

| Objective | Outcome |
|---|---|
| 1. Protocol design and threat table | Met (Sections 4 and 6) |
| 2. Sender and receiver in two modes | Met, as separate programs |
| 3. RSA-OAEP, HKDF, RSA-PSS and HMAC authentication | Met (Section 4.2) |
| 4. AES-256-CBC, HMAC-SHA256 and sequence numbers | Met (Sections 4.4 and 4.5) |
| 5. Wireshark comparison | Met (T1); the plain-mode screenshot is missing |
| 6. Relay attacks rejected and logged | Met: changed, repeated, reordered and missing records are rejected, and so is a replayed handshake; rejections are logged to the console rather than to `security.log` |
| 7. Speed measurement | Met (T8): about 49.5% more time in secure mode |

No test gap remains. The open items are optional evidence (a plain-mode T1 screenshot, the T8 timing script and a client screenshot of the T4 reorder run), the `security.log` file that was never implemented, and seven unattributed rejections in the server log of 29 October, on which no result depends. The most important security lessons are the ones the project exposed itself: without forward secrecy, a private key committed to a repository endangers every session recorded with it, and the clear-text record headers leak the approximate file size even when the content stays secret.

## 13. Future Improvements

These are not implemented:

1. Replace RSA key transport with an ephemeral X25519 exchange [13], signed by both sides, to gain forward secrecy.
2. Use an AEAD mode (AES-256-GCM [12] or ChaCha20-Poly1305) with a separate key for each direction, and authenticate the record header as associated data.
3. Make the Finished message cover a hash of the full handshake transcript, and send one in each direction.
4. Replace the single pinned keys with X.509 certificates or a list of trusted client keys with revocation.
5. Write rejections to `logs/security.log` with `logging.FileHandler`, as the proposal planned.
6. Handle several connections at once, with limits on connections and rate.
7. Add end-to-end attack tests to `run_tests.py`, including the handshake replay that `handshake_replay_test.py` performs by hand. Merge the `reorder` mode into `relay.py`, make the relays hold their ports exclusively (`SO_EXCLUSIVEADDRUSE` instead of `SO_REUSEADDR`), and remove the duplicated code from the test folders.
8. Save the benchmark script in the repository and run more repetitions with warm-up runs.
9. Offer the SM2, SM3 and SM4 algorithms to match China's commercial cryptography standards.
10. Generate the large test files with a script or keep them in Git LFS, filter the captures to the project ports, and rewrite the history to remove the old keys before any public release.

## References

[1] ITU-T, "Security Architecture for Open Systems Interconnection for CCITT Applications," Recommendation X.800, 1991.

[2] W. Stallings, *Network Security Essentials: Applications and Standards*, 6th ed. Boston, MA, USA: Pearson, 2017.

[3] E. Rescorla, "The Transport Layer Security (TLS) Protocol Version 1.3," RFC 8446, Aug. 2018.

[4] National Institute of Standards and Technology, "Advanced Encryption Standard (AES)," FIPS PUB 197, Nov. 2001, updated May 2023.

[5] H. Krawczyk, M. Bellare and R. Canetti, "HMAC: Keyed-Hashing for Message Authentication," RFC 2104, Feb. 1997.

[6] K. Moriarty, Ed., B. Kaliski, J. Jonsson and A. Rusch, "PKCS #1: RSA Cryptography Specifications Version 2.2," RFC 8017, Nov. 2016.

[7] Python Cryptographic Authority, "cryptography" documentation. [Online]. Available: https://cryptography.io

[8] Wireshark Foundation, *Wireshark User's Guide*. [Online]. Available: https://www.wireshark.org/docs/

[9] H. Krawczyk and P. Eronen, "HMAC-based Extract-and-Expand Key Derivation Function (HKDF)," RFC 5869, May 2010.

[10] M. Bellare and C. Namprempre, "Authenticated encryption: Relations among notions and analysis of the generic composition paradigm," in *Advances in Cryptology, ASIACRYPT 2000*, LNCS vol. 1976. Berlin, Germany: Springer, 2000, pp. 531-545.

[11] M. Dworkin, "Recommendation for Block Cipher Modes of Operation: Methods and Techniques," NIST Special Publication 800-38A, Dec. 2001.

[12] M. Dworkin, "Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC," NIST Special Publication 800-38D, Nov. 2007.

[13] A. Langley, M. Hamburg and S. Turner, "Elliptic Curves for Security," RFC 7748, Jan. 2016.

[14] MD Tariq Uz Zaman, "A Secure File Transfer System Using AES and HMAC with RSA Key Exchange, Tested Against Eavesdropping, Tampering and Replay," course project proposal, Network Security, Zhengzhou University, 20 Oct. 2026.

## Appendix A. Reproducing the Tests

Run these commands in PowerShell from the project folder. Each server and client asks for its private-key passphrase.

**Setup**

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe keygen.py
.\.venv\Scripts\python.exe run_tests.py
```

**Plain and secure transfers (T7), each pair in two terminals**

```powershell
.\.venv\Scripts\python.exe server.py
.\.venv\Scripts\python.exe client.py .\sample_files\hello.txt
.\.venv\Scripts\python.exe secure_server.py
.\.venv\Scripts\python.exe secure_client.py .\sample_files\hello.txt
(Get-FileHash .\sample_files\hello.txt -Algorithm SHA256).Hash
```

**Relay attacks (T2 to T4).** Keep `secure_server.py` running, start the relay with one mode, then run the client against the relay's port. Restart the relay for each mode.

```powershell
.\.venv\Scripts\python.exe relay.py --attack tamper-iv
.\.venv\Scripts\python.exe secure_client.py .\sample_files\hello.txt --port 5003
.\.venv\Scripts\python.exe relay_reorder_test.py --port 5006 --attack reorder
.\.venv\Scripts\python.exe secure_client.py .\sample_files\one-MB.bin --port 5006
```

The other `relay.py` modes are `tamper-header`, `tamper-ciphertext`, `tamper-tag`, `replay` and `drop-data`. The reorder attack needs a file with at least two data records (more than 64 KiB); with `hello.txt` the relay would hold the only data record and the run would behave like a drop.

Before starting a relay, check that no earlier relay still holds the port. On 29 October the IV and ciphertext runs used port 5007 for this reason.

```powershell
Get-NetTCPConnection -State Listen | Where-Object { $_.LocalPort -ge 5001 -and $_.LocalPort -le 5010 }
```

**Handshake replay (T3).** Keep `secure_server.py` running, start the script, then run the client against the script's port. The script replays the captured key exchange by itself after the first session and then exits.

```powershell
.\.venv\Scripts\python.exe handshake_replay_test.py --port 5007
.\.venv\Scripts\python.exe secure_client.py .\sample_files\hello.txt --port 5007
```

**Check for leftover partial files**

```powershell
$partialFiles = Get-ChildItem ".\received_files" -Force -File -Filter "*.part"
if ($partialFiles) { $partialFiles | Select-Object Name, Length, LastWriteTime } else { "PASS: No .part files found in received_files." }
```

**Fake server (T5) and unknown client (T6).** These need their own local keys in `fake_server_test/keys/` and `unknown_client_test/keys/`, which are not in the repository.

```powershell
.\.venv\Scripts\python.exe .\fake_server_test\secure_server.py --port 5004 --output-dir .\fake_server_test\received_files
.\.venv\Scripts\python.exe secure_client.py .\sample_files\hello.txt --port 5004
.\.venv\Scripts\python.exe .\unknown_client_test\secure_server.py --port 5005 --output-dir .\unknown_client_test\received_files
.\.venv\Scripts\python.exe .\unknown_client_test\secure_client.py .\sample_files\hello.txt --port 5005
```

## Appendix B. Selected Evidence Screenshots

These screenshots are stored in `evidence/screenshots/`, which Git does not track. `EVIDENCE_INDEX.md` lists all 69.

![E03](evidence/screenshots/T1_Secure_Mode_Wireshark_TCP_Stream_No_Marker.png)

*Figure B1 (E03). T1: the secure session in Wireshark's Follow TCP Stream view; the search for the marker finds nothing.*

![E04](evidence/screenshots/T2_Tamper_Header_Client.png)

*Figure B2 (E04, file named "Client" but showing the relay). T2: tamper-header attack at 10:09:26.*

![E06](evidence/screenshots/T2_Tamper_Header_Relay.png)

*Figure B3 (E06, file named "Relay" but showing the client). T2: the client's error and the passed `.part` check.*

![E59](evidence/screenshots/T2_Tamper_IV_Relay.png)

*Figure B4 (E59). T2: tamper-iv attack at 16:54:09 on port 5007.*

![E63](evidence/screenshots/T2_Tamper_Ciphertext_Relay.png)

*Figure B5 (E63). T2: tamper-ciphertext attack at 18:29:39 on port 5007.*

![E07](evidence/screenshots/T2_Tamper_Tag_Relay.png)

*Figure B6 (E07). T2: tamper-tag attack at 13:50:09.*

![E11](evidence/screenshots/T3_Replay_Relay.png)

*Figure B7 (E11). T3: the relay duplicates the first client record.*

![E73](evidence/screenshots/T3_Handshake_Replay_Test.png)

*Figure B8 (E73). T3: the replay script sends the recorded key exchange into a new session, and the server closes the connection.*

![E74](evidence/screenshots/T3_Handshake_Replay_Server.png)

*Figure B9 (E74). Server log of 29 October: the four T2 tamper rejections, the T3 record replay, the T4 drop, the secure `one-MB.bin` transfer for T7 and the two handshake replay sessions.*

![E15](evidence/screenshots/T4_Record_Reordering_Relay_Log.png)

*Figure B10 (E15). T4: the reorder relay sends sequence 2 before sequence 1.*

![E16](evidence/screenshots/T4_Server_Rejects_Out_of_Order_Record.png)

*Figure B11 (E16). T4: the server rejects the out-of-order record.*

![E17](evidence/screenshots/T4_Drop_Data_Relay.png)

*Figure B12 (E17). T4: the relay drops data record 1.*

![E20](evidence/screenshots/T4_Drop_Data_No_Part_File.png)

*Figure B13 (E20). T4: the client's error and the passed `.part` check after the drop run.*

![E21](evidence/screenshots/T5_Client_Rejects_Fake_Server.png)

*Figure B14 (E21). T5: the client stops during the handshake with the fake server.*

![E22](evidence/screenshots/T5_Fake_Server_Rejection_Log.png)

*Figure B15 (E22). T5: the fake server cannot decrypt the session secret.*

![E26](evidence/screenshots/T6_Unknown_Client_Rejection_Log.png)

*Figure B16 (E26). T6: the server rejects the unknown client's signature.*

![E40](evidence/screenshots/T7_100MB_Binary_SHA256_Verification.png)

*Figure B17 (E40). T7: SHA-256 comparison for the 100 MB binary file.*

![E67](evidence/screenshots/T7_Plain_Server_Log.png)

*Figure B18 (E67). T7: the plain server receives the five files that had no plain-mode run.*

![E68](evidence/screenshots/T7_Plain_SHA256_Summary.png)

*Figure B19 (E68). T7: size and SHA-256 summary of the five plain-mode transfers.*

![E71](evidence/screenshots/T7_Secure_1MB_Binary_SHA256.png)

*Figure B20 (E71). T7: secure-mode transfer of `one-MB.bin` and its SHA-256 comparison.*

![E41](evidence/screenshots/T8_Plain_Mode_100MB_Speed_Results.png)

*Figure B21 (E41). T8: the plain-mode timing script and its five runs.*

![E42](evidence/screenshots/T8_Secure_Mode_100MB_Speed_Results.png)

*Figure B22 (E42). T8: the secure-mode timing runs.*

![E54](evidence/screenshots/Firewall_TCP_5002_Loopback_Scope.png)

*Figure B23 (E54). Firewall rule for TCP 5002 limited to 127.0.0.1.*
