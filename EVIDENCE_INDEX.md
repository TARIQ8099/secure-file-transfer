# Evidence Index

Companion to `REPORT.md`. Audit date: 29 October 2026. Code version: commit `329df3f`, plus the test script `handshake_replay_test.py`.

## How to read this index

- **Paths** are relative to the project root. `evidence/screenshots/` and `received_files/` exist only in the local project folder, because `.gitignore` excludes their contents; they are not in the Git repository.
- **Inspected by** says how I checked each item during the audit:
  - *Viewed*: I opened the image and read it.
  - *OCR*: I extracted the text with the Windows built-in OCR engine and checked it against the strings the code prints. Lines that also appear in a viewed screenshot are marked "+ E18" or similar.
  - *Parsed*: I parsed the capture file with a script that reassembles the project's TCP streams. It counts traffic on other ports without decoding it.
  - *Re-hashed*: I computed SHA-256 values during the audit.
  - *Run*: I ran the command during the audit.
- **Status** is *Verified* when the content supports the claim the report makes for it. Two files carry swapped names; their rows say so.
- No evidence file was renamed, moved, edited or deleted during the audit.

## Inventory

### Packet captures (T1)

| ID | File | Type | Test or claim | What it demonstrates | Inspected by | Status | Limitation |
|---|---|---|---|---|---|---|---|
| E01 | `plain-mode.pcapng` | Capture, 51,852,876 bytes | T1, T7 | One plain session on port 5001 at 22:20:45 on 25 Oct 2026; the JSON header (`hello.txt`, 45 bytes) and the file bytes are readable; the marker appears once | Parsed | Verified | About 46.8 MB of unrelated loopback traffic, mostly port 7890, not decoded |
| E02 | `secure-mode.pcapng` | Capture, 7,119,048 bytes | T1, Section 10.3 | One secure session on port 5002 at 22:54:23 on 25 Oct 2026, 2,057 bytes; no marker; handshake JSON and record headers visible; the client signature verifies with the pre-rotation client key `827e3692...` | Parsed | Verified | About 6.6 MB of unrelated traffic; probably decryptable with the old server key and its passphrase |

### Screenshots in `evidence/screenshots/`

| ID | File | Test or claim | What it demonstrates | Inspected by | Status | Limitation |
|---|---|---|---|---|---|---|
| E03 | `T1_Secure_Mode_Wireshark_TCP_Stream_No_Marker.png` | T1 | Follow TCP Stream of the secure session (2,057 bytes); search for `ZZU-NS-2026-SECRET` finds nothing | Viewed | Verified | No plain-mode counterpart (M1) |
| E04 | `T2_Tamper_Header_Client.png` | T2 header | **Shows the relay terminal**: `relay.py --attack tamper-header` on 5003 to 5002, client port 12433, ATTACK at 10:09:26.892 on 29 Oct | Viewed | Verified, misnamed | File name says Client |
| E05 | `T2_Tamper_Header_Server.png` | T2 header | Server rejects port 12434 with "record authentication failed" at 10:09:26 | OCR + E18 | Verified | |
| E06 | `T2_Tamper_Header_Relay.png` | T2 header | **Shows the client terminal**: `secure_client.py ... --port 5003` fails with "incomplete secure record"; `.part` check prints PASS | Viewed | Verified, misnamed | File name says Relay |
| E07 | `T2_Tamper_Tag_Relay.png` | T2 tag | `relay.py --attack tamper-tag` started 12:02:24; client port 1448; ATTACK at 13:50:09.967 | Viewed | Verified | |
| E08 | `T2_Tamper_Tag_Server.png` | T2 tag | Server log including the rejection of port 1449 at 13:50:09 | OCR + E18 | Verified | |
| E09 | `T2_Tamper_Tag_Client.png` | T2 tag | Client fails with "incomplete secure record" | OCR | Verified | |
| E10 | `T2_Tamper_Tag_No_Part_File.png` | T2 tag | Client error and `.part` check PASS | OCR | Verified | |
| E11 | `T3_Replay_Relay.png` | T3 | `relay.py --port 5006 --attack replay`; "duplicated the first client secure record" | OCR | Verified | |
| E12 | `T3_Replay_Server.png` | T3 | Server rejects port 14225: "unexpected sequence number: expected 1, got 0" at 15:29:52 | OCR + E18 | Verified | |
| E13 | `T3_Replay_Client.png` | T3 | Client on port 5006 fails with "incomplete secure record" | OCR | Verified | |
| E14 | `T3_Replay_No_Part_File.png` | T3 | `.part` check PASS | OCR | Verified | |
| E15 | `T4_Record_Reordering_Relay_Log.png` | T4 reorder | `relay_reorder_test.py` on 5006; buffered sequence 1, forwarded 2 then 1 at 20:23:10 on 27 Oct | Viewed | Verified | Also shows a 20:03:15 connection that failed because the server had been stopped |
| E16 | `T4_Server_Rejects_Out_of_Order_Record.png` | T4 reorder, T7, T8 | Server rejects port 13865: "expected 1, got 2" at 20:23:10 on 27 Oct; the same terminal shows five secure receipts of `100MB (6).bin` to `100MB (10).bin` at 21:08 on 26 Oct | Viewed | Verified | |
| E17 | `T4_Drop_Data_Relay.png` | T4 drop | `relay.py --port 5006 --attack drop-data`; "dropped client data record sequence=1" | OCR | Verified | |
| E18 | `T4_Drop_Data_Server.png` | T2, T3, T4, post-rotation | Full server log of 29 Oct from start (00:59:57): `hello (8).txt` at 01:00:25; nine "record authentication failed" lines; a handshake abort at 13:34:54; replay rejection at 15:29:52; drop rejection at 15:45:00 | Viewed | Verified | Seven rejections and the abort are unattributed (M8) |
| E19 | `T4_Drop_Data_Client.png` | T4 drop | Client fails with "incomplete secure record" | OCR | Verified | |
| E20 | `T4_Drop_Data_No_Part_File.png` | T4 drop | `.part` check PASS | OCR | Verified | |
| E21 | `T5_Client_Rejects_Fake_Server.png` | T5 | `secure_client.py ... --port 5004` fails: "handshake protocol error: connection closed before the expected bytes arrived" | Viewed | Verified | |
| E22 | `T5_Fake_Server_Rejection_Log.png` | T5 | New key pair for the fake server; real client public key copied in; fake server on 5004 at 21:43:08; "could not decrypt session secret" at 21:48:18 (port 3676) on 26 Oct | Viewed | Verified | |
| E23 | `T5_Client_Failure_After_Key_Rotation.png` | T5 repeat | Client on 5004 fails with the same handshake error, 28 Oct | OCR | Verified | |
| E24 | `T5_Fake_Server_Rejection_After_Key_Rotation.png` | T5 repeat, automated tests | Fake server on 5004 started 20:13:40 on 28 Oct; "could not decrypt session secret" (port 2637); the same screenshot shows "Ran 29 tests in 0.328s" | OCR | Verified | |
| E25 | `T6_Unknown_Client_Rejected.png` | T6 | Unknown client on 5005 fails with the handshake error, 27 Oct | OCR | Verified | |
| E26 | `T6_Unknown_Client_Rejection_Log.png` | T6 | Setup of `unknown_client_test/`; server on 5005 at 17:04:52; "client handshake signature is invalid" at 17:07:24 (port 1811) on 27 Oct | Viewed | Verified | |
| E27 | `T6_Unknown_Client_Failure_After_Key_Rotation.png` | T6 repeat | Client failure after the rotation, 28 Oct | OCR | Verified | |
| E28 | `T6_Unknown_Client_Rejection_After_Key_Rotation.png` | T6 repeat | Server on 5005 started 20:31:24 on 28 Oct; rejection of port 5149 with "client handshake signature ..." | OCR | Verified | OCR read the message up to "signature" |
| E29 | `T7_Test_Files_Empty_One_Byte.png` | T7 | Creation of `empty.txt` and `one-byte.bin` | OCR | Verified | |
| E30 | `T7_Empty_File_Transfer_Success.png` | T7 | Secure transfer of `empty.txt` on 5002; SHA-256 `e3b0c442...` | Viewed | Verified | |
| E31 | `T7_One_Byte_File_Transfer_Success.png` | T7 | Secure transfer of `one-byte.bin` on 5002; SHA-256 `559aead0...` | Viewed | Verified | |
| E32 | `T7_Empty_One_Byte_SHA256_Verification.png` | T7 | Sizes 0 and 1; `HashesMatch : True` for both | Viewed | Verified | |
| E33 | `T7_1MB_Test_Files_Created.png` | T7 | Creation of `one-MB.txt` and `one-MB.bin` (random bytes) | OCR | Verified | |
| E34 | `T7_1MB_Text_Transfer_Success.png` | T7 | Secure transfer of `one-MB.txt` on 5002 | Viewed | Verified | |
| E35 | `T7_1MB_Text_SHA256_Verification.png` | T7 | Hashes `EDB32C59...` match | Viewed | Verified | |
| E36 | `T7_1MB_Binary_SHA256_Verification.png` | T7 | Sizes 1,000,000; `HashesMatch : True` | Viewed | Verified | No hash values shown; transfer mode not recorded (M10, closed by the secure run in E69 to E71) |
| E37 | `T7_100MB_Test_Files_Created.png` | T7 | Creation of `100MB.txt` and `100MB.bin` | OCR | Verified | |
| E38 | `T7_100MB_Text_Transfer_Success.png` | T7 | Secure transfer of `100MB.txt` on 5002 | Viewed | Verified | |
| E39 | `T7_100MB_Text_SHA256_Verification.png` | T7 | Hashes `962E32F4...` match | Viewed | Verified | |
| E40 | `T7_100MB_Binary_SHA256_Verification.png` | T7 | Hashes `606D51A4...` match | Viewed | Verified | Transfer mode of this run not shown |
| E41 | `T8_Plain_Mode_100MB_Speed_Results.png` | T8 | Full plain-mode timing script; five runs; average 0.206 s, 485.96 MB/s | Viewed | Verified | Script not saved in the repository (M6) |
| E42 | `T8_Secure_Mode_100MB_Speed_Results.png` | T8 | Secure-mode timing runs; average 0.308 s, 324.95 MB/s | Viewed | Verified | Part of the script is collapsed in the terminal (M6) |
| E43 | `Automated_Test_Suite_Results.png` | Automated tests | 28 tests on 26 Oct, 0.854 s | OCR | Verified | |
| E44 | `Automated_Test_Suite_Results 2.png` | Automated tests | 28 tests on 27 Oct | OCR | Verified | |
| E45 | `POSTFIX_Unsafe_Filename_Regression_Test.png` | File-name fix | `test_transfer.py`, including `test_metadata_rejects_unsafe_windows_names`; "Ran 6 tests in 0.088s" on 28 Oct | OCR | Verified | |
| E46 | `POSTFIX_Plain_Client_Success.png` | File-name fix, T7 | Plain transfer saved as `hello (6).txt`, 45 bytes | OCR | Verified | |
| E47 | `POSTFIX_Plain_Server_Receipt.png` | File-name fix, T7 | Plain server received 45 bytes at 17:38:18 on 28 Oct | OCR | Verified | |
| E48 | `POSTFIX_Secure_Client_Success.png` | File-name fix | Secure transfer saved as `hello (7).txt`, 45 bytes | OCR | Verified | |
| E49 | `POSTFIX_Secure_Server_Receipt.png` | File-name fix | Secure server receipt of `hello (7).txt` | OCR | Verified | |
| E50 | `POSTROTATION_Secure_Client_Success.png` | Key rotation | Secure transfer saved as `hello (8).txt`, 45 bytes | OCR | Verified | |
| E51 | `POSTROTATION_Secure_Server_Receipt.png` | Key rotation | Server with the new keys received 45 bytes at 01:00:25 on 29 Oct | OCR + E18 | Verified | |
| E52 | `POSTROTATION_SHA256_Verification.png` | Key rotation | 45 bytes on both sides; SHA-256 `CE1D2823...CEC09FBA`; `Match : True` | Viewed | Verified | |
| E53 | `Firewall_TCP_5002_Port_Settings.png` | Section 4.8 | Inbound rule "ZZU Secure File Transfer - TCP 5002 Loopback Only", local port 5002 | OCR | Verified | |
| E54 | `Firewall_TCP_5002_Loopback_Scope.png` | Section 4.8 | Rule scope: local and remote address 127.0.0.1 | Viewed | Verified | Windows Firewall does not normally filter loopback traffic |

### Other evidence

| ID | Location | Type | Test or claim | What it demonstrates | Inspected by | Status | Limitation |
|---|---|---|---|---|---|---|---|
| E55 | `received_files/` (32 files) | Received files and their timestamps | T1 to T4, T7, T8, post-fix, post-rotation | Every received file matches its source in `sample_files/` by SHA-256 (25 files at the first audit and 32 after the later runs, all re-hashed on 29 Oct); timestamps match the capture sessions and test runs; no rejected session saved a file | Re-hashed | Verified | Local only, not in Git |
| E56 | `run_tests.py`, audit run on 29 Oct 2026 | Test output | Automated tests | 29 tests, OK, 0.410 s on Python 3.13.14 | Run | Verified | Output not saved to a file; rerun to reproduce |
| E57 | Git history | Repository metadata | Sections 5.6 and 10.3 | Private-key commits `b5521c4`, `4bbf0ea`, `f2cd4c0`, `7bb5439` (all encrypted PKCS#8); public-key commits `a03f53d`, `4d87607`; fixes `f75baa7`, `5372aa4`, `51d5f05`, `329df3f`; `main` equals `origin/main` | Git commands | Verified | Key contents were never displayed |
| E58 | `../../Final_Project_Proposal_202380090115_MD TARIQ UZ ZAMAN.pdf` | Course proposal | T1 to T8 definitions, objectives | Test plan and expected results used in Sections 1.3 and 7.3 | Read | Verified | Outside the repository, two folders above the project root |

`../../ss/`, outside the project, holds earlier copies of many of these screenshots under numbered names, plus screenshots from 25 October that I did not review. The report does not cite that folder.

### Added after the first audit: T2 IV run, 29 October 2026

All four files are in `evidence/screenshots/`.

| ID | File | Test or claim | What it demonstrates | Inspected by | Status | Limitation |
|---|---|---|---|---|---|---|
| E59 | `T2_Tamper_IV_Relay.png` | T2 IV | Relay terminal in the Claude Code app: `relay.py --port 5007 --attack tamper-iv`, listening on 127.0.0.1:5007 -> 127.0.0.1:5002 from 16:50:41; accepted client port 3089 at 16:54:09.301; `ATTACK tamper-iv: flipped one bit in the first eligible record` at 16:54:09.324; connection finished at 16:54:09.326 | Viewed; matches the terminal text I read during the run | Verified | Taken in the Claude Code app's terminal, not in VS Code |
| E60 | `T2_Tamper_IV_Server.png` | T2 IV | Same server process as E18 (started 00:59:57); new last line `16:54:09,325 ... ('127.0.0.1', 3090) rejected/failed: record authentication failed`; port 3090 is the relay's upstream connection (client port 3089 + 1) | Viewed | Verified | |
| E61 | `T2_Tamper_IV_Client.png` | T2 IV | `secure_client.py .\sample_files\hello.txt --host 127.0.0.1 --port 5007` fails with `incomplete secure record: connection closed before the expected bytes arrived`; a `.part` check above it, run before the test, prints PASS | Viewed | Verified | The client prints no time or port; the relay log ties it to the run, the only connection port 5007 received |
| E62 | `T2_Tamper_IV_No_Part_File.png` | T2 IV | `.part` check after the run: `PASS: No .part files found in received_files.` | Viewed | Verified | |

Process and file checks during this run:

- Before the run, port 5002 belonged to the secure server (PID 4220, started 00:59:24). Two relays left from earlier tests still listened on 5003 (PID 29824, `tamper-tag`) and 5006 (PID 34484, `drop-data`). `relay.py` sets `SO_REUSEADDR`, which on Windows lets a second process bind a port that is already in use, so I ran the IV relay on the free port 5007 to keep its connections separate.
- The IV relay ran as PID 27868 (launcher PID 13092) and was the only listener on port 5007.
- After the run, `received_files/` held no `.part` file and no file newer than 01:00:25 on 29 October.
- I stopped the relay with `Stop-Process -Id 27868 -Force`; its launcher exited by itself. The secure server and the two older relays kept running.

### Added after the first audit: T2 ciphertext run, 29 October 2026

All four files are in `evidence/screenshots/`.

| ID | File | Test or claim | What it demonstrates | Inspected by | Status | Limitation |
|---|---|---|---|---|---|---|
| E63 | `T2_Tamper_Ciphertext_Relay.png` | T2 ciphertext | Relay terminal in the Claude Code app: `relay.py --port 5007 --attack tamper-ciphertext`, listening on 127.0.0.1:5007 -> 127.0.0.1:5002 from 17:15:25; accepted client port 12858 at 18:29:39.034; `ATTACK tamper-ciphertext: flipped one bit in the first eligible record` at 18:29:39.058; connection finished at 18:29:39.059 | Viewed; matches the terminal text I read during the run | Verified | Taken in the Claude Code app's terminal, not in VS Code |
| E64 | `T2_Tamper_Ciphertext_Server.png` | T2 ciphertext | Same server process as E18 and E60 (started 00:59:57); new last line `18:29:39,058 ... ('127.0.0.1', 12859) rejected/failed: record authentication failed`; port 12859 is the relay's upstream connection (client port 12858 + 1) | Viewed | Verified | |
| E65 | `T2_Tamper_Ciphertext_Client.png` | T2 ciphertext | `secure_client.py .\sample_files\hello.txt --host 127.0.0.1 --port 5007` fails with `incomplete secure record: connection closed before the expected bytes arrived` | Viewed | Verified | The client prints no time or port; the relay log ties it to the run, the only connection port 5007 received |
| E66 | `T2_Tamper_Ciphertext_No_Part_File.png` | T2 ciphertext | Same terminal after the run: the `.part` check prints `PASS: No .part files found in received_files.` | Viewed | Verified | |

Process and file checks during this run:

- Before the run, the secure server (PID 4220, started 00:59:24) was the only listener on ports 5001 to 5010, port 5007 was free, and no relay was running.
- The relay flips the lowest bit of byte 30 of the first client record: the first ciphertext byte, after the 4-byte length, the 10-byte header and the 16-byte IV. The first client record is the metadata record (sequence 0).
- The relay ran as PID 22636 (launcher PID 33556) and was the only listener on port 5007.
- After the run, `received_files/` held no `.part` file, still held 25 files, and held no file newer than the relay's start at 17:15:25.
- I stopped the relay with `Stop-Process -Id 22636 -Force`; its launcher exited by itself. The secure server kept running.

### Added after the first audit: T7 plain-mode cases and secure `one-MB.bin`, 29 October 2026

The five screenshots are in `evidence/screenshots/`; the log is in `logs/`.

| ID | File | Test or claim | What it demonstrates | Inspected by | Status | Limitation |
|---|---|---|---|---|---|---|
| E67 | `T7_Plain_Server_Log.png` | T7 plain | Plain server terminal in the Claude Code app: `server.py` listening on 127.0.0.1:5001 from 18:43:57; five receipts from 18:44:19.531 to 18:44:21.077: 0 bytes as `empty (1).txt` (client port 13919), 1 byte as `one-byte (1).bin` (13922), 1,000,000 bytes as `one-MB (1).txt` (13929), 1,000,000 bytes as `one-MB (1).bin` (13930) and 100,000,000 bytes as `100MB (1).txt` (13931) | Viewed; matches the terminal text I read during the run | Verified | Taken in the Claude Code app's terminal |
| E68 | `T7_Plain_SHA256_Summary.png` | T7 plain | End of the plain-mode run: the last `client.py` call, `.part check: PASS`, and a summary of all five cases with size, full SHA-256 and MATCH | Viewed | Verified | Shows only the last case in full; E72 holds the complete output |
| E69 | `T7_Secure_1MB_Binary_Client.png` | T7 secure, `one-MB.bin` | `secure_client.py .\sample_files\one-MB.bin --host 127.0.0.1 --port 5002`: "Secure transfer completed successfully", saved as `one-MB (2).bin`, 1,000,000 bytes, SHA-256 `0a6464ae...585831` | Viewed | Verified | The top of the image also shows the end of the ciphertext run (E65, E66) from the same terminal |
| E70 | `T7_Secure_1MB_Binary_Server.png` | T7 secure, `one-MB.bin` | Same server process as E18 (PID 4220, started 00:59:57); new last line `22:45:52,190 INFO Securely received 1000000 bytes from ('127.0.0.1', 8865); saved as received_files\one-MB (2).bin` | Viewed | Verified | |
| E71 | `T7_Secure_1MB_Binary_SHA256.png` | T7 secure, `one-MB.bin` | `Get-FileHash` of `sample_files\one-MB.bin` and `received_files\one-MB (2).bin`: both `0A6464AE...585831` | Viewed | Verified | |
| E72 | `logs/T7_Plain_Transfers.log` | T7 plain | Full output of the five plain-mode transfers: each timestamped `client.py` command, the client's own output, the source and received size and SHA-256 with MATCH, and `.part check: PASS` | Read | Verified | Written by a helper script that ran the project's `client.py` once per file; the script is not in the repository, and `logs/` is ignored by Git |

Process and file checks during these runs:

- Before the plain runs, port 5001 had no sockets, and the secure server (PID 4220) was the only listener on ports 5001 to 5010.
- The plain server ran as PID 16424 (launcher PID 28860) from 18:43:57. I stopped it with `Stop-Process -Id 16424 -Force` after the runs; its launcher exited by itself.
- The plain cases used `client.py` and `server.py` only, with no encryption; none used the secure protocol. The secure `one-MB.bin` run used `secure_client.py` directly against the secure server on port 5002, without a relay.
- I re-hashed all six new files with `sha256sum`, and each matches its source. `received_files/` now holds 31 files: the 25 covered by E55 plus these six. No `.part` file exists.

*Table. T7 coverage after these runs*

| Case | Secure mode | Plain mode |
|---|---|---|
| `empty.txt`, 0 bytes | E30, E32 | E67, E68, E72 |
| `one-byte.bin`, 1 byte | E31, E32 | E67, E68, E72 |
| `one-MB.txt`, 1,000,000 bytes | E34, E35 | E67, E68, E72 |
| `one-MB.bin`, 1,000,000 bytes | E69, E70, E71 | E67, E68, E72 |
| `100MB.txt`, 100,000,000 bytes | E38, E39 | E67, E68, E72 |
| `100MB.bin`, 100,000,000 bytes | E16, E42 (five T8 secure runs) and E55 | E41 (five T8 plain runs) and E55 |

### Added after the first audit: T3 handshake replay, 29 October 2026

This test used a new script, `handshake_replay_test.py`, written for it and reviewed before it ran. The script uses only the Python standard library, holds no keys, imports no cryptographic code and changes no existing file. It passed one genuine `secure_client.py` session through to the secure server unchanged and kept a copy of the client's `client_key_exchange`. It then sent that copy, unchanged, into a new connection. It replays only if the server accepted the message in the first session, so the rejection can come only from the stale server nonce, not from an untrusted key as in T6. The four screenshots are in `evidence/screenshots/`; the log is in `logs/`.

| ID | File | Test or claim | What it demonstrates | Inspected by | Status | Limitation |
|---|---|---|---|---|---|---|
| E73 | `T3_Handshake_Replay_Test.png` | T3 handshake | Test script terminal in the Claude Code app, end of the run: session 2 connected from local port 1948 at 23:10:09.083; its new server nonce `1e5a073d...` differs from session 1's `e1236a5f...`; the captured 1,164-byte `client_key_exchange` was sent unchanged; the server closed the connection without `server_finished`; `RESULT: PASS` at 23:10:09.091 | Viewed; matches the log in E77 | Verified | The session 1 lines are scrolled out of view; E77 holds them |
| E74 | `T3_Handshake_Replay_Server.png` | T3 handshake | Same server process as E18 (PID 4220, started 00:59:57). Session 1: `23:10:09,079 INFO Securely received 45 bytes from ('127.0.0.1', 1947); saved as received_files\hello (9).txt`. Session 2: `23:10:09,089 WARNING Secure transfer from ('127.0.0.1', 1948) rejected/failed: client handshake signature is invalid` | Viewed | Verified | |
| E75 | `T3_Handshake_Replay_Client.png` | T3 handshake | `secure_client.py .\sample_files\hello.txt --host 127.0.0.1 --port 5007`: session 1 completed and was saved as `hello (9).txt`, 45 bytes, SHA-256 `ce1d2823...09fba` | Viewed | Verified | The top of the image also shows the end of the T7 hash check (E71) from the same terminal |
| E76 | `T3_Handshake_Replay_No_Part_File.png` | T3 handshake | The client output followed by the `.part` check: `PASS: No .part files found in received_files.` | Viewed | Verified | |
| E77 | `logs/T3_Handshake_Replay.log` | T3 handshake | Full timestamped output of both sessions. Session 1: client port 1946 accepted, server reached from port 1947, server nonce `e1236a5f...`, `client_key_exchange` captured (1,164 bytes, client nonce `c27097c6...`), `server_finished` received, 4 frames forwarded each way. Session 2 as in E73, then `RESULT: PASS` | Read | Verified | `logs/` is ignored by Git |

Process and file checks during this run:

- Before the run, the secure server (PID 4220) was the only listener on ports 5001 to 5010, port 5007 had no sockets, and no other project process was running.
- The test script ran as PID 7752 (launcher PID 4764) from 23:08:01. It held port 5007 exclusively, accepted one client and exited by itself after session 2, so no process needed stopping.
- The port numbers tie the logs together: session 1 reached the server from port 1947 and session 2 from port 1948, the two ports in E74.
- Exactly one new file appeared: `hello (9).txt` (45 bytes, 23:10:09), whose SHA-256 matches `sample_files/hello.txt`. `received_files/` now holds 32 files, and no `.part` file exists.
- The script lives in this session's working copy until it is committed; the run used it from there, with the project folder as the working directory.

## Missing evidence

| ID | Missing item | Affects | What would close it |
|---|---|---|---|
| M1 | Plain-mode Wireshark screenshot showing the marker | T1 (presentation only; E01 itself verifies the result) | Open `plain-mode.pcapng`, filter `tcp.port == 5001`, use Follow TCP Stream and search for the marker |
| M2 | `tamper-iv` run: relay, server and client screenshots and a `.part` check | T2 | **Closed** on 29 Oct 2026 by E59 to E62 |
| M3 | `tamper-ciphertext` run with the same evidence | T2 | **Closed** on 29 Oct 2026 by E63 to E66 |
| M4 | Old `client_key_exchange` replayed into a new session | T3 | **Closed** on 29 Oct 2026 by E73 to E77, using the new `handshake_replay_test.py` |
| M5 | Plain-mode runs for 0 B, 1 B, 1 MB text, 1 MB binary and 100 MB text | T7 | **Closed** on 29 Oct 2026 by E67, E68 and E72 |
| M6 | The T8 timing script as a file | T8 | Save the script in the repository; the secure-mode version is partly hidden in E42 |
| M7 | `security.log` | Proposal objective 6 | Not implemented; console screenshots stand in for it |
| M8 | Relay logs for seven "record authentication failed" rejections (11:31:41, 11:44:44, 11:57:01, 12:03:25, 12:09:42, 12:12:38, 13:31:56) and one handshake abort (13:34:54) on 29 Oct | T2 | Cannot be recovered; the runs that closed M2 and M3 replace them. Report Section 10.4 gives the likely cause: leftover relays sharing ports through `SO_REUSEADDR` |
| M9 | Client terminal of the T4 reorder run on 27 Oct | T4 (the file used is not recorded) | Optional; rerun the reorder test with `one-MB.bin` and save all three terminals |
| M10 | Transfer mode of the `one-MB.bin` run on 26 Oct (no transfer screenshot) | T7 | **Closed** on 29 Oct 2026 by E69 to E71, a new recorded secure-mode run; the mode of the 26 Oct run stays unrecorded |

## Unresolved questions

1. Which attack mode produced each of the seven unattributed rejections on 29 October (M8)?
2. Which file did the T4 reorder run send on 27 October (M9)?
3. Which mode sent `one-MB.bin` on 26 October? Still unknown, but T7 no longer depends on it: the recorded secure-mode run on 29 October (E69 to E71) closed M10.
4. How strong is the passphrase of the old server key in commit `7bb5439`? The answer decides how exposed the session in `secure-mode.pcapng` is (Report Section 10.3).
