# Submission Checklist

Status on 29 October 2026, code version `329df3f` plus the new `handshake_replay_test.py`. An item is ticked only when evidence exists for it. Evidence IDs refer to `EVIDENCE_INDEX.md`.

## 1. Documents

- [x] `REPORT.md`: full report with title block, abstract, design, threat model, method, T1 to T8 results, performance, limitations, key exposure, ethics, conclusion, references and two appendices, consolidated on 29 Oct 2026 with the later T2, T3 and T7 runs
- [x] `figures/architecture.svg` and `figures/handshake.svg`: the architecture and handshake diagrams the proposal's grading table asks for
- [x] `EVIDENCE_INDEX.md`: 77 evidence items, 10 missing items (M2, M3, M4, M5 and M10 now closed), 4 open questions
- [x] `handshake_replay_test.py`: new standalone, loopback-only test for the T3 handshake replay (standard library only, no keys)
- [x] `SUBMISSION_CHECKLIST.md`: this file
- [x] `README.md`: portfolio link and a pointer to the report
- [x] `REPORT.pdf`: printable copy of `REPORT.md` (36 pages) with the diagrams and 23 screenshots, rebuilt after consolidation
- [ ] MLPS 2.0 checklist (GB/T 22239-2019) promised in the proposal: not written; decide whether your course needs it
- [ ] Submission date and any format your instructor requires: the title block carries the report date only

## 2. Source code and automated tests

- [x] 29 automated tests pass on Python 3.13.14 (E56)
- [x] No source code, key or evidence file was changed during the audit; Git showed a clean tree before the new documents
- [x] One new test script, `handshake_replay_test.py`, was added on 29 Oct for T3; no existing source file changed
- [x] Test-folder copies of the protocol code are byte-identical to the main copies
- [ ] No end-to-end attack test in `run_tests.py`, and no automated test for the `reorder` mode (disclosed in Report Section 7.2)

## 3. Results by test

| Test | Status | Evidence | Open item |
|---|---|---|---|
| T1 Confidentiality | PASS | E01, E02, E03 | Plain-mode screenshot (M1), optional |
| T2 Modification | PASS | E04 to E10, E18, E59 to E66 | None; all four tamper modes verified |
| T3 Replay | PASS | E11 to E14, E18, E73 to E77 | None; record replay and handshake replay verified |
| T4 Reordering and loss | PASS | E15 to E20 | Reorder client screenshot (M9), optional |
| T5 Fake server | PASS | E21 to E24 | None |
| T6 Unknown client | PASS | E25 to E28 | None |
| T7 Correctness | PASS | E16, E29 to E42, E55, E67 to E72 | None; all six cases verified in both modes |
| T8 Speed | PASS | E41, E42, E55 | Timing script not saved (M6), optional |

## 4. Actions before submission

Ordered by how much each one improves the report. Run them from the project folder with the secure server running in its own terminal. Save a screenshot of the relay, server and client terminals for each run, and name each file after what it shows.

- [x] **T2, IV run (closes M2).** Done on 29 Oct 2026 at 16:54:09. The relay flipped one IV bit, the server rejected the record with `record authentication failed`, the client reported `incomplete secure record`, and no `.part` file remained (E59 to E62). Commands used:

  ```powershell
  & "D:\7th semester\CLAUDE\NS\ns final project\secure-file-transfer-milestone1\secure-file-transfer\.venv\Scripts\python.exe" .\relay.py --port 5007 --attack tamper-iv
  .\.venv\Scripts\python.exe .\secure_client.py .\sample_files\hello.txt --host 127.0.0.1 --port 5007
  ```

- [x] **T2, ciphertext run (closes M3).** Done on 29 Oct 2026 at 18:29:39. The relay flipped one ciphertext bit, the server rejected the record with `record authentication failed`, the client reported `incomplete secure record`, no `.part` file remained and no file was received (E63 to E66). With this run all four T2 tamper modes are verified. Commands used:

  ```powershell
  & "D:\7th semester\CLAUDE\NS\ns final project\secure-file-transfer-milestone1\secure-file-transfer\.venv\Scripts\python.exe" .\relay.py --port 5007 --attack tamper-ciphertext
  .\.venv\Scripts\python.exe .\secure_client.py .\sample_files\hello.txt --host 127.0.0.1 --port 5007
  ```
- [x] **T3 handshake replay (M4).** Done on 29 Oct 2026 at 23:10:09 with the new script `handshake_replay_test.py` on port 5007. Session 1 transferred `hello.txt` normally, so the server accepted the key exchange. Session 2 sent the same `client_key_exchange` into a new connection with a fresh server nonce, and the server rejected it with `client handshake signature is invalid` (E73 to E77). Commands used:

  ```powershell
  & "D:\7th semester\CLAUDE\NS\ns final project\secure-file-transfer-milestone1\secure-file-transfer\.venv\Scripts\python.exe" "D:\7th semester\CLAUDE\NS\ns final project\secure-file-transfer-milestone1\secure-file-transfer\.claude\worktrees\analyze-project-folder-1a05fd\handshake_replay_test.py" --port 5007
  .\.venv\Scripts\python.exe .\secure_client.py .\sample_files\hello.txt --host 127.0.0.1 --port 5007
  ```
- [x] **T7 plain mode (M5) and the `one-MB.bin` mode (M10).** Done on 29 Oct 2026. From 18:44:19 to 18:44:21, `client.py` sent `empty.txt`, `one-byte.bin`, `one-MB.txt`, `one-MB.bin` and `100MB.txt` to `server.py` on port 5001, and every size and SHA-256 matched (E67, E68, E72). At 22:45:52, `secure_client.py` sent `one-MB.bin` to the secure server on port 5002; it was saved as `one-MB (2).bin` with a matching hash (E69 to E71). T7 now covers all six cases in both modes.
- [ ] **T1 plain-mode screenshot (M1), optional.** Open `plain-mode.pcapng` in Wireshark, apply the filter `tcp.port == 5001`, open Follow TCP Stream and search for `ZZU-NS-2026-SECRET`.
- [x] **Consolidate the documents.** Done on 29 Oct 2026: `REPORT.md`, `EVIDENCE_INDEX.md` and this checklist agree, and `REPORT.pdf` was rebuilt.
- [ ] **Screenshots and logs.** `evidence/screenshots/` and `logs/` are ignored by Git. Submit them with the report, or include `REPORT.pdf`, which embeds 23 of the 69 screenshots.
- [ ] **Title block.** Check the instructor name, student ID and dates, which come from your proposal.
- [ ] **Commit and merge** `REPORT.md`, `EVIDENCE_INDEX.md`, `SUBMISSION_CHECKLIST.md`, `figures/`, `REPORT.pdf`, `README.md` and `handshake_replay_test.py`.

## 5. Disclosures the report must keep

- [x] Educational, loopback-only custom protocol; not a TLS replacement (Sections 1.4 and 10)
- [x] No forward secrecy (Section 10.2)
- [x] Old encrypted private keys remain in Git history; keys rotated on 28 Oct 2026; history not rewritten (Section 10.3)
- [x] The recorded session in `secure-mode.pcapng` most likely used the server key committed in `7bb5439` (Section 10.3)
- [x] Clear-text record headers and sizes reveal the approximate file size (Section 8.2)
- [x] AES-CBC with HMAC instead of AEAD; one key pair for both directions; short Finished transcript; single pinned keys (Section 10.2)
- [x] One connection at a time, no rate limiting, console logging instead of `security.log` (Sections 5.3 and 10.2)
- [x] About 259 MB of large files in the repository and about 149 MiB of packed history (Section 10.4)
- [x] Both captures contain unrelated loopback traffic from other programs (Section 10.4)
- [x] Test results: all eight tests pass, and `REPORT.md` Section 8 shows each one with its evidence
- [x] Leftover relays and `SO_REUSEADDR` port sharing on Windows, the likely cause of seven unattributed rejections (Sections 5.4 and 10.4)

## 6. Before any public release of the repository

- [ ] Filter both captures to the project's traffic (Wireshark: File, Export Specified Packets, with the display filter `tcp.port in {5001 5002}`) and replace the files, because the unrelated traffic may contain personal data.
- [ ] Rewrite the Git history to remove the old private keys and the large files (for example with `git filter-repo`), generate new keys again, force-push, and replace every existing clone.
- [ ] Remove your student ID from `REPORT.md` if you do not want it public.

## 7. Housekeeping

- [ ] After merging, remove the temporary Claude Code working folder `.claude/`.
