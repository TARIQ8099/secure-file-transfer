# secure-file-transfer
A Secure File Transfer System Using AES and HMAC

Files are sent over TCP in two modes:

- **Plain mode** (`server.py`, `client.py`, port 5001): no encryption. Used as a baseline.
- **Secure mode** (`secure_server.py`, `secure_client.py`, port 5002): an RSA handshake (RSA-OAEP key transport, RSA-PSS client authentication, HKDF-SHA256), then AES-256-CBC records with HMAC-SHA256, sequence numbers and a SHA-256 check of the whole file.

Both servers listen only on loopback (127.0.0.1).

## Requirements

- Python 3.13 or newer. The file-name check uses `os.path.isreserved`, which was added in Python 3.13. Developed and tested on Windows 11.
- The packages listed in `requirements.txt`.

## Setup

Run these commands in PowerShell from the project folder.

1. Create a virtual environment and install the packages:

   ```powershell
   py -3.13 -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```

2. Generate your own keys. This creates RSA-3072 server and client key pairs in `keys/` and asks for a passphrase of at least 12 characters for each private key:

   ```powershell
   .\.venv\Scripts\python.exe keygen.py
   ```

   `keys/` is ignored by Git. Keep your private keys and passphrases to yourself.

## Running

Plain mode, in two terminals:

```powershell
.\.venv\Scripts\python.exe server.py
.\.venv\Scripts\python.exe client.py .\sample_files\hello.txt
```

Secure mode, in two terminals. Each program asks for its private-key passphrase:

```powershell
.\.venv\Scripts\python.exe secure_server.py
.\.venv\Scripts\python.exe secure_client.py .\sample_files\hello.txt
```

Received files are saved in `received_files/`.

Automated tests (these use temporary in-memory keys, not your own keys):

```powershell
.\.venv\Scripts\python.exe run_tests.py
```

The handshake, the secure records and the attack relay are described in `README_MILESTONE_2B.md`, `README_MILESTONE_3.md` and `README_MILESTONE_4.md`. The fake-server and unknown-client tests in `fake_server_test/` and `unknown_client_test/` need extra local test keys that are not included in this repository.

The design, the test results and the known limitations are written up in `REPORT.md`. `EVIDENCE_INDEX.md` lists the evidence behind each result.

## Academic Project and Contact

This project was developed as part of a university Network Security course to demonstrate secure file transfer, cryptographic authentication, file integrity verification and controlled security testing. It is intended for educational and demonstration purposes and is not a replacement for TLS or a production-ready file-transfer solution.

If you would like to reproduce the experiments, learn about the implementation, or need help setting up the project, you are welcome to contact me using the contact details on [my portfolio](https://tariq8099.github.io).

The private keys and passphrases needed to run this project are not included in this repository. Generate your own keys as described in Setup. If you need specific demonstration credentials to reproduce a test, please contact me privately to discuss an appropriate way to do it.
