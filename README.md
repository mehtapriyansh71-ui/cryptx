# CryptX

CryptX is a local, browser-based secure file-protection and integrity verification prototype built with Python 3, Flask, Argon2id (`argon2-cffi`), and AES-256-GCM (`cryptography`), alongside an educational CS35 Discrete Mathematical Structures Math Lab.

> **Current build status:** Phase 1 initialized (project skeleton, external virtual environment, dependency verification, minimal Flask routes `/` and `/health`). Cryptographic engine, UI workflows, and Math Lab are scheduled for Phases 2–5 per [`PRD.md`](PRD.md).

## Requirements

- **OS:** Windows 11 (local development environment)
- **Python:** Python 3.13.1 (tested runtime)
- **Git:** Local Git (optional for running; required for version control)
- No Docker, Node.js, database, or cloud account required.

## Setup (Windows PowerShell)

The Python virtual environment is placed outside the OneDrive-synced project directory at `D:\venvs\cryptx` to avoid OneDrive file-locking and extra sync overhead on `C:`.

```powershell
# 1. Verify Python version
python --version

# 2. Create external virtual environment (one-time)
python -m venv D:\venvs\cryptx

# 3. Activate the virtual environment
D:\venvs\cryptx\Scripts\Activate.ps1

# 4. Upgrade pip and install pinned dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt
```

If PowerShell blocks script activation on another machine, you can either allow scripts for the current session only (`Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`) or invoke the interpreter directly via `D:\venvs\cryptx\Scripts\python.exe`.

## Running the Application

With the virtual environment activated inside `C:\Users\hp\OneDrive\Desktop\CryptX`:

```powershell
python app.py
```

Or without activating the shell:

```powershell
D:\venvs\cryptx\Scripts\python.exe app.py
```

Open your browser at:

- Dashboard: `http://127.0.0.1:5000/`
- Health check: `http://127.0.0.1:5000/health`

## Running Tests

```powershell
D:\venvs\cryptx\Scripts\python.exe -m pytest -v
```

## Known Limitations

- CryptX is a single-user local academic prototype, not a production cloud vault.
- Phase 1 includes only the minimal application skeleton (`GET /` and `GET /health`); encryption, decryption, and Math Lab workflows are not yet implemented.
- Python cannot guarantee secure memory zeroization of immutable `bytes` objects.
- Does not protect against an already-compromised OS/machine, weak user-chosen passwords, or lost passwords (there is no password recovery).
