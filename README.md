# CryptX — Secure File Protection and Integrity Verification System

**CryptX** is a local web application that protects files up to **20 MiB** using password-based **Argon2id** key derivation and **AES-256-GCM** authenticated encryption, paired with an educational **CS35 Discrete Mathematical Structures Math Lab**.

---

## Project Objectives

- Encrypt local files into portable, versioned `.cryptx` containers through a clean browser workflow.
- Derive 256-bit encryption keys from user passwords using memory-hard Argon2id rather than raw passwords.
- Authenticate both ciphertext and raw container header metadata via AES-256-GCM before releasing plaintext.
- Reject wrong passwords, modified ciphertext, tampered metadata, and malformed packages without releasing plaintext.
- Demonstrate selected CS35 Discrete Mathematical Structures concepts alongside (and strictly separate from) real file cryptography.

---

## Features

- **File Encryption (`/encrypt`):** Drag-and-drop or file-picker upload up to 20 MiB (including empty 0-byte files), `>= 12`-character password validation, UTF-8 exact encoding, and downloadable `<filename>.cryptx` package.
- **Authenticated File Decryption (`/decrypt`):** Strict pre-KDF `.cryptx` package validation, AES-256-GCM tag and raw-AAD verification, sanitized original filename restoration, and generic failure responses on wrong passwords or tampering.
- **Integrity Verification:** Built directly into AES-256-GCM (16-byte authentication tag bound to ciphertext and exact raw header prefix bytes).
- **Password Protection:** OWASP-recommended minimum Argon2id v19 profile (`19,456 KiB` memory cost, `t = 2`, `p = 1`) with fresh 16-byte random salts and 12-byte random nonces per encryption.
- **Password Search-Space Calculator (`/mathlab`):** Interactive `BigInt` calculator (`S = N^L`, `H = L × log2(N)`) supporting lengths `1..256` and four documented character sets.
- **Caesar Cipher Demonstration (`/mathlab`):** Educational modulo 26 encryption and decryption preserving case, spaces, and punctuation (`HELLO` + shift `3` ↔ `KHOOR`), explicitly separated from real file encryption.

---

## Technologies

- **Backend:** Python `3.13.1`, Flask `3.1.3`
- **Cryptography:** `argon2-cffi` `25.1.0` (Argon2id), `cryptography` `51.0.1` (AES-256-GCM)
- **Frontend:** HTML5, CSS3, Vanilla JavaScript (Jinja2 templates, Fetch API, `FormData`, `Blob`, `BigInt`)
- **Testing:** `pytest` `9.2.0`

---

## Prerequisites

- **Operating System:** Windows 11 (local development environment)
- **Python:** Python 3.13 (tested with Python `3.13.1`)
- **Git:** Local Git (optional for execution, used for repository tracking)
- No Docker, Node.js, database, Redis, or cloud accounts required.

---

## Installation & Setup (Windows PowerShell)

In this project setup, the repository lives inside a OneDrive-synced folder while the Python virtual environment is kept outside OneDrive on `D:` to prevent sync locks and conserve space on `C:`:

- **Project path:** `C:\Users\hp\OneDrive\Desktop\CryptX`
- **Virtual environment path:** `D:\venvs\cryptx`

```powershell
# 1. Navigate to the project root (or clone/copy the project folder first)
cd C:\Users\hp\OneDrive\Desktop\CryptX

# 2. Verify Python
python --version

# 3. Create the virtual environment (one-time)
python -m venv D:\venvs\cryptx

# 4. Activate the virtual environment
D:\venvs\cryptx\Scripts\Activate.ps1

# 5. Install pinned dependencies
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

# 6. Run the Flask server (bound to 127.0.0.1:5000)
python app.py
```

*(If running on another machine without a `D:` drive, substitute `.venv` in place of `D:\venvs\cryptx`. If PowerShell blocks script activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` for the current session or invoke `D:\venvs\cryptx\Scripts\python.exe app.py` directly.)*

Open the application in your browser:

- **Dashboard:** `http://127.0.0.1:5000/`
- **Encrypt:** `http://127.0.0.1:5000/encrypt`
- **Decrypt:** `http://127.0.0.1:5000/decrypt`
- **Math Lab:** `http://127.0.0.1:5000/mathlab`
- **About:** `http://127.0.0.1:5000/about`
- **Health Check:** `http://127.0.0.1:5000/health`

---

## Project Structure

```text
CryptX/
├── app.py                   # Flask factory, page routes, /health, /api/encrypt, /api/decrypt, JSON error handlers
├── config.py                # Host (127.0.0.1), port (5000), upload limits, password bounds
├── requirements.txt         # Pinned Python dependencies (Flask, cryptography, argon2-cffi, pytest)
├── PRD.md                   # CryptX Product Requirements Document v1.0
├── README.md                # Setup, usage, architecture, limitations, and testing guide
├── .gitignore               # Excludes virtualenvs, caches, logs, temp files, and *.cryptx samples
├── crypto/
│   ├── __init__.py          # Public cryptographic engine exports
│   ├── key_derivation.py    # Argon2id v19 key derivation & CSPRNG salt generation
│   ├── file_format.py       # .cryptx v1 binary container builder & strict pre-KDF parser
│   ├── encryption.py        # AES-256-GCM encryption + raw AAD packaging
│   ├── decryption.py        # Authenticated AES-256-GCM verification & decryption
│   └── validators.py        # UTF-8 password checks, size bounds, basename sanitization, safe errors
├── templates/
│   ├── base.html            # Shared accessible Jinja2 base layout and navigation
│   ├── index.html           # Dashboard page
│   ├── encrypt.html         # File encryption workflow page
│   ├── decrypt.html         # File decryption workflow page
│   ├── mathlab.html         # CS35 Math Lab interactive page
│   └── about.html           # Architecture, cryptography & CS35 overview page
├── static/
│   ├── css/style.css        # Responsive dark-navy security UI stylesheet
│   ├── images/cryptx-logo.svg
│   └── js/
│       ├── main.js          # Shared UI, dropzone, download, and error helpers
│       ├── encrypt.js       # Client validation and POST /api/encrypt Blob download flow
│       ├── decrypt.js       # .cryptx validation and POST /api/decrypt Blob download flow
│       └── mathlab.js       # BigInt search-space calculator and mod-26 Caesar cipher
├── tests/
│   ├── conftest.py          # Pytest Flask app/client fixtures
│   ├── test_key_derivation.py
│   ├── test_file_format.py
│   ├── test_encryption.py
│   ├── test_decryption.py
│   ├── test_integrity.py
│   ├── test_api.py
│   └── test_mathlab.py
└── docs/
    ├── architecture.md      # System design, data flows, Mermaid diagrams, API & security controls
    ├── algorithms.md        # Argon2id, AES-256-GCM, .cryptx v1 binary layout & local benchmark
    ├── academic_mapping.md  # CS35 Discrete Mathematical Structures mapping & worked examples
    ├── testing.md           # Automated, security, and browser E2E test matrix & results
    └── screenshots/         # Desktop (1280x800) and mobile (375x812) UI screenshots
```

---

## Usage Instructions

### Encrypting a File
1. Navigate to **Encrypt** (`/encrypt`).
2. Drag and drop a file (up to 20 MiB) or click **Browse Files**.
3. Enter a password of at least 12 characters (encoded strictly as UTF-8, up to 1,024 bytes) and confirm it.
4. Click **Encrypt File**.
5. The browser downloads `<sanitized-filename>.cryptx` directly. Store this file and remember your password (passwords cannot be recovered).

### Decrypting a File
1. Navigate to **Decrypt** (`/decrypt`).
2. Select or drop your `.cryptx` package.
3. Enter the exact password used during encryption and click **Decrypt File**.
4. If the package structure, derived key, and 16-byte GCM authentication tag verify cleanly, the browser downloads the original file with its sanitized filename.
5. If the password is wrong or any byte of ciphertext or header metadata was altered, CryptX displays a generic failure message and releases no plaintext.

---

## Mathematical Concepts (CS35)

CryptX demonstrates the following Discrete Mathematical Structures topics in [Math Lab](/mathlab), [About](/about), and [`docs/academic_mapping.md`](docs/academic_mapping.md):

- **Fundamental Counting Principle:** Ordered character sequences with repetition (`S = N^L`, `H = L × log2(N)`).
- **Permutations & Combinations:** Ordered (`nPr`) and unordered (`nCr`) distinct-item formulas contrasted against password sequence counting (`N^L`).
- **Modular Arithmetic:** Wrap-around Caesar shift transformations modulo 26 (`E(x) = (x + k) mod 26`, `D(y) = (y - k) mod 26`) as an educational teaching tool only.
- **Relations & Equivalence Relations:** Congruence modulo 26 (`a ≡ b (mod 26)`) satisfying reflexivity, symmetry, and transitivity across 26 residue classes.
- **Laws of Logic:** Conjunctive validation model `D = P ∧ A ∧ F` and De Morgan failure behavior.

---

## Security Limitations

- **Academic prototype:** Built for single-user local execution (`127.0.0.1`), not production cloud storage or multi-user access control.
- **Trusted host requirement:** Cannot defend against malware, keyloggers, or OS memory inspection while plaintext or passwords are active on the machine.
- **No password recovery or sender identity:** Lost passwords cannot be recovered, and symmetric AES-GCM proves possession of the password rather than sender identity.
- **Python memory & Werkzeug upload spooling:** Immutable Python `bytes` objects cannot be reliably zeroized in RAM. Additionally, Werkzeug `3.1.9` uses `SpooledTemporaryFile(max_size=512000)`, meaning uploaded files larger than `500 KiB` spool temporarily to an OS temporary file during request parsing before `FileStorage.close()` cleans up the handle at request end.

---

## Running Tests

Run the full automated `pytest` suite (`66` tests):

```powershell
D:\venvs\cryptx\Scripts\python.exe -m pytest -v
```

For full documentation, see:
- [`docs/architecture.md`](docs/architecture.md)
- [`docs/algorithms.md`](docs/algorithms.md)
- [`docs/academic_mapping.md`](docs/academic_mapping.md)
- [`docs/testing.md`](docs/testing.md)
