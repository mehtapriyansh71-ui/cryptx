# CryptX — Secure File Protection, Verification & Access-Controlled File Sharing

**CryptX** is a Python/Flask web application that combines two clear capabilities:

1. **Local File Protection (`crypto/`):** Encrypts files up to **20 MiB** using password-based **Argon2id** key derivation and **AES-256-GCM** authenticated encryption into portable `.cryptx` (`v1`) packages, alongside authenticated decryption and tamper detection.
2. **CryptX Secure Share (`sharing/`):** Extends CryptX into an access-controlled encrypted file-sharing workflow with passwordless email sign-in, private UUID-keyed `.cryptx` storage, multi-recipient invitations, OTP email verification, server-side file-password verification, per-recipient view/download permissions, expiration and immediate revocation, protected PDF-only inline viewing, and metadata-only audit history.
3. **Math Lab (`/mathlab`):** Interactive educational companion demonstrating selected **CS35 Discrete Mathematical Structures** concepts strictly separated from the production `crypto/` engine.

---

## Problem Statement & Objectives

Confidential documents shared or stored in plaintext risk unauthorized exposure and silent tampering. Basic checksum tools (such as standalone SHA-256 digests) detect accidental corruption but cannot stop an attacker from replacing both a file and its hash. Meanwhile, simple download links treat URL possession as authorization.

CryptX addresses these gaps with the following objectives:

- Derive 256-bit encryption keys from UTF-8 passwords via memory-hard **Argon2id** rather than raw password strings.
- Provide confidentiality and authenticated integrity verification via **AES-256-GCM** bound to exact `.cryptx` header metadata as Associated Authenticated Data (AAD).
- Enforce server-side authorization checks across private `.cryptx` storage, verified recipient identity, short-lived password unlock windows, independent `allow_view`/`allow_download` flags, expiration, and immediate revocation.
- Provide non-technical users with simple Encrypt, Decrypt, Share, Owner Dashboard, and Recipient Dashboard interfaces.
- Connect practical cryptography conceptually to discrete mathematics without making false academic or security claims.

**Intended users:** Students demonstrating applied cryptography and CS35 discrete structures, individuals protecting local files up to 20 MiB, and reviewers auditing an access-controlled Flask sharing architecture.

---

## Key Capabilities

### 1. Original Local File Protection (`/` · `/encrypt` · `/decrypt`)

- **Encryption (`/encrypt` -> `POST /api/encrypt`):** Supports files from `0` bytes (valid empty files) up to **20 MiB** (`20,971,520` bytes). Requires matching passwords of at least `12` Unicode characters (`<= 1,024` UTF-8 bytes), uses fresh CSPRNG `16`-byte salt + `12`-byte nonce per encryption, and returns `<sanitized-name>.cryptx` with `Cache-Control: no-store`.
- **Decryption (`/decrypt` -> `POST /api/decrypt`):** Validates magic bytes, header bounds, strict UTF-8 JSON, `format_version == 1`, and allowlisted Argon2id parameters **before** running key derivation. Restores original bytes and sanitized filename only after AES-256-GCM verifies both ciphertext and exact raw AAD header bytes.
- **Integrity & Authentication:** Wrong passwords, altered ciphertext, modified GCM tags, malformed JSON, and header-metadata edits all produce the identical generic `DECRYPTION_FAILED` JSON response with zero plaintext released.
- **No Password Recovery:** Keys are derived solely from the user password and package salt; lost passwords cannot be recovered.

### 2. Encryption Process Visualizer (`/visualizer`)

- **Live Encryption Walkthrough (7 Steps):** Select File -> Random `16`-byte Salt (`hex`) -> Argon2id Key Derivation (`19,456 KiB`, `t=2`, `p=1`, 256-bit key strictly withheld) -> `12`-byte Nonce (`hex`) -> AES-256-GCM Encryption -> `.cryptx` Container Byte-Map (`MAGIC | len | JSON | ciphertext | tag`) -> Real `.cryptx` Download (with optional one-click load into the Decryption tab).
- **Live Decryption Walkthrough (8 Steps):** Select `.cryptx` Package -> Pre-KDF Container/JSON Validation -> Salt & KDF Policy Extraction -> Argon2id Key Derivation -> Nonce & Ciphertext Extraction -> AES-GCM Decryption -> 16-Byte Tag Validation -> Authenticated Original File Download.
- **Beginner & Technical Views:** Toggle seamlessly between Beginner and Technical explanations with expandable deep-dive notes and authenticated UTF-8 JSON header inspection, driven by `POST /api/visualizer/encrypt` and `POST /api/visualizer/decrypt` on top of the unaltered `crypto/` engine (`visualizer.py`).

### 2. CryptX Secure Share (`/auth` · `/share-file` · `/shared` · `/invitations` · `/share/...`)

> **Important Security Disclosure:** CryptX Secure Share implements **access-controlled encrypted storage with server-side authenticated decryption**, **NOT** end-to-end encryption (E2EE). Persistent disk storage holds encrypted `.cryptx` packages only, while original plaintext temporarily passes through server memory (and Werkzeug upload spooling above `500 KiB`) during initial encryption and authorized view/download responses. See [`docs/security.md`](docs/security.md).

- **Passwordless Email Authentication (`/auth`, `/auth/verify`):** One-time email links and 8-character confirmation codes (`account_auth`), session cookies storing SHA-256 digests only, periodic session rotation (`900s`), idle/absolute expiry (`1800s` / `86400s`), server-side revocation, account-enumeration resistance, and HMAC session-bound CSRF tokens.
- **Private Encrypted Storage:** Stores `.cryptx` objects under server-generated 32-char UUID hex keys inside `CRYPTX_STORAGE_PATH` (outside `static/` and `templates/`), using canonical path containment, symlink refusal, atomic temp-file replacement, compensating DB/storage rollback, and age-guarded orphan cleanup.
- **Multi-Recipient Sharing (`/share-file`):** Verified owners can upload a file (up to 20 MiB), encrypt it into `.cryptx`, invite multiple recipients, configure expiration (`<= 90` days), and set independent `allow_view` and `allow_download` permissions.
- **Recipient Email & File-Password Gates (`/share/<token>`, `/share/access`):** Visiting an invitation URL exchanges the token into an HttpOnly share context cookie and redirects (`302`) to tokenless `/share/access`. Recipients must verify ownership of the exact invited email address (`recipient_verify` OTP or matching signed-in account) and authenticate the file password via `crypto.decrypt_package()` before viewing or downloading.
- **Protected Viewing & Permitted Downloads (`/share/view`, `/api/share/view`, `/api/share/download`):**
  - Inline browser rendering is restricted strictly to files passing **both** sanitized `.pdf` extension check and decrypted `%PDF-` magic signature, served with `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and `X-Frame-Options: SAMEORIGIN` + `Content-Security-Policy: frame-ancestors 'self'; script-src 'none'`.
  - Non-PDF files are never rendered inline and can only be downloaded as `application/octet-stream` attachments when `allow_download = 1`.
  - Every request enforces 8 authorization invariants plus a post-KDF TOCTOU re-check so revocation or file deletion during Argon2id blocks plaintext immediately.
- **Owner & Recipient Dashboards (`/shared`, `/invitations`):**
  - **My Shared Files (`/shared`):** View active/expired/revoked/deleting/deleted states, inspect per-recipient delivery status, add recipients, rotate/reissue invitation tokens, revoke individual recipients independently, extend active expiry up to the 90-day cap, inspect paginated `access_events` history (metadata only — never secrets or tokens), and safely delete encrypted files with retry recovery if storage removal fails.
  - **Received Invitations (`/invitations`):** Identity-isolated view of invitations addressed to the signed-in user's email, hiding sensitive file metadata when revoked/expired/deleted and opening directly without persisting raw invitation tokens in SQLite.

### 3. Educational Math Lab (`/mathlab` · `/about`)

Executed strictly in client-side vanilla JavaScript (`static/js/mathlab.js`) and never used for file encryption:

- **Password Search-Space Calculator:** Exact JavaScript `BigInt` computation of `S = N^L` and `H = L × log2(N)` for lengths `1..256` across four documented character sets (`N = 26`, `L = 8 -> 208,827,064,576`, `~37.60 bits`), with explicit caveat contrasting uniform search space vs. real-world human password entropy.
- **Combinatorics Comparison:** Explains the Fundamental Counting Principle (`N^L`), Permutations (`nPr`), and Combinations (`nCr`), showing why ordinary combinations must not be used for ordered password strings with repetition.
- **Caesar Cipher & Modular Congruence:** Wrap-around arithmetic modulo 26 (`E(x) = (x + k) mod 26`, `D(y) = (y - k) mod 26`, `HELLO` + `3` <-> `KHOOR`) illustrating reflexivity, symmetry, and transitivity across 26 residue classes.
- **Laws of Logic:** Conjunctive decryption validation model `D = P ∧ A ∧ F` and De Morgan failure behavior.

*(CryptX demonstrates selected CS35 Discrete Mathematical Structures concepts cleanly; it does **not** implement all syllabus units. See [`docs/dms_mapping.md`](docs/dms_mapping.md).)*

---

## Technology Stack

Verified versions installed in `D:\venvs\cryptx` (Python `3.13.1`, Windows 11):

- **Backend Web Framework:** `Flask==3.1.3` (`Werkzeug==3.1.9`, `Jinja2==3.1.6`, `itsdangerous==2.2.0`)
- **Cryptography & KDF:** `argon2-cffi==25.1.0` (`Argon2id` v19), `cryptography==51.0.1` (`AESGCM`)
- **Database:** Python standard-library `sqlite3` (WAL mode, `foreign_keys = ON`, `busy_timeout = 5000`, ordered migrations `v1`–`v3`)
- **Email Transport:** Python standard-library `smtplib` + `ssl` (verified TLS/SSL), local JSON dev outbox (opt-in dev-only), in-memory mock transport for tests
- **Frontend:** HTML5, CSS3, Vanilla JavaScript (ES6+, `Fetch`, `FormData`, `Blob`, `BigInt`) — zero Node.js/React/build pipeline
- **Automated Testing & Audit:** `pytest==9.2.0` (`125` automated tests), headless Google Chrome + Chrome DevTools Protocol (E2E & responsive verification), host `pip-audit` (`0` vulnerabilities reported)

---

## Installation & Execution (Windows PowerShell)

In this project environment, the workspace resides in `C:\Users\hp\OneDrive\Desktop\CryptX` while the Python virtual environment (`D:\venvs\cryptx`) and recommended local data folder (`D:\cryptx_data`) reside outside OneDrive to avoid sync contention on `.venv`, SQLite WAL files, and encrypted objects.

### 1. Environment Setup

```powershell
# Navigate to the repository
cd C:\Users\hp\OneDrive\Desktop\CryptX

# Check Python (tested with Python 3.13.1)
python --version

# Create the external virtual environment (one-time if setting up fresh)
python -m venv D:\venvs\cryptx

# Activate the virtual environment
D:\venvs\cryptx\Scripts\Activate.ps1

# Install pinned dependencies
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

*(If PowerShell blocks script activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` first, or invoke `D:\venvs\cryptx\Scripts\python.exe` directly.)*

### 2. Local Configuration (`.env`)

Copy `.env.example` to `.env` before using email/sharing workflows:

```powershell
Copy-Item .env.example .env
```

For local Windows evaluation outside OneDrive, configure `.env` with paths on `D:` and opt in to the local dev mailbox only if you do not have an SMTP server:

```dotenv
CRYPTX_ENV=development
CRYPTX_HOST=127.0.0.1
CRYPTX_PORT=5000
CRYPTX_DATABASE_PATH=D:\cryptx_data\cryptx.db
CRYPTX_STORAGE_PATH=D:\cryptx_data\storage
CRYPTX_DEV_LOCAL_MAILBOX=1
```

- When neither SMTP nor `CRYPTX_DEV_LOCAL_MAILBOX=1` is configured, Secure Share defaults safely to `UnconfiguredEmailTransport` (email sending returns HTTP `503 MAIL_NOT_CONFIGURED` while `/encrypt`, `/decrypt`, `/mathlab`, and `/about` continue working normally).
- When `CRYPTX_DEV_LOCAL_MAILBOX=1` is enabled in local development (`CRYPTX_ENV=development`, localhost HTTP URL), verification emails and links are written to JSON files in `instance\dev_outbox\` (or `CRYPTX_DEV_MAILBOX_DIR`) instead of sending external emails. This fallback is **strictly blocked** in production or non-localhost configurations.

### 3. Run the Application

```powershell
D:\venvs\cryptx\Scripts\python.exe app.py
```

Open `http://127.0.0.1:5000` in your browser:

- **Dashboard:** `http://127.0.0.1:5000/`
- **Encrypt File:** `http://127.0.0.1:5000/encrypt`
- **Decrypt File:** `http://127.0.0.1:5000/decrypt`
- **Process Visualizer:** `http://127.0.0.1:5000/visualizer`
- **Math Lab:** `http://127.0.0.1:5000/mathlab`
- **About:** `http://127.0.0.1:5000/about`
- **Sign In / Identity:** `http://127.0.0.1:5000/auth`
- **Share File:** `http://127.0.0.1:5000/share-file`
- **My Shared Files:** `http://127.0.0.1:5000/shared`
- **Received Invitations:** `http://127.0.0.1:5000/invitations`
- **Health Check:** `http://127.0.0.1:5000/health`

### 4. Run Automated Tests

```powershell
D:\venvs\cryptx\Scripts\python.exe -m pytest -v
```

See [`docs/testing.md`](docs/testing.md) for full test coverage (`132 passed, 0 failed, 0 skipped`) and Chrome headless E2E details.

---

## How to Transfer Encrypted Files Between Two Computers Using WhatsApp

Because CryptX `.cryptx` packages are self-contained (carrying their own random salt, nonce, authenticated header metadata, ciphertext, and AES-GCM authentication tag), two people on separate computers can exchange protected files offline or through messaging apps like WhatsApp without any shared database, user account, email invitation, or public deployment.

### 1. Sender's Computer Instructions

1. Start CryptX locally (`D:\venvs\cryptx\Scripts\python.exe app.py`) and open `http://127.0.0.1:5000/encrypt`.
2. Select or drag and drop any supported file up to **20 MiB** (e.g., `.pdf`, `.pptx`, `.docx`, `.jpg`, `.zip`, or text).
3. **(Optional Integrity Reference)** Before encrypting, record the original file's SHA-256 digest in PowerShell so the recipient can cross-check the restored file later:
   ```powershell
   Get-FileHash "C:\path\to\Assignment Report.pdf" -Algorithm SHA256
   ```
4. Enter a strong UTF-8 password of at least `12` characters (`<= 1,024` UTF-8 bytes) and confirm it.
5. Click **Encrypt File** and save the downloaded `<filename>.cryptx` file.
6. Attach and send that `.cryptx` file in WhatsApp as a **Document**.

> **Important Security Rule — Communicate the Password Separately:**  
> Never send the decryption password in the same WhatsApp chat alongside the `.cryptx` file. Share the password out-of-band (voice call, in person, SMS, or an independent channel). Anyone who captures both the `.cryptx` file and the password can decrypt the document.

### 2. Recipient's Computer Installation & Startup (Windows PowerShell)

The recipient only needs the CryptX codebase, Python 3.13+, and the `.cryptx` file — **no `.env`, SMTP server, database sync, account sign-in, or internet access** is required during decryption once dependencies are installed.

```powershell
# 1. Obtain/extract the CryptX project folder onto the recipient's Windows machine and open it
cd C:\path\to\CryptX

# 2. Create and activate an isolated Python virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1
# (Or on the existing project workstation setup: D:\venvs\cryptx\Scripts\Activate.ps1)

# 3. Install pinned Python dependencies from requirements.txt
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

# 4. Launch the local CryptX web server
python app.py
```

*(If PowerShell blocks `Activate.ps1`, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` first, or invoke `.\.venv\Scripts\python.exe app.py` directly.)*

### 3. How to Decrypt on the Recipient's Computer

1. Download the `.cryptx` file sent via WhatsApp to the recipient's computer.
2. Open `http://127.0.0.1:5000/decrypt` in the browser.
3. Drag and drop or browse to select the `.cryptx` package (even if Windows/WhatsApp renamed it to `report.pdf (1).cryptx`, the authentic original filename is preserved inside the encrypted header).
4. Enter the encryption password received separately from the sender and click **Decrypt File**.
5. When authentication succeeds, the browser downloads the recovered original file with its sanitized original filename and extension (for example, `Assignment Report.pdf` or `CS35 Presentation.pptx`).
   - If the wrong password was entered or any byte of the `.cryptx` file was corrupted in transit, CryptX displays `DECRYPTION_FAILED` and returns **no download**.

### 4. How to Verify File Integrity Using SHA-256

AES-256-GCM already verifies integrity and authenticity cryptographically during decryption (any tampered ciphertext, GCM tag, or altered metadata fails tag verification). To additionally demonstrate exact byte-for-byte identity between Computer A and Computer B in a live classroom or lab review, compare SHA-256 hashes in Windows PowerShell:

```powershell
# On Computer B against the restored file in Downloads:
Get-FileHash "$env:USERPROFILE\Downloads\Assignment Report.pdf" -Algorithm SHA256
```

Confirm the printed `Hash` string matches the `Get-FileHash` output from Computer A character-for-character.

---

## Supported Environment Configuration Reference

Every variable below is read directly by [`config.py`](config.py):

| Variable | Default | Required | Purpose |
|---|---|---|---|
| `CRYPTX_ENV` | `development` | No (`production` for prod) | Controls fail-closed secret/cookie checks and blocks dev mailbox outside `development`. |
| `CRYPTX_HOST` | `127.0.0.1` | No | Bind host for Flask built-in server (loopback only for local dev). |
| `CRYPTX_PORT` | `5000` | No | Bind port for Flask built-in server (`>= 1`). |
| `CRYPTX_DEBUG` | `0` | No | Enables Flask debugger when `1` / `true` (keep `0` in production). |
| `CRYPTX_SECRET_KEY` | `""` | **Yes in production (`>= 32` chars)** | HMAC key for CSRF and signed state; dev auto-generates gitignored `instance/.local_secret_key`. |
| `CRYPTX_PUBLIC_BASE_URL` | `http://127.0.0.1:5000` | Yes for remote URLs | Base URL used in verification links and dev-mailbox host check; `https://` forces `Secure` cookies. |
| `CRYPTX_DATABASE_PATH` | `""` (`instance/cryptx.db`) | Recommended on Windows | SQLite database file path (use `D:\cryptx_data\cryptx.db` to avoid OneDrive locks). |
| `CRYPTX_STORAGE_PATH` | `""` (`instance/storage`) | Recommended on Windows | Private storage root for `.cryptx` UUID objects (use `D:\cryptx_data\storage`). |
| `CRYPTX_FORCE_HTTPS_COOKIES` | `0` | No | Forces `Secure` flag on cookies when `1` even behind proxy TLS termination. |
| `CRYPTX_SESSION_IDLE_TIMEOUT_SECONDS` | `1800` | No | Session idle expiration window (30 minutes default). |
| `CRYPTX_SESSION_ABSOLUTE_LIFETIME_SECONDS` | `86400` | No | Maximum session lifetime regardless of activity (24 hours default). |
| `CRYPTX_SESSION_ROTATE_INTERVAL_SECONDS` | `900` | No | Interval for automatic periodic session ID/token rotation (15 minutes). |
| `CRYPTX_CHALLENGE_TTL_SECONDS` | `900` | No | Email verification OTP/token lifetime (15 minutes). |
| `CRYPTX_CHALLENGE_MAX_ATTEMPTS` | `5` | No | Maximum wrong code attempts before challenge lockout. |
| `CRYPTX_AUTH_RATE_LIMIT_MAX` | `5` | No | Auth challenge request limit per email/scope window. |
| `CRYPTX_AUTH_RATE_LIMIT_WINDOW_SECONDS` | `900` | No | Persistent rate-limit sliding window duration in seconds. |
| `CRYPTX_AUTH_IP_RATE_LIMIT_MAX` | `20` | No | Per-`remote_addr` IP limit for auth/challenge request & verification endpoints. |
| `CRYPTX_MAX_SHARE_EXPIRY_DAYS` | `90` | No | Maximum allowed invitation expiry & extension bound in days. |
| `CRYPTX_RECIPIENT_GRANT_TTL_SECONDS` | `3600` | No | Verified recipient grant cookie lifetime (1 hour default). |
| `CRYPTX_SHARE_UNLOCK_TTL_SECONDS` | `900` | No | File-password unlock window before re-entering password for viewing/downloading. |
| `CRYPTX_SHARE_RATE_LIMIT_MAX` | `20` | No | Owner share creation / management mutation limit per window. |
| `CRYPTX_MAX_RECIPIENTS_PER_SHARE` | `20` | No | Maximum recipients allowed in a single share/add request. |
| `CRYPTX_MAIL_TRANSPORT` | `""` (auto) | No | Explicit transport mode override: `""`, `smtp`, `dev_outbox`, `mock`, or `unconfigured`. |
| `SMTP_HOST` | `""` | Yes for SMTP | Outgoing SMTP hostname; leaving blank disables SMTP relay cleanly. |
| `SMTP_PORT` | `587` | No | Outgoing SMTP port (`587` STARTTLS default, `465` for SSL). |
| `SMTP_USERNAME` | `""` | If SMTP requires auth | Authenticated SMTP username. |
| `SMTP_PASSWORD` | `""` | If SMTP requires auth | Authenticated SMTP password (store only in `.env`/secret store, never Git). |
| `SMTP_USE_TLS` | `1` | No | Enables verified STARTTLS (`ssl.create_default_context()` with hostname & cert check). |
| `SMTP_USE_SSL` | `0` | No | Uses implicit SMTPS (`SMTP_SSL`) when `1` (`TLS` or `SSL` must remain enabled). |
| `SMTP_FROM_EMAIL` | `""` | Yes for SMTP | Verified sender email header (`SMTP_USERNAME` fallback if omitted). |
| `SMTP_TIMEOUT_SECONDS` | `10` | No | Network timeout in seconds for SMTP socket connections. |
| `CRYPTX_DEV_LOCAL_MAILBOX` | `0` | No | Set to `1` only in local HTTP development to inspect verification links in `dev_outbox`. |
| `CRYPTX_DEV_MAILBOX_DIR` | `""` (`instance/dev_outbox`) | No | Custom output directory when `CRYPTX_DEV_LOCAL_MAILBOX=1`. |
| `CRYPTX_IGNORE_DOTENV` | `0` | No | Set to `1` before import to skip automatic `.env` loading (used by isolated test runners). |

---

## Project Structure

```text
CryptX/
├── app.py                        # Flask app factory, core page routes, /health, /api/encrypt, /api/decrypt, /visualizer
├── config.py                     # .env loader, typed environment configuration, 20 MiB limits
├── visualizer.py                 # Encryption/decryption step telemetry backed by unaltered crypto/ engine
├── requirements.txt              # Pinned runtime & test dependencies (Flask, cryptography, argon2-cffi, pytest)
├── .env.example                  # Documented safe configuration template
├── .gitignore                    # Excludes .venv/, .env, SQLite DBs/WALs, dev_outbox/, storage/, *.cryptx
├── PRD.md                        # Original Phase 1–6 Product Requirements Document
├── README.md                     # Project overview, setup, config, usage, and documentation index
├── crypto/                       # Independent cryptographic engine (Phase 2 — unchanged in Phase 7)
│   ├── __init__.py
│   ├── decryption.py
│   ├── encryption.py
│   ├── file_format.py            # .cryptx v1 container format & strict pre-KDF parser
│   ├── key_derivation.py         # Argon2id v19 key derivation
│   └── validators.py             # Password bounds, size bounds, basename sanitizer
├── sharing/                      # CryptX Secure Share Blueprint & services (Phase 7)
│   ├── __init__.py               # Service wiring & log redaction filter installation
│   ├── access_control.py         # Share lifecycle, 8-point authorization, post-KDF TOCTOU checks
│   ├── auth.py                   # Passwordless challenges, sessions, rotation, HMAC CSRF
│   ├── cleanup.py                # Compensating orphan cleanup & interrupted outbox recovery
│   ├── db.py                     # Hardened SQLite manager & ordered migrations v1–v3
│   ├── email_service.py          # SMTP (verified TLS), dev_outbox, mock, unconfigured, dispatcher
│   ├── models.py                 # Parameterized repositories & immutable dataclasses
│   ├── routes.py                 # /auth*, /share*, /shared, /invitations & JSON sharing APIs
│   ├── storage.py                # StorageBackend, LocalPrivateStorage containment, bounded reads
│   └── validators.py             # Email, token, expiry, pagination, URL redirect guards
├── templates/                    # Jinja2 HTML5 templates inheriting base.html
├── static/                       # Dark-navy CSS, vector SVG logo, vanilla JS modules
├── tests/                        # Phase 1–6 suite (7 files), two-computer test, & sharing tests (tests/test_sharing/)
└── docs/
    ├── architecture.md           # Full Phase 1–7 architectural specification & Mermaid flows
    ├── algorithms.md             # Argon2id, AES-256-GCM, .cryptx v1 specification & benchmarks
    ├── sharing_architecture.md   # Stage 7A detailed Phase 7 design & threat analysis
    ├── security.md               # Security model, mandatory disclosures, deployment & remaining risks
    ├── dms_mapping.md            # Explicit CS35 Discrete Mathematical Structures syllabus mapping
    ├── academic_mapping.md       # CS35 worked numerical examples & formulas companion
    ├── testing.md                # Full test matrix (132 pytest + Chrome E2E + pip-audit)
    └── screenshots/              # Desktop (1280x800) & Mobile (375x812) UI verification PNGs
```

---

## Related Documentation

- [`docs/architecture.md`](docs/architecture.md) — End-to-end architecture, SQLite schema `v1`–`v3`, APIs, and Mermaid diagrams
- [`docs/algorithms.md`](docs/algorithms.md) — `.cryptx` v1 specification, Argon2id/AES-GCM details, and benchmarks
- [`docs/security.md`](docs/security.md) — Security model, honest disclosures, and remote deployment guidance
- [`docs/testing.md`](docs/testing.md) — Complete test matrix, `pytest` (`132 passed`), Chrome CDP E2E workflows, and `pip-audit` results
- [`docs/dms_mapping.md`](docs/dms_mapping.md) — Detailed CS35 Discrete Mathematical Structures alignment & gaps
- [`docs/sharing_architecture.md`](docs/sharing_architecture.md) — Original Stage 7A Secure Share architecture design document
