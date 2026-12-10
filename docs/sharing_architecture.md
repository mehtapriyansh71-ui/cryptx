# CryptX Secure Share — System & Security Architecture (Phase 7)

## 1. Overview & Critical Security Positioning

**CryptX Secure Share** extends CryptX with authenticated multi-recipient document sharing, expiring invitations, email ownership verification, server-enforced viewing/downloading permissions, and immediate access revocation — while **completely preserving** Phases 1–6 (`/` Dashboard, `/encrypt`, `/decrypt`, `/mathlab`, `/about`, `/health`, `/api/encrypt`, `/api/decrypt`, and the standalone `crypto/` package).

### Honest Server-Trust Architecture Statement

CryptX Secure Share is implemented as:

> **Access-controlled encrypted storage with server-side authenticated decryption.**

This architecture is **NOT zero-knowledge end-to-end encryption (E2EE)**:

1. During sharing upload (`POST /api/shares`), the Flask backend receives the uploaded file bytes and file password over HTTP/HTTPS, runs `crypto.encrypt_bytes()` (Argon2id + AES-256-GCM), stores only the resulting `.cryptx` v1 package in private storage, and discards the plaintext and password.
2. During authorized recipient access (`POST /api/share/<token>/view` or `/download`), the Flask backend verifies identity, invitation state, expiry, revocation, and permissions, then calls `crypto.decrypt_package()` using the recipient-supplied password on the server before returning the recovered bytes.
3. Consequently, the Flask server temporarily has access to plaintext bytes during upload encryption and authorized recipient decryption, and it **cannot** prevent screenshots, camera photographs, or OS/browser PDF plugin caching by an authorized recipient viewing a document.

No file passwords, derived AES keys, raw sharing tokens, raw email verification tokens, or permanent plaintext documents are stored in the database, filesystem storage, or application logs.

---

## 2. Repository Audit Findings & Resolved Conflicts

Inspecting the Phase 6 baseline (`main` at commit `04f590d`, 66 passing tests) identified six architectural constraints that Phase 7 resolves explicitly:

| Area | Audited Baseline Fact | Phase 7 Resolution |
|---|---|---|
| **Security Headers (`X-Frame-Options`)** | `app.py` sets `X-Frame-Options: DENY` on every response. | Keep `DENY` globally; set `X-Frame-Options: SAMEORIGIN` + `Content-Security-Policy: frame-ancestors 'self'` **only** on `/api/share/<token>/view` so authenticated PDFs embed inside `/share/<token>/view` without allowing third-party framing. |
| **Response Caching** | `app.py` sets `Cache-Control: no-store` only on `/api/*`. | Extend `Cache-Control: no-store`, `Pragma: no-cache`, and `Vary: Cookie` to all authenticated HTML routes (`/auth*`, `/share-file`, `/shared`, `/invitations*`, `/share/*`). |
| **CSRF vs Stateless API Compatibility** | Existing `/api/encrypt` and `/api/decrypt` have no auth or CSRF tokens (verified by `tests/test_api.py`). | Keep `/api/encrypt` and `/api/decrypt` stateless and unchanged. Require per-session CSRF token validation (`X-CSRF-Token` / form `csrf_token` with `hmac.compare_digest`) on all identity, share, recipient, and revocation mutations. |
| **Inline Rendering XSS Risk** | CryptX treats uploaded bytes generically; rendering arbitrary HTML/SVG/JS inline from CryptX's origin would cause Stored XSS. | Restrict inline preview (`Content-Disposition: inline`) strictly to verified PDFs (`.pdf` suffix + `%PDF-` header signature) served with `Content-Type: application/pdf` and `X-Content-Type-Options: nosniff`. Non-PDF files fall back to attachment download when `allow_download=1`, or display an unsupported-preview notice when `allow_download=0`. |
| **Raw Share Tokens vs Dashboards** | Raw `>=256`-bit share tokens must **never** be stored in the database. Naive "Copy Link" or `/invitations` designs assume stored tokens. | Store **only** `SHA-256` digests in `share_invitations.share_token_hash`. Display newly minted links once at creation; provide **"Re-issue Link"** (token rotation) in `/shared`; allow signed-in recipients on `/invitations` to open shares addressed to their verified email via authenticated `/invitations/<share_id>`. |
| **Windows OneDrive & Disk Space** | Repo sits in `OneDrive\Desktop\CryptX` on `C:` (`11.62 GiB` free), while `D:` (`248.58 GiB` free) hosts `D:\venvs\cryptx`. OneDrive locks active SQLite WAL/SHM files. | Support configurable `CRYPTX_STORAGE_PATH` and `CRYPTX_DATABASE_PATH` (default portable `<app.instance_path>` ignored by `.gitignore`; `.env` documentation recommends `D:\cryptx_data\` on this Windows host). |

---

## 3. High-Level System Architecture

```mermaid
flowchart TB
    Browser["Browser UI (Templates + Vanilla JS)<br/>Existing: /, /encrypt, /decrypt, /mathlab, /about<br/>Phase 7: /share-file, /shared, /invitations, /share/&lt;token&gt;"]

    subgraph Flask["Flask Server (app.py + Blueprint)"]
        ExistingAPI["Existing Routes & Stateless API<br/>/api/encrypt · /api/decrypt · /health"]
        ShareRoutes["sharing/routes.py<br/>Auth · Shares · Recipients · Access · Viewer"]
        AccessCtrl["sharing/access_control.py<br/>8-Point Deny-by-Default Guard"]
        Auth["sharing/auth.py<br/>Email Challenges · DB Sessions · CSRF"]
        Mail["sharing/email_service.py<br/>SMTP | Mock | Unconfigured/DevOutbox"]
        Cleanup["sharing/cleanup.py<br/>Orphan & Expiry Sweeps"]
    end

    subgraph Core["Preserved Phase 2 Crypto Package (crypto/)"]
        CryptoAPI["encrypt_bytes · decrypt_package · sanitize_filename<br/>Argon2id (19 MiB, t=2, p=1) + AES-256-GCM + .cryptx v1"]
    end

    subgraph Data["Private Persistent Layer (Never inside static/ or templates/)"]
        DB[("SQLite Database (sharing/db.py)<br/>Metadata · Users · Sessions · Token Hashes · Events<br/>(PostgreSQL-portable repository interface)")]
        Store[("Private Object Storage (sharing/storage.py)<br/>Opaque UUID .cryptx Packages Only")]
    end

    Browser -->|"Stateless local tool"| ExistingAPI
    Browser -->|"Authenticated + CSRF Sharing Flows"| ShareRoutes
    ExistingAPI --> CryptoAPI
    ShareRoutes --> Auth
    ShareRoutes --> AccessCtrl
    ShareRoutes --> Mail
    ShareRoutes --> CryptoAPI
    ShareRoutes --> DB
    ShareRoutes --> Store
    Cleanup --> DB
    Cleanup --> Store
```

### Modular Package Layout (`sharing/`)

Keeping `crypto/` completely untouched and decoupled:

- `sharing/__init__.py` — Extension initialization, database schema migration hook, storage & mail transport wiring.
- `sharing/db.py` — Database connection manager, `schema_migrations` runner, transactional helpers, and SQL dialect abstraction (SQLite local implementation behind repository interfaces portable to PostgreSQL).
- `sharing/models.py` — Typed dataclasses (`User`, `UserSession`, `StoredFile`, `ShareInvitation`, `VerificationChallenge`, `RecipientGrant`, `AccessEvent`) and repository CRUD methods with parameterized SQL only.
- `sharing/validators.py` — Email normalization (`strip().lower()`), email syntax & header-injection rejection (`\r`, `\n`, `\x00`), expiry window calculation (`1d`, `7d`, `30d`, bounded custom date), permission validation, recipient list deduplication.
- `sharing/auth.py` — Passwordless identity registration/sign-in, single-use challenges, DB-backed sessions (`HttpOnly`, `SameSite=Lax`, environment-aware `Secure`), per-session CSRF token validation, sliding-window rate limiter.
- `sharing/storage.py` — `StorageBackend` abstract base class + `LocalPrivateStorage` storing `.cryptx` packages by validated UUID key with atomic replace and strict path-containment verification.
- `sharing/access_control.py` — Single canonical authorization evaluator enforcing identity, revocation, UTC expiry, file status, email verification, and view/download permissions before decryption.
- `sharing/email_service.py` — `EmailTransport` interface with `SmtpEmailTransport`, `MockEmailTransport` (tests), and explicit unconfigured / opt-in local-dev outbox behavior.
- `sharing/cleanup.py` — Orphaned encrypted object cleanup, expired challenge pruning, and expiry status synchronization.
- `sharing/routes.py` — Blueprint registering all Phase 7 UI page routes and `/api/auth/*`, `/api/shares*`, and `/api/share/*` endpoints.

---

## 4. Core Data Flows

### 4.1 Sender Upload, Encryption & Multi-Recipient Invitation Flow

```mermaid
sequenceDiagram
    actor Sender
    participant UI as "/share-file UI"
    participant API as "POST /api/shares"
    participant Crypto as "crypto.encrypt_bytes"
    participant Store as "LocalPrivateStorage"
    participant DB as "SQLite (models.py)"
    participant Mail as "EmailService"

    Sender->>UI: Authenticate + select file (<=20 MiB), password (>=12 chars), recipients, expiry, permissions
    UI->>API: Multipart POST + X-CSRF-Token + Session Cookie
    API->>API: Validate session, CSRF, email addresses, bounds, password pre-KDF
    API->>Crypto: encrypt_bytes(plaintext, password, sanitized_name)
    Crypto-->>API: .cryptx v1 bytes (Argon2id + AES-256-GCM)
    API->>Store: put_object(uuid_key, cryptx_bytes) [atomic write]
    API->>DB: Begin TX: insert stored_files + N x share_invitations (SHA-256 hashes only) + access_events
    alt DB transaction or mail dispatch fails
        API->>Store: delete_object(uuid_key) (prevent orphan)
        API-->>UI: JSON error (share not falsely marked sent)
    else Success
        API->>Mail: Send invitation email with CRYPTX_PUBLIC_BASE_URL/share/<raw_token> (no file password)
        Mail-->>API: Delivery accepted
        API->>DB: Commit TX
        API-->>UI: 201 JSON (share metadata + one-time invitation links in memory)
    end
```

### 4.2 Recipient Verification, Authorization & Server-Side Decryption Flow

```mermaid
flowchart TD
    Open["Recipient opens GET /share/&lt;token&gt;"] --> Lookup["Hash raw token (SHA-256) and lookup share_invitations + stored_files"]
    Lookup --> PreCheck{"Exists, active file,<br/>not revoked, not expired?"}
    PreCheck -->|No| DenyPre["Show generic unavailable/expired/revoked error<br/>(no sensitive metadata leaked)"]
    PreCheck -->|Yes| EmailStep["Prompt recipient to verify invited email"]
    EmailStep --> ReqCode["POST /api/share/&lt;token&gt;/request-verification<br/>(rate-limited; generic confirmation if mismatch)"]
    ReqCode --> Verify["POST /api/share/&lt;token&gt;/verify-email<br/>Check TTL, attempts <= 5, consume token/code"]
    Verify --> Grant["Issue HttpOnly recipient access cookie bound to share_id + verified_email"]
    Grant --> PwStep["Recipient enters file password (obtained out-of-band)"]
    PwStep --> Action{"Requested action"}
    Action -->|"View (/api/share/&lt;token&gt;/view)"| GuardView["8-Point Server Auth Guard + allow_view=1 + verified %PDF-"]
    Action -->|"Download (/api/share/&lt;token&gt;/download)"| GuardDL["8-Point Server Auth Guard + allow_download=1"]
    GuardView -->|Authorized| Dec["crypto.decrypt_package(stored_bytes, password)"]
    GuardDL -->|Authorized| Dec
    GuardView -->|Denied| Err403["403 JSON + AccessEvent(ACCESS_DENIED)"]
    GuardDL -->|Denied| Err403
    Dec -->|"Auth failed (wrong password/tamper)"| ErrDec["400 DECRYPTION_FAILED + AccessEvent"]
    Dec -->|"Authenticated"| Stream["Stream bytes with Cache-Control: no-store<br/>Inline PDF (SAMEORIGIN) or Attachment Download"]
```

---

## 5. Database Design

### 5.1 Abstraction & Migration Rules

- Implemented in `sharing/db.py` with Python's standard-library **`sqlite3`** (`3.45.3` verified in `D:\venvs\cryptx`), parameterized SQL (`?` placeholders wrapped by helper adapters for clean future PostgreSQL `%s` translation), `PRAGMA foreign_keys = ON`, and `PRAGMA busy_timeout = 5000`.
- Controlled initialization runs ordered DDL scripts tracked in `schema_migrations`. **Existing databases are never dropped or recreated automatically.**

### 5.2 Schema Overview

| Table | Key Columns | Purpose & Security Constraints |
|---|---|---|
| `schema_migrations` | `version` PK, `description`, `applied_at` | Tracks applied forward-only schema versions. |
| `users` | `id` TEXT PK, `email` TEXT UNIQUE, `email_verified` INTEGER, `created_at`, `last_login_at`, `account_status` | Normalized lowercase email identity (`'active'\|'suspended'`). |
| `user_sessions` | `id` TEXT PK, `user_id` FK, `session_token_hash` CHAR(64) UNIQUE, `csrf_secret` CHAR(64), `created_at`, `last_seen_at`, `expires_at`, `revoked_at` | Server-revocable authenticated sessions; raw cookie secret never stored. |
| `stored_files` | `id` TEXT PK, `owner_id` FK, `original_filename` TEXT, `media_type` TEXT, `encrypted_storage_key` TEXT UNIQUE, `encrypted_file_size` INT, `original_file_size` INT, `created_at`, `deleted_at`, `storage_status` | Associates owner with opaque `.cryptx` object key (`'active'\|'deleting'\|'deleted'`). |
| `share_invitations` | `id` TEXT PK, `file_id` FK, `owner_id` FK, `recipient_email` TEXT, `share_token_hash` CHAR(64) UNIQUE, `expires_at`, `created_at`, `revoked_at`, `recipient_verified_at`, `invitation_status`, `allow_view` INT, `allow_download` INT | Per-recipient invitation policy; unique per `(file_id, recipient_email)` active shares; holds hashed share token only. |
| `email_verification_challenges` | `id` TEXT PK, `purpose` (`'account_auth'\|'recipient_verify'`), `user_id` FK NULL, `share_id` FK NULL, `recipient_email`, `token_hash` CHAR(64) UNIQUE, `code_hash` CHAR(64) NULL, `expires_at`, `attempts` INT, `max_attempts` INT, `consumed_at`, `created_at` | Single-use expiring verification challenges with strict attempt counter. |
| `recipient_access_grants` | `id` TEXT PK, `share_id` FK, `grant_token_hash` CHAR(64) UNIQUE, `verified_email`, `created_at`, `expires_at`, `revoked_at` | Binds a recipient browser cookie to one verified `(share_id, recipient_email)`. |
| `access_events` | `id` INTEGER PK, `share_id` FK NULL, `file_id` FK NULL, `event_type`, `actor_hint`, `timestamp`, `outcome`, `reason_code` | Minimal audit trail (`SHARE_CREATED`, `EMAIL_VERIFIED`, `VIEW_GRANTED`, `DOWNLOAD_INITIATED`, `ACCESS_DENIED`, `INVITATION_REVOKED`, `INVITATION_EXPIRED`, `FILE_DELETED`). |

**Strictly excluded from the database:** plaintext files, file passwords, Argon2id derived keys, raw sharing tokens, raw session tokens, and raw verification tokens/codes.

---

## 6. Identity, Email Verification & Sharing Token Design

### 6.1 Passwordless Account Identity & Sessions

- Unified passwordless **"Continue with Email"** flow handles both first-time registration and subsequent sign-ins cleanly:
  1. `POST /api/auth/request-link` normalizes email, validates syntax (`<= 254` chars, no control characters), checks rate limits, creates a `15`-minute challenge, and sends a verification link + optional 8-character OTP via the active `EmailTransport`.
  2. Response text is intentionally non-enumerating (`"If that email address can receive mail, a verification link has been sent."`) so external callers cannot probe whether an email already holds an account.
  3. Consuming the challenge uses an atomic `UPDATE email_verification_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL` check to stop replay races, creates/updates the `users` row, mints a brand-new `user_sessions` row (preventing session fixation), and sets `cryptx_session` (`HttpOnly`, `SameSite=Lax`, `Secure=True` in HTTPS/production).
  4. State-changing endpoints validate `X-CSRF-Token` against the session's `csrf_secret` via `hmac.compare_digest`.

### 6.2 Sharing Tokens & Verification Challenges

- **Sharing Link Tokens (`256` bits):** Generated with `secrets.token_urlsafe(32)`; hashed via `SHA-256` into `share_invitations.share_token_hash`. Raw tokens appear only in outbound invitation emails (and once in the sender's creation response for optional copying).
- **Email Challenge Link Tokens (`256` bits):** Generated with `secrets.token_urlsafe(32)` and hashed via `SHA-256`.
- **Short Confirmation Codes (`8` chars / `>= 32` bits):** Generated with `secrets.SystemRandom` / `secrets.choice` from an unambiguous uppercase/digit alphabet, stored only as `HMAC-SHA256(CRYPTX_SECRET_KEY, f"{challenge_id}:{normalized_email}:{code}")`, capped at **`5` attempts** within **`15` minutes**, after which the challenge locks permanently.
- **Public URL Base:** Built exclusively from `CRYPTX_PUBLIC_BASE_URL` (default `http://127.0.0.1:5000` locally, with clear UI warning when localhost is configured that links are unreachable externally).

### 6.3 Email Transport Modes

1. `SmtpEmailTransport`: Uses Python stdlib `smtplib.SMTP` / `SMTP_SSL` with `ssl.create_default_context()` when `SMTP_HOST` is configured. Failures raise cleanly and prevent silent fake "sent" confirmations.
2. `MockEmailTransport`: Used when `TESTING=True` or `CRYPTX_MAIL_TRANSPORT=mock`; captures structured messages in memory for deterministic automated pytest checks.
3. Unconfigured / Local Dev Handling (when `SMTP_HOST` is empty):
   - Default (`UnconfiguredEmailTransport`): refuses outbound sending with explicit HTTP `503 MAIL_NOT_CONFIGURED` setup guidance rather than pretending an email was sent.
   - Explicit Local Dev Opt-In (`CRYPTX_DEV_LOCAL_MAILBOX=1`, strictly forbidden whenever `CRYPTX_ENV=production` or `CRYPTX_PUBLIC_BASE_URL` uses `https://` / non-localhost host): writes rendered preview messages into `<instance_path>/dev_outbox/` and clearly notifies the developer that messages stayed strictly in the local dev outbox.

---

## 7. Private Encrypted Storage Strategy

- **Storage Interface (`StorageBackend`):** `put_object(key, data)`, `get_object(key)`, `delete_object(key)`, `exists(key)`, `list_keys()` allows swapping `LocalPrivateStorage` for cloud object storage (e.g., S3-compatible private bucket) in future deployments without changing route or crypto code.
- **Containment & Opaque Keys:** `encrypted_storage_key` is a generated lowercase UUID hex (`32` chars, e.g., `ab3f...9c.cryptx`). `LocalPrivateStorage` validates the key regex and verifies `os.path.commonpath([root, resolved]) == root`, completely preventing path traversal (`..`, drive letters, reserved names).
- **Exposure Prevention:** Storage directories live outside `static/` and `templates/` (`CRYPTX_STORAGE_PATH`, defaulting to gitignored `<app.instance_path>/storage`). No static or direct file-path route serves stored `.cryptx` packages.
- **Bounded Writes & Atomic Rollback:** Upload streams reuse `_read_bounded(..., MAX_PLAINTEXT_BYTES)` (`20 MiB`) prior to Argon2id. Disk writes use temporary file + `fsync`/flush + `os.replace`. Failed DB commits immediately delete the newly written encrypted file.
- **Temp Spooling Disclosure:** As audited in Phase 6, Werkzeug `default_stream_factory` uses `SpooledTemporaryFile(max_size=512000)`, so incoming HTTP uploads larger than `500 KiB` spool briefly to the OS temp directory until `uploaded.close()` runs in the route `finally:` handler.

---

## 8. Access Control Matrix & Document Viewing

### 8.1 8-Point Deny-by-Default Authorization Guard

Every recipient decryption request (`POST /api/share/<token>/decrypt`, `/view`, `/download`, or signed-in `/api/invitations/<share_id>/*`) passes through `access_control.authorize_share_access()` and rejects unless **all eight** conditions succeed:

1. Target invitation exists by `share_token_hash` (or by `share_id` owned for the logged-in verified user).
2. `invitation.revoked_at IS NULL` and status is not `'revoked'`.
3. Server UTC time `now < invitation.expires_at`.
4. `stored_file.storage_status == 'active'` and `stored_file.deleted_at IS NULL`.
5. Current request holds a valid, unrevoked, unexpired recipient email verification grant matching `invitation.recipient_email` (either per-share `cryptx_recipient` grant cookie OR active `user_sessions` whose verified email matches `invitation.recipient_email`).
6. Requested capability matches permission flag (`allow_view == 1` for view; `allow_download == 1` for download — otherwise `403 FORBIDDEN`).
7. Encrypted `.cryptx` object exists in `StorageBackend` and validates structurally.
8. Recipient-supplied `password` passes `crypto.decrypt_package()` (Argon2id + AES-256-GCM + exact raw AAD + size validation).

### 8.2 Protected Viewing & Permissions Behavior

| Case | `allow_view` | `allow_download` | Server Behavior |
|---|---|---|---|
| PDF document (`.pdf` + `%PDF-` magic) | `1` | `0` | `/share/<token>/view` embeds PDF via `POST /api/share/<token>/view` (`inline`, `application/pdf`, `SAMEORIGIN`, `no-store`); `/download` rejected (`403`). |
| PDF document | `1` | `1` | Both inline PDF viewer and `POST /api/share/<token>/download` (`attachment`) enabled. |
| Non-PDF document (`.txt`, `.docx`, `.png`, etc.) | `1` | `1` | Inline browser preview disabled to prevent Stored XSS; UI offers permitted **Download** button (`attachment`, `application/octet-stream`, `nosniff`). |
| Non-PDF document | `1` | `0` | UI explains inline browser preview supports PDFs only and downloads are disabled by sender (`403`). |
| View & Download revoked/disabled | `0` | `0` | Access denied (`403`). |

---

## 9. Threat Model & Limitations

| Threat | Mitigation in Design | Residual Risk / Honest Limitation |
|---|---|---|
| **Server Compromise / Admin Snooping** | Private `.cryptx` storage encrypted at rest per file password; passwords/keys never persisted in DB/logs. | **Not E2EE:** Server memory processes plaintext during encryption (`POST /api/shares`) and authorized decryption (`/api/share/<token>/*`). |
| **Token Guessing / Brute Force** | Share & email link tokens use `256`-bit CSPRNG (`secrets.token_urlsafe(32)`); short confirmation codes enforce max `5` tries & `15`-min expiry + rate limits. | Compromised SMTP inbox exposes invitation links and verification emails. |
| **Wrong Recipient Using Forwarded Link** | Link URL alone does **not** grant access; recipient must confirm verification against `invitation.recipient_email` and supply separate file password. | Email account compromise + shared password allows access until revoked. |
| **Stored XSS via Uploaded HTML/SVG** | Inline viewer strictly requires `.pdf` + `%PDF-` signature with `Content-Type: application/pdf` & `nosniff`; downloads use `attachment` + `octet-stream` + sanitized filenames. | Native browser PDF viewers run Chromium's built-in sandboxed PDF renderer. |
| **CSRF on Auth/Sharing Endpoints** | `SameSite=Lax` cookies + per-session `X-CSRF-Token` verified via `hmac.compare_digest` on all state-changing routes. | Existing stateless Phase 4 `/api/encrypt` and `/api/decrypt` remain CSRF-exempt by design. |
| **View-Only Content Exfiltration** | Server enforces `allow_download=0` (`403`) and hides app download UI controls. | Authorized viewers can still screenshot, photograph, inspect browser memory/DevTools, or print/save via browser PDF UI. |
| **Post-Download Revocation** | Revoking deletes recipient grants immediately server-side and blocks future `/view` & `/download` requests. | Previously downloaded files or captured screenshots cannot be remotely erased. |
| **SQLite Concurrency / OneDrive Locking** | Configurable `CRYPTX_DATABASE_PATH` / `CRYPTX_STORAGE_PATH` outside OneDrive; parameterized queries portable to PostgreSQL. | Multi-process public deployment should migrate DB abstraction to PostgreSQL and shared persistent/object storage. |

---

## 10. Required Dependencies & Configuration

### 10.1 Dependency Strategy

Phase 7 requires **zero additional heavy third-party frameworks** beyond the audited `pip-audit`-clean Phase 6 environment (`Flask==3.1.3`, `cryptography==51.0.1`, `argon2-cffi==25.1.0`, `pytest==9.2.0`):

- **Database:** Python standard library **`sqlite3`** (`3.45.3` built into Python `3.13.1`), wrapped in a repository/dialect abstraction portable to PostgreSQL (`psycopg`) when hosted later.
- **Email:** Python standard library **`smtplib`**, **`ssl`**, and **`email.message.EmailMessage`**.
- **Cryptography, Sessions, CSRF & Tokens:** Existing **`crypto/`** + Python standard library **`secrets`**, **`hmac`**, **`hashlib`**, and Flask's built-in **`itsdangerous`** support.
- **Configuration (`.env`):** Optional lightweight `.env` reader (`python-dotenv` or hardened stdlib parser inside `config.py`). Using a minimal stdlib parser keeps external PyPI dependencies unchanged at 0 new packages while still reading local `.env` files cleanly when present.

### 10.2 Environment Configuration (`.env.example` Specification)

```dotenv
# Application & Security
CRYPTX_ENV=development
CRYPTX_SECRET_KEY=
CRYPTX_PUBLIC_BASE_URL=http://127.0.0.1:5000

# Storage & Database (on Windows, set outside OneDrive e.g. D:\cryptx_data\)
CRYPTX_STORAGE_PATH=
CRYPTX_DATABASE_PATH=

# Session & Sharing Limits
CRYPTX_SESSION_LIFETIME_SECONDS=86400
CRYPTX_CHALLENGE_TTL_SECONDS=900
CRYPTX_MAX_SHARE_EXPIRY_DAYS=90

# SMTP Email Configuration (leave host blank unless configuring a real relay)
SMTP_HOST=
SMTP_PORT=587
SMTP_USERNAME=
SMTP_PASSWORD=
SMTP_USE_TLS=1
SMTP_FROM_EMAIL=

# Development-only mailbox fallback (must never be enabled in production)
CRYPTX_DEV_LOCAL_MAILBOX=0
```

**.gitignore additions required in Stage 7B:** Exclude `.env`, `.env.*`, `instance/`, `*.db`, `*.sqlite`, `*.sqlite3`, `*-wal`, `*-shm`, and local storage/dev-outbox paths so private files, secrets, and SQLite state can never be committed.

---

## 11. Frontend Navigation & Responsive UI Architecture

- **New Routes (`sharing/routes.py`):**
  - `GET /auth` — Passwordless Email Sign-In / Registration page.
  - `GET /share-file` — Upload, encrypt, configure recipients, expiry & view/download permissions.
  - `GET /shared` — Sender dashboard listing shared files, recipients, expiry, status, access history, revocation & file deletion.
  - `GET /invitations` — Authenticated user's received shares list (`recipient_email == verified_user.email`).
  - `GET /share/<token>` — Recipient verification & unlock entry page.
  - `GET /share/<token>/view` — Protected browser PDF viewer page.
- **Navigation Bar Integration (`templates/base.html` & `static/css/style.css`):**
  - Include `Dashboard`, `Encrypt`, `Decrypt`, `Secure Share`, `Shared Files`, `Received Invitations`, `Math Lab`, `About`, plus a compact session status/sign-in link.
  - Adjust desktop nav item spacing (`white-space: nowrap`, compact `0.875rem` links) and widen mobile drawer breakpoint to `<= 1060px` so all 8+ nav items stay cleanly aligned on `1280×800` desktop without wrapping or horizontal overflow while collapsing into the accessible hamburger menu on mobile (`375×812`).

---

## 12. Phased Implementation Plan (Stages 7B–7H)

| Stage | Scope & Modules | Mandatory Gate |
|---|---|---|
| **7B — Database & Identity** | `sharing/db.py`, `sharing/models.py`, `sharing/validators.py`, `sharing/auth.py`, `sharing/email_service.py`, `.env.example`, `.gitignore` updates, `/auth` UI & `/api/auth/*`, unit/integration auth & DB tests | Schema migrations run cleanly without dropping data; registration/sign-in, single-use challenges, rate limits, CSRF, logout revocation, and existing 66 tests pass. |
| **7C — Private Encrypted Storage** | `sharing/storage.py`, `sharing/cleanup.py`, bounded stream + atomic `.cryptx` storage, rollback cleanup, storage traversal/isolation unit tests | Uploads `<= 20 MiB` encrypt via `crypto.encrypt_bytes()`, persist outside `static/`/`templates/` by UUID key, block path traversal, and verify zero public access. |
| **7D — Invitations & Recipient Access** | Multi-recipient creation (`POST /api/shares`, `POST /api/shares/<id>/recipients`), `>=256`-bit hashed tokens, `CRYPTX_PUBLIC_BASE_URL` links, `/share/<token>` verification + challenge limits + file password gate, mail failure handling | Multi-recipient isolation verified; unverified/wrong email/wrong password/expired/random tokens all rejected cleanly. |
| **7E — Viewing & Permissions** | `/share/<token>/view`, `/api/share/<token>/decrypt`, `/view`, `/download`, 8-point `access_control.py` guard, PDF-only inline `SAMEORIGIN` streaming, server-side `allow_download=0` enforcement | Inline PDF viewer renders authorized PDFs; non-PDFs never inline-render XSS payloads; view-only rejects download API (`403`); wrong password returns zero plaintext. |
| **7F — Management Dashboard & UI** | `/share-file`, `/shared`, `/invitations`, `/share/<token>` templates & JS, revocation, expiry extension, file deletion, link re-issue, `AccessEvent` timeline, responsive nav adjustments | Sender dashboard lists shares/recipients/events; revocation blocks subsequent access immediately; UI responsive at `1280×800` and `375×812`. |
| **7G — Security & E2E Testing** | Complete `tests/test_sharing/` suite, regression `pytest -v` (all 66 original tests + sharing tests), headless Chrome CDP E2E sender->recipient->view->download->revoke->deny flow, desktop & mobile screenshots | All automated + Chrome E2E tests pass with zero console/asset errors and no leaked secrets/plaintext. |
| **7H — Documentation & Handover** | Update `README.md`, `docs/architecture.md`, `docs/testing.md`, verify `docs/sharing_architecture.md`, run `pip-audit`, clean Git history & handover report | Accurate documentation of server-trust model, deployment prerequisites, SMTP config, and clean Git commit. |
