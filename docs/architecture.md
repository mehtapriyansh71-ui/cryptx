# CryptX — System Architecture

## 1. Project Overview

**CryptX** is a single-user local web application for password-based file encryption and authenticated integrity verification. Users protect local documents up to **20 MiB** into portable `.cryptx` v1 packages and restore original files only after verifying both the password-derived key and package integrity.

CryptX runs entirely locally on `127.0.0.1:5000` with Python 3, Flask, `argon2-cffi`, `cryptography`, Jinja2 templates, CSS3, and vanilla JavaScript — without any database, Docker container, Node.js runtime, or cloud storage.

---

## 2. System Components

| Layer | Files | Responsibility |
|---|---|---|
| Configuration | [`config.py`](../config.py) | Host (`127.0.0.1`), port (`5000`), debug flag (`False` default), size and password bounds |
| Web & API Server | [`app.py`](../app.py) | Flask app factory, HTML page routes, `/health`, `/api/encrypt`, `/api/decrypt`, bounded stream reading, JSON error handlers, security headers |
| Cryptographic Engine | [`crypto/`](../crypto/) | Standalone Argon2id KDF, AES-256-GCM encryption/decryption, strict `.cryptx` v1 format parser, input & filename sanitization |
| Frontend Templates | [`templates/`](../templates/) | Jinja2 templates sharing `base.html` across Dashboard, Encrypt, Decrypt, Math Lab, and About |
| Frontend Assets | [`static/`](../static/) | Responsive CSS design system, vector SVG brand mark, and vanilla JS modules (`main.js`, `encrypt.js`, `decrypt.js`, `mathlab.js`) |
| Automated Tests | [`tests/`](../tests/) | `pytest` unit, format/integrity, API integration, and Math Lab validation tests |
| Documentation | [`docs/`](../docs/) | Architecture, cryptographic design, testing results, CS35 academic mapping, and desktop/mobile screenshots |

---

## 3. Overall System Architecture

```mermaid
flowchart LR
    Browser["Browser UI (HTML5, CSS3, Vanilla JS)"]
    Routes["Flask Page Routes (/ , /encrypt, /decrypt, /mathlab, /about, /health)"]
    API["Flask API (/api/encrypt, /api/decrypt)"]
    Validators["crypto/validators.py (Bounds, Errors, Filename Sanitizer)"]
    Format["crypto/file_format.py (.cryptx v1 Builder & Strict Parser)"]
    KDF["crypto/key_derivation.py (Argon2id v19 via argon2-cffi)"]
    AEAD["crypto/encryption.py & crypto/decryption.py (AES-256-GCM via cryptography)"]
    MathLab["static/js/mathlab.js (Client-Side CS35 Math Lab)"]

    Browser -->|"GET pages"| Routes
    Browser -->|"Math Lab only (no backend)"| MathLab
    Browser -->|"POST multipart/form-data"| API
    API --> Validators
    API --> Format
    API --> AEAD
    AEAD --> KDF
    AEAD --> Format
```

---

## 4. Frontend Architecture

- **Jinja2 Inheritance:** [`templates/base.html`](../templates/base.html) defines the shared skip-to-content link, sticky responsive header (`Dashboard`, `Encrypt`, `Decrypt`, `Math Lab`, `About`), mobile hamburger navigation (`#nav-toggle`), footer, and shared `main.js`.
- **Visual System:** [`static/css/style.css`](../static/css/style.css) uses a dark navy palette (`#0b1120`, `#111a2e`), restrained teal/sky accents (`#14b8a6`, `#38bdf8`), visible `:focus-visible` rings, icon + text status banners, and responsive grid breakpoints verified at `1280×800` and `375×812`.
- **JavaScript Modules:**
  - `static/js/main.js`: Mobile nav toggle, password visibility toggle (`Show`/`Hide`), human-readable byte formatting, UTF-8 byte counting (`TextEncoder`), shared dropzone/file picker binding, `Content-Disposition` filename parser, `Blob` download trigger with delayed `URL.revokeObjectURL`, and JSON API error parser.
  - `static/js/encrypt.js`: Client-side 20 MiB check, live 12-char / 1,024-byte / password-match rule badges, `fetch("/api/encrypt")` submission, double-submit guard, and password clearing.
  - `static/js/decrypt.js`: `.cryptx` extension check, `29 B` min / package max checks, `fetch("/api/decrypt")` submission, zero download on error, and password clearing.
  - `static/js/mathlab.js`: Self-contained `BigInt` password search-space calculator and mod-26 Caesar cipher demonstration.

---

## 5. Flask Backend Architecture

- **Application Factory:** `create_app()` in [`app.py`](../app.py) loads `Config` and binds `127.0.0.1:5000` with `DEBUG = False` by default (`CRYPTX_DEBUG=1` opt-in).
- **Page & Health Routes:**
  - `GET /` — Dashboard
  - `GET /encrypt` — Encrypt File UI
  - `GET /decrypt` — Decrypt File UI
  - `GET /mathlab` (and alias `GET /math-lab`) — CS35 Math Lab
  - `GET /about` — About & Academic Overview
  - `GET /health` — JSON `{"status": "ok", "application": "CryptX"}`
- **Request Limits:** `Config.MAX_CONTENT_LENGTH` is set to `21,053,468` bytes (`20 MiB` plaintext + `16,412 B` max package overhead + `64 KiB` multipart framing overhead). Per-endpoint `_read_bounded()` additionally enforces `20 MiB` (`20,971,520` B) on `/api/encrypt` and `MAX_PACKAGE_BYTES` (`20,987,932` B) on `/api/decrypt`.

---

## 6. Cryptographic Engine Architecture (`crypto/`)

- **`crypto/validators.py`:** UTF-8 strict password validation without trimming or Unicode normalization (`>= 12` chars for encryption, `1..1,024` UTF-8 bytes), 20 MiB plaintext validation, basename sanitization (removing POSIX/Windows paths, drive letters, Unicode `Cc`/`Cf` controls, quotes/semicolons, Windows reserved device stems), and typed `CryptXError` subclasses.
- **`crypto/key_derivation.py`:** Enforces `APPROVED_KDF_PROFILE` (`Argon2id`, `version=19`, `memory_cost_kib=19456`, `time_cost=2`, `parallelism=1`, `salt_length=16`, `output_length=32`) and calls `argon2.low_level.hash_secret_raw(..., type=Type.ID)`.
- **`crypto/file_format.py`:** Constructs and strictly validates the `.cryptx` v1 binary format before key derivation.
- **`crypto/encryption.py`:** Generates CSPRNG `salt` (16 B) and `nonce` (12 B) via `secrets.token_bytes`, derives the 32-byte key, builds raw AAD, and encrypts using `AESGCM(key).encrypt(nonce, plaintext, aad)`.
- **`crypto/decryption.py`:** Validates password bounds and package structure pre-KDF, derives the 32-byte key, calls `AESGCM(key).decrypt(...)` with exact sliced AAD, maps `InvalidTag` to `DecryptionFailedError`, verifies `len(plaintext) == parsed.original_size`, and re-sanitizes the output filename.

---

## 7. File Upload & Download Workflow

1. **Upload parsing:** Flask/Werkzeug parses `multipart/form-data` using `default_stream_factory` (`SpooledTemporaryFile(max_size=512000)` — uploads `<= 500 KiB` stay in memory while uploads `> 500 KiB` spool temporarily to an OS temp file).
2. **Bounded read & cleanup:** `_extract_upload_and_password()` reads `uploaded.stream` in `64 KiB` chunks up to the endpoint limit and closes `uploaded` deterministically in a `finally` block. No permanent plaintext files are written to the workspace.
3. **Binary attachment response:** `_binary_attachment_response()` uses `send_file(io.BytesIO(...), mimetype="application/octet-stream", as_attachment=True, download_name=..., conditional=False, etag=False)` with `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.

---

## 8. Encryption Data Flow

```mermaid
flowchart TD
    U["User selects file <= 20 MiB and >= 12 char matching password"]
    F["encrypt.js validates bounds and sends POST /api/encrypt"]
    B["_extract_upload_and_password validates file presence, password, and 20 MiB limit"]
    R["Generate 16-byte random salt and 12-byte random nonce"]
    K["Derive 32-byte key via Argon2id (v19, 19456 KiB, t=2, p=1)"]
    H["Build v1 header JSON with sanitized basename and serialize raw AAD"]
    E["AES-256-GCM encrypts plaintext with raw AAD -> ciphertext || 16-byte tag"]
    D["Return attachment <sanitized-name>.cryptx (Cache-Control: no-store)"]

    U --> F --> B --> R --> K --> H --> E --> D
```

---

## 9. Decryption Data Flow

```mermaid
flowchart TD
    U["User uploads .cryptx package and enters password"]
    F["decrypt.js checks .cryptx extension, size bounds, and non-empty password"]
    B["POST /api/decrypt reads bounded package <= MAX_PACKAGE_BYTES"]
    P["parse_package validates magic, lengths, strict JSON, v1, cipher, and exact KDF profile"]
    K["Derive 32-byte key via Argon2id using package salt"]
    A["AESGCM.decrypt checks 16-byte tag over ciphertext and exact raw sliced AAD"]
    Fail["Reject with HTTP 400 DECRYPTION_FAILED JSON (zero plaintext released)"]
    Size["Verify len(plaintext) == header original_size and re-sanitize filename"]
    OK["Return attachment original file (application/octet-stream, no-store)"]

    U --> F --> B --> P
    P -->|"Malformed or unsupported"| Fail
    P -->|"Valid v1 structure"| K --> A
    A -->|"InvalidTag"| Fail
    A -->|"Authenticated"| Size --> OK
```

---

## 10. `.cryptx` Binary File Structure (`v1`)

```text
+------------------+--------------------+-------------------------+-------------------------------+
| MAGIC (8 bytes)  | HEADER_LEN (4 B)   | HEADER_JSON (UTF-8)     | CIPHERTEXT || GCM_TAG (16 B)  |
| b"CRYPTX\r\n"    | uint32 big-endian  | 1 .. 16,384 bytes       | len(plaintext) + 16 bytes     |
+------------------+--------------------+-------------------------+-------------------------------+
|<-------------------- Exact Raw AAD Bytes -------------------->|
```

Header JSON keys: `format_version` (`1`), `cipher` (`"AES-256-GCM"`), `kdf` (`name`, `version`, `memory_cost_kib`, `time_cost`, `parallelism`, `output_length`), `salt` (canonical base64 16 B), `nonce` (canonical base64 12 B), `original_filename` (sanitized basename), `original_size` (`0..20,971,520`), and optional `original_media_type`.

---

## 11. API Endpoint Descriptions & Error Handling

| Endpoint | Method | Success Response | Error Responses |
|---|---|---|---|
| `/` | `GET` | `200 text/html` Dashboard | — |
| `/encrypt` | `GET` | `200 text/html` Encrypt page | — |
| `/decrypt` | `GET` | `200 text/html` Decrypt page | — |
| `/mathlab`, `/math-lab` | `GET` | `200 text/html` Math Lab | — |
| `/about` | `GET` | `200 text/html` About page | — |
| `/health` | `GET` | `200 application/json` `{"status":"ok","application":"CryptX"}` | — |
| `/api/encrypt` | `POST` | `200 application/octet-stream` `<name>.cryptx` | `400` (`NO_FILE`, `INVALID_PASSWORD`, `INVALID_REQUEST`), `405`, `413` (`FILE_TOO_LARGE`), `500` (`INTERNAL_ERROR`) |
| `/api/decrypt` | `POST` | `200 application/octet-stream` sanitized original file | `400` (`NO_FILE`, `INVALID_PASSWORD`, `INVALID_PACKAGE`, `UNSUPPORTED_VERSION`, `UNSUPPORTED_PARAMETERS`, `DECRYPTION_FAILED`), `405`, `413`, `500` |

All `/api/*` errors return JSON (`{"success": false, "error": {"code": "...", "message": "..."}}`) with `Cache-Control: no-store`. Flask `413`, `400`, `405`, and `500` handlers intercept Werkzeug HTTP errors on `/api/*` so HTML error pages are never returned to `fetch`.

---

## 12. Security Controls

- **Authenticated Encryption & Raw AAD:** AES-256-GCM authenticates ciphertext and raw header prefix bytes (`MAGIC + HEADER_LEN + HEADER_JSON`) without JSON re-serialization.
- **Pre-KDF Defensive Validation:** Rejects unsupported versions, unexpected JSON keys/BOM/duplicates/`NaN`, and unapproved Argon2id cost parameters before running Argon2id.
- **Generic Failure Oracle Defense:** Wrong password, tampered ciphertext, tampered tag, and tampered metadata all return the identical `DECRYPTION_FAILED` message and release zero plaintext.
- **Response & Storage Hardening:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, no wildcard CORS, no `localStorage`/`sessionStorage` password persistence, and zero logging of secrets or stack traces.

---

## 13. Technology Stack

- **Backend:** Python `3.13.1`, Flask `3.1.3`, `cryptography` `51.0.1`, `argon2-cffi` `25.1.0`
- **Frontend:** HTML5, CSS3, Vanilla JavaScript (ES6+ with `BigInt`, `Fetch API`, `FormData`, `Blob`)
- **Testing:** `pytest` `9.2.0`, Google Chrome Headless + Chrome DevTools Protocol (verification tooling)
