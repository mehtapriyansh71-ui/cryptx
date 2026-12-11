# CryptX — Complete System Architecture

## 1. Architecture Overview & Subsystem Separation

**CryptX** is structured as two cleanly separated layers hosted inside a single Python/Flask application ([`app.py`](../app.py)):

1. **Original Local File Protection (`crypto/` + Core Flask Routes + `visualizer.py`):**
   - Stateless password-based encryption and authenticated decryption of files up to **20 MiB** into portable `.cryptx` (`v1`) containers, a strictly separated client-side **Math Lab** (`/mathlab`), and an interactive **Encryption Process Visualizer** (`/visualizer` backed by `/api/visualizer/encrypt` and `/api/visualizer/decrypt`).
   - Leaves zero server-side state after returning the requested `.cryptx`, visualization metadata, or recovered plaintext attachment.
2. **CryptX Secure Share (`sharing/` Blueprint):**
   - Modular multi-user access-controlled encrypted sharing subsystem backed by SQLite (ordered migrations `v1`–`v3`), private UUID-keyed encrypted object storage outside public static/template paths, passwordless email verification, invitation token rotation, independent view/download grants, same-origin PDF-only protected rendering, and metadata-only access history.
   - **Critical architectural boundary:** Secure Share stores encrypted `.cryptx` files only persistently, while authenticated encryption and authorized recipient decryption occur server-side after verification. It is **not** end-to-end encryption.

---

## 2. Overall Hybrid System Architecture

```mermaid
flowchart LR
    Browser["Browser Client (HTML5, CSS3, Vanilla JS)"]
    Core["Core Flask Routes (app.py): /encrypt, /decrypt, /visualizer, /mathlab, /about, /health"]
    ShareUI["Sharing Blueprint (sharing/routes.py): /auth, /share-file, /shared, /invitations, /share/*"]
    Crypto["Cryptographic Engine (crypto/): Argon2id v19 + AES-256-GCM + .cryptx v1"]
    Auth["Identity & CSRF (sharing/auth.py): Challenges, Hashed Sessions, HMAC CSRF"]
    Access["Access Control (sharing/access_control.py): 8-Point Guard, Unlock, View, Download"]
    Storage["Private Storage (sharing/storage.py): UUID Objects + Path Containment"]
    SQLite["SQLite DB (sharing/db.py): WAL, FK=ON, Migrations v1 to v3"]
    Mail["Email Dispatcher (sharing/email_service.py): SMTP TLS / Dev Outbox / Mock"]
    MathLab["Math Lab JS (static/js/mathlab.js): Client-Side CS35 Demonstrations"]

    Browser -->|"Local tools"| Core
    Browser -->|"Client JS only"| MathLab
    Browser -->|"Secure Share UI & API"| ShareUI
    Core -->|"/api/encrypt, /api/decrypt, /api/visualizer/*"| Crypto
    ShareUI --> Auth
    ShareUI --> Access
    Access --> Crypto
    Access --> Storage
    Access --> SQLite
    Access --> Mail
    Auth --> SQLite
    Auth --> Mail
```

---

## 3. Core Web Application & Security Headers (`app.py`, `config.py`)

- **Application Factory:** `create_app()` in [`app.py`](../app.py) loads `Config`, applies environment overrides via `env_sharing_settings()` in [`config.py`](../config.py), initializes the `sharing/` subsystem (`init_sharing_identity()`), binds `HOST` (`127.0.0.1` default), `PORT` (`5000` default), and keeps `DEBUG = False` by default.
- **Request & Size Enforcement:** `Config.MAX_CONTENT_LENGTH` permits `20 MiB` (`20,971,520` B) plaintext + `MAX_PACKAGE_OVERHEAD_BYTES` (`16,412` B) + `64 KiB` multipart framing (`21,053,468` B total). Bounded stream readers enforce per-endpoint byte limits (`MAX_PLAINTEXT_BYTES` on `/api/encrypt` and `/api/shares`, `MAX_PACKAGE_BYTES` on `/api/decrypt`).
- **Global & Scoped Response Hardening (`app.py` + `sharing/routes.py`):**
  - Baseline headers across all responses: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
  - Auth/sharing routes enforce `Cache-Control: no-store`, `Pragma: no-cache`, `Vary: Cookie`, and strict HTML Content-Security-Policy (`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; frame-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`).
  - Narrowly scoped PDF viewer endpoint `POST /api/share/view` overrides framing strictly for same-origin embedding: `X-Frame-Options: SAMEORIGIN` and `Content-Security-Policy: default-src 'self'; script-src 'none'; object-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'`.
- **Log Redaction (`sharing/__init__.py`):** `SensitivePathRedactionFilter` attaches to both `app.logger` and Werkzeug logger to redact `/share/<token>`, `?token=`, `?code=`, `?password=`, and JSON secret fields from log strings.

---

## 4. Cryptographic Engine & `.cryptx` Container (`crypto/`)

The `crypto/` package remains completely independent of SQLite, Flask, and `sharing/` and was preserved unmodified across all Phase 7 stages:

- **`crypto/validators.py`:** UTF-8 strict password validation (`errors="strict"`, no trimming/normalization, encryption `>= 12` chars and `<= 1,024` UTF-8 bytes), 20 MiB plaintext validation, basename sanitization (removing directory segments, control chars, Windows reserved stems), and typed `CryptXError` hierarchy.
- **`crypto/key_derivation.py`:** `APPROVED_KDF_PROFILE` (`Argon2id`, `version=19`, `memory_cost_kib=19456`, `time_cost=2`, `parallelism=1`, `salt_length=16`, `output_length=32`) via `argon2.low_level.hash_secret_raw(..., type=Type.ID)`.
- **`crypto/file_format.py`:** Builds and validates `.cryptx` v1 packages **before** key derivation.
- **`crypto/encryption.py` & `crypto/decryption.py`:** Fresh CSPRNG `salt` (`16` B) and `nonce` (`12` B), raw header prefix bytes bound as AES-256-GCM AAD (`raw[:12 + header_len]`) without JSON re-serialization, post-auth `len(plaintext) == original_size` check, and uniform generic `DECRYPTION_FAILED` on any key or integrity failure.

```text
+------------------+--------------------+-------------------------+-------------------------------+
| MAGIC (8 bytes)  | HEADER_LEN (4 B)   | HEADER_JSON (UTF-8)     | CIPHERTEXT || GCM_TAG (16 B)  |
| b"CRYPTX\r\n"    | uint32 big-endian  | 1 .. 16,384 bytes       | len(plaintext) + 16 bytes     |
+------------------+--------------------+-------------------------+-------------------------------+
|<-------------------- Exact Raw AAD Bytes -------------------->|
```

---

## 5. Secure Share Database Schema & Migrations (`sharing/db.py`)

`DatabaseManager` configures every SQLite connection with:
- `PRAGMA foreign_keys = ON;`
- `PRAGMA busy_timeout = 5000;`
- `PRAGMA journal_mode = WAL;`
- `PRAGMA synchronous = NORMAL;`
- Atomic write transactions using `BEGIN IMMEDIATE` to serialize concurrent updates cleanly across threads/requests.

Ordered idempotent schema migrations:

| Migration | Name | Tables / Columns Created |
|---|---|---|
| **v1 (Stage 7B)** | `stage7b_identity_sessions_challenges_ratelimits_outbox` | `users`, `user_sessions`, `email_verification_challenges` (`account_auth`, `recipient_verify`), `email_outbox`, `rate_limit_events` |
| **v2 (Stage 7C)** | `stage7c_private_stored_files` | `stored_files` (`id`, `owner_id`, sanitized `original_filename`, `encrypted_storage_key`, `encrypted_file_size >= 29`, `original_file_size <= 20 MiB`, `storage_status` in `active/deleting/deleted`) |
| **v3 (Stage 7D)** | `stage7d_invitations_grants_and_events` | `share_invitations` (per-recipient unique `share_token_hash`, `allow_view`, `allow_download`, `invitation_status`, `expires_at`, partial unique active index), `recipient_access_grants` (`grant_token_hash`, optional `auth_session_id`, `password_unlock_expires_at`), `access_events` (`event_type`, `outcome`, `reason_code`), plus `share_id` FK links on `email_verification_challenges` and `email_outbox` |

---

## 6. Identity, Sessions, CSRF & Email Outbox

### Passwordless Identity & Session Lifecycle (`sharing/auth.py`)
- **Opaque Secret Storage:** Random high-entropy challenge tokens, invitation bearer tokens, grant tokens, and session tokens are **never** stored raw in SQLite; only SHA-256 hex digests persist.
- **Sessions:** HttpOnly, `SameSite=Lax`, `Secure` (enabled automatically in `production`, `https://`, or `CRYPTX_FORCE_HTTPS_COOKIES=1`). Enforces idle timeout (`1800s`), absolute lifetime (`86400s`), periodic automatic rotation (`900s`), explicit logout/revocation, and session rotation upon authentication to prevent session fixation.
- **Session-Bound CSRF:** State-changing endpoints (`POST`, `DELETE`) verify `X-CSRF-Token` using `hmac.compare_digest` over HMAC-SHA256 digests keyed with `SECRET_KEY` and bound either to the active server `session.csrf_secret` or an HttpOnly signed pre-auth CSRF cookie (`cryptx_pre_csrf`).
- **Enumeration & Brute-Force Controls:** `/api/auth/request-link` and `/api/share/request-verification` return consistent generic messages regardless of account existence; challenges lock out after `5` failed attempts; persistent `rate_limit_events` throttle both email scopes and `request.remote_addr` IP scopes across `/api/auth/*` and `/api/share/verify*`.

### Email Transport & Transactional Outbox (`sharing/email_service.py`)
- Strictly separated adapters behind `EmailTransport`:
  - `SmtpEmailTransport`: Verified TLS via `ssl.create_default_context()` (`check_hostname=True`, `CERT_REQUIRED`) and CR/LF header-injection rejection. Fails closed if TLS and SSL are disabled.
  - `DevOutboxEmailTransport`: Opt-in (`CRYPTX_DEV_LOCAL_MAILBOX=1`), explicitly blocked unless `CRYPTX_ENV == "development"` on a localhost HTTP `PUBLIC_BASE_URL`.
  - `MockEmailTransport` & `UnconfiguredEmailTransport`: In-memory adapter for automated tests vs. explicit `503 MAIL_NOT_CONFIGURED` default when unconfigured.
- **Transactional Outbox Invariant:** SQLite commits challenge/invitation rows + `pending` outbox metadata **without** raw tokens before network delivery. Failed/timed-out deliveries mark `failed`/`delivery_failed` cleanly; retries (`recover_interrupted_outbox` or explicit owner reissue) atomically mint fresh secrets, invalidate old tokens/challenges, and update hashes before sending.

---

## 7. Private Storage, Invitations, Viewing & Dashboards

### Private Encrypted Storage (`sharing/storage.py`, `sharing/cleanup.py`)
- `LocalPrivateStorage` implements `StorageBackend`, storing only valid completed `.cryptx` packages under server-generated 32-hex UUID filenames (`SAFE_STORAGE_KEY_RE`).
- Validates storage root containment (forbidding `static/`, `templates/`, `crypto/`, `sharing/`, `tests/`, `docs/`), canonical resolution checks, symlink refusal (`lstat`/`is_symlink`), `read_bounded_stream` (`max_bytes + 1` fail-fast), temp `.part` staging inside storage + atomic `os.replace`.
- `PrivateFileStoreService` applies compensating deletion if DB insert/commit fails; `cleanup_orphaned_storage()` sweeps stale temp/unreferenced files after a `300s` grace period without touching `active` or `deleting` referenced keys.

### Secure Share Data Flow (Upload -> Invitation -> Verify -> Protected Access)

```mermaid
flowchart TD
    O["Verified Owner signs in via /auth"]
    S["Owner uploads file <= 20 MiB + password + recipients on /share-file"]
    Enc["crypto.encrypt_bytes creates .cryptx package"]
    Put["LocalPrivateStorage atomically writes UUID object + DB commits stored_files, share_invitations, pending outbox"]
    Inv["Owner email dispatcher sends /share/<raw_token> (DB keeps SHA-256 hash only)"]
    Land["Recipient visits /share/<token> -> 302 redirect to tokenless /share/access with HttpOnly share context cookie"]
    EV["Recipient proves email ownership (OTP code or matching signed-in account) -> recipient_access_grants cookie"]
    PW["Recipient submits file password -> crypto.decrypt_package validates key without storing password or plaintext"]
    Gate["On View or Download: 8-point evaluate_share_access + Argon2id/AES-GCM decrypt + post-KDF TOCTOU recheck"]
    Out["Verified PDF renders inline (SAMEORIGIN, script-src none) or permitted file downloads as attachment"]

    O --> S --> Enc --> Put --> Inv --> Land --> EV --> PW --> Gate --> Out
```

### 8-Point Authorization Guard (`ShareService.evaluate_share_access`)
Every view, download, unlock, and access request validates:
1. Valid invitation reference (context cookie or explicit share ID).
2. Invitation is not revoked and not stuck in `delivery_failed`.
3. Server UTC time `< invitation.expires_at` (`<= 90` days max policy).
4. Current session (when present or bound to `auth_session_id`) is active, unexpired, unrevoked, and email-matched.
5. Valid, unexpired `recipient_access_grants` cookie matching `file_id`, `share_id`, and `recipient_email`.
6. Underlying `stored_files` row is `active` (`deleted_at IS NULL`) and encrypted UUID object exists in private storage.
7. Short-lived `password_unlock_expires_at` (`900s` default) has not expired.
8. Requested capability (`allow_view` for `/share/view` & `/api/share/view`, `allow_download` for `/api/share/download`) is enabled (`1`), with post-KDF re-validation dropping plaintext immediately on concurrent revocation or file deletion.

### Owner (`/shared`) & Recipient (`/invitations`) Dashboards
- **Owner Dashboard (`/shared`):** Bounded paginated file list (`GET /api/shared/files`), recipient & audit event inspection (`GET /api/shared/files/<file_id>`, `/events`), add recipients (`POST /api/shares/<file_id>/recipients`), reissue/rotate tokens (`.../reissue`), independent per-recipient revoke (`POST .../revoke`, `DELETE .../recipients/<id>`), bounded active expiry extension (`.../extend-expiry`), and safe two-phase file deletion (`storage_status = 'deleting' -> storage delete -> 'deleted'` via `DELETE /api/shares/<file_id>` or retry).
- **Recipient Dashboard (`/invitations`):** Shows only invitations matching the verified signed-in account's normalized email, masks metadata for revoked/expired/deleted entries, and opens active shares via authenticated server context exchange (`POST /api/invitations/<share_id>/open`) without reading stored raw tokens.

### Audit Events (`access_events`)
Records metadata-only records (`share_id`, `file_id`, normalized `actor_email`, `event_type`, `outcome` in `success`/`failure`, `reason_code`, UTC timestamp) for invitations, verifications, unlocks, views, downloads, revocations, expiry extensions, reissues, and file deletions — never storing raw tokens, passwords, derived keys, or plaintext.
