# CryptX — Security Model, Disclosures & Deployment Guidance

This document describes the implemented security controls, architectural boundaries, mandatory honest disclosures, and remote deployment requirements for both **CryptX Core (`crypto/`)** and **CryptX Secure Share (`sharing/`)**.

---

## 1. Mandatory Security Disclosures

Reviewers, instructors, and operators must account for every constraint below:

1. **Not end-to-end encryption (E2EE):** CryptX Secure Share implements **access-controlled encrypted storage with server-side authenticated decryption**, **not** zero-knowledge or browser-only E2EE.
2. **Server-side authenticated decryption:** The Flask backend receives plaintext uploads during share creation, calls `crypto.encrypt_bytes()`, and performs authenticated decryption on the server (`crypto.decrypt_package()`) when serving authorized recipient views or downloads.
3. **Transient plaintext in server memory:** While persistent storage contains `.cryptx` ciphertext containers only, plaintext temporarily exists inside Python process RAM during `/api/encrypt`, `/api/decrypt`, `/api/shares`, `/api/share/verify-password`, `/api/share/view`, and `/api/share/download`.
4. **Werkzeug upload spooling:** Werkzeug `3.1.9` defaults to `SpooledTemporaryFile(max_size=512000)`. Multipart file uploads exceeding `500 KiB` temporarily spool to an operating-system temp file during request parsing before uploaded handles are closed in `finally` blocks.
5. **Immutable Python memory:** Python `bytes` and `str` objects are immutable and reference-counted/garbage-collected; CryptX cannot guarantee immediate deterministic zeroization of passwords, keys, or plaintext buffers in RAM.
6. **Capture outside the browser origin:** Authorized PDF viewers cannot prevent a recipient from taking OS screenshots, photographs with a camera, or recording screen output.
7. **Navigation history exposure for bearer URLs:** Raw invitation links (`/share/<raw_token>`) carry bearer secrets in URL path segments until the server exchanges them into an `HttpOnly` cookie and redirects (`302`) to tokenless `/share/access`. That initial URL can remain in local browser history.
8. **Reverse-proxy access logs:** CryptX attaches `SensitivePathRedactionFilter` to Flask and Werkzeug loggers to scrub `/share/<token>`, `?token=`, `?code=`, and `?password=` inside application logs. Any external reverse proxy (Nginx, Caddy, IIS, cloud load balancer) terminates HTTP earlier and requires separate access-log sanitization rules.
9. **Localhost development isolation vs. remote security:** Running `python app.py` on `127.0.0.1:5000` uses Flask's built-in development server over plaintext HTTP on loopback only and is unsuitable for multi-user or public Internet exposure.
10. **Production prerequisites:** Remote deployment requires TLS/HTTPS, a WSGI server behind a properly configured reverse proxy, non-loopback `CRYPTX_PUBLIC_BASE_URL`, `CRYPTX_ENV=production`, a strong high-entropy `CRYPTX_SECRET_KEY` (`>= 32` characters), hardened persistent private storage with appropriate OS service-account permissions, and verified TLS SMTP credentials.

---

## 2. Cryptographic & Key Management Controls

### Argon2id Key Derivation & AES-256-GCM Integrity
- **KDF Profile (`crypto/key_derivation.py`):** Argon2id `Type.ID` (`version=19`), `memory_cost_kib=19456`, `time_cost=2`, `parallelism=1`, `16`-byte CSPRNG salt (`secrets.token_bytes`), `32`-byte AES key. Unapproved KDF parameters in untrusted headers are rejected **before** key derivation runs (`parse_package` pre-KDF validation).
- **Authenticated Encryption (`crypto/encryption.py`, `crypto/decryption.py`):** AES-256-GCM (`12`-byte CSPRNG nonce per encryption, `16`-byte tag) authenticates both ciphertext and exact raw `.cryptx` prefix + UTF-8 JSON header bytes (`raw[:12 + header_len]`) as AAD without re-serializing JSON.
- **Zero-Plaintext Failure & Uniform Error Oracle:** Any wrong password, bit flip in ciphertext/tag/nonce, JSON formatting edit, or `original_size` mismatch raises the uniform generic `DecryptionFailedError` message and releases no plaintext.
- **Symmetric Identity Limitation:** AES-256-GCM proves knowledge of the encryption password and container integrity; it does not provide an asymmetric digital signature identifying an individual sender.

---

## 3. Authentication, Token, Session & Access Controls (`sharing/`)

### Token Hashing & Rotation
- All high-entropy opaque secrets — `account_auth` tokens, `recipient_verify` tokens/8-char codes, `share_invitations` bearer tokens (`256` bits), `recipient_access_grants` tokens (`256` bits), and `user_sessions` tokens (`256` bits) — are hashed with **SHA-256** before database persistence.
- Raw invitation links are **never** written to SQLite, `email_outbox`, or application logs. Explicit reissue/rotation (`.../reissue`) and interrupted-outbox retries mint fresh tokens, store new hashes, and invalidate superseded links immediately.

### Session & CSRF Architecture
- Sessions enforce `HttpOnly`, `SameSite=Lax`, and `Secure` (automatically enabled under `CRYPTX_ENV=production`, `https://` `PUBLIC_BASE_URL`, or `CRYPTX_FORCE_HTTPS_COOKIES=1`).
- Server-side session table tracking enforces idle timeout (`1800s`), absolute lifetime (`86400s`), automatic session-token rotation (`900s`), authentication fixation rotation, and immediate logout revocation.
- All state-changing `POST`/`DELETE` sharing endpoints validate `X-CSRF-Token` using constant-time `hmac.compare_digest` over HMAC-SHA256 tokens bound either to `session.csrf_secret` or an `HttpOnly` signed pre-auth cookie.

### Immediate Revocation & Post-KDF TOCTOU Protection
- Every recipient action runs `ShareService.evaluate_share_access()` enforcing 8 server-side invariants (invitation existence, non-revoked/non-failed status, expiry, valid bound session, verified grant cookie matching email/file/share, active stored object on disk, active `900s` password unlock TTL, and `allow_view`/`allow_download` capability flags).
- `open_protected_view()` and `open_protected_download()` perform a **second post-KDF `evaluate_share_access()` check** after `decrypt_package()` returns, dropping plaintext (`del plaintext`) and returning HTTP `403`/`404` if revocation or file deletion occurred concurrently while Argon2id executed.

### Persistent Rate Limiting & Proxy Client-IP Warning
- `rate_limit_events` persists timestamped attempts in SQLite so throttling survives Flask restarts. Protected scopes cover email identity requests/verifications, invitation creation/management mutations, share verification emails/attempts, and per-IP `auth_verify_ip` / `recv_verify_submit_ip` limits (`AUTH_IP_RATE_LIMIT_MAX`).
- **Reverse-Proxy IP Warning:** IP rate limiting inspects Flask's `request.remote_addr` directly and **ignores arbitrary client-supplied `X-Forwarded-For` headers** by default. In production behind a reverse proxy, operators **must** configure Werkzeug `ProxyFix` (or WSGI proxy peer handling) strictly trusting only the reverse proxy hops; if all requests share the proxy loopback IP without trusted proxy forwarding, per-IP rate limits will aggregate across users (and conversely, blindly trusting client-supplied `X-Forwarded-For` allows rate-limit bypass).

### Private Storage Containment & Deletion Limitations
- `LocalPrivateStorage` accepts only lowercase 32-hex UUID keys (`SAFE_STORAGE_KEY_RE`), validates canonical containment within `CRYPTX_STORAGE_PATH` (refusing `static/`, `templates/`, `crypto/`, `sharing/`, `tests/`, `docs/`), blocks symlinks, streams `.part` temp files inside storage before atomic `os.replace`, and deletes unreferenced/interrupted artifacts safely via `cleanup_orphaned_storage()`.
- **Secure Deletion Caveat:** Deleting a shared file (`DELETE /api/shares/<file_id>`) transitions status through `'deleting'` -> `'deleted'`, removes the encrypted `.cryptx` object from storage via `os.remove`, and invalidates all grants immediately. Standard filesystem unlinking does **not** guarantee physical block wiping on SSDs (wear leveling), OneDrive/cloud sync histories, filesystem snapshots, or OS volume backups. Because stored objects are encrypted `.cryptx` packages, confidentiality relies on strong unique encryption passwords rather than physical block overwriting.

---

## 4. Local Development vs. Remote Deployment Guide

**Current operational state:** CryptX is verified locally on Windows 11 (`127.0.0.1:5000` with Werkzeug development server, local SQLite DB, mock/dev-outbox email adapters). **It is not currently deployed on a public server.**

| Requirement | Local Development (`127.0.0.1`) | Remote / Production Deployment |
|---|---|---|
| Reachability | Loopback `127.0.0.1:5000` only; remote recipients cannot open `http://127.0.0.1:5000/share/...` | Reverse proxy (Nginx/Caddy/ALB) over public HTTPS forwarding to WSGI server (Waitress/Gunicorn) |
| Transport Security | Plaintext HTTP allowed only on loopback | Mandatory **HTTPS / TLS** termination at reverse proxy |
| Base URL (`CRYPTX_PUBLIC_BASE_URL`) | `http://127.0.0.1:5000` | `https://cryptx.example.com` (sets `Secure` cookies automatically) |
| Secret Key (`CRYPTX_SECRET_KEY`) | Blank allowed (uses `instance/.local_secret_key`) | **Mandatory** high-entropy secret `>= 32` chars (`app` fails closed on startup otherwise) |
| Email Transport | `CRYPTX_DEV_LOCAL_MAILBOX=1` allowed on localhost HTTP only (writes `.json` outbox) or SMTP | **Must** use verified TLS/SSL SMTP (`SMTP_HOST`, `SMTP_PORT`, `SMTP_FROM_EMAIL`, `SMTP_USE_TLS=1` or `SMTP_USE_SSL=1`); dev outbox is blocked automatically |
| Database & Storage Paths | Recommended outside OneDrive (e.g., `D:\cryptx_data\cryptx.db` and `D:\cryptx_data\storage`) | Dedicated non-synced local/block volume outside webroot with backups |
| Windows NTFS ACLs / OS Permissions | Single-user workstation convenience | On multi-user Windows hosts, Python path checks alone do not replace explicit NTFS ACLs restricting data directories to the app service account (`icacls`) |
| Reverse-Proxy Headers & Logging | Flask sets `X-Frame-Options`, `CSP`, `no-store`, `nosniff`, and redacts Flask logs | Configure reverse proxy to preserve CSP/`X-Frame-Options` (`SAMEORIGIN` allowed only on `/api/share/view`), redact `/share/<token>` URIs from proxy access logs, and configure trusted client-IP forwarding (`X-Forwarded-For` from trusted proxy only) |
