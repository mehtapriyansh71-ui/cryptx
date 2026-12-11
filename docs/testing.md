# CryptX — Complete Testing Strategy & Verification Results

## 1. Testing Layers

CryptX is verified across five complementary testing layers covering both the original local encryption tool (Phases 1–6) and CryptX Secure Share (Stages 7A–7G):

1. **Core Cryptographic & API Suite (`tests/`, 66 tests across 7 files):**
   - `tests/test_key_derivation.py` (6): Approved Argon2id v19 parameters (`19,456 KiB`, `t=2`, `p=1`), determinism per salt, whitespace/Unicode preservation, pre-KDF rejection of bad profiles.
   - `tests/test_file_format.py` (10): `.cryptx` v1 binary header, exact raw AAD slice, invalid magic/lengths, duplicate-key/`NaN`/BOM JSON rejection, basename sanitization.
   - `tests/test_encryption.py` (4): 12-byte nonce uniqueness, per-encryption randomness, invalid passwords, `> 20 MiB` rejection.
   - `tests/test_decryption.py` (8): Text, 0-byte empty file, `256 KiB` binary, exact `20 MiB` boundary round trips, wrong password rejection, `original_size` check.
   - `tests/test_integrity.py` (7): Ciphertext/tag/nonce bit flips, JSON formatting tampering, metadata edits, pre-KDF invalid profile gating.
   - `tests/test_api.py` (28): Core page routes, static asset delivery, multipart `/api/encrypt` and `/api/decrypt` text/PDF/0-byte round trips, traversal sanitization, `413`/`400`/`405`/`500` JSON errors.
   - `tests/test_mathlab.py` (3): Math Lab formulas/examples, About alignment, and `docs/academic_mapping.md` consistency.
2. **Secure Share Unit & Integration Suite (`tests/test_sharing/`, 59 tests across 8 files):**
   - `test_db_migrations.py` (5): Fresh schema initialization, idempotency, SQLite pragmas (`foreign_keys=ON`, `WAL`, `busy_timeout`), `v1 -> v2 -> v3` migrations, atomic transaction rollback.
   - `test_auth_identity.py` (9): Passwordless auth links & codes, account-enumeration resistance, challenge attempt lockouts & expiry, persistent rate limits, session rotation/revocation/expiry, HMAC CSRF enforcement, production cookie flags.
   - `test_email_service.py` (5): `UnconfiguredEmailTransport` default, TLS-verified SMTP & header-injection rejection, strict prod/host blocking of dev outbox, transactional outbox delivery/retry states.
   - `test_private_storage.py` (8): Private UUID encrypted storage, `max_bytes + 1` bounded reads, traversal/non-canonical key rejection, symlink escape refusal, owner isolation, atomic failure rollback, grace-period orphan cleanup, interrupted outbox secret rotation.
   - `test_invitations_access.py` (9): Unverified/cross-owner share guards, multi-recipient hash-only storage, email/expiry limits (`90d`), token rotation, OTP verification binding, signed-in account email matching, password gate via `decrypt_package()`, delivery timeout recovery, URL log redaction.
   - `test_recipient_view_download.py` (8): Authorized `%PDF-` inline rendering (`SAMEORIGIN` / `frame-ancestors 'self'`), non-PDF inline rejection, all 4 permission combinations `(1,1)`, `(1,0)`, `(0,1)`, `(0,0)`, immediate revocation & unlock expiry, rotated/revoked session denial, no plaintext disk/DB persistence.
   - `test_dashboards.py` (6): `/shared` and `/invitations` identity isolation, cross-owner IDOR defense, individual revocation, token reissue, bounded expiry extension (`<= 90d`), safe two-step deletion failure/retry, paginated access history.
   - `test_security_stage7g.py` (9): Stored/reflected XSS & CSP headers, SQLi parameterization, CSRF enforcement on all state-changing endpoints, open-redirect defenses, XFF spoofing resistance & verification token-spraying IP limits, production fail-closed checks, post-KDF TOCTOU revocation/deletion tests, concurrent SQLite `BEGIN IMMEDIATE` challenge consumption & SMTP ambiguity recovery, `.cryptx` tamper vectors.
3. **Two-Computer Portable Transfer Suite (`tests/test_two_computer_transfer.py`, 2 tests + Chrome E2E):** Uses two completely isolated CryptX Flask instances (`computer_a` vs. `computer_b`, separate DBs/storage/keys/ports) to verify offline `.pdf` and `.pptx` transfer, SHA-256 equality, filename preservation despite WhatsApp copy renaming, and rejection without download on wrong passwords, tampered ciphertext, corrupted headers, and unsupported/malformed packages.
4. **Encryption Process Visualizer Suite (`tests/test_visualizer.py`, 5 tests + Chrome E2E):** Tests `/visualizer` rendering, real salt/nonce/KDF/container offset telemetry, zero key/password/plaintext exposure, wrong-password/tampering uniform `DECRYPTION_FAILED` halt at Step 7, pre-KDF malformed header rejection at Step 2, Beginner <-> Technical view switching, and live Chrome round-trip downloads.
5. **Live Headless Chrome + CDP End-to-End Verification (Phase 6, Stage 7G, Two-Computer & Visualizer):** Real browser interactions using isolated temp storage, SQLite WAL DB, controlled `FakeClock`, and `MockEmailTransport`.
6. **Desktop (`1280×800`) & Mobile (`375×812`) Responsive Verification:** Zero horizontal overflow (`scrollWidth <= innerWidth`) and exact viewport match across all core, visualizer, and sharing routes.
7. **Dependency Audit (`pip-audit`):** Vulnerability scan across `requirements.txt` and frozen packages installed in `D:\venvs\cryptx`.

---

## 2. Verification Matrix (Executed Results)

| Test ID | Scope & Area | Scenario / Inputs | Expected Result | Actual Observed Result | Status |
|---|---|---|---|---|---|
| `T-CORE-01..07` | Phase 1–6 unit, format, integrity, API & Math Lab suites | 66 automated cases across `tests/test_*.py` | 100% pass without skips | `66 passed` | **PASS** |
| `T-SH-DB` | Database & schema migrations (`test_db_migrations.py`) | Fresh init, `v1->v2->v3`, FK pragmas, rollback | Clean migration & rollback | `5 passed` | **PASS** |
| `T-SH-AUTH` | Identity, sessions, CSRF & rate limits (`test_auth_identity.py`) | OTP verify, session rotation, CSRF, secure cookies | Strict isolation & expiry | `9 passed` | **PASS** |
| `T-SH-MAIL` | Email transports & outbox (`test_email_service.py`) | Unconfigured/SMTP TLS/dev outbox & retries | Fail-closed defaults, verified TLS | `5 passed` | **PASS** |
| `T-SH-STOR` | Private encrypted storage (`test_private_storage.py`) | Bounded reads, traversal/symlink, atomic rollback, cleanup | Contained UUID storage & recovery | `8 passed` | **PASS** |
| `T-SH-INV` | Invitations & verification gate (`test_invitations_access.py`) | Multi-recipient, token rotation, OTP/account match, password gate | Strict recipient binding, generic errors | `9 passed` | **PASS** |
| `T-SH-VIEW` | Viewing & permitted downloads (`test_recipient_view_download.py`) | `%PDF-` signature, non-PDF reject, `(1,1)/(1,0)/(0,1)/(0,0)`, revocation | Server-side enforcement & headers | `8 passed` | **PASS** |
| `T-SH-DASH` | Owner & recipient dashboards (`test_dashboards.py`) | `/shared`, `/invitations`, IDOR, extend `<= 90d`, failed delete retry | Isolated actions & audit history | `6 passed` | **PASS** |
| `T-SEC-7G` | Security audit & concurrency (`test_security_stage7g.py`) | XSS/CSP, SQLi, CSRF, open redirects, XFF/IP limits, KDF TOCTOU, race | No bypasses, plaintext discarded on TOCTOU | `9 passed` | **PASS** |
| `T-XFER-01` | Two-computer offline PDF/PPTX transfer (`test_two_computer_transfer.py` + Chrome) | Env A encrypts `.pdf` & `.pptx` -> transferred `.cryptx` -> Env B decrypts & checks errors | Exact SHA-256 + filenames preserved; zero download on wrong password/tamper | `2 passed` + Chrome 2-server E2E `sha256_match: true`, zero failure downloads | **PASS** |
| `T-VIZ-01` | Encryption Process Visualizer (`test_visualizer.py` + Chrome E2E) | Real encrypt 7-step, decrypt 8-step, Beginner/Technical toggle, wrong password, corrupted header | Real hex salt/nonce/AAD offsets, zero key leak, zero downloads on failure, SHA-256 recovery | `5 passed` + Chrome E2E `sha_match: true`, zero failure downloads, 0 overflow | **PASS** |
| `T-E2E-A` | Browser Workflow A (Share PDF -> verify -> view -> download) | Real Chrome CDP session on `/auth`, `/share-file`, `/share/<tok>`, `/share/view` | Downloaded PDF matches uploaded bytes exactly | Exact byte equality (`true`) | **PASS** |
| `T-E2E-B` | Browser Workflow B (Immediate revocation) | Owner revokes Bob while Bob holds unlocked session; reload `/share/view` | Previously unlocked browser denied (`403`) | `403 Document Access Denied` | **PASS** |
| `T-E2E-C` | Browser Workflow C (4 permission combinations + `0,0` guard) | `(1,1)` WF-A, `(1,0)` view-only, `(0,1)` download-only, `(0,0)` API reject + forced DB | Independent UI hiding & server `200`/`403` | `workflow_c_permissions_enforced: true` | **PASS** |
| `T-E2E-D` | Browser Workflow D (Password-unlock & grant expiry) | Advance `FakeClock` past `900s` unlock TTL -> reload `/share/view` | Denied until re-authenticated | `403 Document Access Denied` | **PASS** |
| `T-E2E-E` | Browser Workflow E (Multi-recipient independence) | Revoke Bob, open Carol's invitation in Chrome | Carol still verifies and unlocks PDF | `workflow_e_other_recipient_still_active: true` | **PASS** |
| `T-E2E-F` | Browser Workflow F (Deletion outage -> Retry Delete) | Inject `StorageError` on `DELETE`, restore storage, click **Retry Delete** | `500 STORAGE_ERROR` -> clean retry -> `200` deleted | `workflow_f_failed_delete_handled: true`, `retry: true` | **PASS** |
| `T-E2E-UI` | Desktop (`1280×800`) & mobile (`375×812`) across 9 pages | `/` `/encrypt` `/decrypt` `/mathlab` `/about` `/auth` `/share-file` `/shared` `/invitations` | Exact width, `scrollWidth <= innerWidth`, 0 asset/JS errors | `18/18` layouts passed, `0` console errors/exceptions | **PASS** |
| `T-DEP-01` | Dependency vulnerability scan (`pip-audit`) | `requirements.txt` & 18-package freeze from `D:\venvs\cryptx` via host `pip-audit` | Zero known CVEs | `No known vulnerabilities found` (exit `0`) | **PASS** |

---

## 3. Exact Execution Commands & Final Result

### Full Automated Suite (`pytest`)

```powershell
D:\venvs\cryptx\Scripts\python.exe -m pytest -v
```

- **Final Verified Baseline:** **`132 passed, 0 failed, 0 skipped`** (`66` Phase 1–6 tests + `50` Stage 7B–7F tests + `9` Stage 7G security tests + `2` Two-Computer transfer tests + `5` Process Visualizer tests).

### Dependency Security Audit

```powershell
D:\venvs\cryptx\Scripts\python.exe -m pip freeze > <temp>\venv_freeze.txt
py -m pip_audit -r requirements.txt
py -m pip_audit --strict -r <temp>\venv_freeze.txt
```

- **Observed Result:** `No known vulnerabilities found` (exit code `0`) across all 18 packages installed in `D:\venvs\cryptx`.
