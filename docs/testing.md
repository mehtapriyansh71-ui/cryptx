# CryptX — Testing Strategy and Verification Results

## 1. Testing Strategy

CryptX verification combines four complementary layers executed across all phases:

1. **Unit Testing (`pytest`):** Direct testing of `crypto/key_derivation.py`, `crypto/file_format.py`, `crypto/encryption.py`, `crypto/decryption.py`, and `crypto/validators.py` (66 total tests across 7 test modules).
2. **API Integration Testing (`pytest` + Flask `test_client()`):** Multipart uploads, round trips, `Content-Disposition` / `Cache-Control: no-store` / `X-Content-Type-Options: nosniff` headers, `413` JSON limits, `400` / `405` / `500` JSON errors, and HTML/Math Lab route checks.
3. **Live Browser E2E & Responsive UI Testing (Headless Chrome + Chrome DevTools Protocol):** Real `fetch`/`FormData`/`Blob` encryption and decryption file downloads, SHA-256 byte-for-byte comparison, failure non-download guarantees, password clearing, Math Lab interactive calculations, zero console/asset errors, and `1280×800` / `375×812` layout inspection.
4. **Dependency Security Audit (`pip-audit`):** Audited all frozen runtime and transitive packages in `D:\venvs\cryptx`.

---

## 2. Final Automated & Browser Test Matrix (Actually Executed)

| Test ID | Test Description | Input | Expected Result | Actual Result | Status |
|---|---|---|---|---|---|
| `T-KDF-01` | Argon2id approved v19 profile & 32B key | Password + 16B random salt | 32-byte key; distinct keys per salt; whitespace/Unicode unnormalized | 6/6 tests in `test_key_derivation.py` passed | **PASS** |
| `T-FMT-01` | `.cryptx` v1 layout & strict pre-KDF parser | Valid package + malformed magic/lengths/BOM/duplicate JSON/`NaN`/v2/bad KDF | Valid slice matches `aad`; malformed/unapproved inputs rejected pre-KDF | 10/10 tests in `test_file_format.py` passed | **PASS** |
| `T-ENC-01` | Encryption uniqueness & bounds | Repeated text encryptions, invalid passwords, `20 MiB + 1` payload | Distinct salt/nonce/ciphertext; `InvalidPasswordError`; `FileTooLargeError` | 4/4 tests in `test_encryption.py` passed | **PASS** |
| `T-DEC-01` | Round trips & post-auth size check | Text, `0`-byte empty file, `256 KiB` binary PDF-like, exact `20 MiB` file, wrong password | Exact byte recovery; `20 MiB` round trip passes; wrong password returns generic error | 8/8 tests in `test_decryption.py` passed | **PASS** |
| `T-INT-01` | Ciphertext, tag, nonce & raw AAD integrity | 1-bit ciphertext/tag flips, JSON whitespace reformat, metadata edit, KDF tamper | `DecryptionFailedError` generic error; `hash_secret_raw` not invoked on bad KDF | 7/7 tests in `test_integrity.py` passed | **PASS** |
| `T-API-01` | Page routes & static asset serving | `GET /`, `/encrypt`, `/decrypt`, `/mathlab`, `/math-lab`, `/about`, `/health`, CSS/SVG/JS | All return HTTP `200`, security headers, valid JSON health | 14/14 route & asset tests in `test_api.py` passed | **PASS** |
| `T-API-02` | API encrypt/decrypt text, PDF & empty files | Multipart `POST /api/encrypt` and `POST /api/decrypt` | Binary `application/octet-stream`, `no-store`, exact byte recovery | Text, PDF, and 0-byte round trips passed (`test_api.py`) | **PASS** |
| `T-API-03` | API wrong password & tampered package | Wrong password, modified ciphertext, modified header metadata | HTTP `400` `DECRYPTION_FAILED` JSON, no `Content-Disposition`, zero plaintext | Verified in `test_api.py` | **PASS** |
| `T-API-04` | API missing file, invalid password, `413` limit, traversal | Blank filename, short/missing password, `20 MiB + 1` upload, `../../etc/passwd` | `400 NO_FILE`/`INVALID_PASSWORD`, `413 FILE_TOO_LARGE` JSON, sanitized `passwd` | Verified in `test_api.py` | **PASS** |
| `T-MATH-01` | Math Lab formulas, About alignment & academic doc | `/mathlab`, `/about`, `docs/academic_mapping.md` | Exact formulas (`S=N^L`, `nPr`, `nCr`, `mod 26`, `D=P∧A∧F`) and examples present | 3/3 tests in `test_mathlab.py` passed | **PASS** |
| `T-E2E-01` | Live browser PDF encrypt -> decrypt download | `phase6_handover.pdf` (`24,598` B) in Chrome CDP | Downloaded `.cryptx` (`24,946` B) & recovered PDF (`24,598` B) with matching SHA-256 `575523cf...` | `exact_match: true`, password inputs cleared (`""`) | **PASS** |
| `T-E2E-02` | Live browser wrong-password & tampered package | Wrong password + 1-byte flipped `.cryptx` in `/decrypt` | `Decryption Failed (DECRYPTION_FAILED)`, password cleared & masked, zero downloads | `downloads_on_failure: []`, zero downloads | **PASS** |
| `T-E2E-03` | Live browser Math Lab calculations | `N=26, L=8`, `N=94, L=256`, `L=0`, `HELLO` + `3` ↔ `KHOOR`, `k=26` | `208,827,064,576` (`37.60 bits`), `1677.97 bits` (`BigInt`), `KHOOR`↔`HELLO`, errors shown | All calculations & error toggles verified in Chrome CDP | **PASS** |
| `T-UI-01` | Desktop (`1280×800`) & mobile (`375×812`) layout & assets | All 5 pages across both viewports in Chrome CDP | `scrollWidth <= innerWidth`, CSS & SVG loaded, zero JS/asset errors | All 10 viewport checks `noOverflow: true`, `0` exceptions | **PASS** |
| `T-SEC-01` | Dependency vulnerability scan (`pip-audit`) | `requirements.txt` & full 18-package `pip freeze` from `D:\venvs\cryptx` | Zero known CVEs across runtime and transitive packages | `No known vulnerabilities found` (exit `0`) | **PASS** |

---

## 3. Final `pytest` Command and Result

Executed in the project root after all final documentation and code changes:

```powershell
D:\venvs\cryptx\Scripts\python.exe -m pytest -v
```

- **Observed Result:** **`66 passed`** (`0 failed`, `0 skipped`).

---

## 4. Measured Local Performance Reference

From Phase 2 local benchmark in `D:\venvs\cryptx` (Windows 11, Python 3.13.1):

- **Argon2id (`19,456 KiB`, `t=2`, `p=1`, 15 measured runs):** min `25.12 ms`, median `26.77 ms`, mean `27.01 ms`, max `29.92 ms`.
- **20 MiB (`20,971,520` bytes) round trip:** `encrypt_bytes` `55.35 ms`, `decrypt_package` `75.08 ms`.
