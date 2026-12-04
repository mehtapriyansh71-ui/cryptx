# CryptX Cryptographic Algorithms & Container Format (`v1`)

This document describes the cryptographic engine and `.cryptx` v1 container format implemented in the `crypto/` package.

---

## 1. Cryptographic Primitives

| Component | Algorithm / Construction | Library | Approved v1 Parameters |
|---|---|---|---|
| Key Derivation (KDF) | Argon2id (`Type.ID`) | `argon2-cffi` (`25.1.0`) | Version `19`, memory `19,456 KiB`, time cost `2`, parallelism `1`, salt `16` bytes, output `32` bytes |
| Authenticated Encryption (AEAD) | AES-256-GCM | `cryptography` (`51.0.1`, `AESGCM`) | Key `32` bytes, nonce `12` bytes, authentication tag `16` bytes |
| Randomness | CSPRNG (`secrets.token_bytes`) | Python standard library | Fresh `16`-byte salt and fresh `12`-byte nonce per encryption |

### Password Encoding Rule
- Passwords are encoded strictly as UTF-8 (`errors="strict"`).
- Passwords are **never** trimmed, lowercased, or Unicode-normalized.
- Encryption requires a non-empty password of at least `12` Unicode characters and at most `1,024` UTF-8 bytes (`crypto/validators.py`).
- Decryption requires a non-empty password of at most `1,024` UTF-8 bytes so valid encrypted packages are never rejected by client policy changes.

---

## 2. Argon2id Key Derivation (`crypto/key_derivation.py`)

CryptX uses `argon2.low_level.hash_secret_raw` with `argon2.Type.ID` and `version=19` (matching the OWASP minimum Argon2id recommendation):

- **Memory cost:** `19,456 KiB` (~19 MiB)
- **Time cost:** `2` iterations
- **Parallelism:** `1` lane
- **Salt:** `16` fresh random bytes per encryption
- **Output key:** `32` raw bytes (256-bit AES key)

`derive_key()` enforces `profile == APPROVED_KDF_PROFILE` before invoking `hash_secret_raw`. Untrusted `.cryptx` files cannot supply arbitrary `memory_cost_kib`, `time_cost`, or `parallelism` values (preventing parameter-downgrade and memory/CPU denial-of-service attacks).

### Measured Local Benchmark (Windows 11, Python 3.13.1)
- **Argon2id (`19,456 KiB`, `t=2`, `p=1`, 15 measured runs after warm-up):**
  - Min: `25.12 ms`
  - Median: `26.77 ms`
  - Mean: `27.01 ms`
  - Max: `29.92 ms`
- **20 MiB (`20,971,520` bytes) end-to-end round trip:**
  - `encrypt_bytes`: `55.35 ms`
  - `decrypt_package`: `75.08 ms`

---

## 3. `.cryptx` v1 Binary Container Format (`crypto/file_format.py`)

```text
+------------------+--------------------+-------------------------+-------------------------------+
| MAGIC (8 bytes)  | HEADER_LEN (4 B)   | HEADER_JSON (UTF-8)     | CIPHERTEXT || GCM_TAG (16 B)  |
| b"CRYPTX\r\n"    | uint32 big-endian  | 1 .. 16,384 bytes       | len(plaintext) + 16 bytes     |
+------------------+--------------------+-------------------------+-------------------------------+
|<-------------------- Exact Raw AAD Bytes -------------------->|
```

### Header JSON Schema (`format_version = 1`)
- `format_version`: integer `1`
- `cipher`: `"AES-256-GCM"`
- `kdf`:
  - `name`: `"Argon2id"`
  - `version`: `19`
  - `memory_cost_kib`: `19456`
  - `time_cost`: `2`
  - `parallelism`: `1`
  - `output_length`: `32`
- `salt`: canonical base64 string decoding to `16` bytes
- `nonce`: canonical base64 string decoding to `12` bytes
- `original_filename`: sanitized basename (no path separators, control characters, or Windows reserved stems)
- `original_size`: non-negative integer (`0 .. 20,971,520`)
- `original_media_type` *(optional)*: untrusted informational MIME string

### Associated Authenticated Data (AAD)
- On encryption, `aad = MAGIC + struct.pack(">I", len(header_json_bytes)) + header_json_bytes`.
- On decryption, `aad` is sliced directly from the raw incoming package (`raw[:12 + header_len]`). JSON is **never** re-serialized to reconstruct AAD. Any alteration to the magic prefix, header length, JSON formatting, filename, size, salt, or nonce breaks AES-GCM authentication.

---

## 4. Data Flow

### Encryption (`crypto/encryption.py`)
1. Validate plaintext bytes (`<= 20 MiB`; `0` bytes permitted) and encryption password (`>= 12` chars, `<= 1,024` UTF-8 bytes).
2. Sanitize filename to a safe basename and generate fresh random `salt` (16 B) and `nonce` (12 B).
3. Derive `32`-byte AES key via Argon2id (`derive_key`).
4. Build header JSON and serialize exact `aad` bytes.
5. Encrypt plaintext with `AESGCM(key).encrypt(nonce, plaintext, aad)` returning `ciphertext || 16-byte tag`.
6. Return `aad + ciphertext_and_tag` in memory (no plaintext or temp files written to disk).

### Decryption (`crypto/decryption.py`)
1. Validate decryption password bounds (`1 .. 1,024` UTF-8 bytes).
2. Strictly parse and validate package **before** invoking Argon2id:
   - Package length within `[29 .. MAX_PACKAGE_BYTES]`
   - Exact `MAGIC` match (`b"CRYPTX\r\n"`)
   - `1 <= header_len <= 16,384` and within package bounds with `>= 16` remaining payload bytes
   - Valid UTF-8 JSON without BOM, duplicate keys, or `NaN`/`Infinity` constants
   - Exact `format_version == 1` (`bool` rejected), `cipher == "AES-256-GCM"`, and exact allowlisted Argon2id profile
   - Canonical base64 `salt` (`16` B) and `nonce` (`12` B), non-empty `original_filename`, valid `original_size` (`0 .. 20 MiB`)
3. Derive `32`-byte key with Argon2id using `parsed.salt`.
4. Verify and decrypt via `AESGCM(key).decrypt(parsed.nonce, parsed.ciphertext_and_tag, parsed.aad)`.
   - Catch `InvalidTag` and raise `DecryptionFailedError` with the single generic message:
     `"Unable to decrypt this file. The password may be incorrect or the file may have been modified."`
5. Verify `len(plaintext) == parsed.original_size` after authentication succeeds.
6. Re-sanitize `parsed.original_filename` and return `DecryptionResult`.

---

## 5. Security Boundaries & Honest Limitations

- **No plaintext release on failure:** AES-GCM verifies the 16-byte tag over both AAD and ciphertext before returning plaintext.
- **No secret logging or disk persistence:** Passwords, derived keys, and plaintext are never logged or written to disk by `crypto/`.
- **Python memory model:** Python immutable `bytes` objects cannot be reliably zeroized from process memory. CryptX is an academic prototype for a trusted local machine.
- **No sender identity / digital signature:** Symmetric password encryption proves possession of the password and integrity of the package, not which person created it.
- **Educational Math Lab separation:** The Caesar cipher demonstration in Phase 5 is purely educational and is completely isolated from the `crypto/` engine.
