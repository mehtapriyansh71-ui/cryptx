# CryptX — Product Requirements Document (PRD)

**Product:** CryptX — Secure File Protection and Integrity Verification System  
**Document:** Product Requirements Document and Phased Build Specification  
**Version:** 1.0  
**Status:** Ready for implementation from an empty workspace  
**Team:** 2 students  
**Target schedule:** 1–2 weeks  
**Target platform:** Local web application, Windows 11 development environment  
**Frontend:** HTML, CSS, vanilla JavaScript  
**Backend:** Python 3 + Flask  
**Cryptography:** Argon2id key derivation + AES-256-GCM authenticated encryption  
**Academic context:** CS35 — Discrete Mathematical Structures

---

# 0. Starting assumptions and project constraints

This project is being started **from scratch**. The current local workspace is understood to be an empty folder named `CryptX` at:

`C:\Users\hp\OneDrive\Desktop\CryptX`

There is currently no source code, no project manifest, no virtual environment, no Git repository, and no remote GitHub repository. The implementation agent must verify the current workspace before creating files.

The machine audit supplied by the team reported Windows 11, Python 3.13.1, pip, Git, Node.js and npm installed. Docker Desktop is not running. This PRD deliberately does not require Docker, Node.js, a database, Redis, cloud infrastructure, or a GitHub account.

**Repository rule:** Initialize a local Git repository during setup if Git is available. A remote GitHub repository is optional and must not be assumed to exist. Do not attempt to create or push to a remote repository unless the team explicitly asks for that and provides the required account access.

**OneDrive and disk rule:** The supplied workspace is inside a OneDrive-synced directory and the machine audit reported limited free space on `C:` compared with `D:`. Avoid unnecessary large dependencies and do not install Docker or Node packages for this project. Do not move the workspace automatically. During setup, explain the trade-off and ask before relocating it. Keep generated build artifacts and temporary files to a minimum.

**Scope rule:** This is a focused academic prototype, not a production cloud vault. Build a complete local file-encryption workflow first. Do not add user accounts, cloud storage, sharing links, databases, payment features, or other features outside this PRD.

---

# 1. Product definition

## 1.1 Product name

**CryptX**

## 1.2 One-line description

CryptX is a web-based secure file-protection application that encrypts uploaded documents and verifies their integrity before decryption.

## 1.3 Product summary

CryptX lets a user select a file, protect it with a password, and download a single encrypted file with the `.cryptx` extension. Later, the user can upload that encrypted file, enter the same password, and recover the original file.

The password is not used directly as an AES key. The backend derives a 256-bit encryption key from the password using Argon2id and a fresh random salt. It encrypts the file using AES-256-GCM. AES-GCM provides confidentiality and an authentication tag that detects an incorrect key or changes to the encrypted data and authenticated metadata.

CryptX also contains a small **Math Lab** to demonstrate selected discrete mathematics concepts relevant to the assignment. The Math Lab is educational and separate from the real file-encryption engine.

## 1.4 The problem being solved

Files stored or transferred in readable form can expose confidential information to anyone who obtains access to them. Files can also be modified or corrupted without the owner immediately noticing. A student-friendly tool is needed to demonstrate a straightforward workflow for protecting a file before storage and checking that it has not been altered before restoring it.

CryptX addresses this with:

1. Password-based file encryption.
2. A portable encrypted-file format.
3. Authenticated decryption that rejects incorrect passwords and tampered files.
4. A straightforward browser interface.
5. Educational demonstrations linking the application to discrete mathematics.

## 1.5 Product objectives

- Allow a user to encrypt a file in the browser-based application.
- Return a downloadable `.cryptx` file.
- Allow a user to decrypt a `.cryptx` file with the correct password.
- Restore the original filename and original bytes after successful decryption.
- Reject modified, malformed, or incorrectly keyed encrypted packages.
- Never release plaintext when authentication fails.
- Explain the key steps of the cryptographic workflow.
- Demonstrate selected CS35 mathematical concepts in the Math Lab.
- Keep the project feasible for two students in 1–2 weeks.

## 1.6 Success measures

The project is successful when all of the following are true:

- A user can encrypt a supported file from the web interface and download a `.cryptx` file.
- A user can upload that `.cryptx` file, enter the correct password, and download a byte-for-byte identical original file.
- Wrong passwords, modified ciphertext, modified authenticated metadata, and malformed files are rejected.
- No plaintext file is returned following an authentication failure.
- The Math Lab returns correct results for its defined examples.
- The app can be installed and launched from a clean setup by following `README.md`.
- Automated tests pass and the demo works in a browser.

---

# 2. Users and primary user journeys

## 2.1 Intended users

- Students who want to protect sample academic documents.
- Individuals who want to encrypt a file before storing it locally.
- Evaluators who need to see a practical demonstration of cryptography and related mathematics.

The MVP has no user accounts. It is a single-user local application.

## 2.2 Journey A — Encrypt a file

1. The user opens CryptX.
2. The user selects **Encrypt**.
3. The user chooses a file or drags it into the upload area.
4. The app displays the selected filename and size.
5. The user enters a password and confirms it.
6. The user selects **Encrypt File**.
7. The frontend sends the file and password to the Flask backend over the local app connection.
8. The backend validates the request, generates a salt and nonce, derives the key, and encrypts the file.
9. The backend packages the encrypted data and authenticated metadata into the `.cryptx` format.
10. The browser downloads the resulting `.cryptx` file.
11. The UI shows a success message and a short explanation of what happened.

## 2.3 Journey B — Decrypt a file

1. The user opens **Decrypt**.
2. The user selects a `.cryptx` file.
3. The user enters the original password.
4. The user selects **Decrypt File**.
5. The backend validates the package structure and supported parameters.
6. The backend derives the key from the supplied password and the salt stored in the package.
7. AES-GCM verifies the authentication tag and associated data before returning plaintext.
8. If authentication succeeds, the backend returns the original bytes as a downloadable file using a sanitized version of the original filename.
9. If authentication fails, no file is returned and the user sees a generic error message.

## 2.4 Journey C — Understand the mathematics

1. The user opens **Math Lab**.
2. The user chooses the password search-space calculator or Caesar cipher demonstration.
3. The app displays the calculation and formula.
4. The user can change the inputs and see the result update.
5. The app explains that the Caesar cipher is a teaching example and is not used to encrypt actual files.

---

# 3. Scope and priorities

## 3.1 Must-have (MVP)

- A working local Flask application.
- A responsive dashboard and navigation.
- File selection and basic upload validation.
- Password and confirm-password fields on the encryption page.
- Argon2id key derivation.
- AES-256-GCM file encryption and authenticated decryption.
- Versioned `.cryptx` package format.
- Encrypted-file download.
- Original-file download after successful decryption.
- Detection of wrong passwords and tampering.
- Password search-space calculator.
- Caesar cipher demonstration.
- Unit and API tests.
- README with clean setup and run instructions.

## 3.2 Should-have, only after MVP passes

- Drag-and-drop upload.
- Password visibility toggle.
- Password guidance indicator that does not claim to measure true entropy.
- Friendly processing states and accessible error messages.
- File-size and processing-time display.
- A small explanation panel showing salt, nonce, KDF, encryption and authentication stages without revealing secrets.

## 3.3 Out of scope

Do not build these in version 1:

- User registration, login, accounts, or roles.
- Cloud storage, cloud deployment, or remote file sharing.
- A database or server-side file library.
- Password reset or recovery.
- Digital signatures or proof of sender identity.
- Multi-user collaboration.
- Blockchain, AI features, or security scanning.
- Mobile apps.
- ZIP batching or folder encryption.
- Compression before encryption.
- Custom encryption algorithms.

Do not expand the scope without first completing and testing the MVP.

---

# 4. Functional requirements

Each requirement has an identifier so the team can track it in issues or a checklist.

## FR-01 — Home dashboard

The home page must:
- Display the CryptX name and a short description.
- Provide clear navigation to Encrypt, Decrypt, Math Lab and About.
- Present Encrypt and Decrypt as the two primary actions.
- Explain in simple language that CryptX encrypts files and checks authenticity during decryption.

## FR-02 — File selection

The user must be able to select a file through a standard file picker. Drag-and-drop is a should-have enhancement. The UI must show the selected filename and file size and allow the user to remove or replace the selection.

The MVP file-size limit is **20 MiB** (20 × 1024 × 1024 bytes). Enforce the limit in the browser for usability and independently on the server for security. Do not rely on file extensions or browser MIME types as proof of file contents. CryptX treats uploaded files as opaque bytes; it does not need to parse document contents.

## FR-03 — Password validation for encryption

- Password must not be empty.
- Require a minimum of 12 characters in the UI for the MVP.
- Confirm-password must match before the frontend sends the request.
- Set a reasonable maximum input size, such as 1024 UTF-8 bytes, and enforce it server-side.
- Do not trim, lowercase, normalize, or otherwise silently modify the password. Document the UTF-8 encoding rule.
- Do not send the confirm-password field to the backend; matching is a frontend validation step.
- Do not store the password in browser storage, logs, URLs, or persistent server files.

## FR-04 — Encrypt file

The backend must:
1. Validate the uploaded file and size.
2. Validate the password input.
3. Generate a new cryptographically secure random 16-byte salt.
4. Generate a new cryptographically secure random 12-byte AES-GCM nonce.
5. Derive a 32-byte key using Argon2id with the approved profile in Section 6.
6. Construct the authenticated header described in Section 7.
7. Encrypt the complete input file using AES-256-GCM with the header prefix as associated authenticated data (AAD).
8. Create the `.cryptx` package.
9. Return it as a download attachment.

## FR-05 — Decrypt file

The backend must:
1. Accept an uploaded `.cryptx` file up to the configured limit plus reasonable package overhead.
2. Validate the magic bytes, header length, header JSON structure, format version, field types and allowed cryptographic parameters.
3. Reject malformed or unsupported packages before expensive key derivation.
4. Extract the salt and nonce and derive the key using the package's approved Argon2id profile.
5. Pass the exact authenticated prefix/header bytes as AAD to AES-GCM decryption.
6. Return plaintext only after authenticated decryption completes successfully.
7. Sanitize the stored original filename before setting the download filename.
8. Use a generic failure message for wrong passwords and authentication failures.

## FR-06 — Integrity verification

Integrity verification is provided by the AES-GCM authentication tag. It must detect changes to ciphertext and AAD, and it will also fail for a wrong password-derived key or wrong nonce. CryptX must not claim to identify the human sender or provide a digital signature.

A separate standalone checksum is not required for the MVP. A checksum alone would not provide authenticity against an attacker who can change both the file and checksum.

## FR-07 — `.cryptx` download

- Encrypted files must be returned as binary downloads.
- Suggested output filename: `<sanitized-original-filename>.cryptx`.
- Download response should use `application/octet-stream` and a safe `Content-Disposition: attachment` header.
- Use `X-Content-Type-Options: nosniff` where appropriate.

## FR-08 — Original file download

- Only return a file after successful authenticated decryption.
- Use a sanitized original filename from the authenticated header.
- Do not trust path components or path separators embedded in the header filename.
- Use a conservative download content type such as `application/octet-stream`; do not inline-render user-uploaded content.

## FR-09 — Math Lab: password search-space calculator

Inputs:
- Password length `L` (positive integer).
- Character-set options with clearly defined sizes: lowercase 26, uppercase 26, digits 10, and a documented special-character set.

If the selected character classes form an alphabet of size `N` and each position can independently use any character in that alphabet, calculate:

`S = N^L`

`H = log2(S) = L × log2(N)`

Display the selected alphabet size, length, total combinations, and theoretical search-space bits. Use logarithms or arbitrary-precision integers safely for large values. Clearly explain that this is a theoretical search-space estimate, not a measurement of real-world password entropy; human choice patterns can reduce effective strength.

## FR-10 — Math Lab: Caesar cipher

- Accept alphabetic input and a shift value from 0 through 25.
- Provide encrypt and decrypt actions.
- Preserve spaces and punctuation.
- Preserve letter case.
- Use A=0 through Z=25.

Formulas:

`E(x) = (x + k) mod 26`

`D(y) = (y - k) mod 26`

Show the formula and a simple example. Label this feature as educational only. It must not be used in the real file-encryption flow.

## FR-11 — About and educational explanation

Explain, in concise language:
- What CryptX does.
- Difference between plaintext and ciphertext.
- Purpose of a salt.
- Purpose of a nonce.
- What Argon2id does.
- What AES-GCM does.
- Why wrong passwords or modified files fail authentication.
- The limitations of this academic prototype.

## FR-12 — Error handling

Use clear, consistent errors. Example categories:
- `NO_FILE`
- `FILE_TOO_LARGE`
- `INVALID_PASSWORD`
- `INVALID_PACKAGE`
- `UNSUPPORTED_VERSION`
- `UNSUPPORTED_PARAMETERS`
- `DECRYPTION_FAILED`
- `INTERNAL_ERROR`

For wrong password, changed ciphertext, changed nonce, or changed authenticated metadata, display the same general message:

“Unable to decrypt this file. The password may be incorrect or the file may have been modified.”

Do not expose stack traces, filesystem paths, raw keys, passwords, or detailed crypto exceptions to the user. Log only non-sensitive diagnostic information.

---

# 5. User interface requirements

## 5.1 Design direction

Build a polished, minimal cybersecurity product interface. It should look like a credible student-built software product, not a generic admin dashboard.

Recommended direction:
- Dark navy or charcoal base with neutral surfaces.
- One restrained accent colour such as blue or teal.
- Clear typography and strong spacing.
- Simple line icons for file, lock, shield and calculator.
- Consistent buttons, forms, cards and status messages.
- Responsive layout for laptop and mobile widths.
- Visible keyboard focus and accessible labels.

Avoid excessive neon, animated backgrounds, glassmorphism, gratuitous gradients, excessive motion and decorative elements that reduce usability.

## 5.2 Navigation

Navigation items:
- Dashboard
- Encrypt
- Decrypt
- Math Lab
- About

## 5.3 Dashboard

Include:
- CryptX logo/name.
- Headline such as “Your files. Protected.”
- One-sentence explanation.
- Primary Encrypt File and Decrypt File actions.
- Three short feature summaries: Encryption, Password Protection, Integrity Verification.
- A simple “How it works” explanation.

## 5.4 Encrypt page

Include:
- File selection/drop zone.
- Filename and size display.
- Remove/replace file action.
- Password field.
- Confirm password field.
- Password visibility toggle.
- Encrypt button.
- Processing state.
- Success message and Download Encrypted File action.

## 5.5 Decrypt page

Include:
- `.cryptx` file selection/drop zone.
- Filename and size display.
- Password field and visibility toggle.
- Decrypt button.
- Processing state.
- Success state with Download Original File.
- Generic failure state for authentication failure.

## 5.6 Math Lab page

Use two clear sections or cards:
- Password Search-Space Calculator.
- Caesar Cipher Demonstration.

Show the equations and a short explanation near each tool. All calculations may run in JavaScript; no backend endpoint is required for the Math Lab.

## 5.7 Accessibility and responsiveness

- All inputs must have labels.
- Buttons must have meaningful text.
- Ensure readable contrast.
- Support keyboard navigation.
- Do not convey success/failure using colour alone; include text and/or icons.
- Layout must work at typical laptop widths and narrow mobile widths.

---

# 6. Technical and cryptographic design

This section is normative. Do not replace the algorithms with a custom implementation.

## 6.1 Backend and dependencies

Use:
- Python 3.13.1 as the currently audited local Python runtime, unless compatibility testing reveals a concrete blocker.
- Flask for routing and template serving.
- `cryptography` for AES-GCM.
- `argon2-cffi` for Argon2id raw key derivation.
- `pytest` for tests.

No frontend package manager is required for vanilla HTML/CSS/JavaScript. Do not install Node packages unless a specific requirement is approved.

Use a Python virtual environment. Pin or bound dependency versions in a requirements file after confirming compatible releases in the actual environment. Do not guess version numbers. Keep a reproducible dependency file.

## 6.2 Key derivation profile

Use Argon2id to derive a raw 32-byte key from the password and a random salt.

Initial profile:
- Variant: Argon2id.
- Version: 19.
- Memory cost: 19,456 KiB.
- Time cost: 2.
- Parallelism: 1.
- Salt: 16 random bytes.
- Output: 32 bytes.

This is the OWASP-recommended minimum Argon2id profile for password storage guidance. Benchmark on the target machine and document observed latency. Do not silently lower the profile. If performance is unacceptable, report the measured issue and propose a documented change for team approval.

Use the supported `argon2-cffi` raw key derivation API with Argon2id (`Type.ID`). Confirm the installed library documentation and API before coding. Never log or persist the resulting key.

## 6.3 Encryption profile

Use AES-256-GCM:
- Key: 32 bytes.
- Nonce: 12 bytes, generated freshly for each encryption.
- Tag: 16 bytes, provided by the cryptography library.
- AAD: the exact package prefix and raw header bytes defined in Section 7.

The `cryptography` AESGCM API returns ciphertext with the 16-byte authentication tag appended. Use the library's behavior directly. Do not truncate tags or implement GCM manually.

**Nonce rule:** Never reuse a nonce with the same key. A fresh salt is generated for each encryption, which also results in a fresh derived key with overwhelming probability; still generate a fresh nonce for every encryption. Use Python's cryptographically secure random source, such as `secrets.token_bytes()` or `os.urandom()`.

## 6.4 Data flow and memory handling

For the MVP, the configured upload limit is 20 MiB. Processing in memory is acceptable within this limit, provided that:
- The server enforces the request size limit.
- The application does not write plaintext files permanently to the workspace.
- Plaintext is not logged.
- Decryption output is not returned until AES-GCM authentication completes.
- Temporary files are avoided where possible; if used, they are cleaned in `finally` blocks.

Python cannot guarantee perfect zeroization of immutable byte objects. Do not claim secure memory erasure. The product must accurately state that it is a local academic prototype.

## 6.5 Cryptographic error handling

Catch the cryptography library's authentication failure (for example `InvalidTag`) at the service boundary and convert it to the generic `DECRYPTION_FAILED` response. Keep detailed exception diagnostics out of user-visible responses and avoid logging secrets.

## 6.6 Threat model and limitations

CryptX version 1 protects file contents against someone who only obtains the encrypted package and does not know the password, assuming the password is sufficiently strong and the implementation is correct.

It does not protect against:
- Malware or an attacker controlling the computer while the plaintext file or password is in use.
- A compromised Python process or operating system.
- Weak or reused passwords chosen by the user.
- A maliciously modified application.
- Traffic interception if the app is later deployed remotely without HTTPS.
- Proving which person created or sent a file.
- Recovery after the password is lost.

This is not a production cloud storage service and must not be marketed as one.

---

# 7. `.cryptx` container format specification

Create a simple versioned binary package. The parser must be strict and defensive.

## 7.1 Binary layout

`MAGIC (8 bytes) | HEADER_LENGTH (4 bytes, unsigned big-endian) | HEADER_JSON (UTF-8) | CIPHERTEXT_AND_TAG (remaining bytes)`

Magic value:

`b"CRYPTX\r\n"` (8 bytes)

Header length:
- Unsigned 32-bit big-endian integer.
- Maximum accepted header size: 16 KiB.

Header JSON fields for version 1:
- `format_version`: integer `1`.
- `cipher`: string `AES-256-GCM`.
- `kdf`: object with `name: Argon2id`, `version: 19`, `memory_cost_kib: 19456`, `time_cost: 2`, `parallelism: 1`, `output_length: 32`.
- `salt`: base64-encoded 16-byte salt.
- `nonce`: base64-encoded 12-byte nonce.
- `original_filename`: sanitized basename only; never a path.
- `original_size`: non-negative integer.
- `original_media_type`: optional informational value; treat as untrusted and do not render inline.

The header must not contain the password, derived key, or plaintext.

## 7.2 Authenticated data

Construct the AAD as the exact bytes:

`MAGIC + HEADER_LENGTH_BYTES + HEADER_JSON_BYTES`

Pass this same byte sequence to AES-GCM encryption and decryption. During decryption, use the exact raw bytes read from the encrypted package; do not parse and reserialize JSON to reconstruct AAD.

This authenticates the header and structural prefix. A modified header must cause authentication failure if parsing has not already rejected it.

## 7.3 Encrypted payload

The payload is the result returned by the AES-GCM library:

`ciphertext || 16-byte authentication tag`

There is no additional custom hash field in version 1.

## 7.4 Parser safety rules

- Verify magic before parsing JSON.
- Verify that the package is long enough to contain the fixed prefix, header and minimum tag.
- Reject a header length of zero or greater than 16 KiB.
- Ensure the header length does not run past the package boundary.
- Parse UTF-8 JSON strictly and require the expected field types.
- Reject unknown format versions.
- Reject unknown algorithms.
- Accept only the exact approved KDF parameter profile for version 1; never trust arbitrary KDF cost values supplied by an untrusted file.
- Validate decoded salt and nonce lengths.
- Require at least a 16-byte GCM tag in the payload.
- Compare declared original size with the authenticated plaintext size after successful decryption.
- Sanitize the original filename again before using it in a response header.

---

# 8. Backend API specification

Use Flask routes. No database is required.

## 8.1 `GET /`

Purpose: render the dashboard.

## 8.2 `GET /encrypt`

Purpose: render the Encrypt page.

## 8.3 `GET /decrypt`

Purpose: render the Decrypt page.

## 8.4 `GET /math-lab`

Purpose: render the Math Lab page.

## 8.5 `GET /about`

Purpose: render the About page.

## 8.6 `GET /health`

Purpose: simple local development health check.

Example response:

```json
{"status":"ok","application":"CryptX"}
```

## 8.7 `POST /api/encrypt`

Request type: `multipart/form-data`.

Fields:
- `file`: required uploaded file.
- `password`: required password string.

The frontend must compare the confirmation password before sending the request. The backend does not need to receive the confirmation field.

Success:
- HTTP 200.
- Binary `.cryptx` download.
- `Content-Type: application/octet-stream`.
- Safe `Content-Disposition` attachment filename.

Failure:
- Appropriate 400, 413 or 500 status.
- JSON error object with stable error code and safe message.

## 8.8 `POST /api/decrypt`

Request type: `multipart/form-data`.

Fields:
- `file`: required `.cryptx` file.
- `password`: required password string.

Success:
- HTTP 200.
- Binary original-file download.
- `Content-Type: application/octet-stream`.
- Safe `Content-Disposition` attachment filename.

Authentication failure:
- Generic decryption-failure response.
- No plaintext response body or download.

## 8.9 Error response shape

```json
{
  "success": false,
  "error": {
    "code": "DECRYPTION_FAILED",
    "message": "Unable to decrypt this file. The password may be incorrect or the file may have been modified."
  }
}
```

Do not include exception messages, passwords, keys, stack traces or absolute file paths.

## 8.10 Upload limits

Set Flask's `MAX_CONTENT_LENGTH` and apply equivalent validation in service code. The encryption endpoint may accept up to 20 MiB of file data plus multipart overhead. The decrypt endpoint must allow reasonable package overhead above the 20 MiB plaintext limit. Validate declared and actual sizes rather than trusting browser metadata.

---

# 9. Suggested source-code structure

Create this structure during the setup phase. It may be adjusted slightly if the implementation has a clear reason, but preserve separation of concerns.

```text
CryptX/
├── app.py
├── config.py
├── requirements.txt
├── README.md
├── PRD.md
├── .gitignore
├── crypto/
│   ├── __init__.py
│   ├── key_derivation.py
│   ├── encryption.py
│   ├── decryption.py
│   ├── file_format.py
│   └── validators.py
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── encrypt.html
│   ├── decrypt.html
│   ├── mathlab.html
│   └── about.html
├── static/
│   ├── css/
│   │   └── style.css
│   ├── js/
│   │   ├── main.js
│   │   ├── encrypt.js
│   │   ├── decrypt.js
│   │   └── mathlab.js
│   └── images/
├── tests/
│   ├── conftest.py
│   ├── test_key_derivation.py
│   ├── test_encryption.py
│   ├── test_decryption.py
│   ├── test_file_format.py
│   ├── test_integrity.py
│   └── test_api.py
└── docs/
    ├── architecture.md
    ├── algorithms.md
    └── testing.md
```

Do not create a permanent `uploads/` folder for plaintext files. If a temporary directory is needed for a test or processing edge case, make it temporary, exclude it from Git, and ensure cleanup.

---

# 10. CS35 academic mapping

CryptX must show a meaningful connection to Discrete Mathematical Structures. The following concepts were identified during project planning. Confirm the exact wording and unit placement against the class syllabus before final submission; do not invent unit numbers.

| Concept | Demonstration in CryptX |
|---|---|
| Laws of logic | Model conditions for valid input, valid package and successful authenticated decryption. |
| Fundamental counting principle | Calculate the number of possible passwords for a selected alphabet and length. |
| Permutations | Explain possible arrangements of characters in a password search space. |
| Combinations | Demonstrate choosing character categories or subsets. Keep the example mathematically precise. |
| Relations and equivalence relations | Demonstrate congruence modulo 26 in the Caesar cipher explanation. |
| Modular arithmetic | Implement Caesar cipher encryption and decryption using arithmetic modulo 26. |

Key formulas:

Password search space:

`S = N^L`

Search-space size in bits:

`H = log2(S) = L × log2(N)`

Modular congruence:

`a ≡ b (mod n)` if and only if `n` divides `(a - b)`.

Caesar cipher:

`E(x) = (x + k) mod 26`

`D(y) = (y - k) mod 26`

Logical model for successful decryption:

`D = V ∧ A ∧ K`

where `V` means valid package, `A` means authentication succeeds, and `K` means the supplied password derives the correct key. This is a simplified logical model: successful authentication is the decisive cryptographic check.

Do not claim that Caesar cipher is used by AES or that the selected mathematical concepts fully describe AES internals. The Math Lab is a teaching companion to the real cryptographic workflow.

---

# 11. Testing and acceptance plan

Testing is required throughout the phases. Do not leave all testing until the end.

## 11.1 Unit tests

- Argon2id returns a 32-byte derived key for a valid password and salt.
- Different random salts produce different derived keys for the same password.
- AES-GCM encrypt/decrypt round trip restores original bytes.
- Wrong password causes authentication failure.
- Altered ciphertext causes authentication failure.
- Altered AAD/header causes authentication failure.
- Empty file round trip works.
- Binary bytes round trip works.
- Parser rejects bad magic, truncated header, oversized header, invalid JSON, invalid salt, invalid nonce, unknown version, unsupported algorithms, unsupported KDF settings and short payload.
- Original size metadata is checked after successful decryption.

## 11.2 API tests

- `GET /` and page routes return successfully.
- Encrypt with a valid file/password returns a `.cryptx` download.
- Encrypt without a file returns a safe client error.
- Encrypt with an empty/invalid password returns a safe client error.
- Oversized upload is rejected.
- Decrypt with correct password returns original bytes.
- Decrypt with wrong password returns generic failure and no plaintext.
- Decrypt with modified ciphertext returns generic failure and no plaintext.
- Decrypt with malformed package returns a safe error.
- Response headers do not expose unsafe filenames or inline-render untrusted files.

## 11.3 Browser-level acceptance scenarios

Scenario A: Encrypt and decrypt a `.txt` file and compare exact contents.

Scenario B: Encrypt and decrypt a PDF or image and compare file bytes using a local test script or checksum.

Scenario C: Attempt decryption with the wrong password and verify that no download is provided.

Scenario D: Modify one byte of the encrypted payload and verify that decryption fails.

Scenario E: Run both Math Lab tools and verify their outputs against known examples.

## 11.4 Expected test matrix

| Test case | Expected result |
|---|---|
| Encrypt valid text file | Encrypted file downloads |
| Decrypt with correct password | Original bytes recovered |
| Decrypt with wrong password | Generic authentication failure |
| Modify ciphertext | Authentication failure |
| Modify authenticated header | Parser rejection or authentication failure |
| Empty file | Successful round trip |
| Binary PDF/image | Successful byte-for-byte round trip |
| Truncated package | Safe rejection |
| Unsupported format version | Safe rejection |
| Invalid salt/nonce length | Safe rejection |
| Oversized input | HTTP 413 or equivalent safe rejection |
| Encrypt same file twice | Different package output due to fresh salt and nonce |
| Password calculator example | For N=26 and L=8, S=208,827,064,576 |
| Caesar cipher example | HELLO with shift 3 becomes KHOOR |

---

# 12. Phased implementation plan

**Execution rule:** Work in order. At the end of each phase, run its checks, list changed files and report actual results. Do not claim a phase is complete unless its exit criteria pass. If a phase fails, fix it before moving on.

## PHASE 0 — Workspace audit and implementation plan

**Goal:** Verify the actual empty workspace and prepare a plan to create the project from scratch.

Tasks:
1. Inspect the current Antigravity workspace and list all files, including hidden files.
2. Confirm whether the folder is empty and whether a `.git` directory exists.
3. Confirm Python and Git are accessible from the integrated terminal.
4. Confirm the Python version and pip availability.
5. Do not assume Docker, Node, a database or a remote GitHub repository is needed.
6. Review this PRD and identify ambiguities or contradictions.
7. Present the intended setup commands and implementation sequence.
8. Explain the OneDrive workspace trade-off; do not move the workspace without user approval.

Deliverables:
- Workspace audit summary.
- Confirmed environment details.
- Finalized setup checklist.
- Risks or questions that genuinely block implementation.

Exit criteria:
- Workspace contents are actually inspected.
- No files are modified during the audit.
- No GitHub repository is assumed.
- No unnecessary infrastructure is proposed.

After Phase 0, report results. Do not stop asking for a PRD; this file is the PRD.

## PHASE 1 — Initialize the project from zero

**Goal:** Turn the empty folder into a clean, runnable Flask project.

Tasks:
1. Create the source directories from Section 9.
2. Initialize a local Git repository using `git init` if no repository exists.
3. Create a Python virtual environment (`python -m venv .venv`) or propose an approved alternative if the workspace sync behavior makes it unsuitable.
4. Activate the environment in PowerShell and verify that the expected Python executable is being used.
5. Create `requirements.txt` with only the necessary packages: Flask, cryptography, argon2-cffi and pytest (pytest may be a development dependency).
6. Install dependencies and verify imports.
7. Create a minimal Flask app with a working home route and health route.
8. Create `.gitignore` for `.venv/`, `__pycache__/`, `.pytest_cache/`, `.env`, temporary files and generated encrypted samples.
9. Create an initial `README.md` with setup and run instructions.
10. Create a first local Git commit if Git identity is configured; if not, report the missing identity and do not invent one.

Windows PowerShell setup commands should be documented, for example:

```powershell
python --version
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install flask cryptography argon2-cffi pytest
python app.py
```

If PowerShell execution policy blocks virtual environment activation, provide the appropriate current-session workaround or use `.venv\Scripts\python.exe` directly. Do not change the user's global execution policy without permission.

Deliverables:
- Project skeleton.
- Local virtual environment.
- Requirements file.
- `.gitignore`.
- Minimal runnable Flask app.
- README.
- Local Git repository (no remote required).

Exit criteria:
- `python app.py` starts the local server.
- `GET /` returns a valid page.
- `GET /health` returns the health JSON.
- Required dependencies import successfully.
- Generated environment files are ignored by Git.

## PHASE 2 — Build the cryptographic engine and container format

**Goal:** Implement encryption/decryption independently from the UI.

Tasks:
1. Implement Argon2id raw key derivation.
2. Implement secure random salt and nonce generation.
3. Implement AES-256-GCM encryption and authenticated decryption.
4. Implement the version 1 `.cryptx` binary format in Section 7.
5. Authenticate the exact package prefix/header bytes as AAD.
6. Implement strict parser and metadata validation.
7. Implement safe errors and filename sanitization.
8. Add unit tests for round trips, wrong passwords, altered ciphertext, altered header, empty files, binary data and malformed packages.
9. Benchmark the KDF profile locally and document observed latency.

Suggested service functions:
- `derive_key(password_bytes, salt, profile)`
- `encrypt_bytes(plaintext, password_bytes, filename, media_type)`
- `decrypt_package(package_bytes, password_bytes)`
- `build_header(...)`
- `parse_package(...)`
- `validate_header(...)`

Deliverables:
- Working crypto modules.
- `.cryptx` format implementation.
- Unit tests.
- Algorithm documentation.

Exit criteria:
- Correct password restores exact original bytes.
- Wrong password fails.
- Changed ciphertext or AAD fails.
- Invalid metadata is rejected safely.
- No plaintext is returned on failure.
- All crypto unit tests pass.

Do not proceed while these tests fail.

## PHASE 3 — Build the frontend and product pages

**Goal:** Build the actual CryptX interface.

Tasks:
1. Create the shared page template and navigation.
2. Build the dashboard.
3. Build the Encrypt page.
4. Build the Decrypt page.
5. Build the Math Lab page.
6. Build the About page.
7. Implement responsive CSS and accessible form controls.
8. Implement file selection, file removal, input validation and password visibility.
9. Implement clear idle, selected, processing, success and failure UI states.
10. Do not display fake encryption/decryption success while backend integration is pending.

Deliverables:
- All required pages.
- Responsive styling.
- Working frontend interactions.
- Consistent visual system.

Exit criteria:
- All routes render.
- Navigation works.
- File selection and form validation work.
- Pages work at desktop and mobile sizes.
- No broken links or browser console errors.

## PHASE 4 — Implement API and connect the complete file workflow

**Goal:** Make the interface perform real encryption and decryption.

Tasks:
1. Implement `POST /api/encrypt`.
2. Implement `POST /api/decrypt`.
3. Set Flask request size limits.
4. Connect frontend forms to the backend using `fetch` and `FormData`.
5. Handle binary download responses using Blob/object URLs and revoke object URLs after use.
6. Display backend errors safely.
7. Confirm that only successful authenticated decryptions trigger a file download.
8. Use safe content-disposition filename handling.
9. Test complete workflows in a real browser.

Deliverables:
- Fully working Encrypt workflow.
- Fully working Decrypt workflow.
- File downloads.
- API tests.
- Browser workflow evidence.

Exit criteria:
- A file encrypted through the UI can be downloaded.
- The downloaded package can be uploaded through the UI.
- Correct password restores byte-identical original data.
- Wrong password and tampering never produce a plaintext download.

## PHASE 5 — Implement Math Lab and academic explanations

**Goal:** Complete the academic component without complicating the security engine.

Tasks:
1. Implement the password search-space calculator in JavaScript.
2. Implement the Caesar cipher encryption/decryption tool in JavaScript.
3. Validate calculations with test cases.
4. Add formulas and concise explanations.
5. Add explanations of password search-space limits.
6. Explain the roles of salt, nonce, Argon2id, AES-GCM and authentication tags.
7. Clearly separate educational Caesar cipher from real file encryption.

Deliverables:
- Functional Math Lab.
- Mathematical explanations.
- Test examples and report-ready screenshots.

Exit criteria:
- N=26 and L=8 returns 208,827,064,576 combinations.
- HELLO with shift 3 encrypts to KHOOR.
- Decryption returns HELLO.
- Input edge cases are handled.
- No misleading cryptographic claims appear in the UI.

## PHASE 6 — Integration testing, security review and handover

**Goal:** Verify the complete product and prepare it for academic demonstration.

Tasks:
1. Run the complete automated test suite.
2. Run browser-level acceptance scenarios.
3. Test empty and binary files.
4. Test malformed and oversized packages.
5. Test wrong passwords and altered ciphertext/header.
6. Verify no plaintext download on failure.
7. Check filename handling and response headers.
8. Review logs for accidental secrets.
9. Verify temporary file cleanup and `.gitignore`.
10. Review source code for duplicate or unused files.
11. Complete README and docs.
12. Prepare a short demo script.
13. Record known limitations honestly.

Deliverables:
- Passing tests.
- Final source code.
- README and documentation.
- Test results.
- Demonstration checklist.

Exit criteria:
- All MVP acceptance criteria in Section 1.6 pass.
- A fresh setup can be performed using README.
- App launches locally.
- Browser demo passes.
- No known critical failures remain.

---

# 13. Suggested 2-person work split

The two students should coordinate around the agreed API and encrypted-file format.

**Student A — Frontend and UX**
- Dashboard and page templates.
- CSS and responsive layout.
- Encrypt and Decrypt interactions.
- API integration in JavaScript.
- Math Lab interface and calculations.
- Browser-level testing.

**Student B — Backend and cryptography**
- Flask app and route setup.
- Argon2id key derivation.
- AES-GCM encryption/decryption.
- `.cryptx` package format and validation.
- API implementation and backend errors.
- Unit and API tests.

**Shared work**
- Agree the API contract and `.cryptx` format before integration.
- Review each other's changes.
- Test the complete end-to-end flow.
- Prepare CS35 mapping, report and presentation.

If the project is developed sequentially by one agent, it must still preserve this separation of concerns in the codebase.

---

# 14. Suggested schedule

This schedule is a target, not a reason to skip quality gates.

| Time | Focus | Phase |
|---|---|---|
| Day 1 | Inspect workspace, create project, virtual environment, Flask skeleton | 0–1 |
| Days 2–3 | Crypto engine, package format and unit tests | 2 |
| Days 4–5 | UI pages, styles and interactions | 3 |
| Days 6–7 | API integration and end-to-end file workflow | 4 |
| Days 8–9 | Math Lab and academic explanations | 5 |
| Days 10–12 | Integration/security testing and fixes | 6 |
| Days 13–14 (buffer) | Report, screenshots, demo rehearsal and final cleanup | 6 |

If the team has only one week, prioritize Phases 0–4 and the minimum Math Lab items in Phase 5. Do not remove authentication checks or cryptographic tests to save time.

---

# 15. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Workspace is empty | Phase 1 creates every required project file from scratch. |
| No GitHub repository | Use local Git only; remote GitHub is optional. |
| OneDrive synchronization | Avoid moving files without approval; minimize generated files and keep environment/build artifacts under control. |
| Limited C: free space | No Docker or Node build chain; keep dependencies minimal; discuss moving workspace to D: only with approval. |
| Cryptographic implementation errors | Use established libraries, small service functions and automated tests. |
| Wrong password mistaken for tampering | Use one generic authentication-failure message. |
| Header manipulation | Authenticate exact raw header/prefix as AES-GCM AAD and strictly validate parameters. |
| Malicious KDF parameters in a crafted file | Accept only the versioned, allowlisted Argon2id profile before deriving a key. |
| Large uploads consume memory | Enforce a 20 MiB maximum on the server and browser. |
| Filename/path injection | Store only a basename and sanitize again on download. |
| Scope expansion | Defer accounts, cloud storage, database, sharing and unrelated features. |
| Incorrect academic claims | Keep Math Lab examples separate from AES; verify exact syllabus labels before report submission. |

---

# 16. Final project handover requirements

At completion, the project folder must contain:

- `PRD.md` — this document.
- `README.md` — installation and run instructions for Windows PowerShell.
- `requirements.txt` — actual dependencies used.
- Source code and templates.
- Tests.
- `docs/architecture.md`.
- `docs/algorithms.md`.
- `docs/testing.md`.
- `.gitignore`.

README must explain:
1. Python version requirement.
2. Creating and activating the virtual environment on Windows.
3. Installing dependencies.
4. Running the Flask application.
5. Opening the local URL.
6. Running tests.
7. Known limitations.

Do not include actual passwords, secret keys, personal files or encrypted sample documents in Git.

---

# 17. Instructions for the Antigravity coding agent

Treat this PRD as the source of truth for CryptX version 1.

## Operating rules

1. The project starts from an empty local folder. Create the application from scratch.
2. Do not assume a GitHub repository or remote origin exists.
3. Initialize local Git during Phase 1 if Git is available. Do not create a remote without explicit direction.
4. Do not ask the user to provide this PRD again; this file is the specification.
5. Inspect before modifying. Preserve any files that may have been added after this PRD was written.
6. Execute the phases in order and respect their exit criteria.
7. Do not claim a feature works until it has been executed and tested.
8. Do not create fake security results or placeholder encryption logic.
9. Verify third-party APIs from official documentation instead of guessing method names.
10. Keep dependencies and architecture minimal.
11. Do not add Docker, Node, a database, login, cloud hosting or extra infrastructure unless specifically approved.
12. If a requirement is blocked, explain the exact blocker and give the smallest practical resolution.
13. After each phase, report: files created, files changed, commands run, test results, known issues and acceptance status.
14. Do not proceed past a failed phase gate.

## Required first action

Start with **Phase 0 — Workspace Audit and Implementation Plan**. Inspect the actual workspace and environment. Since the PRD now exists in the project folder, read it. Do not start implementation until the audit is reported. If the folder contains only this PRD, treat it as a clean starting point. Then proceed to Phase 1 after the user authorizes implementation.

## Phase completion report template

For every phase, report:

- Phase number and name.
- What was implemented.
- Files created.
- Files modified.
- Commands executed.
- Tests run and their actual results.
- Known issues or deviations.
- Acceptance criteria: PASS / FAIL / BLOCKED.
- Next phase recommendation.

---

# 18. Technical references

Use official documentation and check current APIs during implementation:

1. OWASP Password Storage Cheat Sheet — Argon2id recommendations:  
   https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
2. Python `cryptography` — Authenticated encryption / AESGCM:  
   https://cryptography.io/en/stable/hazmat/primitives/aead/
3. `argon2-cffi` documentation:  
   https://argon2-cffi.readthedocs.io/en/stable/
4. Flask documentation — File uploads and request size limits:  
   https://flask.palletsprojects.com/en/stable/patterns/fileuploads/
5. Python documentation:  
   https://docs.python.org/3/
6. pytest documentation:  
   https://docs.pytest.org/

---

**END OF DOCUMENT — CryptX PRD v1.0**
