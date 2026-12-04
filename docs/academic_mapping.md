# CryptX — CS35 Discrete Mathematical Structures Academic Mapping

> **Syllabus note:** Concept placement below reflects the CS35 Discrete Mathematical Structures topics identified in [`PRD.md`](../PRD.md). Verify exact unit numbers against your course syllabus before final submission.

---

## 1. Project Overview

**CryptX** is a local web-based secure file-protection and integrity verification prototype built with Python 3, Flask, Argon2id, and AES-256-GCM. Users can protect files up to 20 MiB into portable `.cryptx` containers and verify package authenticity before restoring original bytes and sanitized filenames.

Alongside the real cryptographic engine (`crypto/`), CryptX provides an interactive **Math Lab** (`/mathlab`) and **About** page (`/about`) demonstrating how core Discrete Mathematical Structures concepts apply to password search spaces, classical substitution arithmetic, equivalence classes, and validation logic.

---

## 2. Discrete Mathematics Concepts Used

1. **Fundamental Counting Principle** (ordered choices with repetition)
2. **Permutations** (ordered arrangements of distinct elements without repetition)
3. **Combinations** (unordered selections of distinct elements without repetition)
4. **Modular Arithmetic** (addition and subtraction modulo 26)
5. **Relations and Equivalence Relations** (congruence modulo $n$, equivalence classes)
6. **Laws of Logic** (propositional conjunction and De Morgan's failure conditions)

---

## 3. Mathematical Definitions

- **Fundamental Counting Principle:** If a sequence of $L$ independent steps has $n_1, n_2, \dots, n_L$ choices respectively, the total number of ordered outcomes is $n_1 \times n_2 \times \dots \times n_L$. When every position draws from the same alphabet of size $N$ with repetition allowed, this simplifies to $N^L$.
- **Permutation ($nPr$):** An ordered arrangement of $r$ distinct elements chosen without repetition from a set of $n$ distinct elements ($0 \le r \le n$).
- **Combination ($nCr$):** An unordered subset of $r$ distinct elements chosen without repetition from a set of $n$ distinct elements ($0 \le r \le n$).
- **Modular Congruence:** For integers $a, b$ and positive integer modulus $n$, $a$ is congruent to $b$ modulo $n$, written $a \equiv b \pmod{n}$, if and only if $n$ divides $(a - b)$ (i.e., $a - b = k \cdot n$ for some $k \in \mathbb{Z}$).
- **Equivalence Relation:** A binary relation $R$ on a set $A$ that is:
  - **Reflexive:** $\forall a \in A,\; a R a$
  - **Symmetric:** $\forall a, b \in A,\; a R b \implies b R a$
  - **Transitive:** $\forall a, b, c \in A,\; (a R b \land b R c) \implies a R c$
- **Logical Conjunction ($\land$):** A compound proposition $P \land A \land F$ is true if and only if every constituent proposition is true; by De Morgan's Law, $\neg(P \land A \land F) \equiv \neg P \lor \neg A \lor \neg F$.

---

## 4. Important Formulas

| Topic | Formula | Variables |
|---|---|---|
| Password Search Space | $S = N^L$ | $N$ = alphabet size, $L$ = password length, $S$ = total sequences |
| Theoretical Search-Space Bits | $H = \log_2(S) = L \times \log_2(N)$ | $H$ = bits assuming uniform independent character selection |
| Permutations (no repetition) | $P(n, r) = \dfrac{n!}{(n - r)!}$ | $n$ = total distinct items, $r$ = selected positions |
| Combinations (no repetition) | $C(n, r) = \dfrac{n!}{r!(n - r)!}$ | $n$ = total distinct items, $r$ = subset size |
| Modular Congruence | $a \equiv b \pmod{n} \iff n \mid (a - b)$ | $n > 0$, $a, b \in \mathbb{Z}$ |
| Caesar Encryption ($A=0 \dots Z=25$) | $E(x) = (x + k) \bmod 26$ | $x$ = plaintext letter index, $k \in \{0,\dots,25\}$ |
| Caesar Decryption ($A=0 \dots Z=25$) | $D(y) = (y - k) \bmod 26$ | $y$ = ciphertext letter index, $k \in \{0,\dots,25\}$ |
| Decryption Validation Logic | $D = P \land A \land F$ | $P$ = derived key matches, $A$ = GCM tag valid, $F$ = format valid |

---

## 5. Worked Numerical Examples

### A. Password Search-Space Example (`N = 26`, `L = 8`)
Using lowercase English letters ($N = 26$) and length $L = 8$:
- $S = 26^8 = 208,827,064,576$
- $H = 8 \times \log_2(26) \approx 8 \times 4.7004397 \approx 37.60\text{ bits}$

With all four documented CryptX Math Lab character sets ($26 + 26 + 10 + 32 = 94$) and length $L = 16$:
- $S = 94^{16} = 37,157,429,083,410,091,685,945,089,785,856 \approx 3.72 \times 10^{31}$
- $H = 16 \times \log_2(94) \approx 104.87\text{ bits}$

> **Distinction from real-world password entropy:** $H = L \times \log_2(N)$ measures theoretical search-space size under uniform random selection. Human-chosen words, substitutions, and predictable patterns have substantially lower practical entropy.

### B. Permutations vs. Combinations vs. Passwords (`n = 3, r = 2` on `{A, B, C}`)
- **Combinations (unordered, no repetition):** $C(3, 2) = \frac{3!}{2!1!} = 3$ subsets: $\{A, B\}, \{A, C\}, \{B, C\}$.
- **Permutations (ordered, no repetition):** $P(3, 2) = \frac{3!}{1!} = 6$ sequences: `AB, BA, AC, CA, BC, CB`.
- **Password Counting (ordered, repetition allowed):** $3^2 = 9$ sequences: `AA, AB, AC, BA, BB, BC, CA, CB, CC`.

Because passwords are ordered strings (`"ab"` $\ne$ `"ba"`) and characters may repeat (`"aa"`), **ordinary combinations ($nCr$) must not be used** to compute password search spaces.

### C. Caesar Cipher & Equivalence Modulo 26 (`HELLO`, shift `k = 3`)
Mapping $A=0, B=1, \dots, Z=25$:
- `'H' = 7`: $E(7) = (7 + 3) \bmod 26 = 10 \rightarrow \text{'K'}$
- `'E' = 4`: $E(4) = (4 + 3) \bmod 26 = 7 \rightarrow \text{'H'}$
- `'L' = 11`: $E(11) = (11 + 3) \bmod 26 = 14 \rightarrow \text{'O'}$
- `'O' = 14`: $E(14) = (14 + 3) \bmod 26 = 17 \rightarrow \text{'R'}$

Result: `HELLO` encrypts to `KHOOR`. Decrypting `KHOOR` with $D(y) = (y - 3) \bmod 26$ restores `HELLO`.

Wrap-around equivalence example on `'Z' = 25` with shift `k = 3`:
- $25 + 3 = 28 \equiv 2 \pmod{26}$ because $26 \mid (28 - 2) = 26$, producing `'C'`.
- Equivalence relation verification modulo 26:
  - **Reflexive:** $28 \equiv 28 \pmod{26}$ since $26 \mid 0$.
  - **Symmetric:** $28 \equiv 2 \pmod{26}$ and $2 \equiv 28 \pmod{26}$ since $26 \mid (-26)$.
  - **Transitive:** $54 \equiv 28 \pmod{26}$ and $28 \equiv 2 \pmod{26} \implies 54 \equiv 2 \pmod{26}$ since $26 \mid 52$.

### D. Logical Conjunction for Decryption (`D = P ∧ A ∧ F`)
| Format Valid (`F`) | Key Matches (`P`) | Tag Valid (`A`) | Result (`D`) | Application Behavior |
|---|---|---|---|---|
| False | — | — | False | Rejected pre-KDF (`INVALID_PACKAGE` / `UNSUPPORTED_*`), zero plaintext returned |
| True | False | False | False | `AESGCM.decrypt` raises `InvalidTag` → `DECRYPTION_FAILED`, zero plaintext returned |
| True | True | False (tampered) | False | `AESGCM.decrypt` raises `InvalidTag` → `DECRYPTION_FAILED`, zero plaintext returned |
| True | True | True | True | Original bytes restored and sanitized filename downloaded |

---

## 6. Application of Each Concept in CryptX

- **Fundamental Counting Principle:** Implemented live in the Math Lab Password Search-Space Calculator (`static/js/mathlab.js`) using JavaScript `BigInt` (`S = N^L`), reinforcing why CryptX enforces a minimum 12-character encryption password (`FR-03`).
- **Permutations & Combinations:** Explained in the Math Lab Combinatorics cards and About table to prevent conflating character-set selection or unique-character arrangements with full password search spaces.
- **Modular Arithmetic & Equivalence Relations:** Implemented interactively in the Caesar Cipher Demonstration (`static/js/mathlab.js`) over $\mathbb{Z}_{26}$ while preserving letter case, spaces, and punctuation.
- **Laws of Logic:** Mirrors the actual gate order in `crypto/decryption.py`: structural format check ($F$) before Argon2id derivation ($P$), followed by AES-256-GCM authenticated verification ($A$) before releasing plaintext ($D$). This models software validation flow and does not prove the cryptographic hardness of AES.

---

## 7. Separation Between Real Cryptography and Educational Demonstrations

| Aspect | Educational Math Lab (`/mathlab`) | Real CryptX File Engine (`crypto/`) |
|---|---|---|
| Purpose | Teaching discrete counting, $\bmod\ 26$ arithmetic, logic | Protecting confidential files up to 20 MiB |
| Algorithms | Caesar cipher ($k \in 0..25$), $N^L$ search-space math | Argon2id (`v19`, `19,456 KiB`, `t=2`, `p=1`) + AES-256-GCM (`12`-B nonce, `16`-B tag) |
| Key space | 26 shifts (trivially breakable) | 256-bit key derived from UTF-8 password + fresh `16`-byte salt |
| Execution | Client-side JavaScript only (`static/js/mathlab.js`) | Backend Python (`argon2-cffi` + `cryptography`) via `/api/encrypt` & `/api/decrypt` |

The Caesar cipher is **never** called or used anywhere in `crypto/` or file encryption/decryption APIs.

---

## 8. Project Limitations

- **Single-user local academic prototype:** No accounts, cloud storage, or multi-user access control.
- **No password recovery or sender signatures:** Lost passwords cannot recover encrypted files, and symmetric keys do not prove which individual created a package.
- **Trusted local host requirement:** Cannot protect plaintext or passwords against malware or memory inspection on an already compromised OS; Python immutable `bytes` cannot guarantee zeroization in RAM.
- **Theoretical search-space assumptions:** $S = N^L$ assumes uniform random selection, which overestimates real-world strength for human-chosen passwords.
