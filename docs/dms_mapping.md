# CryptX — CS35 Discrete Mathematical Structures Mapping

> **Academic scope note:** Concept placement below reflects the CS35 Discrete Mathematical Structures topics documented in [`PRD.md`](../PRD.md) (Section 10) and implemented in [`templates/mathlab.html`](../templates/mathlab.html), [`templates/about.html`](../templates/about.html), and [`static/js/mathlab.js`](../static/js/mathlab.js). Exact Unit I–V syllabus numbering varies across course handouts and is intentionally **not** invented here; verify unit numbers against your official CS35 syllabus before final academic submission. CryptX does **not** claim complete coverage of Units I–V.

---

## 1. Summary Classification

| Category | Topics Covered in CryptX | Where Implemented / Documented |
|---|---|---|
| **Explicitly Implemented** | Fundamental Counting Principle (`S = N^L`), Search-Space Bits (`H = L × log2(N)`), Permutations (`nPr`), Combinations (`nCr`), Modular Congruence (`a ≡ b (mod n)`), Equivalence Relations (reflexive, symmetric, transitive modulo 26), Laws of Logic (`D = P ∧ A ∧ F` & De Morgan failure negation) | [`/mathlab`](../templates/mathlab.html), [`static/js/mathlab.js`](../static/js/mathlab.js), [`/about`](../templates/about.html), [`docs/academic_mapping.md`](academic_mapping.md) |
| **Partially Demonstrated** | Propositional logic workflow modeling (finite gate table rather than symbolic SAT solver), Finite permission sets `{0,1} × {0,1}` (`allow_view`, `allow_download`), Idealized uniform entropy counting vs. non-uniform real-world passwords | [`sharing/access_control.py`](../sharing/access_control.py), [`docs/academic_mapping.md`](academic_mapping.md) |
| **Additional Applied Extensions** | Classical Caesar Cipher modulo 26 (`E(x) = (x + k) mod 26`, `D(y) = (y - k) mod 26`), Memory-hard Argon2id KDF, AES-256-GCM authenticated encryption (built internally on `GF(2^128)` finite-field GHASH arithmetic), SHA-256 digests & HMAC-SHA256 verification | [`static/js/mathlab.js`](../static/js/mathlab.js), [`crypto/`](../crypto/), [`sharing/`](../sharing/) |
| **Not Implemented from General DMS Syllabi** | General predicate calculus / quantified proof assistants, Posets/Hasse diagrams/lattices, Mathematical induction / recurrence relation & generating-function solvers, Graph theory / trees / planarity / shortest-path algorithms, Abstract finite group/ring/field algebra calculators | Explicitly out of scope for CryptX |

---

## 2. Concepts Explicitly Implemented

### A. Combinatorics & Password Search-Space Counting (`static/js/mathlab.js`)
- **Fundamental Counting Principle:** Choosing $L$ independent ordered password positions from an alphabet of $N$ characters (with repetition permitted) gives:
  $$S = N^L$$
- **Theoretical Search-Space Size (Uniform Bits):**
  $$H = \log_2(S) = L \times \log_2(N)$$
- **Implementation:** The Password Search-Space Calculator uses JavaScript `BigInt` (`N ** BigInt(L)`) supporting lengths $1 \le L \le 256$ across four character sets ($26 + 26 + 10 + 32 = 94$ total symbols).
- **Worked Reference Verified in Browser & Tests (`N = 26`, `L = 8`):**
  $$S = 26^8 = 208,827,064,576, \qquad H = 8 \times \log_2(26) \approx 37.60\text{ bits}$$

### B. Permutations vs. Combinations (`nPr` and `nCr`)
- **Permutations (ordered, distinct items without repetition):**
  $$P(n, r) = \frac{n!}{(n - r)!}$$
- **Combinations (unordered subsets, distinct items without repetition):**
  $$C(n, r) = \frac{n!}{r!(n - r)!}$$
- **Explicit Distinction in CryptX:** Passwords are **ordered** sequences (`"ab" != "ba"`) where **repetition is allowed** (`"aa"` is valid). Therefore ordinary combinations ($nCr$) and non-repeating permutations ($nPr$) are explicitly contrasted in the Math Lab and **must not** be used to calculate password search spaces ($N^L$). For $\{A, B, C\}$ with length $r=2$: $C(3,2) = 3$, $P(3,2) = 6$, and password sequences $3^2 = 9$.

### C. Relations, Modular Congruence & Equivalence Relations ($\bmod\ 26$)
- **Congruence Definition:** For integers $a, b$ and modulus $n = 26$:
  $$a \equiv b \pmod{26} \iff 26 \mid (a - b)$$
- **Equivalence Relation Properties Verified in Math Lab:**
  1. **Reflexive:** $a \equiv a \pmod{26}$ because $26 \mid (a - a) = 0$.
  2. **Symmetric:** If $a \equiv b \pmod{26}$, then $b \equiv a \pmod{26}$ because $26 \mid (b - a)$.
  3. **Transitive:** If $a \equiv b \pmod{26}$ and $b \equiv c \pmod{26}$, then $a \equiv c \pmod{26}$.
- Modulo $26$ partitions $\mathbb{Z}$ into $26$ disjoint equivalence classes representing `A..Z` ($0..25$), wrapping shifted letters cleanly (e.g., `'Z'=25` + `3` = $28 \equiv 2 \pmod{26} \rightarrow$ `'C'`).

### D. Laws of Logic in Validation Workflows (`D = P ∧ A ∧ F`)
- Local decryption succeeds ($D$) if and only if all three conditions hold simultaneously:
  $$D = P \land A \land F$$
  where $P$ = password-derived key matches, $A$ = AES-256-GCM authentication tag verifies over ciphertext and exact raw AAD, and $F$ = `.cryptx` format & pre-KDF parameter checks pass.
- By **De Morgan's Law**, $\neg D \equiv \neg P \lor \neg A \lor \neg F$: failing **any** single conjunct rejects decryption without releasing plaintext. CryptX notes clearly that this is a logical model of software validation rather than a cryptographic hardness proof of AES.

---

## 3. Concepts Demonstrated Partially

- **Conjunctive Authorization Predicate (Secure Share Extension):** In [`sharing/access_control.py`](../sharing/access_control.py), `evaluate_share_access()` extends the 3-condition local rule into an 8-condition conjunction for sharing (valid invitation, non-revoked/non-failed state, unexpired UTC timestamp, valid active session, matching verified recipient grant, active stored object on disk, unexpired password unlock window, enabled `allow_view`/`allow_download` flag, plus post-KDF TOCTOU re-validation). While grounded in propositional conjunction, it functions as runtime authorization code rather than an interactive proof checker.
- **Discrete Finite Sets & Functions:** Independent recipient permission combinations form the Cartesian product $\{0, 1\} \times \{0, 1\}$ (`View`, `Download`, both, or post-grant revocation/DB `(0, 0)` denial), while `E(x)` and `D(y)` over $\mathbb{Z}_{26}$ demonstrate inverse functions on a finite domain.
- **Search-Space vs. True Shannon Entropy:** CryptX computes $H = L \times \log_2(N)$ under uniform independent character draws and warns users that real human passwords carry lower effective entropy due to dictionary patterns.

---

## 4. Additional Mathematical Applications & Non-Coverage Boundaries

- **Applied Cryptography (`crypto/` & `sharing/`):** Real file security uses `argon2-cffi` (Argon2id memory-hard KDF), `cryptography` AES-256-GCM (authenticated encryption using AES block permutations and finite-field `GF(2^{128})` GHASH multiplication), CSPRNG `16`-byte salts / `12`-byte nonces / `256`-bit bearer tokens, and `SHA-256` / `HMAC-SHA256` token hashing. These are **strictly isolated** from the educational Math Lab Caesar cipher (`static/js/mathlab.js`).
- **Topics Not Covered:** CryptX does not implement interactive solvers or visualizations for graph theory, trees, Dijkstra/Kruskal algorithms, formal predicate quantifier proofs, mathematical induction proofs, recurrence relations, generating functions, poset Hasse diagrams, or abstract algebra generators.

*(For full worked numerical walkthroughs matching the Math Lab UI examples, see [`docs/academic_mapping.md`](academic_mapping.md).)*
