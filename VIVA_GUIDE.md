# SecureWatch – Complete Viva & Oral Exam Guide
## B.Tech Cryptography & Network Security Project (PBA 6)

This guide is prepared to help you understand every theoretical concept, mathematical formula, architectural decision, and line of code in **SecureWatch** so you can confidently score full marks in your project evaluation and viva examination.

---

## 1. Core Cryptographic Concepts

### What is Hashing?
Hashing is the mathematical transformation of an arbitrary-length input (a text file, an executable, a photo, or an entire disk) into a **fixed-size, deterministic output** called a **hash value**, **message digest**, or **checksum**.
- **Deterministic**: The same input will ALWAYS produce the exact same hash output.
- **Fixed Size**: No matter whether the file is 1 byte or 10 Gigabytes, SHA-512 always yields exactly 512 bits.
- **One-Way (Pre-image Resistance)**: It is computationally infeasible to invert the hash to recover the original file data.

### Hashing vs. Encryption
Students are very frequently asked this in vivas:

| Property | Cryptographic Hashing | Encryption (AES, RSA) |
| :--- | :--- | :--- |
| **Primary Purpose** | **Integrity verification** & authenticity | **Confidentiality** & secrecy |
| **Directionality** | **One-way function** (irreversible) | **Two-way function** (reversible) |
| **Key Requirement** | Keyless (in standard SHA-2) | Requires a secret or public/private key |
| **Output Length** | Fixed length (e.g., 512 bits) | Proportional to input data length |
| **Use Cases** | File integrity, password storage, digital signatures | Encrypted communication, disk encryption |

> **Key takeaway to say in viva**: *"Encryption is designed to be reversed by someone possessing the decryption key. Hashing is mathematically irreversible and serves as a digital fingerprint to verify that data has not been altered."*

---

## 2. SHA-512 Fundamentals

### Why does SHA-512 produce 512 bits?
SHA-512 is part of the **SHA-2 (Secure Hash Algorithm 2)** family standardized by NIST under **FIPS PUB 180-4**. It operates with eight 64-bit internal working state words:
$$8 \text{ words} \times 64 \text{ bits/word} = 512 \text{ bits}$$

### Why does the Hexadecimal Hash have exactly 128 characters?
- Each hexadecimal character represents **4 bits** ($2^4 = 16$ possible values: `0-9` and `a-f`).
- Therefore:
  $$\frac{512 \text{ bits}}{4 \text{ bits/hex character}} = 128 \text{ characters}$$
- Example:
  `ba0b011f97ab91f07e5dd3bf27dd4d25ba3fc33e26011735f831f9adfff24a94068614bb0801cef919f42952ee009e198d217e1c02969702c6fbc9d24df90cfc` (128 characters)

### What is the Avalanche Effect?
The **Avalanche Effect** is a vital property of any secure cryptographic hash function. It states that:
> **If a single bit in the input message is modified, at least 50% of the output hash bits must change unpredictably.**

In our project demonstration:
- Original file: `"Initial version of confidential project notes."` $\to$ Hash begins with `24555ddd...`
- Modified file (tampered): Hash begins with `93a62dc2...`
- The two hashes have zero visible correlation, making even minor tampering immediately obvious.

### Why is SHA-512 considered secure for this application?
1. **Pre-image Resistance (One-Wayness)**: Given a digest $H$, finding any message $M$ such that $SHA512(M) = H$ requires $2^{512}$ operations (physically impossible).
2. **Second Pre-image Resistance (Weak Collision Resistance)**: Given message $M_1$, finding another message $M_2 \neq M_1$ such that $SHA512(M_1) = SHA512(M_2)$ requires $2^{512}$ operations.
3. **Collision Resistance (Strong Collision Resistance / Birthday Attack)**: Finding *any* two arbitrary distinct messages that hash to the same value requires $2^{256}$ operations, which is astronomically secure.

---

## 3. How the Custom SHA-512 Algorithm Works Step-by-Step

Our module `sha512_custom.py` implements the exact standard procedure from **NIST FIPS PUB 180-4**:

```
 [ Input Message Bytes ]
           │
           ▼
 1. Message Padding: Append '0x80' (single '1' bit)
           │
           ▼
 2. Pad with 0x00 bytes until length ≡ 112 (mod 128)
           │
           ▼
 3. Append 128-bit Big-Endian Message Bit Length
           │
           ▼
 4. Divide into 1024-bit (128-byte) Blocks: M^(1), M^(2), ..., M^(N)
           │
 ┌─────────┴──────────────────────────────────────────┐
 │ For each 1024-bit block:                           │
 │                                                    │
 │   a. Expand 16 64-bit words into 80 words W_0..W_79 │
 │      W_t = σ1(W_t-2) + W_t-7 + σ0(W_t-15) + W_t-16 │
 │                                                    │
 │   b. Initialize working variables a,b,c,d,e,f,g,h  │
 │      with intermediate state H_0..H_7              │
 │                                                    │
 │   c. Execute 80 Compression Rounds:                │
 │      T1 = h + Σ1(e) + Ch(e,f,g) + K_t + W_t        │
 │      T2 = Σ0(a) + Maj(a,b,c)                       │
 │      h = g; g = f; f = e; e = d + T1;              │
 │      d = c; c = b; b = a; a = T1 + T2;             │
 │                                                    │
 │   d. Update intermediate state:                    │
 │      H_i = (H_i + working_var_i) mod 2^64          │
 └─────────┬──────────────────────────────────────────┘
           │
           ▼
 5. Concatenate H_0 through H_7 into 64 bytes (128 hex chars)
```

### Detailed Breakdown of Components:

#### 1. Input Padding & Length Append
- The algorithm processes data in chunks of **1024 bits (128 bytes)**.
- At the end of the message, we append a `1` bit (represented in bytes as `0x80`).
- Next, we append $k$ zero bytes such that the total length in bytes is congruent to $112 \pmod{128}$.
- The remaining **16 bytes (128 bits)** of the block store the original unpadded message length in bits as a 128-bit big-endian unsigned integer.
- Why $112$? Because $112 \text{ bytes} + 16 \text{ bytes (length)} = 128 \text{ bytes (1024 bits)}$, completing the final block!

#### 2. Initial Hash Values ($H^{(0)}$)
SHA-512 defines eight 64-bit initial hash constants derived by taking the **first 64 bits of the fractional parts of the square roots of the first 8 prime numbers** ($2, 3, 5, 7, 11, 13, 17, 19$):
- $H^{(0)}_0 = \text{0x6A09E667F3BCC908} \quad (\sqrt{2})$
- $H^{(0)}_1 = \text{0xBB67AE8584CAA73B} \quad (\sqrt{3})$
- $H^{(0)}_2 = \text{0x3C6EF372FE94F82B} \quad (\sqrt{5})$
- ...
- $H^{(0)}_7 = \text{0x5BE0CD19137E2179} \quad (\sqrt{19})$

#### 3. Round Constants ($K_0 \dots K_{79}$)
There are 80 round constants derived from the **first 64 bits of the fractional parts of the cube roots of the first 80 prime numbers** ($2 \dots 409$). These constants provide pseudorandom asymmetry in each round, ensuring no two rounds behave identically.

#### 4. The 64-Bit Bitwise Functions
All calculations take place modulo $2^{64}$ (masked with `0xFFFFFFFFFFFFFFFF` in Python):
- **Right Rotation**:
  $$\text{ROTR}^n(x) = (x \gg n) \mid (x \ll (64 - n))$$
- **Right Shift**:
  $$\text{SHR}^n(x) = x \gg n$$
- **Choice Function**:
  $$\text{Ch}(x, y, z) = (x \land y) \oplus (\neg x \land z)$$
  *(If bit in $x$ is 1, choose corresponding bit of $y$; otherwise choose bit of $z$)*
- **Majority Function**:
  $$\text{Maj}(x, y, z) = (x \land y) \oplus (x \land z) \oplus (y \land z)$$
  *(Returns 1 if at least two of the three input bits are 1)*
- **Upper Sigma Functions (used in the 80 rounds)**:
  $$\Sigma_0(x) = \text{ROTR}^{28}(x) \oplus \text{ROTR}^{34}(x) \oplus \text{ROTR}^{39}(x)$$
  $$\Sigma_1(x) = \text{ROTR}^{14}(x) \oplus \text{ROTR}^{18}(x) \oplus \text{ROTR}^{41}(x)$$
- **Lower Sigma Functions (used in message schedule expansion)**:
  $$\sigma_0(x) = \text{ROTR}^{1}(x) \oplus \text{ROTR}^{8}(x) \oplus \text{SHR}^{7}(x)$$
  $$\sigma_1(x) = \text{ROTR}^{19}(x) \oplus \text{ROTR}^{61}(x) \oplus \text{SHR}^{6}(x)$$

#### 5. Why 80 Rounds?
The 80 rounds guarantee thorough diffusion and non-linearity. Even after just 10-15 rounds, every input bit affects every internal state word; executing 80 rounds provides a massive safety margin against linear, differential, or algebraic cryptanalytic attacks.

---

## 4. How SecureWatch Detects Changes

### What is a Baseline?
A **baseline** is a persistent snapshot of the known-good, trusted state of the monitored folder. In SecureWatch, it is saved as a structured JSON file containing:
- Relative path of each file (e.g. `documents/assignment.pdf`)
- Custom SHA-512 hash string
- File size in bytes
- Last modified timestamp

### The 4 File Status Classifications:

| Status | Exact Condition | How It Is Detected in Code |
| :--- | :--- | :--- |
| **✓ UNCHANGED** | File exists in baseline AND current folder with **identical SHA-512**. | `rel_path in baseline and curr_hash == base_hash` |
| **⚠ MODIFIED** | File exists in both baseline AND current folder, but **SHA-512 differs**. | `rel_path in baseline and curr_hash != base_hash` |
| **+ NEW** | File exists currently on disk, but was **absent from the baseline**. | `rel_path not in baseline` |
| **✕ DELETED** | File existed in baseline, but is **no longer present on disk**. | `rel_path in baseline and not (folder / rel_path).exists()` |

---

## 5. Project Architecture & Code Map

| File Name | Purpose & Primary Responsibility |
| :--- | :--- |
| `sha512_custom.py` | Complete scratch implementation of SHA-512 according to FIPS 180-4. Contains the `SHA512` streaming class, 80 rounds, message schedule, and `sha512_file` helper. Does NOT import hashlib. |
| `baseline_manager.py` | Manages reading, writing, atomic replacement, and safe resetting of `data/baseline.json`. Keeps baseline data separated from the monitored folder. |
| `integrity_monitor.py` | Traversal and comparison engine. Scans directories recursively, handles file errors, and classifies each file as UNCHANGED, MODIFIED, NEW, or DELETED. |
| `report_generator.py` | Exports formatted integrity audit reports in `.txt` (ASCII table) and `.csv` (spreadsheet) formats. |
| `main.py` | Tkinter/ttk GUI application. Includes non-blocking background threads, metric cards, treeview table, double-click hash inspector, and dual verification window. |
| `demo_setup.py` | Helper script to create and tamper with the `Integrity_Test` directory for a quick live demonstration. |
| `tests/test_sha512.py` | Rigorous test suite comparing custom SHA-512 against `hashlib.sha512` across empty, short, boundary, binary, chunked, and file inputs. |
| `tests/test_integrity_monitor.py` | Tests full lifecycle of baseline creation and change detection. |
| `tests/test_e2e_demo.py` | End-to-end integration test simulating the exact 5-minute viva demo. |

---

## 6. Top 20 Viva Questions and Answers

### Q1: Why did you implement SHA-512 from scratch instead of using `hashlib`?
**Answer**: "Implementing SHA-512 from scratch allowed me to deeply understand the low-level cryptographic mechanisms specified in NIST FIPS 180-4—including 64-bit modular arithmetic, circular bit rotations, non-linear logic functions ($Ch$ and $Maj$), and 80 rounds of message schedule expansion. We use Python's `hashlib` strictly as an independent ground-truth verification oracle to prove that our custom implementation is 100% mathematically correct."

### Q2: Why does SHA-512 use 64-bit words while SHA-256 uses 32-bit words?
**Answer**: "SHA-512 was designed to leverage the native 64-bit registers of modern computer processors for increased throughput. It maintains eight 64-bit working variables ($a$ through $h$), resulting in a 512-bit state ($8 \times 64$), whereas SHA-256 uses eight 32-bit variables ($8 \times 32 = 256$ bits)."

### Q3: What is the purpose of message padding in SHA-512?
**Answer**: "Hash functions process data in fixed-size blocks (1024 bits for SHA-512). Since real-world files are rarely exact multiples of 1024 bits, padding ensures every input is formatted into complete 1024-bit blocks. Furthermore, appending a mandatory '1' bit followed by the 128-bit original length prevents length-extension and collision ambiguities between messages of different lengths."

### Q4: Why is the baseline stored in a separate `data/` folder instead of inside the monitored directory?
**Answer**: "If the baseline file (`baseline.json`) were stored inside the monitored folder, creating or modifying the baseline would alter the folder itself, creating an infinite recursion or false 'NEW/MODIFIED' alerts during rescans. Keeping it separate ensures isolation."

### Q5: How do you handle large files without running out of RAM?
**Answer**: "In `sha512_custom.py`, the `SHA512` class supports incremental streaming updates via `.update()`. The function `sha512_file()` reads files in 64 KB binary chunks. The internal engine accumulates bytes in a small 128-byte buffer, processes each 1024-bit block as soon as it is full, and clears the buffer. Memory consumption remains strictly constant ($O(1)$) regardless of whether a file is 10 KB or 10 GB."

### Q6: Can two different files ever have the same SHA-512 hash?
**Answer**: "Theoretically yes (by the Pigeonhole Principle, since input space is infinite and output space is finite at $2^{512}$). However, practically and computationally, finding two such files would require approximately $2^{256}$ operations due to the Birthday Paradox. This exceeds the total computational power of all computers on Earth running for billions of years."

### Q7: What are the $Ch$ and $Maj$ functions?
**Answer**: 
- $Ch(x, y, z) = (x \land y) \oplus (\neg x \land z)$: Choice function. If bit in $x$ is 1, it selects the bit from $y$; otherwise it selects the bit from $z$.
- $Maj(x, y, z) = (x \land y) \oplus (x \land z) \oplus (y \land z)$: Majority function. It outputs 1 if at least two of the three input bits are 1. Both functions provide non-linear bit mixing essential for cryptographic security.

### Q8: What are the round constants $K_t$ and where do they come from?
**Answer**: "There are 80 round constants in SHA-512. They represent the first 64 bits of the fractional parts of the cube roots of the first 80 prime numbers ($2, 3, 5 \dots 409$). They are 'nothing-up-my-sleeve' numbers that eliminate symmetry in the compression rounds."

### Q9: Why use relative paths instead of absolute paths in the baseline?
**Answer**: "Using relative paths ensures that files with identical names stored in different subdirectories (e.g. `docs/readme.txt` vs `src/readme.txt`) do not collide, and allows the project to remain functional even if the parent directory is moved or copied to another drive."

### Q10: How does your GUI stay responsive while hashing large folders?
**Answer**: "We run the baseline and scanning tasks on a background thread using Python's `threading.Thread`. Periodic UI progress updates and completion signals are dispatched back to Tkinter's main event loop using `root.after()`, completely avoiding GUI freezes."

### Q11: How do you detect if a file was renamed?
**Answer**: "In pure file integrity monitoring based on paths, renaming a file appears as two distinct events: the old path is detected as `DELETED`, and the new path is detected as `NEW`. If desired, matching hashes between deleted and new entries could indicate a rename operation."

### Q12: Why is the rotation operator ($\text{ROTR}$) preferred over simple shifts ($\text{SHR}$) in compression rounds?
**Answer**: "Circular rotation preserves information because no bits are lost; every input bit remains in the word and circulates to affect other positions. Simple shifts discard bits off the edge and introduce zeros, which reduces entropy if overused."

### Q13: What is the Merkle–Damgård construction?
**Answer**: "It is an algorithmic design for building collision-resistant cryptographic hash functions from fixed-size one-way compression functions. It breaks the message into equal-sized blocks, sequentially feeds each block along with the previous intermediate hash into the compression function, and outputs the final state."

### Q14: How does SecureWatch handle files with permission errors?
**Answer**: "The `IntegrityMonitor` catches `PermissionError` and `OSError` exceptions gracefully during file access. Instead of crashing, it flags the file with an `ERROR` status, logs the exception details, and allows the scan to complete for all remaining files."

### Q15: What is the difference between SHA-1, SHA-256, and SHA-512?
**Answer**: 
- **SHA-1**: Produces a 160-bit digest using 32-bit words and 80 rounds. Mathematically broken (collisions demonstrated in 2017).
- **SHA-256**: Produces a 256-bit digest using 32-bit words, 512-bit blocks, and 64 rounds. Secure.
- **SHA-512**: Produces a 512-bit digest using 64-bit words, 1024-bit blocks, and 80 rounds. Highest security level in SHA-2.

### Q16: How did you ensure 64-bit arithmetic in Python, which supports arbitrarily large integers?
**Answer**: "Because Python natively supports arbitrary-precision integers, additions and shifts do not automatically overflow at 64 bits. To simulate genuine 64-bit register behavior, we apply a bitmask `x & 0xFFFFFFFFFFFFFFFF` after every addition and rotation, ensuring the value strictly wraps modulo $2^{64}$."

### Q17: Can an attacker modify a file without changing its timestamp?
**Answer**: "Yes. Operating systems provide APIs (such as `os.utime()` in Python) that allow any user or program to reset a file's access and modification timestamps back to any previous date. This is why cryptographic hashing is mandatory for true integrity verification—timestamps alone cannot be trusted."

### Q18: What is the role of the 128-bit length field appended during padding?
**Answer**: "It records the exact bit-length of the original unpadded message. This prevents length-extension attacks and guarantees that messages differing only in their trailing zero padding produce completely different hash digests."

### Q19: What happens if the baseline file itself is corrupted or tampered with?
**Answer**: "Our `BaselineManager` validates the JSON syntax and verifies the presence of required schema keys (`metadata` and `files`). If the file is damaged, it raises a clear descriptive error alerting the user that the baseline is corrupted and must be recreated."

### Q20: What did AI assist with in this project, and what did you personally build?
**Answer**: "AI assisted in architecting the modular layout, cross-referencing NIST FIPS 180-4 reference vectors to pinpoint typographical round constant errors, and drafting edge-case test suites. I personally reviewed, tested, understood, and integrated the algorithms, validated the 64-bit bitwise logic, connected the Tkinter interface, and verified all four file integrity states."

---

*End of Viva Guide. Review this document before entering your evaluation!*
