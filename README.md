# SecureWatch
## SHA-512 Based File Integrity Monitoring System

### Project
Cryptography & Network Security – PBA 6

### Student
Anshul Jain

### Objective
SecureWatch monitors a user-selected folder and detects:
- **Unchanged** files
- **Modified** files
- **New** files
- **Deleted** files

using **SHA-512 based file-integrity verification** implemented from scratch.

---

# Quick Start

> **MAIN FILE TO RUN: `main.py`**

### Step 1 – Extract ZIP
Extract:
```text
SecureWatch_Anshul_Jain_PBA6.zip
```

### Step 2 – Open the project folder
Open the extracted folder:
```text
SecureWatch_Anshul_Jain_PBA6
```

### Step 3 – Verify Python
Recommended: **Python 3.x** (Python 3.9 or higher, with standard Tkinter included).
```powershell
python --version
```

### Step 4 – Run application
Windows (PowerShell / Command Prompt):
```powershell
python main.py
```
If required on your system:
```powershell
py main.py
```
No external `pip install` packages are needed—the application runs purely on the Python 3 Standard Library.

---

# How to Use the Application

### 1. Create Baseline
1. Launch SecureWatch (`python main.py`).
2. Click **Browse Folder...** and select any folder to monitor (for a quick test, you can select the included `Demo_Files/` folder).
3. Click **CREATE BASELINE**.
4. SecureWatch recursively reads every file in binary mode, calculates its digest using the **custom SHA-512 implementation**, and saves the trusted baseline snapshot in `data/baseline.json`.

### 2. Detect Changes
After creating the baseline:
- Leave one file untouched (e.g., `unchanged.txt`).
- Modify the contents of one file (e.g., `modified.txt`).
- Add one new file into the folder.
- Delete one existing file (e.g., `deleted.txt`).

Then return to SecureWatch and click **SCAN FOR CHANGES**.

Result classifications:
```text
UNCHANGED = file exists and SHA-512 hash is unchanged
MODIFIED  = file exists but SHA-512 hash changed
NEW       = file exists now but was absent from baseline
DELETED   = file existed in baseline but is now missing
```

- Double-click any row in the results table to inspect the complete 128-character baseline and current SHA-512 hashes side by side.
- Click **Export Report...** to save the scan summary and file breakdown as a `.txt` or `.csv` report.
- Click **Reset Baseline** (with confirmation) when you want to clear the stored baseline and start fresh.

*(Optional)* You can also use `demo_setup.py` to auto-generate and modify a test folder (`Integrity_Test/`):
```powershell
python demo_setup.py init
python demo_setup.py change
```

---

# SHA-512 Implementation

**SecureWatch uses a custom SHA-512 implementation written from scratch as the main hashing engine.**

- Location: **`sha512_custom.py`**
- Standard: **NIST FIPS PUB 180-4**
- Details: Implements binary conversion, message padding (`0x80` + zero padding + 128-bit bit-length), 64-bit modular arithmetic (`0xFFFFFFFFFFFFFFFF` masking), initial hash values $H^{(0)}$, 80 round constants $K_0 \dots K_{79}$, message schedule expansion ($W_0 \dots W_{79}$), bitwise functions (`ROTR`, `SHR`, `Ch`, `Maj`, $\Sigma_0, \Sigma_1, \sigma_0, \sigma_1$), 80 compression rounds, and 64 KB chunked streaming via `sha512_file()`.
- Python's `hashlib.sha512()` is **NOT** used inside `sha512_custom.py`; it is used **ONLY** as an independent verification oracle in the verification window and automated test suite.

---

# Verify SHA-512

Click **Verify SHA-512...** inside the SecureWatch GUI to test and prove the correctness of the custom implementation.

It computes and compares:
```text
Custom SHA-512  (sha512_custom.py)
        vs
Python hashlib SHA-512  (hashlib.sha512)
```
You can test using built-in NIST vectors (empty string, `"abc"`, boundary lengths), custom text, or any file on disk. The screen displays both complete 128-character digests and confirms **`✓ HASHES MATCH – Custom Scratch SHA-512 Verified Correct!`**.

---

# Running Automated Tests

To verify both the custom SHA-512 math against `hashlib.sha512()` and the full integrity monitoring lifecycle (`UNCHANGED`, `MODIFIED`, `NEW`, `DELETED`), run:

```powershell
python -m unittest discover tests -v
```

*(Note: `test_e2e_demo.py` tests the full demonstration workflow end-to-end and generates temporary demo/report files while verifying the pipeline.)*

---

# Project Structure

```text
SecureWatch_Anshul_Jain_PBA6/
│
├── main.py                     # Main application & Tkinter GUI entry point
├── sha512_custom.py            # Custom SHA-512 implementation from scratch (FIPS 180-4)
├── integrity_monitor.py        # Recursive folder scanning & 4-state comparison engine
├── baseline_manager.py         # Persistent JSON baseline storage & retrieval
├── report_generator.py         # Formatted TXT and CSV integrity report export
├── demo_setup.py               # Optional demonstration folder setup helper
│
├── requirements.txt            # Dependency info (Python 3 Standard Library only)
├── README.md                   # Quick start & project documentation
├── VIVA_GUIDE.md               # Cryptography theory & viva Q&A reference
│
├── tests/
│   ├── test_sha512.py          # Custom SHA-512 vs hashlib.sha512 verification tests
│   ├── test_integrity_monitor.py # Baseline & change detection lifecycle tests
│   └── test_e2e_demo.py        # End-to-end demonstration workflow test
│
├── data/                       # Created/used at runtime to store baseline.json
│
└── Demo_Files/                 # Optional harmless sample files for quick manual testing
    ├── unchanged.txt
    ├── modified.txt
    ├── deleted.txt
    └── sample.txt
```
