# CYB333 Password Security Analyzer

An enterprise-grade security automation utility designed to evaluate password integrity combining **local heuristic analysis**, **dictionary pattern entry checks**, and **live automated threat intelligence**.

## Project Objectives & Features
- **Local Corporate Policy Evaluation:** Uses Regular Expressions (RegEx) to immediately track password layout requirements (length boundaries, uppercase/lowercase splits, numbers, and symbols).
- **Contextual Pattern Analysis:** Leverages the industry-standard `zxcvbn` library to evaluate password complexity, identifying keyboard sequences, dates, and common dictionary combinations.
- **Zero-Knowledge Threat Intelligence:** Queries the HaveIBeenPwned API using a **k-Anonymity security framework** to look up credential breach counts without ever exposing the raw password over the wire.
- **Automation Bonus (Batch Mode):** Contains a command-line engine to parse text lists of passwords concurrently, exporting analysis logs into a structured CSV database spreadsheet.
- **Secure Input Masking:** Employs hidden terminal character buffers to shield plain text visibility from shoulder-surfing leaks.

---

## Technical Security Model: k-Anonymity
To preserve user data privacy:
1. The plaintext password string is compiled into a **SHA-1 hash** entirely locally.
2. The hash string splits into a **5-character prefix** and a matching suffix.
3. Only the **5-character prefix** travels across the network to the threat intelligence servers.
4. The server yields a payload of all matched suffix results. 
5. The local engine executes the structural match in isolation. **Your actual data never leaves your MacBook.**

---

## Folder Architecture
```text
cyb333-password-analyzer/
├── .venv/                 # Virtual developer runtime sandbox
├── .gitignore             # Tracking exceptions blueprint 
├── main.py                # Command Line Interface execution engine
├── strength_checker.py    # Local policy complexity engine
├── breach_lookup.py       # Threat Intel API gateway module
├── test_analyzer.py       # Automated programmatic validation suite
└── README.md              # System specification logs
```

---

## Installation & Setup Instructions

### Prerequisites
- Python 3.8 or higher installed on your system.

### 1. Initialize Project Sandbox
Navigate to your root path inside your MacBook terminal and boot up an isolated execution model:
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 2. Install Project Dependencies
Run `pip` to pull in the external modules tracking communication and strength scoring structures:
```bash
pip install requests zxcvbn
```

---

## Runtime Usage Matrix

### Mode A: Interactive Desktop Scanner
Launch the runtime shell interpreter directly to process human interactions:
```bash
python3 main.py
```
*Note: Input typing indicators will stay completely masked on screen for shoulder-surfing safety.*

### Mode B: Bulk Security Audit Execution (Batch Mode)
Feed an automated text target directly into the engine parameters using the `--file` flag:
```bash
python3 main.py --file passwords.txt
```
The application will automatically log its data records out to an export tracking document named `password_audit_report.csv`.

### Mode C: Automated Structural Validation (Unit Tests)
Execute test-driven verification constraints over your metric logic parameters:
```bash
python3 test_analyzer.py
```
---
## Sensitive Keys & API Tokens
**Zero Key Requirement:** This security utility interfaces exclusively with public open-access endpoints using a zero-key anonymity framework. No authorization secrets or API key configs are embedded anywhere inside this repository structure.
