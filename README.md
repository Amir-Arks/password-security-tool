# 🔐 Password Security Tool

A comprehensive **Password Strength Analyzer & Generator** written in Python. Analyse any password for weaknesses, generate cryptographically secure passwords or memorable passphrases, and optionally check if a password has been exposed in a known data breach.

---

## ✨ Features

| Feature | Description |
|---|---|
| **Strength Analysis** | Scores passwords 0–100 with detailed feedback |
| **Entropy Calculation** | Measures true randomness in bits |
| **Crack Time Estimate** | Estimates time to crack against a GPU cluster |
| **Breach Check** | Queries [HaveIBeenPwned](https://haveibeenpwned.com) via k-anonymity API |
| **Password Generator** | Cryptographically secure random passwords |
| **Passphrase Generator** | Human-readable multi-word passphrases |
| **Batch Generation** | Generate multiple passwords at once |
| **Interactive CLI** | Easy-to-use terminal interface |

---

## 🚀 Quick Start

### 1. Clone the repository
```bash
git clone https://github.com/YOUR_USERNAME/password-security-tool.git
cd password-security-tool
```

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Run the interactive CLI
```bash
python cli.py
```

---

## 🖥️ Usage

### Interactive CLI

```
╔══════════════════════════════════╗
║   🔐  PASSWORD SECURITY TOOL     ║
╚══════════════════════════════════╝
  1. Analyse a password
  2. Generate a secure password
  3. Generate a passphrase
  4. Generate a batch of passwords
  5. Exit
```

### Use as a Python library

```python
from password_tool import PasswordAnalyzer, PasswordGenerator

# Analyse a password
analyzer = PasswordAnalyzer()
report = analyzer.analyse("MyP@ssw0rd!", check_breach=True)

print(f"Score     : {report.score}/100")
print(f"Level     : {report.level}")
print(f"Entropy   : {report.entropy_bits} bits")
print(f"Crack time: {report.crack_time_estimate}")
print(f"Issues    : {report.issues}")

# Generate a secure password
gen = PasswordGenerator()
password = gen.generate(length=20, exclude_ambiguous=True)
print(f"Password  : {password}")

# Generate a passphrase
phrase = gen.generate_passphrase(num_words=4, separator="-")
print(f"Passphrase: {phrase}")  # e.g. Dragon-River-Summit-42

# Generate a batch
batch = gen.generate_batch(count=5, length=16)
for p in batch:
    print(p)
```

---

## 📊 Strength Scoring

| Score | Level | Description |
|---|---|---|
| 0–29 | 🔴 Weak | Easily cracked; change immediately |
| 30–54 | 🟡 Fair | Some protection; improvements needed |
| 55–74 | 🟢 Strong | Good password for most uses |
| 75–100 | 🔵 Very Strong | Excellent; highly resistant to attack |

### What the analyser checks

- ✅ Length (12+ recommended, 16+ ideal)
- ✅ Uppercase letters present
- ✅ Lowercase letters present
- ✅ Digits present
- ✅ Special characters present
- ✅ Not a commonly used password
- ✅ No repeated character sequences (e.g. `aaa`)
- ✅ No sequential patterns (e.g. `123`, `abc`)
- ✅ No keyboard walk patterns (e.g. `qwerty`)
- ✅ Shannon entropy in bits
- ✅ Estimated GPU-cluster crack time
- ✅ HaveIBeenPwned breach database check *(optional)*

---

## 🔒 Security Notes

- Passwords are **never stored or transmitted** (except the anonymised breach check).
- The breach check uses the **k-anonymity model**: only the first 5 hex characters of the SHA-1 hash are sent to the API — your real password never leaves your machine.
- Password generation uses Python's `secrets` module, which is backed by the OS CSPRNG (`/dev/urandom` on Unix).

---

## 🧪 Running Tests

```bash
pytest tests.py -v
```

---

## 📁 Project Structure

```
password-security-tool/
├── password_tool.py   # Core library (analyzer + generator)
├── cli.py             # Interactive command-line interface
├── tests.py           # Unit tests (pytest)
├── requirements.txt   # Python dependencies
└── README.md          # This file
```

---

## 📄 License

MIT License — free to use, modify, and distribute.
