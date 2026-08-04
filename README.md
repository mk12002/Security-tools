# 🛡️ Security Tools Portfolio

> **"Why should you hire me as a security engineer?"**

This repository contains **27 production-quality security tools** I built to simulate real-world application and infrastructure security assessments. Each tool is CLI-based, interview-explainable, and grounded in real AppSec & Blue Team scenarios.

**The focus is on:**
- 🔍 Detection over exploitation
- 🗣️ Clear explainability to developers and stakeholders
- 🛡️ Defense-aware testing
- ⚙️ Engineering discipline (modular code, clean outputs, documentation)

---

## 🎯 Security Domains Covered

| Domain | Tools | Story |
|--------|-------|-------|
| **🔐 Identity & Access** | JWT Analyzer, Rate Limit Simulator, Auth Flow Tester, Password Analyzer, Password Generator, Password Manager, Login MFA Demo | "I understand auth end-to-end — implementation, abuse, and defense." |
| **🌐 Web Application Security** | Web Scanner, Input Fuzzer, File Upload Tester, Headers Checker, Cookie Analyzer, Phishing Detector, SSL Checker | "I test modern web apps the way AppSec teams do." |
| **☁️ Cloud & Infrastructure** | S3 Bucket Checker, SSRF Tester, Port Scanner, Subdomain Scanner, Vulnerability Scanner | "I understand cloud-native and network attack surfaces." |
| **🛡️ Defensive / Blue Team** | Log Analyzer, Simple IDS, HTTP Flow Visualizer, Keylogger Detector, Directory Brute Force Detector | "I think like a defender, not just an attacker." |
| **🔒 Cryptography & Encryption** | Caesar Cipher, File Encryption (AES-256), RSA Key Pair Generator | "I understand cryptographic primitives and their real-world applications." |

---

## 📂 Repository Structure

Each folder = one security problem domain. Each tool:
- Has a **README** with problem statement, threat model, detection logic, and interview talking points
- Is **CLI-based** with `argparse` for professional usage
- **Explains detection logic** in comments (why, not just what)
- Includes **sample output** and **limitations**

```
Security-tools/
├── auth-flow-testing/              Auth Flow Tester (fixation, reuse, invalidation)
├── caesar-cipher/                  Classical Caesar Cipher (encrypt/decrypt/brute-force)
├── cloud-misconfig/                Cloud Bucket Exposure Checker (AWS/GCS/Azure)
├── cookie-security/                Cookie Security Analyzer
├── directory-bruteforce-detector/  Dir Brute Force Detector (Gobuster/Dirbuster defense)
├── file-encryption/                AES-256-CBC + Fernet File Encryptor
├── file-upload-testing/            File Upload Vulnerability Tester
├── headers-hardening/              Security Headers Hardening Checker
├── http-visibility/                HTTP Flow Visualizer (redirects, cookies)
├── input-fuzzing/                  Input Fuzzer (SQLi, XSS, SSTI, CMDi, path traversal)
├── intrusion-detection/            Simple IDS (signature + anomaly + MITRE ATT&CK)
├── jwt-analysis/                   JWT Token Analyzer
├── keylogger-detector/             Keylogger Detector (process, registry, hooks, files)
├── log-analysis/                   Log Analyzer + Anomaly Detection + IP Block Recs
├── login-mfa-demo/                 Login System with MFA (TOTP from scratch)
├── password-generator/             Cryptographically Secure Password Generator
├── password-manager/               Encrypted Password Vault (AES-256 + PBKDF2)
├── password-security/              Password Strength + Hash Analyzer
├── phishing-detector/              Phishing URL Detector (17+ heuristic signals)
├── port-scanner/                   Multi-threaded TCP Port Scanner + Banner Grabbing
├── rate-limiting/                  Rate Limit / Brute Force Simulator
├── rsa-keygen/                     RSA Key Pair Generator (pure Python)
├── ssl-checker/                    SSL/TLS Certificate Checker + Grade Rating
├── ssrf-testing/                   SSRF Detection Tester
├── subdomain-scanner/              DNS Subdomain Brute-Force Scanner
├── vuln-scanner/                   Vulnerability Scanner + CVE Lookup
├── web-scanner/                    Web Security Scanner (headers, XSS, CORS)
└── README.md                       ← You are here
```

---

## 🧰 Tools Overview

| # | Tool | Key Features | Zero-Dep |
|---|------|-------------|----------|
| 01 | **Log Analyzer** | Brute-force, password spray, credential stuffing, SSH-specific detection, ML anomaly, IP block recommendations | ✅ |
| 02 | **Web Scanner** | HTTPS/TLS, 6 security headers, weak CSP, CORS misconfiguration, XSS reflection | ✅ |
| 03 | **JWT Analyzer** | alg=none, HS/RS confusion, jku/jwk injection, lifetime analysis, sensitive data scan | ✅ |
| 04 | **S3 Checker** | AWS/GCS/Azure, LIST/READ/WRITE/ACL, static hosting, batch mode | ✅ |
| 05 | **Input Fuzzer** | 7 payload categories (50+ payloads), SQL error signatures, SSTI, DOM XSS, timing anomaly, WAF detection | ✅ |
| 06 | **Rate Limit Simulator** | Form + JSON, success detection, Retry-After parsing, safety cap | ✅ |
| 07 | **HTTP Flow Visualizer** | Redirect chain, cookie jar tracking, cookie change detection, colorized output | ✅ |
| 08 | **Cookie Analyzer** | Per-cookie parsing, SameSite/Secure/HttpOnly, __Host- prefix, domain scope, lifetime | ✅ |
| 09 | **Password Analyzer** | Entropy estimation, crack time, bcrypt demo, pattern detection, visual meter, improvement suggestions | ✅ |
| 10 | **Simple IDS** | Signature rules + anomaly (z-score/ML), MITRE ATT&CK mapping, sample log generator | ✅ |
| 11 | **Upload Tester** | 12 attack vectors (dual ext, polyglot, .htaccess, SVG XSS), response analysis | ✅ |
| 12 | **SSRF Tester** | 14 payloads (bypass encodings), metadata keyword detection, multi-signal analysis | ✅ |
| 13 | **Auth Flow Tester** | Session fixation, token reuse, missing invalidation, post-logout access, entropy check | ✅ |
| 14 | **Headers Checker** | 10 headers, weak-value analysis, letter grade A–F, info leakage detection | ✅ |
| 15 | **Caesar Cipher** | Encrypt/decrypt, shift selection, brute-force all 26 keys, frequency analysis | ✅ |
| 16 | **File Encryption** | AES-256-CBC (pure Python), Fernet authenticated encryption, key generation | ✅ |
| 17 | **RSA Key Generator** | RSA key generation, PEM export, configurable key sizes, Miller-Rabin primality | ✅ |
| 18 | **Password Generator** | Random/passphrase/pronounceable modes, entropy scoring, crack time estimates | ✅ |
| 19 | **Password Manager** | AES-256 encrypted vault, PBKDF2 key derivation, CRUD, search, health check | ✅ |
| 20 | **Login MFA Demo** | PBKDF2 hashing, TOTP (RFC 6238), account lockout, session tokens, Flask web mode | ✅ |
| 21 | **Keylogger Detector** | Process scanning (50+ signatures), registry/startup, keyboard hooks, file analysis | ✅ |
| 22 | **Port Scanner** | TCP connect, banner grabbing, 80+ well-known ports, presets, OS hints, multi-threaded | ✅ |
| 23 | **SSL Checker** | Expiry check, chain validation, weak cipher detection, SAN extraction, grade A–F | ✅ |
| 24 | **Phishing Detector** | 17+ heuristic signals, brand impersonation, homoglyph detection, risk scoring 0–100 | ✅ |
| 25 | **Dir Brute Force Detector** | Apache/Nginx log parsing, 404/403 flood detection, scanner UA detection, sample generator | ✅ |
| 26 | **Subdomain Scanner** | DNS brute-force, 150+ built-in prefixes, wildcard detection, multi-threaded | ✅ |
| 27 | **Vulnerability Scanner** | Port scan + service detection + 15 CVE entries + risk rating + remediation | ✅ |

---

## 🚀 Quick Start

All tools are single-file Python scripts with **zero mandatory external dependencies**.

```bash
# Clone the repo
git clone https://github.com/YOUR_USERNAME/security-tools-portfolio.git
cd security-tools-portfolio

# Run any tool
python password-security/password_analyzer.py --password "MyP@ss123"
python caesar-cipher/caesar_cipher.py --mode encrypt --text "HELLO" --shift 3
python port-scanner/port_scanner.py --target example.com --preset common
python login-mfa-demo/login_mfa_demo.py --mode demo
python phishing-detector/phishing_detector.py --url "http://paypal-login.tk/verify"
python log-analysis/log_analyzer.py --generate-sample sample.log
python log-analysis/log_analyzer.py --logfile sample.log --recommend-blocks
```

**Optional dependencies** (for ML features and web modes):
```bash
pip install scikit-learn bcrypt flask
```

---

## 🎓 Interview Positioning

### "Tell me about a security project you built."

> "I built a portfolio of 27 security assessment tools covering AppSec, cloud security, cryptography, identity, and blue team operations. Each tool is designed the way I'd build internal tooling at a security team — modular, CLI-driven, with clear detection logic and limitations documented. For example, my IDS uses both signature rules with MITRE ATT&CK mapping and statistical anomaly detection, which mirrors how real SOC tooling works."

### "How do you think about false positives?"

> "Every tool I built includes a 'Limitations' section because I believe responsible security testing means understanding what you CAN'T detect. My SSRF tester uses baseline comparison to reduce false positives — timing deltas are only meaningful relative to a known-safe request."

### "Do you understand defense, not just offense?"

> "Absolutely. My Log Analyzer, IDS, Keylogger Detector, and Directory Brute Force Detector are purely defensive tools. My Headers Checker doesn't just flag missing headers — it grades the existing values and explains WHY weak CSP with unsafe-inline defeats the purpose. I always include remediation advice because findings without fixes aren't useful."

### "Do you understand cryptography?"

> "I implemented AES-256-CBC, Fernet authenticated encryption, RSA key generation, TOTP (RFC 6238), and PBKDF2 key derivation all from scratch using only Python's standard library. My password manager uses the same vault architecture as KeePass and Bitwarden — encrypted at rest with a master password."

---

## 📝 Design Principles

1. **Detection over exploitation** — Tools identify risks; they don't weaponize them
2. **Explain the "why"** — Comments explain security reasoning, not just code mechanics
3. **Production patterns** — argparse CLI, JSON output, error handling, dataclasses
4. **Interview-ready** — Each tool can be explained in 2-3 minutes with threat model + limitations
5. **No external dependencies** — Core functionality works with Python stdlib only
6. **Educational value** — Every algorithm includes docstrings explaining why it exists and how it works

---

## 📜 License

This portfolio is for educational and professional demonstration purposes.
Tools are detection-only and should only be used against systems you own or have authorization to test.
