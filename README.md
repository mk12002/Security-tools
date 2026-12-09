# 🛡️ Security Tools Portfolio

> **"Why should you hire me as a security engineer?"**

This repository contains **33 security tools** that simulate real-world application, cloud, supply-chain and infrastructure security assessments. Each tool is a single-file Python CLI, explainable in an interview, and grounded in real AppSec, cloud and Blue Team work, including the 2024-2026 threats: software supply chain, CI/CD compromise, leaked AI-provider keys and prompt injection.

**The focus is on:**
- 🔍 Detection over exploitation
- 🗣️ Clear explanations for developers and stakeholders
- 🛡️ Defense-aware testing with low false-positive oracles
- ⚙️ Engineering discipline: tests, CI, SARIF/JSON output and exit codes for pipelines

---

## 🎯 Security Domains Covered

| Domain | Tools | Story |
|--------|-------|-------|
| **🔐 Identity & Access** | JWT Analyzer, Rate Limit Simulator, Auth Flow Tester, Password Analyzer, Password Generator, Password Manager, Login MFA Demo | "I understand auth end-to-end: implementation, abuse and defense." |
| **🌐 Web Application Security** | Web Scanner, Input Fuzzer, File Upload Tester, Headers Checker, Cookie Analyzer, Phishing Detector, SSL Checker | "I test modern web apps the way AppSec teams do." |
| **☁️ Cloud & Infrastructure** | S3 Bucket Checker, SSRF Tester, Port Scanner, Subdomain Scanner, Vulnerability Scanner, **IaC Scanner**, **Email Security Checker** | "I understand cloud-native and network attack surfaces, and catch misconfigurations before deploy." |
| **📦 Supply Chain & DevSecOps** *(new)* | **Secrets Scanner**, **Dependency Auditor (SCA + SBOM)**, **GitHub Actions Auditor** | "I secure the pipeline that builds the software, not just the software." |
| **🤖 AI / LLM Security** *(new)* | **LLM Prompt-Injection Tester** | "I can test LLM features against the OWASP LLM Top 10." |
| **🛡️ Defensive / Blue Team** | Log Analyzer, Simple IDS, HTTP Flow Visualizer, Keylogger Detector, Directory Brute Force Detector | "I think like a defender, not just an attacker." |
| **🔒 Cryptography** | Caesar Cipher, File Encryption (streaming AEAD), RSA Key Generator + Weak-Key Auditor | "I understand cryptographic primitives and how real deployments break them." |

---

## 📂 Repository Structure

Each folder holds one security problem domain. Each tool:
- Has a **README** with problem statement, threat model, features, usage, detection logic, exit codes, limitations and references
- Is **CLI-based** with `argparse`, JSON output and meaningful exit codes for CI
- **Explains detection logic** in comments (why, not just what)
- States its **limitations** honestly

```
Security-tools/
├── auth-flow-testing/              Auth Flow Tester (fixation, logout replay, enumeration)
├── caesar-cipher/                  Caesar Cipher + chi-squared cryptanalysis
├── cicd-auditor/                   GitHub Actions workflow security auditor        [new]
├── cloud-misconfig/                Cloud Bucket Exposure Checker (AWS/GCS/Azure)
├── cookie-security/                Cookie Security Analyzer
├── dependency-auditor/             SCA: OSV + KEV/EPSS, typosquats, CycloneDX SBOM  [new]
├── directory-bruteforce-detector/  Dir Brute Force Detector (incl. distributed scans)
├── email-security/                 SPF/DKIM/DMARC/MTA-STS/TLS-RPT/BIMI checker      [new]
├── file-encryption/                Streaming authenticated file encryption (STENC v2)
├── file-upload-testing/            File Upload Vulnerability Tester
├── headers-hardening/              Security Headers + CSP Evaluator
├── http-visibility/                HTTP Flow Visualizer (redirects, cookies, OAuth)
├── iac-scanner/                    Dockerfile/compose/Kubernetes/Terraform/IAM      [new]
├── input-fuzzing/                  Input Fuzzer (XSS, SQLi, SSTI, CMDi, traversal, NoSQL)
├── intrusion-detection/            Simple IDS (signature + anomaly + MITRE ATT&CK)
├── jwt-analysis/                   JWT/JWE Analyzer
├── keylogger-detector/             Keylogger Detector (PE imports, persistence, /dev/input)
├── llm-security/                   LLM prompt-injection tester (OWASP LLM Top 10)   [new]
├── log-analysis/                   Auth log analyzer (SSH, Windows, CloudTrail)
├── login-mfa-demo/                 Reference login system with TOTP MFA
├── password-generator/             CSPRNG Password Generator with exact entropy
├── password-manager/               Encrypted Password Vault
├── password-security/              Password Strength + Hash Analyzer
├── phishing-detector/              Phishing URL Detector
├── port-scanner/                   Multi-threaded TCP Port Scanner + Banner Grabbing
├── rate-limiting/                  Rate Limit / Brute Force Simulator
├── rsa-keygen/                     RSA Key Generator + Weak-Key Auditor
├── secrets-scanner/                Secrets in files and git history, SARIF          [new]
├── ssl-checker/                    SSL/TLS Certificate Checker + Grade Rating
├── ssrf-testing/                   SSRF Detection Tester
├── subdomain-scanner/              Subdomain Scanner + Takeover Detection
├── vuln-scanner/                   Vulnerability Scanner (exact CVE ranges, KEV/EPSS)
├── web-scanner/                    Web Security Scanner (headers, CORS, exposed files)
├── tests/                          pytest suite + deliberately vulnerable local app
├── docs/                           Architecture, concepts and interview playbook
└── .github/workflows/ci.yml        CI: tests on Linux/Windows + self-scan
```

---

## 🧰 Tools Overview

| # | Tool | Key Features | Zero-Dep |
|---|------|-------------|----------|
| 01 | **Log Analyzer** | SSH (classic + RFC 3339, all auth methods), Windows 4624/4625, CloudTrail ConsoleLogin; brute force, spraying, stuffing, ML; MITRE IDs; iptables/nft/ufw block rules | ✅ |
| 02 | **Web Scanner** | Headers, exact cookie parsing, active CORS tests, exposed files with soft-404 control, security.txt | ✅ |
| 03 | **JWT Analyzer** | alg=none/confusion, jku/jwk/x5u/kid injection, JWE, psychic signatures, offline weak-HMAC cracking, RS* verification with JWKS | ✅ |
| 04 | **S3 Checker** | AWS/GCS/Azure anonymous checks, opt-in write test with cleanup, authenticated boto3 audit, permutations | ✅ (boto3 optional) |
| 05 | **Input Fuzzer** | Oracle-based XSS (context-aware), SQLi (error/boolean/confirmed time), SSTI, CMDi, traversal, NoSQL | ✅ |
| 06 | **Rate Limit Simulator** | Synthetic attempts, baseline comparison, RateLimit headers, client-IP header bypass tests | ✅ |
| 07 | **HTTP Flow Visualizer** | Hop-by-hop redirects, scoped cookie jar, meta/JS redirects, OAuth state/PKCE checks, open-redirect tester | ✅ |
| 08 | **Cookie Analyzer** | Cookies on every redirect hop, prefixes, SameSite=None rules, CHIPS, entropy, JWT values, offline mode | ✅ |
| 09 | **Password Analyzer** | Pattern-aware entropy, NIST 800-63B-4 advice, HIBP k-anonymity, 2025 GPU speeds, scrypt/PBKDF2 demo | ✅ |
| 10 | **Simple IDS** | Decoded signatures incl. Log4Shell, SSRF, XXE, SSTI; windowed brute force; custom rules; anomaly engine | ✅ |
| 11 | **Upload Tester** | 30 vectors, benign execution markers, retrieval verification, EICAR, RTLO | ✅ |
| 12 | **SSRF Tester** | Failure controls, metadata for 8 clouds + K8s, parser confusion, OOB callbacks, redirector | ✅ |
| 13 | **Auth Flow Tester** | Fixation, logout verified by replay, enumeration (body/status/timing), cookie flags, entropy | ✅ |
| 14 | **Headers Checker** | CSP evaluator (nonces, strict-dynamic, gadget hosts), HSTS preload, A+ to F, CI gate | ✅ |
| 15 | **Caesar Cipher** | Encrypt/decrypt, brute force, chi-squared shift inference, file/stdin input | ✅ |
| 16 | **File Encryption** | scrypt + HKDF, AES-256-GCM or CTR+HMAC, STREAM chunking, atomic output, v1 migration | ✅ (cryptography optional) |
| 17 | **RSA Key Generator** | FIPS 186-5 generation, PSS self-test, OpenSSH output, ROCA/Fermat/shared-prime audit | ✅ |
| 18 | **Password Generator** | Exact entropy, EFF wordlists, honest pronounceable mode, NIST length guidance | ✅ |
| 19 | **Password Manager** | Whole-vault AEAD, scrypt + HKDF, health + HIBP, TOTP, CSV import, v1 migration | ✅ |
| 20 | **Login MFA Demo** | scrypt/Argon2id, NIST policy, TOTP replay protection, recovery codes, hashed sessions | ✅ (Flask optional) |
| 21 | **Keylogger Detector** | PE import-table capability scan, Winlogon/Run persistence, Linux /dev/input + ld.so.preload | ✅ |
| 22 | **Port Scanner** | nmap top-100, cloud-native preset, accurate states, TLS banners with SNI, IPv6/CIDR | ✅ |
| 23 | **SSL Checker** | Raw DER parsing, protocol probing, SC-081 lifetime rules, CT/OCSP, grade A-F | ✅ |
| 24 | **Phishing Detector** | Mixed-script/IDN homoglyphs, registered-domain brand matching, file-like TLDs, RDAP age | ✅ |
| 25 | **Dir Brute Force Detector** | Sliding windows, distributed /24 scans, secret-file exposure (CRITICAL), real parse rate | ✅ |
| 26 | **Subdomain Scanner** | Own DNS client, wildcard filtering, Certificate Transparency, takeover detection | ✅ |
| 27 | **Vulnerability Scanner** | Exact CVE version ranges, protocol-confirmed exposures, NVD + KEV + EPSS | ✅ |
| 28 | **Secrets Scanner** *(new)* | ~40 provider rules incl. AI keys, entropy-gated generic rule, git history, pre-commit, baseline, SARIF | ✅ |
| 29 | **Dependency Auditor** *(new)* | 12 lockfile formats, OSV vulns + malicious packages, KEV/EPSS, typosquats, CycloneDX 1.6 SBOM | ✅ |
| 30 | **IaC Scanner** *(new)* | Dockerfile, compose, Kubernetes PSS + RBAC, Terraform AWS/GCP/Azure, IAM privilege escalation, SARIF | ✅ (PyYAML for YAML) |
| 31 | **GitHub Actions Auditor** *(new)* | Pwn requests, script injection, SHA pinning, known-compromised actions, token permissions | PyYAML required |
| 32 | **Email Security Checker** *(new)* | SPF lookup counting, DMARC, DKIM key sizes, MTA-STS, TLS-RPT, BIMI, DNSSEC, STARTTLS | ✅ |
| 33 | **LLM Injection Tester** *(new)* | 18 OWASP-LLM probes, deterministic token/derived/canary oracles, indirect injection, exfil detection | ✅ |

---

## 🚀 Quick Start

All tools are single-file Python 3.11+ scripts with **zero mandatory external dependencies** (the GitHub Actions auditor needs PyYAML).

```bash
git clone https://github.com/YOUR_USERNAME/security-tools-portfolio.git
cd security-tools-portfolio

# Supply chain / DevSecOps
python secrets-scanner/secrets_scanner.py --path . --git-history
python dependency-auditor/dependency_auditor.py --path . --enrich --sbom sbom.cdx.json
python iac-scanner/iac_scanner.py --path .
python cicd-auditor/gha_auditor.py --path .

# Recon and posture
python email-security/email_security_checker.py --domain example.com
python ssl-checker/ssl_checker.py --domain example.com
python headers-hardening/headers_checker.py --url https://example.com

# Blue team
python log-analysis/log_analyzer.py --generate-sample sample.log
python log-analysis/log_analyzer.py --logfile sample.log --recommend-blocks

# Passwords and crypto
python password-security/password_analyzer.py            # prompts, nothing in shell history
python password-generator/password_generator.py --mode passphrase
python login-mfa-demo/login_mfa_demo.py --mode demo
```

**Optional dependencies:**
```bash
pip install pyyaml          # Kubernetes/compose (IaC scanner), GitHub Actions auditor
pip install cryptography    # AES-GCM + constant-time crypto (file encryption, password manager)
pip install scikit-learn    # ML anomaly detection (log analyzer, IDS)
pip install boto3           # authenticated S3 audit
pip install flask argon2-cffi bcrypt
```

### Practising safely

`tests/vuln_app.py` is a deliberately vulnerable app that binds to **127.0.0.1 only**. It includes session fixation, XSS, SQL errors, SSTI, SSRF to simulated metadata, open redirect, CORS, BOLA and a naive LLM chat endpoint. Point the active tools at it instead of real systems:

```bash
python tests/vuln_app.py 8099
python input-fuzzing/input_fuzzer.py --url "http://127.0.0.1:8099/search" --param q
python llm-security/llm_injection_tester.py --url http://127.0.0.1:8099/chat \
    --response-path reply --canary sb-7781
```

---

## ✅ Testing and CI

```bash
pip install pytest pyyaml
python -m pytest tests -q
```

- `tests/test_offline.py`: unit tests for detection logic (entropy maths, parsers, signatures, rule engines, oracles)
- `tests/test_integration.py`: end-to-end runs against `vuln_app` on localhost; no internet needed
- `.github/workflows/ci.yml`: runs the suite on Ubuntu and Windows (Python 3.11 and 3.13), then **dogfoods** the repo's own secrets scanner (working tree + full history) and GitHub Actions auditor. Actions are pinned to commit SHAs and the token is read-only.

Pipeline-friendly tools return a non-zero exit code on findings (`--fail-on` where available) and several emit SARIF 2.1.0 for GitHub code scanning (`secrets-scanner`, `iac-scanner`, `cicd-auditor`).

---

## 🆕 Changelog: v2 (December 2026)

**New tools:** secrets scanner, dependency auditor (SCA/SBOM), IaC scanner, GitHub Actions auditor, email security checker and LLM prompt-injection tester. These cover the gaps that matter most today: supply chain, CI/CD, cloud misconfiguration, email spoofing and AI features.

**Every existing tool was reviewed and upgraded.** Highlights (details in each tool's README, "What changed in v2"):
- **Correctness bugs fixed:**
  - auth-flow tester silently tested nothing in v1, because a TypeError was swallowed
  - ssl-checker reported blank certificates for every host
  - log-analyzer sorted block recommendations alphabetically
  - dir-bruteforce detector ignored `--window`
  - rsa-keygen used a predictable PRNG
- **Fewer false positives:**
  - vuln-scanner matches exact CVE version ranges
  - the IDS no longer flags every `&` or apostrophe
  - the fuzzer uses computed-marker oracles
  - the cookie analyzer stops merging Set-Cookie headers
- **Up to date with current standards:**
  - NIST SP 800-63B-4 password rules
  - CA/B Forum SC-081 certificate lifetimes
  - NIST IR 8547 post-quantum timeline
  - RFC 8725/9700
  - OWASP 2025 password-storage parameters
  - CISA KEV + EPSS prioritisation
  - WMIC removal on Windows 11
- **Stronger cryptography:**
  - streaming AEAD file encryption (STREAM)
  - whole-vault AEAD password manager
  - TOTP replay protection
  - hashed session tokens
- **Better engineering:**
  - `.gitignore`, so `__pycache__` is no longer tracked
  - Markdown READMEs that were saved as `.py` renamed to `.md`
  - pytest suite and CI
  - ASCII-safe output on Windows consoles

---

## 🎓 Interview Positioning

### "Tell me about a security project you built."

> "I built and maintain 33 security tools covering AppSec, cloud, supply chain, CI/CD, AI/LLM security, cryptography, identity and blue-team operations. They're built like internal tooling at a security team: CLI-driven, tested in CI against a local vulnerable app, with SARIF and exit codes for pipelines and documented limitations. For example, the dependency auditor merges GHSA/PYSEC/CVE aliases from OSV and ranks fixes by CISA KEV and EPSS instead of raw CVSS."

### "How do you think about false positives?"

> "Every active tool uses an oracle, not a guess. The fuzzer and upload tester only report execution when a computed marker like 1337*7331 comes back. The LLM tester asks the model to compute a value that can't come from echoing input. The SSRF tester compares against two failure controls. And the vuln scanner only reports a CVE when product *and* version fall inside the advisory range."

### "What's critical in security today?"

> "Supply chain and CI/CD. The tj-actions compromise in 2025 leaked secrets from thousands of repos, and only SHA-pinned workflows were safe. My GitHub Actions auditor flags exactly that, plus pwn-request and script-injection patterns, and this repo's own CI is pinned and self-scanned."

### "Do you understand defense, not just offense?"

> "The log analyzer normalises SSH, Windows and CloudTrail events with MITRE IDs. The IDS decodes payloads before matching and prioritises attacks that got a 2xx. The keylogger detector reads PE import tables instead of trusting process names."

### "Do you understand cryptography?"

> "I implemented AES, RSA key generation with FIPS 186-5 checks, TOTP and HKDF, and I can explain why the file encryptor uses the STREAM construction: chunk reordering and truncation must fail authentication. I'm also clear that hand-written crypto is for learning; the tools prefer the `cryptography` library when it's installed."

---

## 📝 Design Principles

1. **Detection over exploitation**: tools prove a risk exists and stop before changing the target's state
2. **Explain the "why"**: comments explain security reasoning, not just code mechanics
3. **Production patterns**: argparse CLI, JSON/SARIF output, exit codes, dataclasses, tests
4. **Interview-ready**: each tool can be explained in 2-3 minutes with threat model and limitations
5. **No mandatory dependencies**: core functionality runs on the Python standard library; optional packages are imported lazily
6. **Honest limitations**: every README says what the tool cannot detect

---

## 📜 License

This portfolio is for educational and professional demonstration purposes.
Use the active tools only against systems you own or are explicitly authorised to test.
