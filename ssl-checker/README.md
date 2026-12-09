# SSL/TLS Certificate & Configuration Checker

> `ssl-checker/ssl_checker.py` - Updated in v2

## Problem
Expired or weak certificates and legacy protocols are common external findings. CA/B Forum Ballot SC-081 caps public certificate lifetime at 200 days from 15 March 2026 (100 days in 2027, 47 days in 2029), so automation is mandatory.

## Threat model
Interception via legacy protocols, outages from expiry, mis-issued certs.

## What it does
- Raw DER parsing (v1 read an empty dict with verification off, so every field was blank)
- Key type/size, hostname/SAN incl. wildcards, chain errors
- Per-version probing TLS 1.0-1.3; forward secrecy
- CT SCTs, OCSP/CRL, Must-Staple; SC-081 lifetime checks
- A-F grade; `--fail-under` for CI

## Usage
```bash
python ssl_checker.py --domain example.com
python ssl_checker.py --domains hosts.txt --output-json tls.json
python ssl_checker.py --domain example.com --fail-under B
```

## How detection works
- A small built-in ASN.1 decoder reads the certificate the server actually presents.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: `1` below `--fail-under`.

## What changed in v2
- Fixed blank certificate fields; protocol probing; modern lifetime rules.

## Limitations
- No full cipher enumeration (use testssl.sh/sslyze).
- Legacy protocol tests depend on local OpenSSL.

## References
- [CA/B Forum Ballot SC-081](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
