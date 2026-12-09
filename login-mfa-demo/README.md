# Login System with MFA (reference implementation)

> `login-mfa-demo/login_mfa_demo.py` - Updated in v2

## Problem
Most auth bugs live in the glue: OTPs not counted toward lockout, replayable TOTP codes, enumeration, MFA enabled before confirmation, plaintext session tokens, Flask debug mode.

## Threat model
Online guessing of passwords/OTPs, replay, account enumeration, session theft from the DB.

## What it does
- scrypt / PBKDF2-600k / Argon2id self-describing hashes with rehash-on-login; optional pepper (`AUTH_PEPPER`)
- NIST SP 800-63B-4 policy (15+ chars single-factor, blocklist, no composition rules, NFKC)
- Enumeration resistance (same message + dummy hash)
- TOTP with **replay protection**; two-step enrolment; 10 hashed recovery codes
- Lockout counts password **and** OTP failures
- TOTP secrets encrypted at rest; sessions stored as SHA-256 with idle/absolute timeouts
- Event log; v1 DB migration; Flask API on 127.0.0.1 with debug off and `__Host-` cookie

## Usage
```bash
python login_mfa_demo.py --mode demo
python login_mfa_demo.py --mode register --username alice
python login_mfa_demo.py --mode setup-mfa --username alice
python login_mfa_demo.py --mode confirm-mfa --username alice --otp 123456
python login_mfa_demo.py --mode login --username alice --otp 123456
python login_mfa_demo.py --mode web --port 5000
```

## How detection works
- RFC 6238 TOTP with +-1 step drift; the last accepted step is stored so a code works once.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: Non-zero on failed authentication.

## What changed in v2
- Fixed every bug listed above from v1.

## Limitations
- Demo, not a product: no WebAuthn/passkeys, no rate limiting by IP.

## References
- [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html)
- [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
