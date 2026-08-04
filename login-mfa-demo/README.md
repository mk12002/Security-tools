# 🔓 Login System with MFA
> **Full authentication demo — registration, password hashing, TOTP, lockout**

## Usage
```bash
python login_mfa_demo.py --mode demo                    # Full interactive demo
python login_mfa_demo.py --mode register --username alice --password "Str0ng!Pass"
python login_mfa_demo.py --mode setup-mfa --username alice --password "Str0ng!Pass"
python login_mfa_demo.py --mode login --username alice --password "Str0ng!Pass" --otp 123456
python login_mfa_demo.py --mode verify-otp --secret JBSWY3DPEHPK3PXP
python login_mfa_demo.py --mode web --port 5000          # Flask mode (requires flask)
```

## Features
- PBKDF2 password hashing (150k iterations) | TOTP from scratch (RFC 6238)
- Account lockout | Session tokens | Password policy | Flask web mode (optional)
