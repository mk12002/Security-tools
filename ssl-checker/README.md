# 🔒 SSL/TLS Certificate Checker
> **Inspect certificates, detect weak crypto, grade security (A-F)**

## Usage
```bash
python ssl_checker.py --domain example.com
python ssl_checker.py --domain google.com --verbose
python ssl_checker.py --domains domains.txt
```

## Features
- Certificate expiry check | Issuer/subject info | Protocol version detection
- Weak cipher detection | Chain validation | SAN extraction | Grade rating (A-F)
