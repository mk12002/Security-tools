# 🔑 RSA Key Pair Generator

> **Public-key cryptography fundamentals — generate, export, and analyze RSA keys**

## What It Does

Generates RSA public/private key pairs with configurable sizes (1024-4096 bits),
exports in PEM format, and provides security strength analysis.

## Features

| Feature | Description |
|---------|-------------|
| Key sizes | 1024, 2048, 3072, 4096 bits |
| PEM export | Standard PKCS#1 format |
| Component view | Display n, e, d, p, q values |
| Strength analysis | Security level and recommendations |
| Fingerprint | SHA-256 key fingerprint |

## Usage

```bash
python rsa_keygen.py --bits 2048
python rsa_keygen.py --bits 4096 --output-dir ./keys
python rsa_keygen.py --bits 2048 --view-components
```

## Limitations

- Pure-Python: slower than OpenSSL for large keys
- 1024-bit keys are insecure — educational only
- Not side-channel resistant
