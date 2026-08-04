# 🔐 File Encryption & Decryption Tool

> **AES-256-CBC + Fernet authenticated encryption — zero external dependencies**

## What It Does

Encrypts and decrypts files using industry-standard symmetric encryption with
password-derived keys. Supports both raw AES-256-CBC (with HMAC integrity) and
Fernet-style authenticated encryption.

## Security Relevance

- **Data at rest protection**: Files must be encrypted when stored
- **Key derivation**: PBKDF2 slows brute-force on passwords
- **Authenticated encryption**: HMAC prevents undetected tampering
- **Pure-Python AES**: Educational — shows how AES works internally

## Features

| Feature | Description |
|---------|-------------|
| AES-256-CBC | Industry-standard 256-bit encryption |
| Fernet mode | Authenticated encryption (confidentiality + integrity) |
| PBKDF2 | 100,000 iteration password-to-key derivation |
| HMAC-SHA256 | File integrity verification |
| Key generation | Random key generation utility |
| Any file type | Works with text, binary, images, documents |

## Usage

```bash
# Encrypt with AES-256
python file_encryptor.py --mode encrypt --algorithm aes256 --file secret.txt --password "MyP@ss"

# Decrypt
python file_encryptor.py --mode decrypt --algorithm aes256 --file secret.txt.enc --password "MyP@ss"

# Fernet mode
python file_encryptor.py --mode encrypt --algorithm fernet --file data.pdf --password "MyP@ss"
python file_encryptor.py --mode decrypt --algorithm fernet --file data.pdf.enc --password "MyP@ss"

# Generate random key
python file_encryptor.py --mode genkey --algorithm aes256
```

## Interview Talking Points

1. **"Why AES-256 over AES-128?"** — Both are secure, but 256 provides margin against quantum
2. **"Why not ECB mode?"** — ECB encrypts identical blocks identically (penguin problem)
3. **"What is PBKDF2?"** — Slows brute-force by requiring many hash iterations per guess
4. **"Why HMAC?"** — Detects tampering; always authenticate before decrypting

## Limitations

- Pure-Python AES: correct but not side-channel resistant
- Entire file loaded into memory
- No folder encryption
- Password strength directly affects security
