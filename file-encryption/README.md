# File Encryptor (streaming AEAD)

> `file-encryption/file_encryptor.py` - Updated in v2

## Problem
"Encrypt a file with a password" hides sharp edges: fast KDFs, shared enc/MAC keys, unauthenticated headers, releasing unverified plaintext, and chunk reordering/truncation.

## Threat model
Offline password guessing against the file, or tampering with ciphertext to cause decryption to output attacker-chosen or truncated data.

## What it does
- Format **STENC v2**: scrypt (N=2^17, r=8, p=1) or a 256-bit key file, HKDF-separated encryption and MAC keys
- AES-256-GCM with `cryptography` installed, otherwise pure-Python AES-256-CTR + HMAC-SHA256
- STREAM construction: 64 KiB chunks, counter + last-chunk flag in the nonce, header authenticated on every chunk (reorder/drop/truncate all fail)
- Constant memory for any file size; atomic output (temp file renamed only after full verification)
- Decrypts v1 files; `info` mode; password from prompt, `--password-file` or `FILE_ENC_PASSWORD`

## Usage
```bash
python file_encryptor.py --mode encrypt --file secret.pdf
python file_encryptor.py --mode decrypt --file secret.pdf.enc
python file_encryptor.py --mode genkey --keyfile my.key
python file_encryptor.py --mode encrypt --file db.sqlite --keyfile my.key
python file_encryptor.py --mode info --file secret.pdf.enc
```

## How detection works
- 40-byte header: magic, KDF id and parameters, salt, cipher id, 7-byte nonce prefix, chunk size.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: Non-zero on authentication failure or bad arguments.

## What changed in v2
- Replaced whole-file AES-CBC + shared key with streaming authenticated encryption; v1 decrypt kept for migration.

## Limitations
- Pure-Python AES fallback is slow and not constant-time; install `cryptography` for real use.
- GCM files need `cryptography` to decrypt.

## References
- [Hoang et al., Online AE and STREAM (2015)](https://eprint.iacr.org/2015/189)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
