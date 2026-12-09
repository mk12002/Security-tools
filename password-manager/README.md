# Encrypted Password Manager

> `password-manager/password_manager.py` - Updated in v2

## Problem
A vault makes unique passwords practical only if the vault itself is built right.

## Threat model
Attacker with the vault file brute-forces the master password or swaps/edits encrypted fields.

## What it does
- Whole-vault AEAD (AES-256-GCM, or HMAC-SHA256-CTR + HMAC fallback), header as AAD, nothing in plaintext but size
- scrypt N=2^17 + HKDF key separation; `change-master` re-encrypts
- Atomic writes, 0600 permissions, `.bak` generation
- Entries with URL, notes, tags, TOTP secret, password history
- `health` (weak/reused/stale) with `--hibp` k-anonymity breach check
- `totp`, `generate`, CSV import (Bitwarden/Chrome/Firefox/1Password), encrypted or `--plaintext` export, `migrate --from` v1

## Usage
```bash
python password_manager.py --vault my.vault init
python password_manager.py --vault my.vault add --service github.com --username me --generate
python password_manager.py --vault my.vault get --service github --show
python password_manager.py --vault my.vault health --hibp
# master password: PM_MASTER_PASSWORD env var or prompt
```

## How detection works
- Subcommands: init, add, update, get, list, search, delete, totp, health, generate, import, export, change-master, migrate.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: Non-zero on wrong master password or errors.

## What changed in v2
- v1 shared one key for encryption and MAC, did not bind fields to rows, stored service names in plaintext and took the master password on the CLI. Rewritten.

## Limitations
- Pure-Python crypto fallback is not constant-time; install `cryptography`.
- No sync, no browser integration.

## References
- [HIBP Pwned Passwords range API](https://haveibeenpwned.com/API/v3#PwnedPasswords)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
