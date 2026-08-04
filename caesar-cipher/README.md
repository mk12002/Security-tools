# 🔤 Caesar Cipher Tool

> **Classical encryption for education — understanding why simple ciphers fail**

## What It Does

Encrypts and decrypts text using the Caesar Cipher (shift cipher), with brute-force
decoding and frequency analysis to demonstrate why classical ciphers are insecure.

## Security Relevance

- **Foundation of cryptanalysis**: Understanding substitution ciphers is prerequisite
  to understanding modern encryption
- **Brute-force attacks**: With only 26 possible keys, exhaustive search is instant
- **Frequency analysis**: Statistical attack that breaks any monoalphabetic cipher
- **Key lesson**: Security depends on key space size, not algorithm secrecy

## Features

| Feature | Description |
|---------|-------------|
| Encrypt | Shift plaintext by configurable amount (0-25) |
| Decrypt | Reverse shift to recover original text |
| Brute-force | Try all 26 shifts with frequency scoring |
| Frequency analysis | Statistical analysis to auto-detect shift |
| Case preservation | Maintains upper/lowercase |
| Non-alpha passthrough | Numbers, spaces, symbols unchanged |

## Usage

```bash
# Encrypt
python caesar_cipher.py --mode encrypt --text "Hello World" --shift 3

# Decrypt
python caesar_cipher.py --mode decrypt --text "Khoor Zruog" --shift 3

# Brute-force (try all shifts)
python caesar_cipher.py --mode bruteforce --text "Khoor Zruog"

# Frequency analysis
python caesar_cipher.py --mode frequency --text "Khoor Zruog"

# Export JSON
python caesar_cipher.py --mode encrypt --text "Secret" --shift 7 --output-json report.json
```

## Interview Talking Points

1. **"Why is Caesar cipher insecure?"** — Only 26 possible keys; brute-force is instant
2. **"What is frequency analysis?"** — Statistical attack using known letter distributions
3. **"How does this relate to modern crypto?"** — AES has 2^256 keys vs Caesar's 26
4. **"What's ROT13?"** — Caesar with shift=13; self-inverse (encrypt = decrypt)

## Limitations

- Trivially broken — educational only
- Frequency analysis needs longer text for accuracy
- Only handles ASCII letters
- Does not cover polyalphabetic ciphers (Vigenère)
