# Caesar Cipher + Cryptanalysis

> `caesar-cipher/caesar_cipher.py` - Updated in v2

## Problem
A teaching tool for why classical ciphers fail: 26 keys means brute force is instant, and letter frequencies survive encryption.

## Threat model
Ciphertext-only attacker recovers the plaintext by brute force or frequency analysis.

## What it does
- Encrypt / decrypt / brute force all 26 shifts
- Frequency analysis that infers the shift by **chi-squared fit** across all shifts
- Input from `--text`, `--file`, or stdin (`--file -`)
- JSON output

## Usage
```bash
python caesar_cipher.py --mode encrypt --text "attack at dawn" --shift 7
python caesar_cipher.py --mode bruteforce --text "haahjr ha khdu"
echo "haahjr ha khdu aol wshu" | python caesar_cipher.py --mode frequency --file -
```

## How detection works
- Each candidate shift is scored by chi-squared distance from English letter frequencies; the best fit wins.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: Always 0.

## What changed in v2
- Frequency mode used "most common letter = e", which is wrong for many short texts; replaced with chi-squared fitting.
- File/stdin input; shift normalised modulo 26.

## Limitations
- Short texts (< ~20 letters) can still be mis-scored.
- English frequencies only.

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
