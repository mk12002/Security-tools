# Secure Password Generator

> `password-generator/password_generator.py` - Updated in v2

## Problem
Humans pick predictable passwords; a generator is only useful if it uses a CSPRNG and reports strength honestly.

## Threat model
Offline cracking of leaked hashes; online guessing.

## What it does
- `secrets` CSPRNG, one char per enabled class, Fisher-Yates shuffle
- **Exact entropy** from the pools actually used (ambiguity filter included) via inclusion-exclusion
- Pronounceable mode with exact per-position entropy (about half what v1 claimed)
- Passphrases with `--wordlist` (EFF/Diceware format) and an automatic word count for ~77 bits
- Crack times for throttled online (10/s), MD5 on 8x RTX 4090, and bcrypt cost 12
- NIST 800-63B-4 length warning; input validation

## Usage
```bash
python password_generator.py --length 20
python password_generator.py --length 16 --exclude-ambiguous --count 5
python password_generator.py --mode passphrase --wordlist eff_large_wordlist.txt
python password_generator.py --mode pronounceable --length 14
```

## How detection works
- Entropy = log2(number of strings the generator can output), not length x log2(charset).

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: `2` on invalid arguments.

## What changed in v2
- v1 credited 27 symbols (there are 26), ignored excluded characters, and overstated pronounceable entropy ~2x. Fixed.

## Limitations
- Embedded passphrase list is ~720 words (~9.5 bits/word).

## References
- [EFF wordlists](https://www.eff.org/dice)
- [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
