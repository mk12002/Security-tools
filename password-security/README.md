# Password Strength + Hash Analyzer

> `password-security/password_analyzer.py` - Updated in v2

## Problem
Composition rules produce `P@ssw0rd2024!`, which looks strong and cracks instantly. Strength must account for patterns.

## Threat model
Dictionary + rules attacks against leaked hashes; breached-password reuse.

## What it does
- **Pattern-aware effective entropy** (simplified zxcvbn): dictionary words incl. leetspeak, years, keyboard/alphabet runs, repeats
- NIST SP 800-63B-4 advice (15+ chars single-factor, no composition rules)
- `--hibp` breach count via k-anonymity (only 5 SHA-1 hex chars sent, padded responses)
- Crack speeds from RTX 4090 hashcat benchmarks: MD5 ~164 GH/s, SHA-256 ~22 GH/s, bcrypt cost 12 ~1.4 kH/s
- Hash demo incl. stdlib **scrypt (OWASP params)** and **PBKDF2-SHA256 600k**, optional bcrypt
- Password from prompt (`getpass`), `--stdin` or `--password`

## Usage
```bash
python password_analyzer.py                       # prompts, no shell history
echo "Summer2024!" | python password_analyzer.py --stdin --hibp
python password_analyzer.py --password "correct horse battery staple" --no-hash-demo
```

## How detection works
- Recognised chunks are charged what an attacker pays to guess them; leftover characters pay the full pool cost.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: `2` on invalid input.

## What changed in v2
- v1 scored by pool size only, used outdated GPU speeds and recommended composition rules.

## Limitations
- Cannot know personal info (names, pets); unknown dictionary words are treated as random.

## References
- [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html)
- [zxcvbn](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/wheeler)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
