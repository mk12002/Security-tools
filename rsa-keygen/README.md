# RSA Key Generator & Weak-Key Auditor

> `rsa-keygen/rsa_keygen.py` - Updated in v2

## Problem
RSA is simple maths but unsafe key generation (predictable RNG, close primes, shared primes) has broken real deployments.

## Threat model
Factoring weak keys: ROCA (CVE-2017-15361), Fermat on close primes (CVE-2022-26320), shared primes from low boot entropy.

## What it does
- `secrets` CSPRNG primes, sieve + Miller-Rabin; FIPS 186-5 constraints; d via Carmichael lambda
- CRT private operation, RSASSA-PSS self-test
- PKCS#1 private (0600), SPKI public, OpenSSH public key with ssh-keygen-identical SHA256 fingerprint
- `--audit`: ROCA fingerprint, Fermat, pairwise GCD, trial division, size and exponent checks
- Post-quantum guidance (NIST IR 8547)

## Usage
```bash
python rsa_keygen.py --bits 3072
python rsa_keygen.py --bits 4096 --output-dir ./keys --comment me@host
python rsa_keygen.py --audit keys/*.pub server.pem
```

## How detection works
- Verified against `ssh-keygen -lf` and `openssl rsa -check`.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: `1` when audit finds a weak key.

## What changed in v2
- v1 used `random` (Mersenne Twister). Rewritten with CSPRNG, standards-compliant output and auditing.

## Limitations
- Pure Python, not constant-time; use `ssh-keygen -t ed25519` or `cryptography` in production.
- Private keys are written unencrypted.

## References
- [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final)
- [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
