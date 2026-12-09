# Rate Limit / Brute-Force Simulator

> `rate-limiting/brute_force_simulator.py` - Updated in v2

## Problem
Login endpoints without throttling allow credential stuffing at scale.

## Threat model
Online guessing and stuffing; bypass of per-IP limits via spoofed client-IP headers.

## What it does
- Synthetic wrong passwords by default (`--attempts`), real lists optional
- Failed-login baseline; success detection before size anomalies
- Redirects not followed (302 on success is a signal)
- IETF `RateLimit`/`Retry-After` header parsing
- `--test-bypass`: X-Forwarded-For-style headers and username variants
- HIGH finding when no throttling is observed

## Usage
```bash
python brute_force_simulator.py --url https://app/login --username testuser --attempts 30
python brute_force_simulator.py --url https://app/api/login --content-type json --test-bypass
```

## How detection works
- Lockout/429/CAPTCHA/latency growth are detected against the baseline.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: Report tool.

## What changed in v2
- No real credential lists needed, bypass testing, header parsing, corrected counts.

## Limitations
- Only against systems you own; attempts are capped (`--max-attempts`).

## References
- [IETF RateLimit header fields](https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
