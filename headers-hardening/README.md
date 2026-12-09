# Security Headers Hardening Checker

> `headers-hardening/headers_checker.py` - Updated in v2

## Problem
Browser security headers are cheap defence in depth, but most CSPs in the wild are bypassable and several old headers are now harmful.

## Threat model
XSS through a weak CSP, clickjacking, protocol downgrade, cross-origin data leaks.

## What it does
- **CSP evaluator** (0-30 points): unsafe-inline/eval, wildcards, `data:`/`blob:` scripts, known JSONP/gadget hosts, nonces/hashes, `strict-dynamic`, `object-src`, `base-uri`, report-only
- Clickjacking satisfied by `X-Frame-Options` **or** `frame-ancestors`
- HSTS max-age/includeSubDomains/preload
- `X-XSS-Protection` no longer rewarded (deprecated; can introduce leaks); COEP informational; deprecated headers flagged
- Grades A+ to F (any HIGH caps at C); `--fail-on` for CI

## Usage
```bash
python headers_checker.py --url https://example.com
python headers_checker.py --url https://app/dashboard --cookie "sid=..." --fail-on HIGH
```

## How detection works
- Each header produces findings with severity; the grade is computed from the score and capped by the worst finding.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: `1` when findings at or above `--fail-on` exist, `2` fetch error.

## What changed in v2
- Rewritten: real CSP evaluation instead of presence checks; modern header guidance.

## Limitations
- Checks one URL's response; headers can differ per route.

## References
- [Google CSP Evaluator research](https://research.google/pubs/csp-is-dead-long-live-csp-on-the-insecurity-of-whitelists-and-the-future-of-content-security-policy/)
- [OWASP Secure Headers](https://owasp.org/www-project-secure-headers/)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
