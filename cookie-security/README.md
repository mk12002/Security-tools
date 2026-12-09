# Cookie Security Analyzer

> `cookie-security/cookie_analyzer.py` - Updated in v2

## Problem
Session theft via XSS, CSRF and network interception is usually enabled by missing cookie attributes.

## Threat model
Script reads a cookie without HttpOnly, a cross-site request carries it without SameSite, or it travels over HTTP without Secure.

## What it does
- Follows redirects manually and inspects cookies set on **every hop** (e.g. on logout/login redirects)
- Exact attribute parsing: Secure, HttpOnly, SameSite (None without Secure is rejected by browsers), Domain/Path scope, `__Host-`/`__Secure-` prefixes, lifetime
- Partitioned (CHIPS) cookies, low-entropy session values, JWTs and client-side state in cookie values, duplicate names
- Offline mode: `--raw` / `--raw-file` Set-Cookie headers; `--cookie` for authenticated pages

## Usage
```bash
python cookie_analyzer.py --url https://example.com/login
python cookie_analyzer.py --raw "sid=abc; Path=/; SameSite=None"
python cookie_analyzer.py --url https://app/account --cookie "sid=..." --output-json c.json
```

## How detection works
- Each Set-Cookie header is parsed individually (they are never comma-joined), then scored per cookie; session-like names get stricter rules.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: `1` when HIGH findings exist.

## What changed in v2
- Multiple Set-Cookie headers were merged and mis-parsed in v1; fixed.
- Redirect-hop capture, CHIPS, entropy, JWT detection, offline mode.

## Limitations
- Cookies set by JavaScript (`document.cookie`) are not visible.

## References
- [RFC 6265bis](https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/)
- [CHIPS](https://developer.mozilla.org/en-US/docs/Web/Privacy/Privacy_sandbox/Partitioned_cookies)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
