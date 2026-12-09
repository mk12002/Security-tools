# Auth Flow Tester

> `auth-flow-testing/auth_flow_tester.py` - Updated in v2

## Problem
Session-management bugs (fixation, logout that doesn't revoke, enumeration) survive code review because they only show up when you drive the real login -> use -> logout flow.

## Threat model
Attacker plants a session ID before login, reuses a stolen cookie after the victim logs out, or enumerates valid usernames for spraying.

## What it does
- Session fixation
- Server-side logout verified by **replaying** old cookies/bearer tokens from a fresh client
- Username enumeration by status, body similarity and optional timing samples
- Session cookie flags incl. `__Host-` prefix; session-ID entropy; token reuse across logins
- Wrong password accepted; cacheable auth responses; session ID in redirect URL
- Form or JSON logins, CSRF token extraction, extra headers

## Usage
```bash
python auth_flow_tester.py --login-url https://app/login --username alice \
    --logout-url https://app/logout --protected-url https://app/account
python auth_flow_tester.py --login-url https://api/v1/login --json-body --username alice \
    --protected-url https://api/v1/me --timing-samples 10 --output-json auth.json
# password: AUTH_TEST_PASSWORD env var or prompt (--password works but is visible in ps)
```

## How detection works
- Compares the session cookie before/after login, then logs out and replays the old credentials against `--protected-url` from a clean client.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: Findings in the report and JSON.

## What changed in v2
- v1 passed `context=` to `opener.open()`, which raised TypeError; a broad `except` hid it, so every request returned status 0 and nothing was tested. Fixed.
- Logout is now checked by replay, not by inspecting the local cookie jar.
- Password no longer required on the command line.

## Limitations
- SPA/OAuth logins need a browser harness.
- CSRF extraction covers hidden inputs and meta tags.
- Timing results are indicative on noisy networks.

## References
- [OWASP ASVS V3 Session Management](https://owasp.org/www-project-application-security-verification-standard/)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
