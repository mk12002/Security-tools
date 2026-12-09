# HTTP Flow Visualizer

> `http-visibility/http_flow_visualizer.py` - Updated in v2

## Problem
Redirect chains hide security bugs: open redirects, tokens in URLs, cookies leaking across origins, OAuth flows without state/PKCE.

## Threat model
Phishing via open redirect, token theft via Referer/URL logs, credential leakage to a third-party origin.

## What it does
- Hop-by-hop trace with host-scoped cookie jar; credentials stripped on cross-origin hops like browsers do
- Meta-refresh and JavaScript redirects detected in bodies
- OAuth checks: tokens in URLs, implicit flow, missing `state`, missing PKCE
- `--test-open-redirect PARAM` with encoded/protocol-relative/backslash payloads

## Usage
```bash
python http_flow_visualizer.py --url https://example.com/login --follow
python http_flow_visualizer.py --url "https://app/redirect?next=/" --test-open-redirect next
```

## How detection works
- Redirects are followed manually so every hop's headers and cookies are visible.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: Report tool.

## What changed in v2
- Scoped cookie jar, every Set-Cookie parsed, OAuth checks, open-redirect tester.

## Limitations
- JavaScript-only navigation beyond simple `location=` patterns is not executed.

## References
- [RFC 9700 OAuth 2.0 Security BCP](https://www.rfc-editor.org/rfc/rfc9700)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
