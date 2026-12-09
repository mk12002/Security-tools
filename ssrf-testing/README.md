# SSRF Detection Tester

> `ssrf-testing/ssrf_tester.py` - Updated in v2

## Problem
SSRF turns a URL parameter into access to internal services and cloud metadata credentials.

## Threat model
Requests to 169.254.169.254 / metadata.google.internal steal cloud credentials; internal admin panels; parser confusion bypasses allowlists.

## What it does
- Two failure controls (`.invalid` host, TEST-NET IP) so differences are meaningful
- Payload groups: loopback (encodings), metadata (AWS, ECS, GCP, Azure, DigitalOcean, Oracle, Alibaba, Kubernetes), internal ranges, schemes, URL-parser confusion against `--allowed-host`
- Provider response signatures
- Blind SSRF via `--callback-url`; `--redirector` bypass
- GET/POST/JSON bodies, headers, cookies

## Usage
```bash
python ssrf_tester.py --url https://app/fetch --param url
python ssrf_tester.py --url https://app/api/preview --method POST --json --param link --callback-url https://oast.example/x
```

## How detection works
- A probe is flagged only when its response differs from both failure controls and/or matches a metadata signature.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: `1` on HIGH/CRITICAL findings, `2` endpoint unreachable.

## What changed in v2
- Rewritten with controls, provider signatures and confusion payloads.

## Limitations
- Blind SSRF needs your own callback endpoint.
- Does not retrieve credentials (stops at proof of reachability).

## References
- [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
