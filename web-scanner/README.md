# Web Security Scanner

> `web-scanner/web_scanner.py` - Updated in v2

## Problem
A first-pass web assessment: headers, cookies, CORS, reflected input and exposed files.

## Threat model
Misconfigured CORS, exposed `.git`/`.env`/actuator, missing headers, insecure cookies.

## What it does
- Header and cookie analysis with exact attribute parsing
- **Active CORS tests**: arbitrary, `null`, suffix and prefix origins with credentials
- Exposed files with a **soft-404 control**: `.git`, `.env`, Spring actuator, GraphQL introspection, backups; `security.txt`
- Reflection checks; `--no-paths`; exit code

## Usage
```bash
python web_scanner.py --url "https://example.com/search?q=test"
python web_scanner.py --url https://app.example --no-paths --output-json web.json
```

## How detection works
- Paths are only reported if the response differs from a random-path control.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: `1` on HIGH findings.

## What changed in v2
- Set-Cookie handling fixed, CORS and exposed-file checks added.

## Limitations
- Not a crawler; single URL plus fixed paths.

## References
- [PortSwigger CORS research](https://portswigger.net/research/exploiting-cors-misconfigurations-for-bitcoins-and-bounties)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
