# Input Fuzzer

> `input-fuzzing/input_fuzzer.py` - Updated in v2

## Problem
Injection bugs (XSS, SQLi, SSTI, command injection, traversal, NoSQL) are still among the most common critical web findings.

## Threat model
Attacker-controlled parameters reach an interpreter.

## What it does
- Low-false-positive oracles: arithmetic marker `9801547` for SSTI/cmdi, random XSS canary with **context detection** (HTML, attribute, script)
- SQLi via error diff against a baseline, boolean differential and **confirmed** time-based tests
- Path traversal and NoSQL operators; GET, form and JSON bodies; extra headers; `--types`, `--max-requests`
- No destructive payloads

## Usage
```bash
python input_fuzzer.py --url "https://app/search" --param q --types xss,ssti
python input_fuzzer.py --url https://app/api/items --method POST --json --base '{"id":1}' --param id --types sqli
```

## How detection works
- Every finding needs evidence that the payload was *interpreted* (computed marker, unescaped canary in an executable context, timing confirmed twice).

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: `1` on HIGH findings.

## What changed in v2
- Rewritten around oracles; v1 flagged any reflected string as XSS.

## Limitations
- Blind/out-of-band injections need an OAST endpoint.
- WAFs may block payloads and hide bugs.

## References
- [OWASP Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
