# Subdomain Scanner + Takeover Check

> `subdomain-scanner/subdomain_scanner.py` - Updated in v2

## Problem
Forgotten subdomains with dangling CNAMEs are taken over and used for phishing and cookie theft.

## Threat model
Subdomain takeover on deprovisioned cloud resources; unknown attack surface.

## What it does
- Built-in DNS client (UDP + TCP fallback, compression) with custom resolvers
- Wildcard detection (3 random probes)
- Certificate Transparency names via crt.sh (`--ct`)
- Takeover checks: NXDOMAIN CNAME targets and HTTP fingerprints (can-i-take-over-xyz)
- Threads, rate limiting, CSV/TXT/JSON

## Usage
```bash
python subdomain_scanner.py --domain example.com --ct --takeover
python subdomain_scanner.py --domain example.com --no-brute --ct --output-json subs.json
```

## How detection works
- Results matching the wildcard answer are discarded.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: Report tool.

## What changed in v2
- Rewritten with own DNS client, CT, wildcard handling and takeover detection.

## Limitations
- Fingerprints change as providers fix takeovers; verify before reporting.

## References
- [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
