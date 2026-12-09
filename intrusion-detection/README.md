# Simple IDS

> `intrusion-detection/simple_ids.py` - Updated in v2

## Problem
Web/server logs show attacks first; analysts need signature + anomaly detection with MITRE mapping.

## Threat model
Brute force, scanning, injection payloads (incl. Log4Shell), exploitation of known edge-device paths.

## What it does
- Signatures run on **URL-decoded** (double-decoded) targets: Log4Shell/JNDI (also in User-Agent), SQLi, XSS, SSTI, traversal, command injection, SSRF, XXE, prototype pollution, known exploit paths (Citrix/Fortinet/F5/PHPUnit/actuator...)
- Rewritten patterns: no more alerts on every `&` or apostrophe (O'Brien)
- Payloads answered with **2xx flagged as "verify impact"**
- Brute force inside a sliding time window
- `custom_signatures` in the JSON ruleset; MITRE technique IDs; z-score / IsolationForest anomaly engine

## Usage
```bash
python simple_ids.py --logfile access.log
python simple_ids.py --logfile access.log --ruleset rules.json --output-json report.json
```

## How detection works
- CLF, JSON and key=value logs are parsed; timestamps normalised to UTC.
- Ruleset: `failures_threshold`, `failures_window_seconds`, `scan_paths_threshold`, `unusual_endpoints`, `custom_signatures: [{name, pattern, severity, mitre, field}]`.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: Report tool.

## What changed in v2
- Decoding, new rule families, FP fixes, time windows, custom rules.

## Limitations
- Logs only (no packets); POST bodies are invisible.
- Signature IDS misses novel payloads.

## References
- [MITRE ATT&CK](https://attack.mitre.org/)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
