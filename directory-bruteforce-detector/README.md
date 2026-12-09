# Directory Brute-Force Detector

> `directory-bruteforce-detector/dir_bruteforce_detector.py` - Updated in v2

## Problem
Content-discovery tools (gobuster, ffuf, feroxbuster, dirsearch) hammer web servers looking for `.env`, `.git`, backups and admin panels; the access log is where you see it.

## Threat model
Recon that finds an exposed secret file, followed by its download.

## What it does
- Error bursts (404/403/401) inside a **sliding `--window`** per IP
- Scanner user-agents on any request (not just the first)
- Segment-aware sensitive-path matching (`/admin` no longer matches `/administration-guide`)
- **CRITICAL when a secret-bearing path (`.env`, `.git/config`, `terraform.tfstate`, dumps) returned 200 with content**
- **Distributed scanning**: a /24 (IPv6 /64) collectively over threshold while each host stays under it
- Real parse-rate reporting; MITRE T1595.003; JSON/CSV

## Usage
```bash
python dir_bruteforce_detector.py --logfile access.log --threshold 50 --window 60
python dir_bruteforce_detector.py --generate-sample sample.log
python dir_bruteforce_detector.py --logfile access.log --output-json report.json
```

## How detection works
- Two-pointer sliding window over sorted timestamps gives the max errors in any window in O(n log n).
- Timestamps are normalised to UTC so logs with offsets can be compared.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: Always 0 (report tool).

## What changed in v2
- v1 ignored `--window` (total errors over the whole log), checked only the first request's UA, counted `robots.txt`/`/login` as sensitive, and hard-coded a 100% parse rate. All fixed.

## Limitations
- Slow scans spread beyond the window, or across many /24s (residential proxies), stay below thresholds.
- UAs are spoofable.

## References
- [MITRE ATT&CK T1595.003](https://attack.mitre.org/techniques/T1595/003/)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
