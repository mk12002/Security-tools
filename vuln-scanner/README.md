# Network Vulnerability Scanner

> `vuln-scanner/vuln_scanner.py` - Updated in v2

## Problem
Attackers mass-scan for known-vulnerable versions and unauthenticated services.

## Threat model
Exploitation of e.g. regreSSHion, Apache path traversal, RediShell (CVE-2025-49844), exposed Docker API/Redis/Elasticsearch/etcd.

## What it does
- TCP scan with open/closed/filtered
- Protocol probes: HTTP(S), Redis, Memcached, Docker API, Elasticsearch, etcd, MySQL, banners
- CVE matching only when product **and version range** match (no more banner-regex false positives)
- End-of-life detection; confirmed exposure findings
- `--online`: NVD CVE API 2.0, CISA KEV, EPSS
- `--check "product version"` offline lookups

## Usage
```bash
python vuln_scanner.py --target 192.168.1.10
python vuln_scanner.py --target 10.0.0.5 --ports 22,80,443,6379 --online
python vuln_scanner.py --check "openssh 9.3p1" --check "redis 7.2.4"
```

## How detection works
- Versions are compared component-wise (handles `p1`, `-rc`, etc.).

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: `1` on HIGH/CRITICAL.

## What changed in v2
- v1 reported EternalBlue for any "windows" banner; replaced with exact ranges and confirmed probes.

## Limitations
- Distro backports keep old version strings; verify with package metadata.
- Authorised targets only.

## References
- [NVD API 2.0](https://nvd.nist.gov/developers/vulnerabilities)
- [CVE-2025-49844](https://nvd.nist.gov/vuln/detail/CVE-2025-49844)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
