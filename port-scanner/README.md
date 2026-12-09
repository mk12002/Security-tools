# TCP Port Scanner + Banner Grabbing

> `port-scanner/port_scanner.py` - Updated in v2

## Problem
You can't secure what you don't know is listening.

## Threat model
Exposed admin/database/cloud-native services (Redis, Docker API, kubelet, etcd).

## What it does
- Real nmap top-100 list, `cloud-native` preset and others
- Open / closed (only on RST/ECONNREFUSED) / filtered states
- Banner grabbing incl. **TLS ports with SNI**
- IPv6 via getaddrinfo; CIDR targets (`--allow-large` above 256 hosts)
- Risky-port annotations; CSV/JSON

## Usage
```bash
python port_scanner.py --target 192.168.1.10 --preset top100 --banner
python port_scanner.py --target 10.0.0.0/24 --ports 22,80,443,6379
python port_scanner.py --target example.com --preset cloud-native --output-json p.json
```

## How detection works
- Threaded TCP connect scan (blocking I/O releases the GIL).

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: Report tool.

## What changed in v2
- Correct state classification, TLS banners, IPv6/CIDR, real top-100.

## Limitations
- Connect scan only (no SYN/UDP).
- Only scan hosts you are authorised to scan.

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
