# 🔍 Vulnerability Scanner
> **Port scan + service detection + CVE lookup + risk rating**

## Usage
```bash
python vuln_scanner.py --target 192.168.1.1
python vuln_scanner.py --target example.com --deep
python vuln_scanner.py --target 10.0.0.1 --ports 22,80,443,3306 --output-json report.json
```

## Features
- Host discovery | TCP port scanning | Banner-based version detection
- 15+ built-in CVE entries | Risk rating (Critical-Info) | Remediation suggestions | CSV/JSON export
