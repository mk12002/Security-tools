# 🌐 Subdomain Scanner
> **DNS brute-force enumeration with wildcard detection and multi-threading**

## Usage
```bash
python subdomain_scanner.py --domain example.com
python subdomain_scanner.py --domain example.com --wordlist custom.txt
python subdomain_scanner.py --domain example.com --threads 50 --output-csv subs.csv
```

## Features
- 150+ built-in subdomain prefixes | Custom wordlist support | Wildcard detection
- Multi-threaded | CNAME detection | Duplicate removal | CSV/TXT/JSON export
