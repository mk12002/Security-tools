# 🔌 Port Scanner
> **Multi-threaded TCP port scanner with service detection and banner grabbing**

## Usage
```bash
python port_scanner.py --target 192.168.1.1
python port_scanner.py --target example.com --ports 1-1024
python port_scanner.py --target 10.0.0.1 --preset common --banner
python port_scanner.py --target 192.168.1.1 --ports 1-65535 --threads 200
```

## Features
- TCP connect scan | Banner grabbing | Service detection (80+ well-known ports)
- Preset port lists | OS detection hints | Multi-threaded (configurable) | CSV/JSON export
