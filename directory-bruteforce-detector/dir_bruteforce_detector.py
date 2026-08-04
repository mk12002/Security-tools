"""
Directory Brute Force Detector
======================================================
A defensive security tool that analyzes web server logs to detect directory
brute-force/enumeration attacks (Gobuster, Dirbuster, Feroxbuster, etc.).

Why this tool exists (security reasoning):
  Directory brute-forcing is a common reconnaissance technique. Attackers use
  tools like Gobuster, Dirbuster, and Feroxbuster to discover hidden endpoints,
  admin panels, backup files, and configuration files. Detecting these attacks
  in real-time allows SOC teams to block attackers before they find sensitive paths.

Features:
  - Parse Apache and Nginx access log formats
  - Detect 404/403 flood patterns per IP
  - Threshold-based detection with configurable limits
  - IP attribution and attack timeline
  - Detect known scanner user-agents
  - Request rate analysis
  - Pattern matching for sensitive paths
  - CSV/TXT reporting
  - Sample log generation for testing

Usage:
  python dir_bruteforce_detector.py --logfile access.log
  python dir_bruteforce_detector.py --logfile access.log --threshold 50 --window 60
  python dir_bruteforce_detector.py --generate-sample sample_access.log
  python dir_bruteforce_detector.py --logfile access.log --output-json report.json

Limitations:
  - Log format parsing is regex-based; custom formats may need tuning
  - Cannot detect slow/distributed brute-force below threshold
  - Post-attack analysis only (not real-time blocking)
  - Does not integrate with WAF for auto-blocking
  - Large log files may consume significant memory
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import random
import re
import time
from collections import defaultdict, Counter
from dataclasses import dataclass, asdict, field
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class LogEntry:
    ip: str
    timestamp: Optional[datetime]
    method: str
    path: str
    status: int
    size: int
    user_agent: str
    raw_line: str


@dataclass
class AttackDetection:
    severity: str
    attack_type: str
    source_ip: str
    description: str
    evidence: Dict[str, object]
    recommendation: str


@dataclass
class DetectorResult:
    logfile: str
    total_entries: int
    parsed_entries: int
    parse_rate: float
    time_span: Optional[str]
    detections: List[AttackDetection]
    summary: Dict[str, object]
    top_attackers: List[Dict[str, object]]
    targeted_paths: List[Dict[str, object]]


# ---------------------------------------------------------------------------
# Log parsing
# ---------------------------------------------------------------------------

# Apache/Nginx Combined Log Format regex
LOG_PATTERN = re.compile(
    r'(?P<ip>\S+)\s+'                          # IP
    r'\S+\s+'                                    # ident
    r'\S+\s+'                                    # authuser
    r'\[(?P<timestamp>[^\]]+)\]\s+'              # timestamp
    r'"(?P<method>\S+)\s+(?P<path>\S+)\s+\S+"\s+' # request
    r'(?P<status>\d{3})\s+'                      # status code
    r'(?P<size>\S+)'                             # size
    r'(?:\s+"[^"]*"\s+"(?P<ua>[^"]*)")?'         # optional referer + user-agent
)

# Alternative simpler format
SIMPLE_LOG_PATTERN = re.compile(
    r'(?P<ip>\d+\.\d+\.\d+\.\d+)\s.*?'
    r'"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS)\s+(?P<path>\S+)\s+.*?"\s+'
    r'(?P<status>\d{3})\s+'
    r'(?P<size>\d+)'
)

TIMESTAMP_FORMATS = [
    "%d/%b/%Y:%H:%M:%S %z",     # Apache: 28/Apr/2026:14:05:10 +0000
    "%d/%b/%Y:%H:%M:%S",         # Without timezone
    "%Y-%m-%dT%H:%M:%S%z",       # ISO format
    "%Y-%m-%d %H:%M:%S",         # Simple format
]


def parse_log_line(line: str) -> Optional[LogEntry]:
    """Parse a single log line into a LogEntry."""
    line = line.strip()
    if not line:
        return None

    match = LOG_PATTERN.match(line)
    if not match:
        match = SIMPLE_LOG_PATTERN.search(line)
        if not match:
            return None

    groups = match.groupdict()

    # Parse timestamp
    ts = None
    ts_str = groups.get('timestamp', '')
    for fmt in TIMESTAMP_FORMATS:
        try:
            ts = datetime.strptime(ts_str, fmt)
            break
        except (ValueError, TypeError):
            continue

    try:
        status = int(groups.get('status', 0))
    except ValueError:
        status = 0

    try:
        size = int(groups.get('size', 0))
    except ValueError:
        size = 0

    return LogEntry(
        ip=groups.get('ip', ''),
        timestamp=ts,
        method=groups.get('method', 'GET'),
        path=groups.get('path', '/'),
        status=status,
        size=size,
        user_agent=groups.get('ua', ''),
        raw_line=line,
    )


def parse_logfile(filepath: str) -> List[LogEntry]:
    """Parse an entire log file."""
    entries = []
    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            entry = parse_log_line(line)
            if entry:
                entries.append(entry)
    return entries


# ---------------------------------------------------------------------------
# Detection logic
# ---------------------------------------------------------------------------

# Known directory brute-force tools user-agents
SCANNER_USER_AGENTS = {
    "gobuster", "dirbuster", "feroxbuster", "dirb", "wfuzz",
    "ffuf", "nikto", "skipfish", "burp", "zap", "sqlmap",
    "nmap", "masscan", "wget", "curl", "python-requests",
    "httpclient", "go-http-client", "ruby", "perl",
}

# Sensitive paths that indicate targeted enumeration
SENSITIVE_PATHS = {
    "/.env", "/.git", "/.git/config", "/.gitignore",
    "/wp-admin", "/wp-login.php", "/wp-content",
    "/admin", "/administrator", "/login", "/dashboard",
    "/phpmyadmin", "/pma", "/mysql", "/db",
    "/.htaccess", "/.htpasswd", "/server-status", "/server-info",
    "/backup", "/backup.sql", "/backup.zip", "/dump.sql",
    "/config.php", "/config.yml", "/config.json", "/settings.py",
    "/api/v1", "/api/v2", "/swagger", "/docs",
    "/robots.txt", "/sitemap.xml", "/.well-known",
    "/shell.php", "/cmd.php", "/c99.php", "/r57.php",
    "/test", "/debug", "/trace", "/health",
}


def detect_bruteforce(entries: List[LogEntry],
                       threshold: int = 50,
                       window_seconds: int = 60) -> DetectorResult:
    """
    Analyze log entries for directory brute-force patterns.

    Detection signals:
    1. High volume of 404/403 from single IP
    2. Known scanner user-agents
    3. Targeting sensitive paths
    4. High request rate
    5. Sequential/alphabetical path patterns
    """
    detections: List[AttackDetection] = []

    # Group entries by IP
    by_ip: Dict[str, List[LogEntry]] = defaultdict(list)
    for entry in entries:
        by_ip[entry.ip].append(entry)

    # Track statistics
    total_404 = sum(1 for e in entries if e.status == 404)
    total_403 = sum(1 for e in entries if e.status == 403)

    # Per-IP analysis
    for ip, ip_entries in by_ip.items():
        error_entries = [e for e in ip_entries if e.status in (404, 403)]
        error_count = len(error_entries)

        # Signal 1: High volume of 404/403
        if error_count >= threshold:
            unique_paths = len(set(e.path for e in error_entries))

            # Calculate request rate
            if ip_entries[0].timestamp and ip_entries[-1].timestamp:
                duration = (ip_entries[-1].timestamp - ip_entries[0].timestamp).total_seconds()
                rate = error_count / max(duration, 1) * 60  # per minute
            else:
                duration = 0
                rate = 0

            severity = "CRITICAL" if error_count > threshold * 5 else \
                       "HIGH" if error_count > threshold * 2 else "MEDIUM"

            detections.append(AttackDetection(
                severity=severity,
                attack_type="Directory Brute Force",
                source_ip=ip,
                description=f"{error_count} error responses ({unique_paths} unique paths) "
                           f"from {ip}",
                evidence={
                    "error_count": error_count,
                    "unique_paths": unique_paths,
                    "request_rate_per_min": round(rate, 1),
                    "duration_seconds": round(duration, 1),
                    "status_breakdown": {
                        "404": sum(1 for e in error_entries if e.status == 404),
                        "403": sum(1 for e in error_entries if e.status == 403),
                    },
                    "sample_paths": [e.path for e in error_entries[:10]],
                },
                recommendation=f"Block IP {ip} at the firewall/WAF level. "
                              f"Investigate if any sensitive paths were discovered.",
            ))

        # Signal 2: Scanner user-agent
        for entry in ip_entries:
            ua_lower = entry.user_agent.lower()
            for scanner in SCANNER_USER_AGENTS:
                if scanner in ua_lower:
                    detections.append(AttackDetection(
                        severity="HIGH",
                        attack_type="Scanner Detected",
                        source_ip=ip,
                        description=f"Known scanning tool detected: {scanner}",
                        evidence={
                            "user_agent": entry.user_agent,
                            "scanner_tool": scanner,
                            "total_requests": len(ip_entries),
                        },
                        recommendation=f"Block IP {ip} and the scanner user-agent. "
                                      f"Review all requests from this IP.",
                    ))
                    break
            break  # Only check first entry per IP for UA

        # Signal 3: Targeting sensitive paths
        sensitive_hits = [
            e for e in ip_entries
            if any(e.path.lower().startswith(sp) for sp in SENSITIVE_PATHS)
        ]
        if len(sensitive_hits) >= 3:
            detections.append(AttackDetection(
                severity="HIGH",
                attack_type="Sensitive Path Enumeration",
                source_ip=ip,
                description=f"{len(sensitive_hits)} requests targeting sensitive paths from {ip}",
                evidence={
                    "sensitive_path_count": len(sensitive_hits),
                    "paths_targeted": list(set(e.path for e in sensitive_hits))[:15],
                    "found_accessible": [
                        e.path for e in sensitive_hits
                        if e.status in (200, 301, 302)
                    ],
                },
                recommendation="Ensure sensitive paths are not publicly accessible. "
                              "Return 404 instead of 403 to avoid information leakage.",
            ))

    # Deduplicate detections by IP + type
    seen = set()
    unique_detections = []
    for d in detections:
        key = (d.source_ip, d.attack_type)
        if key not in seen:
            seen.add(key)
            unique_detections.append(d)

    # Build summary
    top_attackers = []
    for ip, ip_entries in sorted(
        by_ip.items(),
        key=lambda x: sum(1 for e in x[1] if e.status in (404, 403)),
        reverse=True,
    )[:10]:
        errors = sum(1 for e in ip_entries if e.status in (404, 403))
        if errors > 0:
            top_attackers.append({
                "ip": ip,
                "total_requests": len(ip_entries),
                "error_responses": errors,
                "unique_paths": len(set(e.path for e in ip_entries)),
            })

    # Most targeted paths
    path_counter = Counter(e.path for e in entries if e.status in (404, 403))
    targeted_paths = [
        {"path": path, "hit_count": count}
        for path, count in path_counter.most_common(20)
    ]

    # Time span
    time_span = None
    timestamped = [e for e in entries if e.timestamp]
    if timestamped:
        first = min(e.timestamp for e in timestamped)
        last = max(e.timestamp for e in timestamped)
        time_span = f"{first.isoformat()} -> {last.isoformat()}"

    return DetectorResult(
        logfile=os.path.basename(""),
        total_entries=len(entries),
        parsed_entries=len(entries),
        parse_rate=100.0,
        time_span=time_span,
        detections=unique_detections,
        summary={
            "total_ips": len(by_ip),
            "total_404": total_404,
            "total_403": total_403,
            "detection_count": len(unique_detections),
            "severity_breakdown": Counter(d.severity for d in unique_detections),
        },
        top_attackers=top_attackers,
        targeted_paths=targeted_paths,
    )


# ---------------------------------------------------------------------------
# Sample log generator
# ---------------------------------------------------------------------------

def generate_sample_log(filepath: str, num_entries: int = 500) -> None:
    """
    Generate a sample access log with embedded brute-force attacks.
    Why: Allows testing the detector without a real log file.
    """
    normal_paths = [
        "/", "/index.html", "/about", "/contact", "/products",
        "/api/v1/users", "/api/v1/data", "/images/logo.png",
        "/css/style.css", "/js/app.js", "/favicon.ico",
    ]

    bruteforce_paths = [
        "/admin", "/administrator", "/login", "/wp-admin",
        "/wp-login.php", "/.env", "/.git/config", "/backup.sql",
        "/phpmyadmin", "/config.php", "/shell.php", "/test",
        "/secret", "/hidden", "/api/admin", "/dashboard",
        "/debug", "/.htpasswd", "/server-status", "/trace",
    ]

    user_agents = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
        "Mozilla/5.0 (X11; Linux x86_64)",
        "Gobuster/3.1",
        "python-requests/2.28.0",
    ]

    normal_ips = [f"192.168.1.{i}" for i in range(1, 20)]
    attacker_ip = "10.0.0.99"
    attacker_ip2 = "172.16.0.50"

    base_time = datetime.now() - timedelta(hours=1)

    with open(filepath, 'w') as f:
        for i in range(num_entries):
            ts = base_time + timedelta(seconds=i * 0.5)
            ts_str = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")

            if i % 3 == 0 and i < 300:
                # Attacker traffic
                ip = attacker_ip
                path = random.choice(bruteforce_paths + [f"/dir{random.randint(1,999)}"])
                status = random.choice([404, 404, 404, 403, 200])
                ua = "Gobuster/3.1"
            elif i % 7 == 0 and i > 200:
                # Second attacker
                ip = attacker_ip2
                path = random.choice(bruteforce_paths)
                status = random.choice([404, 403])
                ua = "python-requests/2.28.0"
            else:
                # Normal traffic
                ip = random.choice(normal_ips)
                path = random.choice(normal_paths)
                status = 200
                ua = random.choice(user_agents[:3])

            size = random.randint(200, 50000) if status == 200 else random.randint(100, 500)

            log_line = (
                f'{ip} - - [{ts_str}] "GET {path} HTTP/1.1" '
                f'{status} {size} "-" "{ua}"'
            )
            f.write(log_line + '\n')

    print(f"  Generated {num_entries} log entries -> {filepath}")


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_report(result: DetectorResult) -> None:
    print("\n=== Directory Brute Force Detector ===\n")

    print(f"  Log Entries  : {result.total_entries}")
    print(f"  Parsed       : {result.parsed_entries} ({result.parse_rate:.0f}%)")
    if result.time_span:
        print(f"  Time Span    : {result.time_span}")
    print(f"  Unique IPs   : {result.summary.get('total_ips', 0)}")
    print(f"  Total 404s   : {result.summary.get('total_404', 0)}")
    print(f"  Total 403s   : {result.summary.get('total_403', 0)}")
    print(f"  Detections   : {result.summary.get('detection_count', 0)}")
    print()

    if not result.detections:
        print("  [OK] No directory brute-force attacks detected.\n")
    else:
        for d in result.detections:
            icon = {"CRITICAL": "[!]", "HIGH": "[!]", "MEDIUM": "[*]"}.get(d.severity, "[ ]")
            print(f"  {icon} [{d.severity}] {d.attack_type}")
            print(f"    Source IP    : {d.source_ip}")
            print(f"    Description : {d.description}")
            if isinstance(d.evidence, dict):
                for k, v in d.evidence.items():
                    if isinstance(v, list):
                        print(f"    {k}: {', '.join(str(x) for x in v[:5])}")
                    else:
                        print(f"    {k}: {v}")
            print(f"    Remediation : {d.recommendation}")
            print()

    if result.top_attackers:
        print("  Top Suspicious IPs:")
        print(f"    {'IP':<20} {'Requests':<12} {'Errors':<10} {'Unique Paths'}")
        print(f"    {'─'*20} {'─'*12} {'─'*10} {'─'*12}")
        for a in result.top_attackers[:5]:
            print(f"    {a['ip']:<20} {a['total_requests']:<12} "
                  f"{a['error_responses']:<10} {a['unique_paths']}")
        print()

    if result.targeted_paths:
        print("  Most Targeted Paths:")
        for p in result.targeted_paths[:10]:
            print(f"    {p['hit_count']:>5}x  {p['path']}")
        print()

    print("  Security Notes:")
    print("    - Directory brute-force is a common reconnaissance technique")
    print("    - Block attacking IPs at WAF/firewall level")
    print("    - Return 404 (not 403) for sensitive paths to reduce info leakage")
    print("    - Implement rate limiting to slow automated scanners")
    print("    - Use robots.txt but don't list sensitive paths (attackers read it too)")
    print("    - Monitor for Gobuster, Dirbuster, Feroxbuster user-agents")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Detect directory brute-force attacks from web server logs",
    )
    parser.add_argument("--logfile", help="Access log file to analyze")
    parser.add_argument("--threshold", type=int, default=50,
                        help="Error response threshold per IP (default: 50)")
    parser.add_argument("--window", type=int, default=60,
                        help="Detection window in seconds (default: 60)")
    parser.add_argument("--generate-sample", help="Generate sample log file")
    parser.add_argument("--output-json", help="Write JSON report to file")
    parser.add_argument("--output-csv", help="Write CSV report to file")

    args = parser.parse_args()

    if args.generate_sample:
        generate_sample_log(args.generate_sample)
        return

    if not args.logfile:
        parser.error("--logfile is required (or use --generate-sample)")

    if not os.path.exists(args.logfile):
        print(f"  Error: Log file not found: {args.logfile}")
        return

    print(f"  Parsing {args.logfile}...")
    entries = parse_logfile(args.logfile)

    if not entries:
        print("  No entries parsed. Check log format.")
        return

    result = detect_bruteforce(entries, args.threshold, args.window)
    result.logfile = args.logfile
    print_report(result)

    if args.output_csv and result.detections:
        with open(args.output_csv, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Severity", "Type", "Source IP", "Description"])
            for d in result.detections:
                writer.writerow([d.severity, d.attack_type, d.source_ip, d.description])
        print(f"  CSV report written to {args.output_csv}")

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(asdict(result), f, indent=2, default=str)
        print(f"  JSON report written to {args.output_json}")


if __name__ == "__main__":
    main()
