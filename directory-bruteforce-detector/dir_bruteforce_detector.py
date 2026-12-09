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
  - Slow scans spread beyond --window, or distributed across many /24s
    (residential proxy pools), stay below every threshold
  - User-agents are spoofable; the UA signal only catches lazy tooling
  - Post-attack analysis only (not real-time blocking)
  - Does not integrate with WAF for auto-blocking
  - Large log files may consume significant memory
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import os
import random
import re
import time
from collections import defaultdict, Counter
from dataclasses import dataclass, asdict, field
from datetime import datetime, timedelta, timezone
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
            if ts.tzinfo is not None:
                ts = ts.astimezone(timezone.utc).replace(tzinfo=None)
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
    """Parse an entire log file (see parse_logfile_counted for parse rate)."""
    return parse_logfile_counted(filepath)[0]


def parse_logfile_counted(filepath: str) -> Tuple[List[LogEntry], int]:
    """Parse a log file and return (entries, non-empty line count).

    Why the count: a low parse rate means the log format drifted and the
    detector is silently blind - that must be visible in the report.
    """
    entries = []
    total = 0
    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            if not line.strip():
                continue
            total += 1
            entry = parse_log_line(line)
            if entry:
                entries.append(entry)
    return entries, total


# ---------------------------------------------------------------------------
# Detection logic
# ---------------------------------------------------------------------------

# Known directory brute-force tools user-agents
SCANNER_USER_AGENTS = {
    "gobuster", "dirbuster", "feroxbuster", "dirb", "wfuzz", "ffuf", "dirsearch",
    "nikto", "skipfish", "burp", "zap", "sqlmap", "nuclei", "katana", "httpx",
    "nmap", "masscan", "wget", "curl", "python-requests", "python-httpx", "aiohttp",
    "httpclient", "go-http-client", "ruby", "perl", "libwww", "scrapy",
}

# Sensitive paths that indicate targeted enumeration. Why these were pruned:
# robots.txt, sitemap.xml, /.well-known, /health and /login are fetched by
# every crawler, browser and load balancer; counting them produced alerts
# for Googlebot.
SENSITIVE_PATHS = {
    "/.env", "/.git", "/.svn", "/.hg", "/.ds_store", "/.aws", "/.ssh", "/.docker",
    "/.htaccess", "/.htpasswd", "/.npmrc", "/.vscode", "/.idea",
    "/wp-admin", "/wp-login.php", "/wp-config.php", "/xmlrpc.php",
    "/administrator", "/admin", "/phpmyadmin", "/pma", "/adminer.php",
    "/server-status", "/server-info", "/actuator", "/jolokia", "/console",
    "/backup", "/backup.sql", "/backup.zip", "/dump.sql", "/db.sql", "/database.sql",
    "/config.php", "/config.yml", "/config.json", "/settings.py", "/web.config",
    "/application.properties", "/appsettings.json", "/docker-compose.yml",
    "/swagger", "/swagger-ui", "/api-docs", "/v2/api-docs", "/graphql", "/graphiql",
    "/shell.php", "/cmd.php", "/c99.php", "/r57.php", "/wso.php",
    "/debug", "/trace", "/_profiler", "/telescope", "/elmah.axd", "/vendor/phpunit",
    "/cgi-bin", "/.terraform", "/terraform.tfstate", "/id_rsa",
}
# Content found under these paths is a breach, not just recon.
SECRET_PATHS = ("/.env", "/.git/config", "/.git/head", "/.aws/credentials", "/id_rsa",
                "/terraform.tfstate", "/backup.sql", "/dump.sql", "/db.sql",
                "/database.sql", "/wp-config.php.bak", "/.htpasswd", "/.npmrc",
                "/actuator/env", "/actuator/heapdump", "/appsettings.json",
                "/docker-compose.yml", "/.ssh/")


def _norm_path(path: str) -> str:
    """Lower-cased, percent-decoded path without query string."""
    from urllib.parse import unquote
    return unquote(path.split("?", 1)[0]).lower()


def _is_sensitive(path: str) -> bool:
    # Why segment-aware matching: prefix matching on "/test" used to flag
    # "/testimonials" and "/admin" flagged "/administration-guide.html".
    p = _norm_path(path)
    for sp in SENSITIVE_PATHS:
        if p == sp or p.startswith(sp + "/") or p.startswith(sp + ".") or \
                (sp.endswith((".php", ".sql", ".zip", ".json", ".yml", ".py", ".config",
                              ".axd", ".properties")) and p == sp):
            return True
    return False


def _max_in_window(times: List[datetime], window: timedelta) -> int:
    """Largest number of events inside any sliding window (two pointers)."""
    times = sorted(times)
    best = lo = 0
    for hi in range(len(times)):
        while times[hi] - times[lo] > window:
            lo += 1
        best = max(best, hi - lo + 1)
    return best


def _subnet(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    prefix = 24 if addr.version == 4 else 64
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


def detect_bruteforce(entries: List[LogEntry],
                       threshold: int = 50,
                       window_seconds: int = 60,
                       logfile: str = "",
                       total_lines: Optional[int] = None) -> DetectorResult:
    """
    Analyze log entries for directory brute-force patterns.

    Detection signals:
    1. Error (404/403/401) burst from one IP inside --window seconds
    2. Known scanner user-agents (any request, not just the first)
    3. Targeting sensitive paths (segment-aware)
    4. Sensitive paths that answered 200 with content -> probable exposure
    5. Distributed scanning: a /24 (or IPv6 /64) collectively over threshold
       while no single member is (rotating-proxy / botnet enumeration)
    """
    detections: List[AttackDetection] = []
    window = timedelta(seconds=window_seconds)
    error_codes = (404, 403, 401)

    by_ip: Dict[str, List[LogEntry]] = defaultdict(list)
    for entry in entries:
        by_ip[entry.ip].append(entry)

    total_404 = sum(1 for e in entries if e.status == 404)
    total_403 = sum(1 for e in entries if e.status == 403)
    flagged_ips: Set[str] = set()

    for ip, ip_entries in by_ip.items():
        error_entries = [e for e in ip_entries if e.status in error_codes]
        error_count = len(error_entries)
        timed = [e.timestamp for e in error_entries if e.timestamp]
        # Why windowed: 50 404s over a month is broken links; 50 in a minute
        # is a wordlist. Without timestamps we fall back to the total.
        burst = _max_in_window(timed, window) if timed else error_count

        if burst >= threshold:
            flagged_ips.add(ip)
            unique_paths = len(set(e.path for e in error_entries))
            if len(timed) >= 2:
                duration = (max(timed) - min(timed)).total_seconds()
                rate = error_count / max(duration, 1) * 60
            else:
                duration, rate = 0, 0
            severity = "CRITICAL" if burst > threshold * 5 else \
                       "HIGH" if burst > threshold * 2 else "MEDIUM"
            detections.append(AttackDetection(
                severity=severity,
                attack_type="Directory Brute Force",
                source_ip=ip,
                description=f"{burst} error responses within {window_seconds}s "
                            f"({error_count} total, {unique_paths} unique paths) from {ip}",
                evidence={
                    "max_errors_in_window": burst,
                    "error_count": error_count,
                    "unique_paths": unique_paths,
                    "request_rate_per_min": round(rate, 1),
                    "duration_seconds": round(duration, 1),
                    "status_breakdown": dict(Counter(e.status for e in error_entries)),
                    "sample_paths": [e.path for e in error_entries[:10]],
                    "mitre_attack": "T1595.003",
                },
                recommendation=f"Block or rate-limit {ip} at the WAF/CDN. "
                               f"Check whether any probed path returned 200.",
            ))

        # Signal 2: scanner UA on *any* request (tools are often switched
        # mid-session, and the first request may be a browser-like probe).
        uas = Counter(e.user_agent for e in ip_entries if e.user_agent)
        for ua, n in uas.most_common():
            hit = next((s for s in SCANNER_USER_AGENTS if s in ua.lower()), None)
            if hit:
                detections.append(AttackDetection(
                    severity="HIGH" if hit not in ("curl", "wget", "python-requests",
                                                   "go-http-client", "ruby", "perl")
                    else "MEDIUM",
                    attack_type="Scanner Detected",
                    source_ip=ip,
                    description=f"Known scanning tool/client detected: {hit}",
                    evidence={"user_agent": ua, "scanner_tool": hit,
                              "requests_with_ua": n, "total_requests": len(ip_entries)},
                    recommendation=f"Review all requests from {ip}; UAs are trivially "
                                   f"spoofed, so absence of this signal proves nothing.",
                ))
                break

        # Signal 3 + 4: sensitive paths
        sensitive_hits = [e for e in ip_entries if _is_sensitive(e.path)]
        exposed = [e for e in sensitive_hits if e.status == 200 and e.size > 0]
        if len(sensitive_hits) >= 3:
            detections.append(AttackDetection(
                severity="HIGH",
                attack_type="Sensitive Path Enumeration",
                source_ip=ip,
                description=f"{len(sensitive_hits)} requests targeting sensitive paths from {ip}",
                evidence={
                    "sensitive_path_count": len(sensitive_hits),
                    "paths_targeted": sorted(set(e.path for e in sensitive_hits))[:15],
                    "found_accessible": sorted(set(e.path for e in exposed)),
                },
                recommendation="Ensure sensitive paths are not publicly accessible.",
            ))
        secret_hits = [e for e in exposed if any(_norm_path(e.path).startswith(s)
                                                 for s in SECRET_PATHS)]
        if secret_hits:
            detections.append(AttackDetection(
                severity="CRITICAL",
                attack_type="Probable Sensitive File Exposure",
                source_ip=ip,
                description=f"{ip} received HTTP 200 with content for "
                            f"{len(secret_hits)} secret-bearing path(s)",
                evidence={"paths": [f"{e.path} ({e.size} bytes)" for e in secret_hits][:10]},
                recommendation="Treat as a breach: remove the file, rotate every credential "
                               "it contained, and review what else this IP fetched.",
            ))

    # Signal 5: distributed enumeration by subnet
    by_net: Dict[str, List[LogEntry]] = defaultdict(list)
    for ip, ip_entries in by_ip.items():
        if ip not in flagged_ips:
            by_net[_subnet(ip)].extend(e for e in ip_entries if e.status in error_codes)
    for net, errs in by_net.items():
        members = {e.ip for e in errs}
        if len(members) < 3:
            continue
        timed = [e.timestamp for e in errs if e.timestamp]
        burst = _max_in_window(timed, window) if timed else len(errs)
        if burst >= threshold:
            detections.append(AttackDetection(
                severity="HIGH",
                attack_type="Distributed Directory Brute Force",
                source_ip=net,
                description=f"{len(members)} hosts in {net} produced {burst} errors within "
                            f"{window_seconds}s while each stayed under the per-IP threshold",
                evidence={"members": sorted(members)[:20], "max_errors_in_window": burst,
                          "unique_paths": len({e.path for e in errs})},
                recommendation=f"Rate-limit by subnet/ASN or JA4 fingerprint, not per IP.",
            ))

    seen = set()
    unique_detections = []
    for d in detections:
        key = (d.source_ip, d.attack_type)
        if key not in seen:
            seen.add(key)
            unique_detections.append(d)

    top_attackers = []
    for ip, ip_entries in sorted(
        by_ip.items(),
        key=lambda x: sum(1 for e in x[1] if e.status in error_codes),
        reverse=True,
    )[:10]:
        errors = sum(1 for e in ip_entries if e.status in error_codes)
        if errors > 0:
            top_attackers.append({
                "ip": ip,
                "total_requests": len(ip_entries),
                "error_responses": errors,
                "unique_paths": len(set(e.path for e in ip_entries)),
            })

    path_counter = Counter(e.path for e in entries if e.status in error_codes)
    targeted_paths = [{"path": p, "hit_count": c} for p, c in path_counter.most_common(20)]

    time_span = None
    timestamped = [e for e in entries if e.timestamp]
    if timestamped:
        first = min(e.timestamp for e in timestamped)
        last = max(e.timestamp for e in timestamped)
        time_span = f"{first.isoformat()} -> {last.isoformat()}"

    total = total_lines if total_lines is not None else len(entries)
    return DetectorResult(
        logfile=logfile,
        total_entries=total,
        parsed_entries=len(entries),
        parse_rate=round(len(entries) / max(total, 1) * 100, 1),
        time_span=time_span,
        detections=unique_detections,
        summary={
            "total_ips": len(by_ip),
            "total_404": total_404,
            "total_403": total_403,
            "detection_count": len(unique_detections),
            "severity_breakdown": dict(Counter(d.severity for d in unique_detections)),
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
        print(f"    {'-'*20} {'-'*12} {'-'*10} {'-'*12}")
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
    entries, total_lines = parse_logfile_counted(args.logfile)

    if not entries:
        print("  No entries parsed. Check log format.")
        return

    result = detect_bruteforce(entries, args.threshold, args.window,
                               logfile=args.logfile, total_lines=total_lines)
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
