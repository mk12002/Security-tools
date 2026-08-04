"""
Subdomain Scanner
======================================================
A comprehensive CLI tool for discovering subdomains using DNS resolution,
brute-force enumeration, and passive techniques.

Why this tool exists (security reasoning):
  Subdomain enumeration is a critical reconnaissance step. Each subdomain
  is a potential entry point  -- forgotten dev servers, staging environments,
  and admin panels are common targets. Bug bounty programs and penetration
  tests always begin with subdomain discovery.

Features:
  - DNS resolution (A, AAAA, CNAME records)
  - Brute-force subdomain discovery with built-in wordlist
  - Custom wordlist support
  - Wildcard detection and filtering
  - Multi-threaded scanning
  - Duplicate removal
  - IP address resolution
  - CSV/TXT/JSON export
  - Progress indicator

Usage:
  python subdomain_scanner.py --domain example.com
  python subdomain_scanner.py --domain example.com --wordlist custom.txt
  python subdomain_scanner.py --domain example.com --threads 50 --output-csv subs.csv
  python subdomain_scanner.py --domain example.com --output-json report.json

Limitations:
  - DNS brute-force depends on wordlist quality
  - Wildcard DNS may cause false positives
  - No Certificate Transparency log integration (would need API)
  - Rate limiting by DNS resolvers may slow scanning
  - Does not check for subdomain takeover vulnerabilities
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import socket
import sys
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, asdict, field
from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class SubdomainResult:
    subdomain: str
    ip_addresses: List[str]
    cname: Optional[str]
    is_alive: bool
    response_time_ms: float


@dataclass
class ScanResult:
    domain: str
    scan_start: str
    scan_end: str
    duration_seconds: float
    total_checked: int
    total_found: int
    wildcard_detected: bool
    wildcard_ip: Optional[str]
    subdomains: List[SubdomainResult]
    statistics: Dict[str, object]


# ---------------------------------------------------------------------------
# Built-in wordlist
# ---------------------------------------------------------------------------
# A curated list of common subdomain prefixes used in enumeration.
# Real tools use lists of 10,000-1,000,000+ entries.
BUILTIN_WORDLIST = [
    # Common services
    "www", "mail", "ftp", "smtp", "pop", "imap", "webmail", "email",
    "ns1", "ns2", "ns3", "ns4", "dns", "dns1", "dns2",
    # Development & staging
    "dev", "develop", "development", "staging", "stage", "stg",
    "test", "testing", "qa", "uat", "sandbox", "demo", "preview",
    "beta", "alpha", "canary", "rc", "release",
    # Infrastructure
    "api", "api1", "api2", "api-v1", "api-v2", "rest", "graphql",
    "app", "apps", "web", "www1", "www2", "www3",
    "cdn", "static", "assets", "media", "images", "img", "files",
    "proxy", "gateway", "lb", "load", "edge",
    # Admin & management
    "admin", "administrator", "manage", "manager", "management",
    "panel", "cp", "cpanel", "control", "dashboard",
    "portal", "internal", "intranet", "extranet",
    "monitoring", "monitor", "grafana", "kibana", "prometheus",
    # Database & backend
    "db", "database", "mysql", "postgres", "mongo", "redis",
    "elasticsearch", "elastic", "search", "solr",
    "cache", "memcached", "rabbitmq", "kafka",
    # CI/CD & DevOps
    "jenkins", "ci", "cd", "gitlab", "github", "bitbucket",
    "docker", "k8s", "kubernetes", "rancher", "terraform",
    "ansible", "puppet", "chef", "deploy", "build",
    # Security & auth
    "auth", "login", "sso", "oauth", "ldap", "vpn",
    "secure", "security", "waf", "firewall",
    # Communication
    "chat", "slack", "teams", "meet", "conference", "video",
    "support", "help", "helpdesk", "ticket", "jira",
    "wiki", "docs", "documentation", "confluence",
    # Marketing & analytics
    "blog", "news", "press", "marketing", "analytics",
    "tracking", "pixel", "ads", "advertising",
    "shop", "store", "ecommerce", "cart", "checkout",
    # Cloud & storage
    "cloud", "s3", "storage", "backup", "vault",
    "aws", "azure", "gcp", "oci",
    # Geographic
    "us", "eu", "uk", "de", "fr", "jp", "cn", "au",
    "east", "west", "north", "south",
    "us-east", "us-west", "eu-west",
    # Misc
    "old", "new", "legacy", "v1", "v2", "v3",
    "mobile", "m", "status", "health", "ping",
    "report", "reports", "log", "logs",
    "data", "api-gateway", "service", "services",
    "crm", "erp", "hr", "finance",
    "remote", "rdp", "citrix", "workspace",
]


# ---------------------------------------------------------------------------
# DNS resolution
# ---------------------------------------------------------------------------

def resolve_subdomain(subdomain: str, timeout: float = 3.0) -> SubdomainResult:
    """
    Resolve a subdomain via DNS lookup.
    Returns IP addresses and checks if the host is alive.
    """
    start = time.perf_counter()

    try:
        socket.setdefaulttimeout(timeout)

        # A record lookup
        ips = []
        try:
            results = socket.getaddrinfo(subdomain, None, socket.AF_INET)
            ips = list(set(r[4][0] for r in results))
        except socket.gaierror:
            pass

        # AAAA record
        ipv6 = []
        try:
            results = socket.getaddrinfo(subdomain, None, socket.AF_INET6)
            ipv6 = list(set(r[4][0] for r in results))
        except socket.gaierror:
            pass

        all_ips = ips + ipv6
        elapsed = (time.perf_counter() - start) * 1000

        # CNAME detection (heuristic: if hostname resolves to different domain)
        cname = None
        try:
            canonical = socket.getfqdn(subdomain)
            if canonical != subdomain and '.' in canonical:
                cname = canonical
        except Exception:
            pass

        return SubdomainResult(
            subdomain=subdomain,
            ip_addresses=all_ips,
            cname=cname,
            is_alive=len(all_ips) > 0,
            response_time_ms=round(elapsed, 2),
        )

    except Exception:
        elapsed = (time.perf_counter() - start) * 1000
        return SubdomainResult(
            subdomain=subdomain,
            ip_addresses=[],
            cname=None,
            is_alive=False,
            response_time_ms=round(elapsed, 2),
        )


# ---------------------------------------------------------------------------
# Wildcard detection
# ---------------------------------------------------------------------------

def detect_wildcard(domain: str) -> Tuple[bool, Optional[str]]:
    """
    Detect wildcard DNS by resolving a random subdomain.
    Why: Wildcard DNS (*.example.com) resolves ALL subdomains to the same IP,
    causing massive false positives. We detect and filter these.
    """
    import random
    import string

    random_prefix = ''.join(random.choices(string.ascii_lowercase, k=16))
    random_sub = f"{random_prefix}.{domain}"

    try:
        socket.setdefaulttimeout(3)
        results = socket.getaddrinfo(random_sub, None, socket.AF_INET)
        wildcard_ip = results[0][4][0]
        return True, wildcard_ip
    except (socket.gaierror, socket.timeout, OSError):
        return False, None


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

def run_scan(domain: str, wordlist: List[str], threads: int = 30,
             timeout: float = 3.0) -> ScanResult:
    """Execute subdomain scan with threading."""

    print(f"\n  Domain    : {domain}")
    print(f"  Wordlist  : {len(wordlist)} entries")
    print(f"  Threads   : {threads}")

    # Check wildcard
    print("  Checking wildcard DNS...", end=" ", flush=True)
    is_wildcard, wildcard_ip = detect_wildcard(domain)
    if is_wildcard:
        print(f"DETECTED (IP: {wildcard_ip})")
        print("    Wildcard entries will be filtered out.")
    else:
        print("not detected")

    scan_start = datetime.now().isoformat()
    start_time = time.perf_counter()

    # Build subdomain list
    subdomains_to_check = [f"{prefix}.{domain}" for prefix in wordlist]

    found: List[SubdomainResult] = []
    progress_lock = threading.Lock()
    checked = [0]

    print(f"\n  Scanning", end="", flush=True)

    def scan_one(subdomain: str) -> Optional[SubdomainResult]:
        result = resolve_subdomain(subdomain, timeout)
        with progress_lock:
            checked[0] += 1
            if checked[0] % max(1, len(subdomains_to_check) // 20) == 0:
                print(".", end="", flush=True)
        return result if result.is_alive else None

    with ThreadPoolExecutor(max_workers=min(threads, len(subdomains_to_check))) as executor:
        futures = {executor.submit(scan_one, sub): sub for sub in subdomains_to_check}
        for future in as_completed(futures):
            result = future.result()
            if result:
                # Filter wildcard
                if is_wildcard and wildcard_ip:
                    if wildcard_ip in result.ip_addresses and len(result.ip_addresses) == 1:
                        continue  # Skip wildcard match
                found.append(result)

    elapsed = time.perf_counter() - start_time
    scan_end = datetime.now().isoformat()
    print(f" done ({elapsed:.1f}s)\n")

    # Remove duplicates and sort
    seen = set()
    unique_found = []
    for sub in sorted(found, key=lambda x: x.subdomain):
        if sub.subdomain not in seen:
            seen.add(sub.subdomain)
            unique_found.append(sub)

    # Statistics
    ip_counter: Dict[str, int] = {}
    for sub in unique_found:
        for ip in sub.ip_addresses:
            ip_counter[ip] = ip_counter.get(ip, 0) + 1

    return ScanResult(
        domain=domain,
        scan_start=scan_start,
        scan_end=scan_end,
        duration_seconds=round(elapsed, 2),
        total_checked=len(subdomains_to_check),
        total_found=len(unique_found),
        wildcard_detected=is_wildcard,
        wildcard_ip=wildcard_ip,
        subdomains=unique_found,
        statistics={
            "unique_ips": len(ip_counter),
            "top_ips": sorted(ip_counter.items(), key=lambda x: -x[1])[:5],
            "with_cname": sum(1 for s in unique_found if s.cname),
        },
    )


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_report(result: ScanResult) -> None:
    print("=== Subdomain Scanner Report ===\n")

    print(f"  Domain          : {result.domain}")
    print(f"  Duration        : {result.duration_seconds}s")
    print(f"  Checked         : {result.total_checked} subdomains")
    print(f"  Found           : {result.total_found} alive")
    print(f"  Wildcard DNS    : {'Yes (' + result.wildcard_ip + ')' if result.wildcard_detected else 'No'}")
    print()

    if not result.subdomains:
        print("  No subdomains found.\n")
    else:
        print(f"  {'Subdomain':<40} {'IP Address':<18} {'CNAME':<25} {'Time'}")
        print(f"  {'─'*40} {'─'*18} {'─'*25} {'─'*8}")
        for sub in result.subdomains:
            ip_str = sub.ip_addresses[0] if sub.ip_addresses else "N/A"
            cname_str = sub.cname[:24] if sub.cname else ""
            print(f"  {sub.subdomain:<40} {ip_str:<18} {cname_str:<25} {sub.response_time_ms:>5.0f}ms")
        print()

    # Statistics
    stats = result.statistics
    print(f"  Statistics:")
    print(f"    Unique IPs    : {stats.get('unique_ips', 0)}")
    print(f"    With CNAME    : {stats.get('with_cname', 0)}")
    if stats.get('top_ips'):
        print(f"    Top IPs:")
        for ip, count in stats['top_ips']:
            print(f"      {ip}  -- {count} subdomain(s)")
    print()

    print("  Security Notes:")
    print("    - Each subdomain is a potential attack surface")
    print("    - Check discovered subdomains for outdated software/configurations")
    print("    - Staging/dev subdomains often lack security controls")
    print("    - CNAME records may indicate third-party services (subdomain takeover risk)")
    print("    - Combine with port scanning and vulnerability assessment")
    print("    - Use Certificate Transparency logs for passive enumeration")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Discover subdomains using DNS brute-force enumeration",
    )
    parser.add_argument("--domain", required=True, help="Target domain")
    parser.add_argument("--wordlist", help="Custom wordlist file (one prefix per line)")
    parser.add_argument("--threads", type=int, default=30,
                        help="Number of threads (default: 30)")
    parser.add_argument("--timeout", type=float, default=3.0,
                        help="DNS timeout in seconds (default: 3.0)")
    parser.add_argument("--output-csv", help="Export to CSV")
    parser.add_argument("--output-txt", help="Export to TXT (one subdomain per line)")
    parser.add_argument("--output-json", help="Write JSON report to file")

    args = parser.parse_args()

    # Load wordlist
    if args.wordlist:
        with open(args.wordlist, "r") as f:
            wordlist = [line.strip() for line in f if line.strip() and not line.startswith('#')]
    else:
        wordlist = BUILTIN_WORDLIST

    result = run_scan(args.domain, wordlist, args.threads, args.timeout)
    print_report(result)

    if args.output_csv:
        with open(args.output_csv, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Subdomain", "IP", "CNAME", "Response_ms"])
            for sub in result.subdomains:
                writer.writerow([
                    sub.subdomain,
                    ";".join(sub.ip_addresses),
                    sub.cname or "",
                    sub.response_time_ms,
                ])
        print(f"  CSV exported to {args.output_csv}")

    if args.output_txt:
        with open(args.output_txt, "w", encoding="utf-8") as f:
            for sub in result.subdomains:
                f.write(sub.subdomain + "\n")
        print(f"  TXT exported to {args.output_txt}")

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(asdict(result), f, indent=2, default=str)
        print(f"  JSON report written to {args.output_json}")


if __name__ == "__main__":
    main()
