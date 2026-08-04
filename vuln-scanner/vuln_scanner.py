"""
Vulnerability Scanner
======================================================
A comprehensive CLI tool for scanning hosts, detecting services, looking up
CVEs, and generating vulnerability assessment reports.

Why this tool exists (security reasoning):
  Vulnerability scanning is a core security practice. It combines port
  scanning, service fingerprinting, and CVE database correlation to
  identify exploitable weaknesses. Understanding vulnerability assessment
  methodology is essential for security engineers, penetration testers,
  and compliance auditors.

Features:
  - Host discovery (ping check)
  - TCP port scanning with service detection
  - Banner grabbing for version identification
  - Service version fingerprinting
  - CVE lookup via service name/version matching
  - Risk rating (Critical/High/Medium/Low/Info)
  - CVSS score estimation
  - Remediation suggestions
  - CSV/JSON/HTML report export
  - Built-in vulnerability database (no API required)

Usage:
  python vuln_scanner.py --target 192.168.1.1
  python vuln_scanner.py --target example.com --ports 1-1024
  python vuln_scanner.py --target 10.0.0.1 --deep --output-json report.json
  python vuln_scanner.py --target example.com --ports 80,443,22 --output-csv vulns.csv

Limitations:
  - Built-in CVE database is a small curated subset; not comprehensive
  - Service version detection is heuristic (banner-based)
  - No exploit verification (detection only)
  - No authenticated scanning
  - Cannot detect all vulnerability types (logic flaws, etc.)
  - For production: use OpenVAS, Nessus, or Qualys
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, asdict, field
from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class ServiceInfo:
    port: int
    protocol: str
    service: str
    version: Optional[str]
    banner: Optional[str]
    state: str  # open, closed, filtered


@dataclass
class Vulnerability:
    cve_id: str
    service: str
    severity: str       # CRITICAL, HIGH, MEDIUM, LOW, INFO
    cvss_score: float
    description: str
    affected_versions: str
    remediation: str
    references: List[str]


@dataclass
class ScanResult:
    target: str
    ip_address: str
    scan_start: str
    scan_end: str
    duration_seconds: float
    host_alive: bool
    services: List[ServiceInfo]
    vulnerabilities: List[Vulnerability]
    risk_summary: Dict[str, int]
    overall_risk: str
    recommendations: List[str]


# ---------------------------------------------------------------------------
# Well-known ports
# ---------------------------------------------------------------------------
WELL_KNOWN_PORTS = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "dns", 80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
    139: "netbios-ssn", 143: "imap", 443: "https", 445: "smb",
    465: "smtps", 587: "smtp", 993: "imaps", 995: "pop3s",
    1433: "mssql", 1521: "oracle", 3306: "mysql", 3389: "rdp",
    5432: "postgresql", 5900: "vnc", 6379: "redis", 8080: "http-proxy",
    8443: "https-alt", 9200: "elasticsearch", 27017: "mongodb",
}

DEFAULT_SCAN_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    465, 587, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900,
    6379, 8080, 8443, 9200, 27017,
]


# ---------------------------------------------------------------------------
# Built-in vulnerability database
# ---------------------------------------------------------------------------
# A curated subset of well-known vulnerabilities for common services.
# In production, this would query the NVD API or a local CVE database.

VULN_DATABASE: List[Dict] = [
    # SSH vulnerabilities
    {
        "cve": "CVE-2023-48795", "service": "ssh", "severity": "MEDIUM",
        "cvss": 5.9, "description": "Terrapin Attack  -- SSH channel integrity bypass",
        "affected": "OpenSSH < 9.6", "pattern": r"openssh[_-]([0-8]\.|9\.[0-5])",
        "remediation": "Upgrade to OpenSSH 9.6 or later",
        "refs": ["https://nvd.nist.gov/vuln/detail/CVE-2023-48795"],
    },
    {
        "cve": "CVE-2024-6387", "service": "ssh", "severity": "CRITICAL",
        "cvss": 9.8, "description": "regreSSHion  -- unauthenticated RCE in OpenSSH",
        "affected": "OpenSSH 8.5p1 - 9.7p1", "pattern": r"openssh[_-](8\.[5-9]|9\.[0-7])",
        "remediation": "Upgrade to OpenSSH 9.8p1 or later immediately",
        "refs": ["https://nvd.nist.gov/vuln/detail/CVE-2024-6387"],
    },
    # HTTP/Web vulnerabilities
    {
        "cve": "CVE-2021-44228", "service": "http", "severity": "CRITICAL",
        "cvss": 10.0, "description": "Log4Shell  -- Apache Log4j RCE",
        "affected": "Apache Log4j 2.0 - 2.14.1", "pattern": r"log4j[_-]2\.(0|[1-9]|1[0-4])\.",
        "remediation": "Upgrade to Log4j 2.17.1 or later",
        "refs": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
    },
    {
        "cve": "CVE-2021-41773", "service": "http", "severity": "HIGH",
        "cvss": 7.5, "description": "Apache HTTP Server path traversal",
        "affected": "Apache/2.4.49", "pattern": r"apache/2\.4\.49\b",
        "remediation": "Upgrade to Apache 2.4.51 or later",
        "refs": ["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"],
    },
    {
        "cve": "CVE-2017-5638", "service": "http", "severity": "CRITICAL",
        "cvss": 10.0, "description": "Apache Struts 2 RCE (Equifax breach)",
        "affected": "Apache Struts 2.3.5 - 2.3.31, 2.5 - 2.5.10",
        "pattern": r"struts", "remediation": "Upgrade Apache Struts to latest version",
        "refs": ["https://nvd.nist.gov/vuln/detail/CVE-2017-5638"],
    },
    # FTP
    {
        "cve": "CVE-2015-3306", "service": "ftp", "severity": "CRITICAL",
        "cvss": 10.0, "description": "ProFTPD mod_copy unauthenticated file copy",
        "affected": "ProFTPD < 1.3.5b", "pattern": r"proftpd[_\s]1\.3\.[0-4]",
        "remediation": "Upgrade to ProFTPD 1.3.5b or later",
        "refs": ["https://nvd.nist.gov/vuln/detail/CVE-2015-3306"],
    },
    {
        "cve": "CVE-2011-0762", "service": "ftp", "severity": "MEDIUM",
        "cvss": 5.0, "description": "vsftpd 2.3.4 backdoor (intentionally planted)",
        "affected": "vsftpd 2.3.4", "pattern": r"vsftpd\s*2\.3\.4",
        "remediation": "Upgrade to latest vsftpd version from trusted source",
        "refs": ["https://nvd.nist.gov/vuln/detail/CVE-2011-0762"],
    },
    # SMB
    {
        "cve": "CVE-2017-0144", "service": "smb", "severity": "CRITICAL",
        "cvss": 9.8, "description": "EternalBlue  -- WannaCry / NotPetya SMBv1 RCE",
        "affected": "Windows SMBv1", "pattern": r"(smb|microsoft-ds|windows)",
        "remediation": "Apply MS17-010 patch, disable SMBv1",
        "refs": ["https://nvd.nist.gov/vuln/detail/CVE-2017-0144"],
    },
    # MySQL
    {
        "cve": "CVE-2012-2122", "service": "mysql", "severity": "HIGH",
        "cvss": 7.5, "description": "MySQL authentication bypass",
        "affected": "MySQL 5.1, 5.5, 5.6 (specific builds)",
        "pattern": r"mysql.*5\.[156]\.",
        "remediation": "Upgrade to patched MySQL version",
        "refs": ["https://nvd.nist.gov/vuln/detail/CVE-2012-2122"],
    },
    # Redis
    {
        "cve": "CVE-2022-0543", "service": "redis", "severity": "CRITICAL",
        "cvss": 10.0, "description": "Redis Lua sandbox escape RCE",
        "affected": "Redis (Debian packages)", "pattern": r"redis",
        "remediation": "Upgrade Redis and restrict network access",
        "refs": ["https://nvd.nist.gov/vuln/detail/CVE-2022-0543"],
    },
    # Elasticsearch
    {
        "cve": "CVE-2015-1427", "service": "elasticsearch", "severity": "CRITICAL",
        "cvss": 9.8, "description": "Elasticsearch Groovy script RCE",
        "affected": "Elasticsearch < 1.4.3", "pattern": r"elasticsearch.*1\.[0-3]\.",
        "remediation": "Upgrade to Elasticsearch 1.4.3+ or disable dynamic scripting",
        "refs": ["https://nvd.nist.gov/vuln/detail/CVE-2015-1427"],
    },
    # MongoDB
    {
        "cve": "GENERAL-MONGO-NOAUTH", "service": "mongodb", "severity": "CRITICAL",
        "cvss": 9.8, "description": "MongoDB exposed without authentication",
        "affected": "MongoDB (default config)", "pattern": r"mongo",
        "remediation": "Enable authentication, bind to localhost, use firewall rules",
        "refs": ["https://docs.mongodb.com/manual/security/"],
    },
    # RDP
    {
        "cve": "CVE-2019-0708", "service": "rdp", "severity": "CRITICAL",
        "cvss": 9.8, "description": "BlueKeep  -- RDP pre-auth RCE",
        "affected": "Windows 7, Server 2008 R2 and earlier",
        "pattern": r"(rdp|ms-wbt-server|microsoft terminal)",
        "remediation": "Apply KB4499175 patch, enable NLA, restrict RDP access",
        "refs": ["https://nvd.nist.gov/vuln/detail/CVE-2019-0708"],
    },
    # Telnet
    {
        "cve": "GENERAL-TELNET", "service": "telnet", "severity": "HIGH",
        "cvss": 7.5, "description": "Telnet transmits credentials in cleartext",
        "affected": "All telnet implementations",
        "pattern": r"telnet",
        "remediation": "Disable telnet and use SSH instead",
        "refs": ["https://tools.ietf.org/html/rfc4251"],
    },
    # VNC
    {
        "cve": "CVE-2006-2369", "service": "vnc", "severity": "HIGH",
        "cvss": 7.5, "description": "RealVNC authentication bypass",
        "affected": "RealVNC 4.1.1 and earlier", "pattern": r"(vnc|rfb)",
        "remediation": "Upgrade VNC, use SSH tunnel for VNC access",
        "refs": ["https://nvd.nist.gov/vuln/detail/CVE-2006-2369"],
    },
]

# General security checks (not CVE-specific)
GENERAL_CHECKS = [
    {
        "check": "unencrypted_service",
        "ports": [21, 23, 80, 110, 143, 25],
        "severity": "MEDIUM",
        "description": "Unencrypted service  -- credentials transmitted in cleartext",
        "remediation": "Use encrypted alternatives (SFTP, SSH, HTTPS, IMAPS, etc.)",
    },
    {
        "check": "database_exposed",
        "ports": [3306, 5432, 27017, 6379, 9200, 1521, 1433],
        "severity": "HIGH",
        "description": "Database port exposed to network  -- potential direct access",
        "remediation": "Restrict database access to application servers only (firewall rules)",
    },
    {
        "check": "management_exposed",
        "ports": [3389, 5900, 22, 23],
        "severity": "MEDIUM",
        "description": "Remote management service exposed  -- brute-force target",
        "remediation": "Use VPN/jump box, implement MFA, restrict source IPs",
    },
]


# ---------------------------------------------------------------------------
# Port scanning & service detection
# ---------------------------------------------------------------------------

def scan_port(target: str, port: int, timeout: float = 2.0) -> ServiceInfo:
    """Scan a single port and grab banner."""
    service_name = WELL_KNOWN_PORTS.get(port, "unknown")

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((target, port))

        if result == 0:
            banner = _grab_banner(sock, port)
            version = _extract_version(banner, service_name) if banner else None
            sock.close()
            return ServiceInfo(
                port=port, protocol="tcp", service=service_name,
                version=version, banner=banner, state="open",
            )
        sock.close()
        return ServiceInfo(port=port, protocol="tcp", service=service_name,
                          version=None, banner=None, state="closed")

    except socket.timeout:
        return ServiceInfo(port=port, protocol="tcp", service=service_name,
                          version=None, banner=None, state="filtered")
    except (OSError, ConnectionError):
        return ServiceInfo(port=port, protocol="tcp", service=service_name,
                          version=None, banner=None, state="closed")


def _grab_banner(sock: socket.socket, port: int) -> Optional[str]:
    """Grab service banner."""
    try:
        sock.settimeout(3.0)
        if port in (80, 8080, 8443, 443):
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n")
        elif port == 25:
            pass
        elif port in (21, 22, 110, 143):
            pass
        else:
            sock.sendall(b"\r\n")
        banner = sock.recv(1024).decode('utf-8', errors='replace').strip()
        return banner[:500] if banner else None
    except (socket.timeout, OSError):
        return None


def _extract_version(banner: str, service: str) -> Optional[str]:
    """Extract software version from banner."""
    if not banner:
        return None

    patterns = [
        r'(OpenSSH[_\s][\d.p]+)',
        r'(Apache/[\d.]+)',
        r'(nginx/[\d.]+)',
        r'(Microsoft-IIS/[\d.]+)',
        r'(MySQL\s+[\d.]+)',
        r'(PostgreSQL\s+[\d.]+)',
        r'(Redis\s+[\d.]+)',
        r'(ProFTPD\s+[\d.]+)',
        r'(vsftpd\s+[\d.]+)',
        r'(Server:\s*\S+)',
    ]

    for pattern in patterns:
        match = re.search(pattern, banner, re.IGNORECASE)
        if match:
            return match.group(1).strip()

    return None


def check_host_alive(target: str) -> bool:
    """Check if host is alive via TCP connect on common ports."""
    for port in [80, 443, 22, 21]:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            result = sock.connect_ex((target, port))
            sock.close()
            if result == 0:
                return True
        except Exception:
            continue
    return False


# ---------------------------------------------------------------------------
# Vulnerability matching
# ---------------------------------------------------------------------------

def find_vulnerabilities(services: List[ServiceInfo]) -> List[Vulnerability]:
    """Match discovered services against vulnerability database."""
    vulns: List[Vulnerability] = []
    seen_cves: Set[str] = set()

    for svc in services:
        if svc.state != "open":
            continue

        # Check against CVE database
        for vuln_entry in VULN_DATABASE:
            if vuln_entry["cve"] in seen_cves:
                continue

            # Match by service name
            if vuln_entry["service"] not in svc.service:
                continue

            # Match by version pattern in banner
            banner_text = (svc.banner or "") + " " + (svc.version or "")
            if re.search(vuln_entry["pattern"], banner_text, re.IGNORECASE):
                vulns.append(Vulnerability(
                    cve_id=vuln_entry["cve"],
                    service=f"{svc.service} (port {svc.port})",
                    severity=vuln_entry["severity"],
                    cvss_score=vuln_entry["cvss"],
                    description=vuln_entry["description"],
                    affected_versions=vuln_entry["affected"],
                    remediation=vuln_entry["remediation"],
                    references=vuln_entry["refs"],
                ))
                seen_cves.add(vuln_entry["cve"])

        # General security checks
        for check in GENERAL_CHECKS:
            if svc.port in check["ports"]:
                check_id = f"{check['check']}_{svc.port}"
                if check_id not in seen_cves:
                    vulns.append(Vulnerability(
                        cve_id=check["check"].upper(),
                        service=f"{svc.service} (port {svc.port})",
                        severity=check["severity"],
                        cvss_score=5.0 if check["severity"] == "MEDIUM" else 7.0,
                        description=check["description"],
                        affected_versions="Any",
                        remediation=check["remediation"],
                        references=[],
                    ))
                    seen_cves.add(check_id)

    return sorted(vulns, key=lambda v: v.cvss_score, reverse=True)


# ---------------------------------------------------------------------------
# Scanner orchestrator
# ---------------------------------------------------------------------------

def run_scan(target: str, ports: List[int], threads: int = 50,
             timeout: float = 2.0) -> ScanResult:
    """Execute full vulnerability scan."""

    # Resolve target
    try:
        ip_address = socket.gethostbyname(target)
    except socket.gaierror:
        print(f"  Error: Could not resolve target: {target}")
        sys.exit(1)

    print(f"\n  Target    : {target} ({ip_address})")
    print(f"  Ports     : {len(ports)}")

    # Host alive check
    print("  Host check: ", end="", flush=True)
    alive = check_host_alive(ip_address)
    print(f"{'alive' if alive else 'no response'}")

    scan_start = datetime.now().isoformat()
    start_time = time.perf_counter()

    # Port scan
    print(f"  Scanning ports", end="", flush=True)
    services: List[ServiceInfo] = []
    progress_lock = threading.Lock()
    scanned = [0]

    def scan_one(port: int) -> ServiceInfo:
        result = scan_port(ip_address, port, timeout)
        with progress_lock:
            scanned[0] += 1
            if scanned[0] % max(1, len(ports) // 10) == 0:
                print(".", end="", flush=True)
        return result

    with ThreadPoolExecutor(max_workers=min(threads, len(ports))) as executor:
        futures = {executor.submit(scan_one, port): port for port in ports}
        for future in as_completed(futures):
            result = future.result()
            if result.state == "open":
                services.append(result)

    services.sort(key=lambda s: s.port)
    print(f" done ({len(services)} open)\n")

    # Vulnerability matching
    print("  Matching vulnerabilities...", flush=True)
    vulnerabilities = find_vulnerabilities(services)

    elapsed = time.perf_counter() - start_time
    scan_end = datetime.now().isoformat()

    # Risk summary
    risk_summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for v in vulnerabilities:
        risk_summary[v.severity] = risk_summary.get(v.severity, 0) + 1

    if risk_summary["CRITICAL"] > 0:
        overall = "CRITICAL"
    elif risk_summary["HIGH"] > 0:
        overall = "HIGH"
    elif risk_summary["MEDIUM"] > 0:
        overall = "MEDIUM"
    elif risk_summary["LOW"] > 0:
        overall = "LOW"
    else:
        overall = "INFO"

    # Recommendations
    recommendations = _generate_recommendations(services, vulnerabilities)

    return ScanResult(
        target=target, ip_address=ip_address,
        scan_start=scan_start, scan_end=scan_end,
        duration_seconds=round(elapsed, 2),
        host_alive=alive,
        services=services,
        vulnerabilities=vulnerabilities,
        risk_summary=risk_summary,
        overall_risk=overall,
        recommendations=recommendations,
    )


def _generate_recommendations(services: List[ServiceInfo],
                               vulns: List[Vulnerability]) -> List[str]:
    """Generate actionable recommendations."""
    recs = []

    open_ports = {s.port for s in services}

    if any(v.severity == "CRITICAL" for v in vulns):
        recs.append("URGENT: Patch critical vulnerabilities immediately")

    if 23 in open_ports:
        recs.append("Disable Telnet and replace with SSH")
    if 21 in open_ports:
        recs.append("Replace FTP with SFTP or FTPS")
    if {3306, 5432, 27017, 6379, 9200} & open_ports:
        recs.append("Restrict database ports to internal networks only")
    if 3389 in open_ports:
        recs.append("Secure RDP with NLA, MFA, and source IP restrictions")
    if 80 in open_ports and 443 not in open_ports:
        recs.append("Enable HTTPS and redirect HTTP traffic")

    recs.append("Re-scan after applying patches to verify remediation")

    return recs


# ---------------------------------------------------------------------------
# Port parsing
# ---------------------------------------------------------------------------

def parse_ports(port_str: str) -> List[int]:
    """Parse port specification."""
    ports: Set[int] = set()
    for part in port_str.split(','):
        part = part.strip()
        if '-' in part:
            start, end = part.split('-', 1)
            for p in range(int(start), int(end) + 1):
                if 1 <= p <= 65535:
                    ports.add(p)
        else:
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_report(result: ScanResult) -> None:
    print("=== Vulnerability Scanner Report ===\n")

    risk_icon = {"CRITICAL": "[!]", "HIGH": "[!]", "MEDIUM": "[*]",
                "LOW": "[+]", "INFO": "[i]"}.get(result.overall_risk, "[ ]")

    print(f"  Target       : {result.target} ({result.ip_address})")
    print(f"  Host Status  : {'Alive' if result.host_alive else 'No response'}")
    print(f"  Duration     : {result.duration_seconds}s")
    print(f"  Overall Risk : {risk_icon} {result.overall_risk}")
    print(f"  Open Ports   : {len(result.services)}")
    print(f"  Vulnerabilities: {len(result.vulnerabilities)}")
    print(f"  Risk Breakdown: {result.risk_summary}")
    print()

    # Services
    if result.services:
        print("  Discovered Services:")
        print(f"    {'Port':<8} {'Service':<15} {'Version':<30} {'Banner'}")
        print(f"    {'─'*8} {'─'*15} {'─'*30} {'─'*30}")
        for svc in result.services:
            ver = svc.version or ""
            banner = (svc.banner or "")[:40]
            print(f"    {svc.port:<8} {svc.service:<15} {ver:<30} {banner}")
        print()

    # Vulnerabilities
    if result.vulnerabilities:
        print("  Vulnerabilities Found:")
        for v in result.vulnerabilities:
            icon = {"CRITICAL": "[!]", "HIGH": "[!]", "MEDIUM": "[*]",
                    "LOW": "[+]"}.get(v.severity, "[ ]")
            print(f"\n    {icon} [{v.severity}] {v.cve_id} (CVSS: {v.cvss_score})")
            print(f"       Service    : {v.service}")
            print(f"       Description: {v.description}")
            print(f"       Affected   : {v.affected_versions}")
            print(f"       Fix        : {v.remediation}")
            if v.references:
                print(f"       Reference  : {v.references[0]}")
        print()
    else:
        print("  [OK] No known vulnerabilities detected.\n")

    # Recommendations
    if result.recommendations:
        print("  Recommendations:")
        for i, rec in enumerate(result.recommendations, 1):
            print(f"    {i}. {rec}")
        print()

    print("  Security Notes:")
    print("    - This scanner uses a curated CVE subset; not comprehensive")
    print("    - Version detection is banner-based and may be inaccurate")
    print("    - Always verify findings manually before patching")
    print("    - For production: use OpenVAS, Nessus, or Qualys")
    print("    - Scan with authorization only  -- unauthorized scanning is illegal")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Scan hosts for vulnerabilities with service detection and CVE lookup",
    )
    parser.add_argument("--target", required=True, help="Target IP or hostname")
    parser.add_argument("--ports", default=None,
                        help="Port spec: '80,443' or '1-1024' (default: common ports)")
    parser.add_argument("--threads", type=int, default=50,
                        help="Scan threads (default: 50)")
    parser.add_argument("--timeout", type=float, default=2.0,
                        help="Port timeout (default: 2.0s)")
    parser.add_argument("--deep", action="store_true",
                        help="Deep scan: ports 1-1024")
    parser.add_argument("--output-csv", help="Export to CSV")
    parser.add_argument("--output-json", help="Write JSON report")

    args = parser.parse_args()

    if args.ports:
        ports = parse_ports(args.ports)
    elif args.deep:
        ports = list(range(1, 1025))
    else:
        ports = DEFAULT_SCAN_PORTS

    result = run_scan(args.target, ports, args.threads, args.timeout)
    print_report(result)

    if args.output_csv:
        with open(args.output_csv, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["CVE", "Service", "Severity", "CVSS", "Description", "Remediation"])
            for v in result.vulnerabilities:
                writer.writerow([v.cve_id, v.service, v.severity, v.cvss_score,
                               v.description, v.remediation])
        print(f"  CSV report written to {args.output_csv}")

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(asdict(result), f, indent=2, default=str)
        print(f"  JSON report written to {args.output_json}")


if __name__ == "__main__":
    main()
