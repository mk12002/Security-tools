"""
Advanced Port Scanner
======================================================
A comprehensive TCP port scanner with service detection, banner grabbing,
threading for speed, and multiple scan modes.

Why this tool exists (security reasoning):
  Port scanning is the first step in network reconnaissance. Open ports
  reveal running services, and each service is a potential attack surface.
  Understanding port scanning teaches TCP/IP fundamentals, service
  fingerprinting, and network security assessment methodology.

Features:
  - TCP connect scan (full three-way handshake)
  - Configurable port ranges and common port presets
  - Service detection via banner grabbing
  - Well-known port service mapping
  - Multi-threaded scanning (configurable thread count)
  - Timeout configuration
  - OS detection hints from open port combinations
  - CSV/JSON export
  - Progress indicator

Usage:
  python port_scanner.py --target 192.168.1.1
  python port_scanner.py --target example.com --ports 1-1024
  python port_scanner.py --target 10.0.0.1 --ports 80,443,8080
  python port_scanner.py --target 192.168.1.1 --preset common
  python port_scanner.py --target example.com --ports 1-65535 --threads 200
  python port_scanner.py --target 192.168.1.1 --banner --output-json scan.json

Limitations:
  - TCP connect scan only (no SYN/stealth scan  -- requires raw sockets)
  - No UDP scanning (would require raw sockets or OS-specific APIs)
  - Banner grabbing adds significant scan time
  - Firewalls may cause false negatives (filtered ports appear closed)
  - Scanning without authorization is illegal in most jurisdictions
  - High thread counts may trigger IDS/IPS alerts
"""

from __future__ import annotations

import argparse
import errno
import ipaddress
import ssl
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
class PortResult:
    port: int
    state: str            # open, closed, filtered
    service: str          # service name from well-known ports
    banner: Optional[str] # grabbed banner
    response_time_ms: float


@dataclass
class ScanResult:
    target: str
    ip_address: str
    hostname: str
    scan_start: str
    scan_end: str
    duration_seconds: float
    ports_scanned: int
    ports_open: int
    ports_closed: int
    ports_filtered: int
    open_ports: List[PortResult]
    os_guess: Optional[str]
    scan_settings: dict


# ---------------------------------------------------------------------------
# Well-known ports and services
# ---------------------------------------------------------------------------
WELL_KNOWN_PORTS: Dict[int, str] = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP",
    88: "Kerberos", 110: "POP3", 111: "RPCBind", 119: "NNTP",
    123: "NTP", 135: "MSRPC", 137: "NetBIOS-NS", 138: "NetBIOS-DGM",
    139: "NetBIOS-SSN", 143: "IMAP", 161: "SNMP", 162: "SNMP-Trap",
    179: "BGP", 194: "IRC", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 514: "Syslog", 515: "LPD", 520: "RIP", 587: "SMTP",
    631: "IPP", 636: "LDAPS", 993: "IMAPS", 995: "POP3S",
    1080: "SOCKS", 1433: "MSSQL", 1434: "MSSQL-Browser",
    1521: "Oracle", 1723: "PPTP", 2049: "NFS", 2082: "cPanel",
    2083: "cPanel-SSL", 2181: "ZooKeeper", 2375: "Docker",
    2376: "Docker-SSL", 3306: "MySQL", 3389: "RDP", 3690: "SVN",
    4443: "HTTPS-Alt", 5000: "Flask/UPnP", 5432: "PostgreSQL",
    5900: "VNC", 5985: "WinRM", 5986: "WinRM-SSL", 6379: "Redis",
    6443: "Kubernetes", 6667: "IRC", 8000: "HTTP-Alt", 8080: "HTTP-Proxy",
    8443: "HTTPS-Alt", 8888: "HTTP-Alt", 9090: "Prometheus",
    9200: "Elasticsearch", 9300: "Elasticsearch", 9418: "Git",
    11211: "Memcached", 15672: "RabbitMQ", 27017: "MongoDB",
    27018: "MongoDB", 50000: "SAP",
}

# Common port presets
PORT_PRESETS = {
    "common": [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
               993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017],
    "web": [80, 443, 8000, 8080, 8443, 8888, 9090, 3000, 4443, 5000],
    "database": [1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017, 5984],
    "mail": [25, 110, 143, 465, 587, 993, 995],
    # Why: v1 used range(1, 101), which is NOT the most common ports. This is nmap's
    # top-100 TCP list (by observed frequency in nmap-services).
    "top100": [7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139,
               143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587,
               631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755,
               1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051,
               5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008,
               8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155,
               49156, 49157],
    "cloud-native": [2375, 2376, 2379, 2380, 3000, 4194, 5000, 5601, 6443, 8001, 8080, 8443, 9090,
                     9093, 9100, 9200, 9300, 10250, 10255, 10256, 15672, 30000, 32000],
    "full": list(range(1, 65536)),
}


# Ports that should almost never be reachable from untrusted networks.
RISKY_PORTS = {
    23: "Telnet: cleartext logins", 445: "SMB: wormable history (EternalBlue), never expose",
    3389: "RDP: brute-force/BlueKeep target; put behind VPN/ZTNA", 5900: "VNC: often weak/no auth",
    2375: "Docker API without TLS = root on host", 2379: "etcd: may hold Kubernetes secrets",
    10250: "Kubelet API: exec into pods if anonymous auth on", 10255: "Kubelet read-only API",
    6379: "Redis: often no auth", 9200: "Elasticsearch: often no auth", 11211: "Memcached: data leak/DDoS amp",
    27017: "MongoDB: check auth", 5432: "PostgreSQL exposed", 3306: "MySQL exposed", 1433: "MSSQL exposed",
    5601: "Kibana exposed", 15672: "RabbitMQ management", 9090: "Prometheus: leaks internal topology",
}
TLS_PORTS = {443, 465, 636, 853, 993, 995, 2376, 4443, 5986, 6443, 8443, 9443, 10250}

# ---------------------------------------------------------------------------
# Port scanning
# ---------------------------------------------------------------------------

def scan_port(target: str, port: int, timeout: float = 1.0,
              grab_banner: bool = False, hostname: str = "") -> PortResult:
    """
    Scan a single port using TCP connect.
    Why TCP connect: Full three-way handshake is the most reliable scan
    method and doesn't require elevated privileges. The downside is it's
    easily logged by the target.
    """
    service = WELL_KNOWN_PORTS.get(port, "unknown")
    start = time.perf_counter()

    try:
        family = socket.AF_INET6 if ":" in target else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((target, port))
        elapsed = (time.perf_counter() - start) * 1000

        if result == 0:
            banner = None
            if grab_banner:
                banner = _grab_banner(sock, port, hostname or target)

            sock.close()
            return PortResult(
                port=port, state="open", service=service,
                banner=banner, response_time_ms=round(elapsed, 2),
            )
        sock.close()
        # Why: only an RST (ECONNREFUSED) proves "closed". Timeouts, EAGAIN and
        # host/network-unreachable mean a filter dropped the probe -> "filtered".
        refused = result in (errno.ECONNREFUSED, 10061)
        return PortResult(
            port=port, state="closed" if refused else "filtered", service=service,
            banner=None, response_time_ms=round(elapsed, 2),
        )

    except socket.timeout:
        elapsed = (time.perf_counter() - start) * 1000
        return PortResult(
            port=port, state="filtered", service=service,
            banner=None, response_time_ms=round(elapsed, 2),
        )
    except (OSError, ConnectionError):
        elapsed = (time.perf_counter() - start) * 1000
        return PortResult(
            port=port, state="closed", service=service,
            banner=None, response_time_ms=round(elapsed, 2),
        )


def _grab_banner(sock: socket.socket, port: int, host: str = "") -> Optional[str]:
    """
    Attempt to grab the service banner.
    Why: Banners reveal software version, which helps identify CVEs.
    """
    try:
        sock.settimeout(2.0)

        # Some services send banners immediately; others need a probe
        if port in TLS_PORTS:
            # Why: v1 sent plaintext HTTP to 443 and got nothing useful back.
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            tls = ctx.wrap_socket(sock, server_hostname=host or None)
            info = f"{tls.version()} {tls.cipher()[0]}"
            try:
                tls.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
                head = tls.recv(1024).decode("utf-8", "replace")
                server = next((l.split(":", 1)[1].strip() for l in head.split("\r\n")
                               if l.lower().startswith("server:")), "")
                first = head.split("\r\n")[0]
                return f"[{info}] {first} {server}".strip()
            except (socket.timeout, OSError):
                return f"[{info}]"
        if port in (80, 8080, 8000, 8008, 8081, 8888, 3000, 5000, 9090, 9200):
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
        elif port == 25:
            pass  # SMTP sends banner on connect
        elif port in (21, 22, 110, 143):
            pass  # These send banners on connect
        else:
            # Generic probe
            sock.sendall(b"\r\n")

        banner = sock.recv(1024).decode('utf-8', errors='replace').strip()
        # Truncate long banners
        if len(banner) > 200:
            banner = banner[:200] + "..."
        return banner if banner else None

    except (socket.timeout, OSError, UnicodeDecodeError, ssl.SSLError):
        return None


# ---------------------------------------------------------------------------
# OS detection hints
# ---------------------------------------------------------------------------

def guess_os(open_ports: Set[int]) -> Optional[str]:
    """
    Make an educated guess about the OS based on open port combinations.
    Why: Certain port combinations are characteristic of specific OSes.
    This is a heuristic, not definitive identification.
    """
    guesses = []

    if 3389 in open_ports or 135 in open_ports or 445 in open_ports:
        guesses.append("Windows")
    if 22 in open_ports and 3389 not in open_ports:
        guesses.append("Linux/Unix")
    if 548 in open_ports:
        guesses.append("macOS")
    if 5900 in open_ports:
        guesses.append("VNC-enabled")
    if 631 in open_ports:
        guesses.append("CUPS (Linux/macOS)")

    return " / ".join(guesses) if guesses else None


# ---------------------------------------------------------------------------
# Main scanner
# ---------------------------------------------------------------------------

def run_scan(target: str, ports: List[int], threads: int = 100,
             timeout: float = 1.0, banner: bool = False) -> ScanResult:
    """Execute the port scan with threading."""

    # Resolve target (IPv4 or IPv6)
    try:
        ip_address = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)[0][4][0]
        try:
            hostname = socket.gethostbyaddr(ip_address)[0]
        except (socket.herror, socket.gaierror):
            hostname = target
    except socket.gaierror:
        print(f"  Error: Could not resolve target: {target}")
        sys.exit(1)

    print(f"\n  Target    : {target} ({ip_address})")
    print(f"  Ports     : {len(ports)} ports")
    print(f"  Threads   : {threads}")
    print(f"  Timeout   : {timeout}s")
    print(f"  Banner    : {'Yes' if banner else 'No'}")
    print(f"\n  Scanning", end="", flush=True)

    scan_start = datetime.now().isoformat()
    start_time = time.perf_counter()

    open_ports: List[PortResult] = []
    closed_count = 0
    filtered_count = 0
    progress_lock = threading.Lock()
    scanned = [0]

    def scan_and_track(port: int) -> PortResult:
        result = scan_port(ip_address, port, timeout, banner, target)
        with progress_lock:
            scanned[0] += 1
            if scanned[0] % max(1, len(ports) // 20) == 0:
                print(".", end="", flush=True)
        return result

    with ThreadPoolExecutor(max_workers=min(threads, len(ports))) as executor:
        futures = {executor.submit(scan_and_track, port): port for port in ports}
        for future in as_completed(futures):
            result = future.result()
            if result.state == "open":
                open_ports.append(result)
            elif result.state == "filtered":
                filtered_count += 1
            else:
                closed_count += 1

    elapsed = time.perf_counter() - start_time
    scan_end = datetime.now().isoformat()
    print(f" done ({elapsed:.1f}s)\n")

    # Sort open ports
    open_ports.sort(key=lambda x: x.port)

    # OS guess
    open_port_set = {p.port for p in open_ports}
    os_guess = guess_os(open_port_set)

    return ScanResult(
        target=target, ip_address=ip_address, hostname=hostname,
        scan_start=scan_start, scan_end=scan_end,
        duration_seconds=round(elapsed, 2),
        ports_scanned=len(ports),
        ports_open=len(open_ports),
        ports_closed=closed_count,
        ports_filtered=filtered_count,
        open_ports=open_ports,
        os_guess=os_guess,
        scan_settings={
            "threads": threads,
            "timeout": timeout,
            "banner_grab": banner,
        },
    )


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_report(result: ScanResult) -> None:
    print("=== Port Scanner Report ===\n")

    print(f"  Target     : {result.target}")
    print(f"  IP Address : {result.ip_address}")
    print(f"  Hostname   : {result.hostname}")
    print(f"  Duration   : {result.duration_seconds}s")
    print(f"  Ports      : {result.ports_scanned} scanned, {result.ports_open} open, "
          f"{result.ports_closed} closed, {result.ports_filtered} filtered")

    if result.os_guess:
        print(f"  OS Guess   : {result.os_guess}")
    print()

    if not result.open_ports:
        print("  No open ports found.\n")
    else:
        print(f"  {'Port':<8} {'State':<10} {'Service':<18} {'Response':<12} {'Banner'}")
        print(f"  {'-'*8} {'-'*10} {'-'*18} {'-'*12} {'-'*30}")
        for p in result.open_ports:
            banner_str = p.banner[:50] + "..." if p.banner and len(p.banner) > 50 else (p.banner or "")
            print(f"  {p.port:<8} {p.state:<10} {p.service:<18} {p.response_time_ms:>8.1f}ms  {banner_str}")
        print()

    # Security analysis
    print("  Security Analysis:")
    high_risk_ports = {21, 23, 135, 139, 445, 1433, 3389, 5900}
    for p in result.open_ports:
        if p.port in high_risk_ports:
            print(f"    [!] Port {p.port} ({p.service})  -- commonly targeted by attackers")
    if result.ports_filtered > 0:
        print(f"    i {result.ports_filtered} filtered ports suggest a firewall is present")
    print()

    print("  Security Notes:")
    print("    - Open ports = potential attack surface; minimize exposed services")
    print("    - Banner grabbing reveals versions -> check for known CVEs")
    print("    - Filtered ports indicate firewall protection")
    print("    - Always scan with authorization  -- unauthorized scanning is illegal")
    print("    - Combine with vulnerability scanning for full assessment")


def export_csv(result: ScanResult, filepath: str) -> None:
    """Export open ports to CSV."""
    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Port", "State", "Service", "Banner", "Response_ms"])
        for p in result.open_ports:
            writer.writerow([p.port, p.state, p.service, p.banner or "", p.response_time_ms])
    print(f"  CSV report written to {filepath}")


# ---------------------------------------------------------------------------
# Port parsing
# ---------------------------------------------------------------------------

def parse_ports(port_str: str) -> List[int]:
    """Parse port specification: '80', '80,443', '1-1024', '80,443,8000-9000'."""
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
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="TCP port scanner with service detection and banner grabbing",
    )
    parser.add_argument("--target", required=True,
                        help="Target IP address or hostname")
    parser.add_argument("--ports", default="1-1024",
                        help="Port specification: '80', '80,443', '1-1024' (default: 1-1024)")
    parser.add_argument("--preset",
                        choices=list(PORT_PRESETS.keys()),
                        help="Use a port preset instead of --ports")
    parser.add_argument("--threads", type=int, default=100,
                        help="Number of threads (default: 100)")
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="Connection timeout in seconds (default: 1.0)")
    parser.add_argument("--banner", action="store_true",
                        help="Attempt banner grabbing on open ports")
    parser.add_argument("--allow-large", action="store_true", help="Allow CIDR ranges > 256 hosts")
    parser.add_argument("--output-csv", help="Export results to CSV")
    parser.add_argument("--output-json", help="Write JSON report to file")

    args = parser.parse_args()

    # Determine ports to scan
    if args.preset:
        ports = PORT_PRESETS[args.preset]
    else:
        ports = parse_ports(args.ports)

    if not ports:
        print("  Error: No valid ports specified")
        sys.exit(1)

    # CIDR support: scan each host in a small network
    try:
        net = ipaddress.ip_network(args.target, strict=False) if "/" in args.target else None
    except ValueError:
        parser.error(f"Invalid CIDR: {args.target}")
    targets = [str(h) for h in net.hosts()] if net else [args.target]
    if len(targets) > 256 and not args.allow_large:
        parser.error(f"{len(targets)} hosts; pass --allow-large to confirm")

    results = []
    for tgt in targets:
        result = run_scan(tgt, ports, args.threads, args.timeout, args.banner)
        if net and not result.open_ports:
            continue
        print_report(result)
        risky = [p for p in result.open_ports if p.port in RISKY_PORTS]
        if risky:
            print("  Exposure review:")
            for p in risky:
                print(f"    [!] {p.port}/tcp  {RISKY_PORTS[p.port]}")
            print()
        results.append(result)
    if not results:
        print("  No open ports found.")
        return
    result = results[0]

    if args.output_csv:
        export_csv(result, args.output_csv)

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump([asdict(r) for r in results] if len(results) > 1 else asdict(result),
                      f, indent=2, default=str)
        print(f"  JSON report written to {args.output_json}")


if __name__ == "__main__":
    main()
