"""
Vulnerability Scanner (v2)
======================================================
Network vulnerability scanner: TCP scan -> protocol-aware service/version
detection -> precise CVE version-range matching -> exposure checks ->
optional live enrichment (NVD CVE API 2.0, CISA KEV, FIRST EPSS).

Why this tool exists (security reasoning):
  Attackers mass-scan the internet for two things: known-vulnerable versions
  (e.g. OpenSSH regreSSHion, Apache path traversal) and services that should
  never be exposed without auth (Redis, Docker API, Elasticsearch, etcd).
  v1 matched CVEs with loose regexes, so any "windows" banner became a
  CRITICAL EternalBlue and any Redis a CRITICAL RCE -- the false-positive
  flood that makes teams ignore scanners. v2 only reports a CVE when the
  product AND version fall inside the advisory's affected range, and reports
  exposure issues only when a protocol probe confirms them.
  Prioritise with CISA KEV ("exploited in the wild") and EPSS (probability
  of exploitation in 30 days) rather than CVSS alone.

Features:
  - Threaded TCP connect scan with open / closed / filtered states
  - Probes: passive banner, HTTP(S) HEAD (Server, X-Powered-By), Redis PING/INFO,
    Memcached version, Docker Engine API /version, Elasticsearch /, etcd /version,
    MySQL handshake, SMTP/FTP/SSH/POP3/IMAP banners
  - Curated CVE rules with exact affected version ranges (OpenSSH, Apache httpd,
    nginx, PHP, vsftpd, ProFTPD, Exim, Redis) + end-of-life detection
  - Unauthenticated-exposure findings that are CONFIRMED, not guessed
  - --online: NVD CVE API 2.0 lookup per detected CPE (NVD_API_KEY env for higher
    rate limits), CISA KEV flag, EPSS score
  - --check "product version" for offline lookups without scanning
  - JSON / CSV output; exit code 1 when HIGH/CRITICAL findings exist (CI-friendly)

Usage:
  python vuln_scanner.py --target 192.168.1.10
  python vuln_scanner.py --target scanme.example --ports 1-1024 --online
  python vuln_scanner.py --target 10.0.0.5 --ports 22,80,443,6379 --output-json r.json
  python vuln_scanner.py --check "openssh 9.3p1" --check "apache 2.4.49" --online

Limitations:
  - Version-based: distro packages often backport fixes without changing the
    upstream version string (e.g. Ubuntu's OpenSSH 8.9p1-3ubuntu0.10 is patched
    for regreSSHion). Treat version findings as "verify", not "confirmed".
  - Banners can be hidden or faked; no authenticated (credentialed) checks.
  - Built-in rules are a small, high-confidence set; use --online, or a full
    scanner (OpenVAS/Greenbone, Nessus, Nuclei) for coverage.
  - Only scan systems you own or are authorised to test.
"""

from __future__ import annotations

import argparse
import csv
import errno
import json
import os
import re
import socket
import ssl
import struct
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class Service:
    port: int
    state: str                         # open / closed / filtered
    name: str = "unknown"
    product: Optional[str] = None      # normalised product key, e.g. "openssh"
    version: Optional[str] = None
    banner: Optional[str] = None
    tls: bool = False
    extra: Dict[str, str] = field(default_factory=dict)


@dataclass
class Finding:
    port: Optional[int]
    severity: str
    title: str
    cve: Optional[str] = None
    cvss: Optional[float] = None
    product: Optional[str] = None
    version: Optional[str] = None
    evidence: str = ""
    remediation: str = ""
    confidence: str = "version-match"  # version-match / confirmed / nvd
    kev: bool = False
    epss: Optional[float] = None


# ---------------------------------------------------------------------------
# Version handling
# ---------------------------------------------------------------------------
def vkey(v: str) -> Tuple[int, ...]:
    """'9.3p1' -> (9,3,1); '1.3.5a' -> (1,3,5,1); '1.3.5rc2' -> (1,3,5,-1,2)."""
    out: List[int] = []
    for tok in re.findall(r"\d+|[a-z]+", v.lower()):
        if tok.isdigit():
            out.append(int(tok))
        elif tok == "p":
            continue
        elif tok in ("rc", "beta", "alpha", "dev", "pre"):
            out.append(-1)
        else:
            out.append(ord(tok[0]) - 96)
    return tuple(out)


def vcmp(a: str, b: str) -> int:
    ka, kb = vkey(a), vkey(b)
    n = max(len(ka), len(kb))
    ka, kb = ka + (0,) * (n - len(ka)), kb + (0,) * (n - len(kb))
    return (ka > kb) - (ka < kb)


def in_range(v: str, introduced: Optional[str], fixed: Optional[str], last: Optional[str] = None) -> bool:
    if introduced and vcmp(v, introduced) < 0:
        return False
    if fixed and vcmp(v, fixed) >= 0:
        return False
    if last and vcmp(v, last) > 0:
        return False
    return True


# ---------------------------------------------------------------------------
# Curated CVE rules (product, ranges[(introduced, fixed, last_affected)], ...)
# Only advisories with clear upstream version ranges are included.
# ---------------------------------------------------------------------------
RULES: List[Dict] = [
    {"product": "openssh", "cve": "CVE-2024-6387", "cvss": 8.1, "sev": "HIGH",
     "title": "regreSSHion: signal-handler race -> unauthenticated RCE as root (glibc Linux)",
     "ranges": [(None, "4.4p1", None), ("8.5p1", "9.8p1", None)], "fix": "Upgrade to OpenSSH 9.8p1+ (or distro-patched build); LoginGraceTime 0 mitigates"},
    {"product": "openssh", "cve": "CVE-2023-38408", "cvss": 9.8, "sev": "CRITICAL",
     "title": "ssh-agent PKCS#11 provider loading -> RCE via forwarded agent",
     "ranges": [(None, "9.3p2", None)], "fix": "Upgrade to 9.3p2+; avoid agent forwarding to untrusted hosts"},
    {"product": "openssh", "cve": "CVE-2025-26465", "cvss": 6.8, "sev": "MEDIUM",
     "title": "Client MitM when VerifyHostKeyDNS is enabled",
     "ranges": [("6.8p1", "9.9p2", None)], "fix": "Upgrade to 9.9p2+; keep VerifyHostKeyDNS=no"},
    {"product": "openssh", "cve": "CVE-2023-48795", "cvss": 5.9, "sev": "MEDIUM",
     "title": "Terrapin prefix-truncation attack on SSH channel integrity",
     "ranges": [(None, "9.6p1", None)], "fix": "Upgrade to 9.6p1+ (strict kex) or disable chacha20-poly1305 and *-etm MACs"},
    {"product": "apache", "cve": "CVE-2021-41773", "cvss": 7.5, "sev": "CRITICAL",
     "title": "Path traversal / RCE (mod_cgi) -- mass-exploited, CISA KEV",
     "ranges": [("2.4.49", None, "2.4.49")], "fix": "Upgrade to 2.4.51+"},
    {"product": "apache", "cve": "CVE-2021-42013", "cvss": 9.8, "sev": "CRITICAL",
     "title": "Incomplete fix for CVE-2021-41773: traversal -> RCE, CISA KEV",
     "ranges": [("2.4.49", None, "2.4.50")], "fix": "Upgrade to 2.4.51+"},
    {"product": "apache", "cve": "CVE-2021-44790", "cvss": 9.8, "sev": "CRITICAL",
     "title": "mod_lua multipart parser buffer overflow",
     "ranges": [(None, None, "2.4.51")], "fix": "Upgrade to 2.4.52+ (only exploitable with mod_lua r:parsebody)"},
    {"product": "apache", "cve": "CVE-2023-25690", "cvss": 9.8, "sev": "CRITICAL",
     "title": "HTTP request smuggling via mod_proxy RewriteRule/ProxyPassMatch",
     "ranges": [("2.4.0", "2.4.56", None)], "fix": "Upgrade to 2.4.56+"},
    {"product": "apache", "cve": "CVE-2024-38476", "cvss": 9.8, "sev": "CRITICAL",
     "title": "Backend response headers can trigger info disclosure/SSRF/local script exec",
     "ranges": [(None, "2.4.60", None)], "fix": "Upgrade to 2.4.60+ (2.4.62+ recommended)"},
    {"product": "nginx", "cve": "CVE-2021-23017", "cvss": 7.7, "sev": "HIGH",
     "title": "DNS resolver off-by-one heap write (when `resolver` is configured)",
     "ranges": [("0.6.18", "1.20.1", None)], "fix": "Upgrade to 1.20.1+ / 1.21.0+"},
    {"product": "php", "cve": "CVE-2024-4577", "cvss": 9.8, "sev": "CRITICAL",
     "title": "PHP-CGI argument injection (Windows, certain code pages) -- CISA KEV",
     "ranges": [("8.1.0", "8.1.29", None), ("8.2.0", "8.2.20", None), ("8.3.0", "8.3.8", None)],
     "fix": "Upgrade PHP; only exploitable with PHP-CGI on Windows"},
    {"product": "vsftpd", "cve": "CVE-2011-2523", "cvss": 9.8, "sev": "CRITICAL",
     "title": "vsftpd 2.3.4 backdoored source tarball (shell on port 6200)",
     "ranges": [("2.3.4", None, "2.3.4")], "fix": "Reinstall vsftpd from a trusted source"},
    {"product": "proftpd", "cve": "CVE-2015-3306", "cvss": 10.0, "sev": "CRITICAL",
     "title": "mod_copy unauthenticated SITE CPFR/CPTO file copy -> RCE",
     "ranges": [("1.3.5", "1.3.5a", None)], "fix": "Upgrade ProFTPD; disable mod_copy"},
    {"product": "exim", "cve": "CVE-2019-10149", "cvss": 9.8, "sev": "CRITICAL",
     "title": "'Return of the WIZard' remote command execution -- CISA KEV",
     "ranges": [("4.87", "4.92", None)], "fix": "Upgrade to Exim 4.92+"},
    {"product": "redis", "cve": "CVE-2025-49844", "cvss": 9.9, "sev": "CRITICAL",
     "title": "RediShell: Lua use-after-free -> RCE (needs ability to run EVAL; trivial if no auth)",
     "ranges": [(None, "6.2.20", None), ("7.0.0", "7.2.11", None), ("7.4.0", "7.4.6", None),
                ("8.0.0", "8.0.4", None), ("8.2.0", "8.2.2", None)],
     "fix": "Upgrade to 6.2.20 / 7.2.11 / 7.4.6 / 8.0.4 / 8.2.2+; require AUTH; restrict EVAL via ACL"},
]

# End-of-life lines as of late 2026 (no more security fixes).
EOL = [
    ("php", None, "8.2.0", "PHP < 8.2 is end-of-life (8.1 security support ended 2025-12-31)"),
    ("apache", None, "2.4.0", "Apache httpd 2.2 and older are end-of-life since 2018"),
    ("openssh", None, "7.0", "OpenSSH < 7.0 is over a decade old; many unpatched issues"),
    ("nginx", None, "1.20.0", "nginx < 1.20 is out of support"),
]

CPE = {"openssh": "openbsd:openssh", "apache": "apache:http_server", "nginx": "f5:nginx",
       "php": "php:php", "vsftpd": "beasts:vsftpd", "proftpd": "proftpd:proftpd", "exim": "exim:exim",
       "redis": "redis:redis", "mysql": "oracle:mysql", "mariadb": "mariadb:mariadb",
       "postgresql": "postgresql:postgresql", "openssl": "openssl:openssl", "iis": "microsoft:internet_information_services",
       "lighttpd": "lighttpd:lighttpd", "dovecot": "dovecot:dovecot", "postfix": "postfix:postfix"}

PRODUCT_PATTERNS = [
    ("openssh", r"OpenSSH[_ ]([\w.]+)"),
    ("apache", r"Apache/(\d+\.\d+\.\d+)"),
    ("nginx", r"nginx/(\d+\.\d+\.\d+)"),
    ("php", r"PHP/(\d+\.\d+\.\d+)"),
    ("iis", r"Microsoft-IIS/(\d+\.\d+)"),
    ("lighttpd", r"lighttpd/(\d+\.\d+\.\d+)"),
    ("openssl", r"OpenSSL/(\d+\.\d+\.\d+\w*)"),
    ("vsftpd", r"vsFTPd (\d+\.\d+\.\d+)"),
    ("proftpd", r"ProFTPD (\d+\.\d+\.\d+\w*)"),
    ("exim", r"Exim (\d+\.\d+)"),
    ("postfix", r"Postfix"),
    ("dovecot", r"Dovecot"),
    ("redis", r"redis_version:(\d+\.\d+\.\d+)"),
    ("mariadb", r"(\d+\.\d+\.\d+)-MariaDB"),
    ("mysql", r"^(\d+\.\d+\.\d+)"),
]

# Exposure policy: services that should rarely face untrusted networks.
EXPOSURE = {
    23: ("HIGH", "Telnet exposed (cleartext credentials)", "Disable Telnet; use SSH"),
    21: ("LOW", "FTP exposed (cleartext unless FTPS)", "Prefer SFTP"),
    445: ("HIGH", "SMB exposed", "Never expose SMB to the internet; block 445 at the edge"),
    3389: ("MEDIUM", "RDP exposed", "Put RDP behind VPN/ZTNA; enforce NLA + MFA"),
    5900: ("MEDIUM", "VNC exposed", "Tunnel VNC over SSH/VPN; require strong auth"),
    3306: ("MEDIUM", "MySQL exposed", "Bind databases to private interfaces"),
    5432: ("MEDIUM", "PostgreSQL exposed", "Bind databases to private interfaces"),
    1433: ("MEDIUM", "MSSQL exposed", "Bind databases to private interfaces"),
    27017: ("HIGH", "MongoDB exposed", "Enable auth and bind to private interfaces"),
    9042: ("MEDIUM", "Cassandra exposed", "Restrict to private network"),
    6443: ("MEDIUM", "Kubernetes API exposed", "Restrict API server to admin networks / private endpoint"),
    10250: ("HIGH", "Kubelet API exposed", "Block 10250 externally; disable anonymous auth"),
    2049: ("MEDIUM", "NFS exposed", "Restrict NFS exports to trusted hosts"),
    5985: ("MEDIUM", "WinRM (HTTP) exposed", "Restrict WinRM; prefer HTTPS 5986 + allow-lists"),
}

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 631, 993, 995,
                1433, 1521, 2049, 2375, 2376, 2379, 3000, 3306, 3389, 5000, 5432, 5601, 5900, 5985, 6379,
                6443, 8000, 8080, 8081, 8443, 8888, 9000, 9042, 9090, 9200, 9300, 10250, 11211, 27017]
TLS_PORTS = {443, 465, 636, 993, 995, 2376, 5986, 6443, 8443, 10250}
HTTP_PORTS = {80, 443, 2375, 2379, 3000, 5000, 5601, 8000, 8080, 8081, 8443, 8888, 9000, 9090, 9200}


# ---------------------------------------------------------------------------
# Scanning & probing
# ---------------------------------------------------------------------------
def connect(host: str, port: int, timeout: float) -> Tuple[str, Optional[socket.socket]]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return "error", None
    fam, _, _, _, addr = infos[0]
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(addr)
        return "open", s
    except ConnectionRefusedError:
        s.close()
        return "closed", None          # RST received: host up, port closed
    except (socket.timeout, OSError) as exc:
        s.close()
        if isinstance(exc, OSError) and exc.errno in (errno.ECONNREFUSED, 10061):
            return "closed", None
        return "filtered", None        # no answer: firewall drop (or host down)


def _recv(s: socket.socket, n: int = 4096, timeout: float = 2.0) -> bytes:
    s.settimeout(timeout)
    try:
        return s.recv(n)
    except (socket.timeout, OSError):
        return b""


def http_head(host: str, port: int, tls: bool, timeout: float, path: str = "/", method: str = "GET") -> Optional[Tuple[int, Dict[str, str], str]]:
    st, s = connect(host, port, timeout)
    if st != "open":
        return None
    try:
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # scanning, not trusting
            s = ctx.wrap_socket(s, server_hostname=host)
        s.sendall(f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: vuln-scanner/2\r\n"
                  "Accept: */*\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while len(data) < 65536:
            chunk = _recv(s, 8192, timeout)
            if not chunk:
                break
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        m = re.match(r"HTTP/\d(?:\.\d)? (\d{3})", lines[0] if lines else "")
        if not m:
            return None
        hdrs = {}
        for ln in lines[1:]:
            k, _, v = ln.partition(":")
            hdrs[k.strip().lower()] = v.strip()
        return int(m.group(1)), hdrs, body.decode("utf-8", "replace")
    except (ssl.SSLError, OSError):
        return None
    finally:
        s.close()


def detect_products(text: str) -> List[Tuple[str, Optional[str]]]:
    found = []
    for prod, pat in PRODUCT_PATTERNS:
        m = re.search(pat, text, re.M)
        if m:
            found.append((prod, m.group(1) if m.groups() else None))
    return found


def _redis_probe(s: socket.socket, svc: Service, timeout: float) -> bytes:
    """PING; if +PONG the server runs commands without AUTH, then INFO server for the version."""
    s.sendall(b"PING\r\n")
    r = _recv(s, 256, timeout)
    if r.startswith(b"+PONG"):
        svc.extra["unauthenticated"] = "yes"
        s.sendall(b"INFO server\r\n")
        info = b""
        for _ in range(5):
            chunk = _recv(s, 8192, timeout)
            if not chunk:
                break
            info += chunk
            if b"redis_version" in info and info.endswith(b"\r\n"):
                break
        return info
    if b"NOAUTH" in r or b"Authentication required" in r:
        svc.extra["unauthenticated"] = "no"
    return r


def probe(host: str, port: int, timeout: float) -> Service:
    st, s = connect(host, port, timeout)
    svc = Service(port, st)
    if st != "open":
        return svc
    try:
        # Why: HTTP/TLS servers never speak first; skip the passive wait there.
        passive = port not in HTTP_PORTS and port not in TLS_PORTS and port not in (6379, 11211)
        banner = _recv(s, 4096, min(timeout, 2.5)) if passive else b""
        if port == 6379:
            svc.name = "redis"
            banner = _redis_probe(s, svc, timeout)
        elif not banner and port == 11211:
            s.sendall(b"version\r\n")
            banner = _recv(s, 256, timeout)
            if banner.startswith(b"VERSION"):
                svc.name, svc.product, svc.version = "memcached", "memcached", banner.split()[1].decode()
                svc.extra["unauthenticated"] = "yes"
        svc.banner = banner.decode("latin-1", "replace").strip()[:300] if banner else None
    finally:
        s.close()

    text = svc.banner or ""
    if text.startswith("SSH-"):
        svc.name = "ssh"
    elif text[:3] in ("220", "421") and "FTP" in text.upper():
        svc.name = "ftp"
    elif text.startswith("220") and ("SMTP" in text.upper() or "ESMTP" in text):
        svc.name = "smtp"
    elif text.startswith("+OK"):
        svc.name = "pop3"
    elif text.startswith("* OK"):
        svc.name = "imap"
    elif port == 3306 and svc.banner:
        # MySQL greeting: 3-byte length, seq, protocol 0x0a, NUL-terminated version
        svc.name = "mysql"
        m = re.search(r"\n([\w.\-]+)\x00", text)
        if m:
            svc.banner = m.group(1)
            text = m.group(1)

    if not svc.banner and (port in HTTP_PORTS or port in TLS_PORTS or svc.name == "unknown"):
        for tls in ((port in TLS_PORTS, not (port in TLS_PORTS))):
            r = http_head(host, port, tls, timeout)
            if r:
                code, hdrs, body = r
                svc.name, svc.tls = ("https" if tls else "http"), tls
                svc.banner = " ".join(filter(None, [hdrs.get("server"), hdrs.get("x-powered-by")])) or f"HTTP {code}"
                text = svc.banner + "\n" + body[:2000]
                if '"ApiVersion"' in body and '"Version"' in body:            # Docker Engine API
                    svc.name, svc.extra["docker_api"] = "docker-api", "unauthenticated"
                    m = re.search(r'"Version"\s*:\s*"([^"]+)"', body)
                    svc.product, svc.version = "docker", m.group(1) if m else None
                elif '"cluster_name"' in body and '"lucene_version"' in body:  # Elasticsearch
                    svc.name, svc.extra["elasticsearch"] = "elasticsearch", "unauthenticated"
                    m = re.search(r'"number"\s*:\s*"([^"]+)"', body)
                    svc.product, svc.version = "elasticsearch", m.group(1) if m else None
                elif port == 2379:
                    v = http_head(host, port, tls, timeout, "/version")
                    if v and "etcdserver" in v[2]:
                        svc.name, svc.extra["etcd"] = "etcd", "unauthenticated"
                        m = re.search(r'"etcdserver"\s*:\s*"([^"]+)"', v[2])
                        svc.product, svc.version = "etcd", m.group(1) if m else None
                break
    if svc.name == "unknown" and not svc.banner:
        # Silent, non-HTTP service: try Redis (a harmless PING) before giving up.
        _, s2 = connect(host, port, timeout)
        if s2:
            try:
                r = _redis_probe(s2, svc, timeout)
                if r.startswith(b"-NOAUTH") or svc.extra.get("unauthenticated"):
                    svc.name = "redis"
                    svc.banner = r.decode("latin-1", "replace").strip()[:300]
                    text = svc.banner
            finally:
                s2.close()
    if not svc.product:
        prods = detect_products(text)
        if prods:
            svc.product, svc.version = prods[0]
            for p, v in prods[1:]:
                svc.extra[f"also:{p}"] = v or ""
    return svc


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------
def match_rules(product: str, version: Optional[str], port: Optional[int] = None) -> List[Finding]:
    out: List[Finding] = []
    if not version:
        return out
    for r in RULES:
        if r["product"] != product:
            continue
        if any(in_range(version, lo, fx, last) for lo, fx, last in r["ranges"]):
            out.append(Finding(port, r["sev"], r["title"], r["cve"], r["cvss"], product, version,
                               f"{product} {version} is within the affected range", r["fix"]))
    for prod, lo, fixed, msg in EOL:
        if prod == product and in_range(version, lo, fixed):
            out.append(Finding(port, "HIGH", "End-of-life software", None, None, product, version, msg,
                               "Upgrade to a supported release line"))
    return out


def analyse(services: List[Service]) -> List[Finding]:
    fs: List[Finding] = []
    for s in services:
        if s.state != "open":
            continue
        if s.product:
            fs += match_rules(s.product, s.version, s.port)
        for k, v in s.extra.items():
            if k.startswith("also:"):
                fs += match_rules(k[5:], v, s.port)
        if s.name == "redis" and s.extra.get("unauthenticated") == "yes":
            fs.append(Finding(s.port, "CRITICAL", "Redis accepts commands without authentication",
                              evidence="PING -> +PONG", confidence="confirmed",
                              remediation="Set requirepass/ACLs, enable protected-mode, bind to localhost/private IPs"))
        if s.extra.get("docker_api"):
            fs.append(Finding(s.port, "CRITICAL", "Docker Engine API exposed without authentication",
                              evidence="GET / returned Docker version JSON", confidence="confirmed",
                              remediation="Never expose 2375; use the unix socket or mTLS on 2376 (= root on host)"))
        if s.extra.get("elasticsearch"):
            fs.append(Finding(s.port, "HIGH", "Elasticsearch reachable without authentication",
                              evidence="GET / returned cluster info", confidence="confirmed",
                              remediation="Enable xpack security / TLS; restrict network access"))
        if s.extra.get("etcd"):
            fs.append(Finding(s.port, "HIGH", "etcd reachable without client auth (may hold K8s secrets)",
                              evidence="GET /version answered", confidence="confirmed",
                              remediation="Require client certificates; firewall 2379/2380"))
        if s.name == "memcached":
            fs.append(Finding(s.port, "MEDIUM", "Memcached exposed (data leak, UDP amplification)",
                              evidence=s.banner or "", confidence="confirmed",
                              remediation="Bind to localhost; disable UDP (-U 0)"))
        if s.port in EXPOSURE:
            sev, title, fix = EXPOSURE[s.port]
            fs.append(Finding(s.port, sev, title, evidence=f"port {s.port} open", remediation=fix,
                              confidence="exposure"))
    return fs


# ---------------------------------------------------------------------------
# Online enrichment
# ---------------------------------------------------------------------------
def _get_json(url: str, headers: Optional[Dict[str, str]] = None, timeout: float = 20) -> Optional[dict]:
    req = urllib.request.Request(url, headers={"User-Agent": "vuln-scanner/2", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except (OSError, ValueError):
        return None


def nvd_lookup(product: str, version: str, limit: int = 20) -> List[Finding]:
    """NVD CVE API 2.0 with virtualMatchString (matches CPE ranges, not only exact CPEs)."""
    if product not in CPE:
        return []
    clean = re.sub(r"p\d+$", "", version) if product == "openssh" else version
    vms = f"cpe:2.3:a:{CPE[product]}:{clean}"
    hdr = {"apiKey": os.environ["NVD_API_KEY"]} if os.environ.get("NVD_API_KEY") else {}
    data = _get_json("https://services.nvd.nist.gov/rest/json/cves/2.0?" +
                     urllib.parse.urlencode({"virtualMatchString": vms, "resultsPerPage": 200}), hdr)
    if not data:
        return []
    out = []
    for item in data.get("vulnerabilities", []):
        c = item["cve"]
        if c.get("vulnStatus") == "Rejected":
            continue
        score, sev = None, "MEDIUM"
        for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
            if c.get("metrics", {}).get(key):
                d = c["metrics"][key][0]["cvssData"]
                score, sev = d.get("baseScore"), d.get("baseSeverity", "MEDIUM")
                break
        desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")
        out.append(Finding(None, sev if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "MEDIUM",
                           desc[:140], c["id"], score, product, version, "NVD CPE match",
                           "See NVD advisory", "nvd"))
    out.sort(key=lambda f: -(f.cvss or 0))
    return out[:limit]


def enrich(findings: List[Finding]) -> None:
    cves = sorted({f.cve for f in findings if f.cve})
    if not cves:
        return
    kev = _get_json("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    kev_ids = {v["cveID"] for v in (kev or {}).get("vulnerabilities", [])}
    epss: Dict[str, float] = {}
    for i in range(0, len(cves), 100):
        d = _get_json("https://api.first.org/data/v1/epss?cve=" + ",".join(cves[i:i + 100]))
        for row in (d or {}).get("data", []):
            epss[row["cve"]] = float(row["epss"])
    for f in findings:
        if f.cve:
            f.kev = f.cve in kev_ids
            f.epss = epss.get(f.cve)
            if f.kev and f.severity in ("MEDIUM", "LOW"):
                f.severity = "HIGH"      # Why: known exploitation trumps base score


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def parse_ports(spec: str) -> List[int]:
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a), int(b) + 1))
        elif part:
            ports.add(int(part))
    bad = [p for p in ports if not 0 < p < 65536]
    if bad:
        raise ValueError(f"Invalid port(s): {bad[:5]}")
    return sorted(ports)


def print_findings(findings: List[Finding]) -> None:
    for f in sorted(findings, key=lambda x: (SEV_ORDER.get(x.severity, 9), -(x.epss or 0), -(x.cvss or 0))):
        tags = " ".join(filter(None, [f.cve, f"CVSS {f.cvss}" if f.cvss else None,
                                      "KEV" if f.kev else None, f"EPSS {f.epss:.1%}" if f.epss is not None else None]))
        loc = f"port {f.port}" if f.port else (f"{f.product} {f.version}" if f.product else "")
        print(f"  [{f.severity}] {loc}: {f.title}")
        if tags:
            print(f"      {tags}  ({f.confidence})")
        if f.evidence:
            print(f"      evidence: {f.evidence}")
        if f.remediation:
            print(f"      fix: {f.remediation}")


def main() -> None:
    ap = argparse.ArgumentParser(description="Network vulnerability scanner with precise CVE matching")
    ap.add_argument("--target", help="Host or IP (IPv4/IPv6)")
    ap.add_argument("--ports", help="e.g. 22,80,443 or 1-1024 (default: curated common ports)")
    ap.add_argument("--threads", type=int, default=64)
    ap.add_argument("--timeout", type=float, default=2.0)
    ap.add_argument("--check", action="append", metavar="'PRODUCT VERSION'",
                    help="Offline lookup, e.g. --check 'openssh 9.3p1' (repeatable)")
    ap.add_argument("--online", action="store_true", help="Query NVD + CISA KEV + EPSS")
    ap.add_argument("--show-closed", action="store_true")
    ap.add_argument("--output-json")
    ap.add_argument("--output-csv")
    ap.add_argument("--deep", action="store_true", help=argparse.SUPPRESS)  # v1 compatibility
    a = ap.parse_args()
    if not a.target and not a.check:
        ap.error("--target or --check required")

    services: List[Service] = []
    findings: List[Finding] = []
    t0 = time.time()
    if a.check:
        for item in a.check:
            prod, _, ver = item.strip().partition(" ")
            prod = prod.lower().replace("httpd", "apache").replace("http_server", "apache")
            fs = match_rules(prod, ver.strip())
            if a.online:
                known = {f.cve for f in fs}
                fs += [f for f in nvd_lookup(prod, ver.strip()) if f.cve not in known]
            findings += fs
            print(f"  {prod} {ver}: {len(fs)} finding(s)")
    if a.target:
        try:
            ports = parse_ports(a.ports) if a.ports else COMMON_PORTS
        except ValueError as exc:
            ap.error(str(exc))
        print(f"=== Vulnerability scan: {a.target} ({len(ports)} ports) ===")
        with ThreadPoolExecutor(max_workers=a.threads) as ex:
            services = list(ex.map(lambda p: probe(a.target, p, a.timeout), ports))
        open_s = [s for s in services if s.state == "open"]
        filtered = sum(1 for s in services if s.state == "filtered")
        print(f"  {len(open_s)} open, {filtered} filtered, {len(services) - len(open_s) - filtered} closed\n")
        for s in services:
            if s.state == "open" or a.show_closed:
                pv = f"{s.product or ''} {s.version or ''}".strip()
                print(f"  {s.port:>5}/tcp {s.state:<8} {s.name:<14} {pv:<24} {' '.join((s.banner or '').split())[:60]}")
        findings += analyse(services)
        if a.online:
            seen = set()
            for s in open_s:
                if s.product and s.version and (s.product, s.version) not in seen:
                    seen.add((s.product, s.version))
                    known = {f.cve for f in findings}
                    for f in nvd_lookup(s.product, s.version):
                        if f.cve not in known:
                            f.port = s.port
                            findings.append(f)
    if a.online:
        enrich(findings)

    print(f"\n=== Findings ({len(findings)}) ===")
    print_findings(findings)
    print(f"\n  Completed in {time.time() - t0:.1f}s. Version matches need verification "
          "(distros backport fixes).")

    if a.output_json:
        with open(a.output_json, "w", encoding="utf-8") as f:
            json.dump({"target": a.target, "scanned_at": datetime.now(timezone.utc).isoformat(),
                       "services": [asdict(s) for s in services],
                       "findings": [asdict(x) for x in findings]}, f, indent=2)
    if a.output_csv:
        with open(a.output_csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(asdict(Finding(None, "", "")).keys()))
            w.writeheader()
            for x in findings:
                w.writerow(asdict(x))
    sys.exit(1 if any(f.severity in ("CRITICAL", "HIGH") for f in findings) else 0)


if __name__ == "__main__":
    main()
