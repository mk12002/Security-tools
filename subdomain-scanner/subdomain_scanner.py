"""
Subdomain Scanner (v2)
======================================================
Discovers subdomains via DNS brute force and Certificate Transparency, resolves
real CNAME chains with a built-in DNS client, filters wildcard DNS, and flags
subdomain-takeover candidates.

Why this tool exists (security reasoning):
  Every forgotten subdomain is attack surface. The most damaging case is a
  dangling CNAME: shop.example.com -> example.myshopify.com after the shop
  was deleted. Anyone who claims that name on the provider now serves content
  (and can set cookies, phish, or steal OAuth redirects) on your domain.
  v1 used socket.getfqdn() and called the result a "CNAME" -- it is a reverse
  lookup, so CNAMEs and takeovers were never actually detected.

Features:
  - Built-in DNS client (UDP, TCP fallback): A, AAAA, CNAME chains, NXDOMAIN
    detection; choose resolvers with --resolver (default 1.1.1.1, 8.8.8.8)
  - Passive discovery from Certificate Transparency logs (crt.sh) with --ct
  - Wildcard detection with several random probes (IP set + CNAME set)
  - Takeover checks: CNAME target NXDOMAIN (dangling) and HTTP fingerprints for
    GitHub Pages, Heroku, S3, Azure, Shopify, Fastly, Zendesk, Pantheon, etc.
    (fingerprints from the community "can-i-take-over-xyz" project)
  - CSV / TXT / JSON output, exit code 1 on takeover candidates

Usage:
  python subdomain_scanner.py --domain example.com
  python subdomain_scanner.py --domain example.com --ct --takeover
  python subdomain_scanner.py --domain example.com --wordlist big.txt --resolver 9.9.9.9 --threads 50
  python subdomain_scanner.py --domain example.com --ct --no-brute --output-json subs.json

Limitations:
  - Brute force only finds names in the wordlist; CT only finds names that
    ever had a public certificate (wildcard certs hide individual hosts).
  - Takeover fingerprints change as providers update error pages; a hit means
    "verify manually", not "exploited". Never claim resources you don't own.
  - Public resolvers may rate-limit large scans; use --delay or your own resolver.
  - Only enumerate domains you own or have permission to test.
"""

from __future__ import annotations

import argparse
import csv
import json
import secrets
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Set, Tuple

# Built-in wordlist (curated prefixes). Real engagements use 10k-1M+ entries.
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



# (cname suffix, service, HTTP fingerprint or None for "NXDOMAIN-only")
TAKEOVER_FINGERPRINTS: List[Tuple[str, str, Optional[str]]] = [
    (".github.io", "GitHub Pages", "There isn't a GitHub Pages site here"),
    (".herokuapp.com", "Heroku", "no-such-app"),
    (".herokudns.com", "Heroku", "no-such-app"),
    (".s3.amazonaws.com", "AWS S3", "NoSuchBucket"),
    (".s3-website", "AWS S3 website", "NoSuchBucket"),
    (".amazonaws.com", "AWS S3", "NoSuchBucket"),
    (".elasticbeanstalk.com", "AWS Elastic Beanstalk", None),
    (".cloudfront.net", "AWS CloudFront", "The request could not be satisfied"),
    (".azurewebsites.net", "Azure App Service", None),
    (".cloudapp.net", "Azure Cloud Service", None),
    (".cloudapp.azure.com", "Azure VM", None),
    (".trafficmanager.net", "Azure Traffic Manager", None),
    (".blob.core.windows.net", "Azure Blob", "The specified resource does not exist"),
    (".azureedge.net", "Azure CDN", None),
    (".azure-api.net", "Azure API Management", None),
    (".myshopify.com", "Shopify", "Sorry, this shop is currently unavailable"),
    (".fastly.net", "Fastly", "Fastly error: unknown domain"),
    (".zendesk.com", "Zendesk", "Help Center Closed"),
    (".pantheonsite.io", "Pantheon", "The gods are wise"),
    (".domains.tumblr.com", "Tumblr", "Whatever you were looking for doesn't currently exist"),
    (".readme.io", "ReadMe", "Project doesnt exist"),
    (".bitbucket.io", "Bitbucket", "Repository not found"),
    (".surge.sh", "Surge.sh", "project not found"),
    (".ghost.io", "Ghost", "Domain error"),
    (".helpscoutdocs.com", "HelpScout", "No settings were found for this company"),
    (".unbouncepages.com", "Unbounce", "The requested URL was not found on this server"),
    (".wordpress.com", "WordPress.com", "Do you want to register"),
    (".netlify.app", "Netlify", "Not Found - Request ID"),
    (".fly.dev", "Fly.io", None),
    (".ngrok.io", "ngrok", "Tunnel"),
]


# ---------------------------------------------------------------------------
# Minimal DNS client (RFC 1035)
# ---------------------------------------------------------------------------
QTYPE = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}
QTYPE_NAME = {v: k for k, v in QTYPE.items()}


def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        lb = label.encode("idna") if not label.isascii() else label.encode()
        out += bytes([len(lb)]) + lb
    return out + b"\x00"


def _read_name(msg: bytes, off: int) -> Tuple[str, int]:
    labels, jumped, end, hops = [], False, off, 0
    while True:
        ln = msg[off]
        if ln & 0xC0 == 0xC0:                         # compression pointer
            if not jumped:
                end = off + 2
            off = ((ln & 0x3F) << 8) | msg[off + 1]
            jumped, hops = True, hops + 1
            if hops > 20:
                raise ValueError("DNS compression loop")
            continue
        if ln == 0:
            if not jumped:
                end = off + 1
            break
        labels.append(msg[off + 1:off + 1 + ln].decode("latin-1"))
        off += 1 + ln
    return ".".join(labels).lower(), end


class DNSClient:
    def __init__(self, resolvers: List[str], timeout: float = 2.5, retries: int = 2):
        self.resolvers, self.timeout, self.retries = resolvers, timeout, retries

    def _exchange(self, packet: bytes, server: str) -> bytes:
        fam = socket.AF_INET6 if ":" in server else socket.AF_INET
        with socket.socket(fam, socket.SOCK_DGRAM) as s:
            s.settimeout(self.timeout)
            s.sendto(packet, (server, 53))
            data, _ = s.recvfrom(4096)
        if data[2] & 0x02:                            # TC bit: retry over TCP
            with socket.create_connection((server, 53), timeout=self.timeout) as t:
                t.sendall(struct.pack(">H", len(packet)) + packet)
                ln = struct.unpack(">H", t.recv(2))[0]
                data = b""
                while len(data) < ln:
                    chunk = t.recv(ln - len(data))
                    if not chunk:
                        break
                    data += chunk
        return data

    def query(self, name: str, qtype: str = "A") -> Tuple[str, List[Tuple[str, str, str]]]:
        """Return (rcode_name, [(owner, type, data)])."""
        last_err = "TIMEOUT"
        for attempt in range(self.retries + 1):
            server = self.resolvers[attempt % len(self.resolvers)]
            qid = secrets.randbelow(65536)
            pkt = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + _encode_name(name) + \
                struct.pack(">HH", QTYPE[qtype], 1)
            try:
                msg = self._exchange(pkt, server)
            except (socket.timeout, OSError):
                continue
            if len(msg) < 12 or struct.unpack(">H", msg[:2])[0] != qid:
                continue
            flags, qd, an = struct.unpack(">HHH", msg[2:8])
            rcode = flags & 0x0F
            if rcode == 2:                            # SERVFAIL: try another resolver
                last_err = "SERVFAIL"
                continue
            off = 12
            for _ in range(qd):
                _, off = _read_name(msg, off)
                off += 4
            answers = []
            for _ in range(an):
                owner, off = _read_name(msg, off)
                rtype, _, _, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
                off += 10
                rdata = msg[off:off + rdlen]
                if rtype == 1 and rdlen == 4:
                    val = socket.inet_ntoa(rdata)
                elif rtype == 28 and rdlen == 16:
                    val = socket.inet_ntop(socket.AF_INET6, rdata)
                elif rtype in (2, 5):
                    val, _ = _read_name(msg, off)
                elif rtype == 15:
                    val, _ = _read_name(msg, off + 2)
                elif rtype == 16:
                    val = rdata[1:1 + rdata[0]].decode("utf-8", "replace") if rdata else ""
                else:
                    val = rdata.hex()
                answers.append((owner, QTYPE_NAME.get(rtype, str(rtype)), val))
                off += rdlen
            return {0: "NOERROR", 3: "NXDOMAIN", 5: "REFUSED"}.get(rcode, f"RCODE{rcode}"), answers
        return last_err, []


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class Sub:
    name: str
    ips: List[str] = field(default_factory=list)
    cname_chain: List[str] = field(default_factory=list)
    source: str = "brute"
    takeover: Optional[str] = None
    takeover_severity: Optional[str] = None


def resolve(dns: DNSClient, name: str) -> Tuple[str, Sub]:
    rcode, ans = dns.query(name, "A")
    sub = Sub(name)
    sub.cname_chain = [d for _, t, d in ans if t == "CNAME"]
    sub.ips = sorted({d for _, t, d in ans if t == "A"})
    if rcode == "NOERROR" and not sub.ips:
        _, ans6 = dns.query(name, "AAAA")
        sub.ips = sorted({d for _, t, d in ans6 if t == "AAAA"})
        sub.cname_chain = sub.cname_chain or [d for _, t, d in ans6 if t == "CNAME"]
    return rcode, sub


def detect_wildcard(dns: DNSClient, domain: str, probes: int = 3) -> Tuple[Set[str], Set[str]]:
    ips, cnames = set(), set()
    for _ in range(probes):
        rc, s = resolve(dns, f"wc-{secrets.token_hex(6)}.{domain}")
        if rc == "NOERROR":
            ips.update(s.ips)
            cnames.update(s.cname_chain[-1:])
    return ips, cnames


def ct_subdomains(domain: str, timeout: float = 40) -> Set[str]:
    """Certificate Transparency via crt.sh (public, rate-limited; be patient)."""
    url = "https://crt.sh/?" + urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"})
    req = urllib.request.Request(url, headers={"User-Agent": "subdomain-scanner/2"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            rows = json.loads(r.read())
    except (OSError, ValueError) as exc:
        print(f"  [!] crt.sh query failed: {exc}")
        return set()
    out = set()
    for row in rows:
        for n in str(row.get("name_value", "")).lower().split("\n"):
            n = n.strip().lstrip("*.")
            if n.endswith("." + domain) or n == domain:
                out.add(n)
    return out


def http_body(host: str, timeout: float = 8) -> str:
    for scheme in ("https", "http"):
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # takeover pages often have bad certs
        try:
            req = urllib.request.Request(f"{scheme}://{host}/", headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                return r.read(100_000).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.read(100_000).decode("utf-8", "replace")
        except (OSError, ValueError):
            continue
    return ""


def check_takeover(dns: DNSClient, sub: Sub, fetch: bool) -> None:
    if not sub.cname_chain:
        return
    target = sub.cname_chain[-1]
    rc, _ = dns.query(target, "A")
    svc = next(((s, fp) for suf, s, fp in TAKEOVER_FINGERPRINTS if ("." + target).endswith(suf) or suf in target), None)
    if rc == "NXDOMAIN":
        sub.takeover = (f"Dangling CNAME -> {target} (NXDOMAIN)" +
                        (f"; {svc[0]} resources can often be re-registered" if svc else ""))
        sub.takeover_severity = "HIGH" if svc else "MEDIUM"
        return
    if svc and svc[1] and fetch:
        body = http_body(sub.name)
        if svc[1].lower() in body.lower():
            sub.takeover = f"{svc[0]} unclaimed-resource page served (fingerprint: '{svc[1]}')"
            sub.takeover_severity = "HIGH"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main() -> None:
    ap = argparse.ArgumentParser(description="Subdomain discovery with CT logs and takeover detection")
    ap.add_argument("--domain", required=True)
    ap.add_argument("--wordlist", help="Custom wordlist (one label per line)")
    ap.add_argument("--no-brute", action="store_true", help="Skip wordlist brute force")
    ap.add_argument("--ct", action="store_true", help="Add names from Certificate Transparency (crt.sh)")
    ap.add_argument("--takeover", action="store_true", help="Fetch HTTP fingerprints for CNAME'd hosts")
    ap.add_argument("--resolver", action="append", help="DNS resolver IP (repeatable; default 1.1.1.1, 8.8.8.8)")
    ap.add_argument("--threads", type=int, default=30)
    ap.add_argument("--timeout", type=float, default=2.5)
    ap.add_argument("--delay", type=float, default=0.0, help="Per-query delay per thread (rate limiting)")
    ap.add_argument("--output-csv")
    ap.add_argument("--output-txt")
    ap.add_argument("--output-json")
    a = ap.parse_args()

    domain = a.domain.lower().strip().rstrip(".")
    dns = DNSClient(a.resolver or ["1.1.1.1", "8.8.8.8"], a.timeout)
    t0 = time.time()
    print(f"=== Subdomain Scanner v2: {domain} ===")
    rc, apex = resolve(dns, domain)
    if rc == "TIMEOUT":
        print("  [!] Resolvers unreachable (UDP/53 blocked?). Try --resolver with an internal DNS server.")
        sys.exit(2)
    wc_ips, wc_cnames = detect_wildcard(dns, domain)
    print(f"  Wildcard DNS: {'YES ' + str(sorted(wc_ips)[:4]) if wc_ips else 'no'}")

    candidates: Dict[str, str] = {}
    if not a.no_brute:
        words = BUILTIN_WORDLIST
        if a.wordlist:
            with open(a.wordlist, encoding="utf-8", errors="ignore") as fh:
                words = [w.strip().lower() for w in fh if w.strip() and not w.startswith("#")]
        for w in dict.fromkeys(words):
            candidates[f"{w}.{domain}"] = "brute"
    if a.ct:
        ct = ct_subdomains(domain)
        print(f"  Certificate Transparency: {len(ct)} names")
        for n in ct:
            candidates[n] = "ct" if n not in candidates else "brute+ct"

    found: List[Sub] = []
    lock = threading.Lock()

    def work(item: Tuple[str, str]) -> None:
        name, src = item
        if a.delay:
            time.sleep(a.delay)
        rc_, sub = resolve(dns, name)
        if rc_ != "NOERROR" or not (sub.ips or sub.cname_chain):
            return
        # Wildcard filter: same IPs and no distinct CNAME target -> synthetic answer
        if wc_ips and set(sub.ips) <= wc_ips and (not sub.cname_chain or sub.cname_chain[-1] in wc_cnames):
            return
        sub.source = src
        check_takeover(dns, sub, a.takeover)
        with lock:
            found.append(sub)

    with ThreadPoolExecutor(max_workers=a.threads) as ex:
        list(ex.map(work, candidates.items()))

    found.sort(key=lambda s: s.name)
    print(f"  Checked {len(candidates)} names in {time.time() - t0:.1f}s; {len(found)} resolved\n")
    for s in found:
        cn = f" -> {' -> '.join(s.cname_chain)}" if s.cname_chain else ""
        print(f"  {s.name:<40} {', '.join(s.ips[:3]):<34}{cn}  [{s.source}]")
    risky = [s for s in found if s.takeover]
    if risky:
        print("\n=== Subdomain takeover candidates ===")
        for s in risky:
            print(f"  [{s.takeover_severity}] {s.name}: {s.takeover}")
        print("  Fix: delete the DNS record, or re-claim the resource on the provider. Verify before reporting.")

    if a.output_txt:
        with open(a.output_txt, "w", encoding="utf-8") as fh:
            fh.write("\n".join(s.name for s in found) + "\n")
    if a.output_csv:
        with open(a.output_csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["subdomain", "ips", "cname_chain", "source", "takeover"])
            for s in found:
                w.writerow([s.name, " ".join(s.ips), " -> ".join(s.cname_chain), s.source, s.takeover or ""])
    if a.output_json:
        with open(a.output_json, "w", encoding="utf-8") as fh:
            json.dump({"domain": domain, "wildcard_ips": sorted(wc_ips), "subdomains": [asdict(s) for s in found]},
                      fh, indent=2)
    sys.exit(1 if risky else 0)


if __name__ == "__main__":
    main()
