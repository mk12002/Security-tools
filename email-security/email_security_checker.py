"""
Email Security Posture Checker (SPF / DKIM / DMARC / MTA-STS / TLS-RPT / BIMI)
=============================================================================
Audits a domain's email-authentication and transport-security DNS records
and grades how easy it is to spoof mail from it or downgrade its inbound TLS.

Why this tool exists (security reasoning):
  Business email compromise is consistently one of the costliest cybercrime
  categories in the FBI IC3 reports, and much of it starts with a spoofed
  sender. Since February 2024 Google and Yahoo require SPF, DKIM and a DMARC
  record from bulk senders, and Microsoft followed in 2025, so a weak setup
  now also hurts deliverability. Records are public DNS, so this audit is
  passive and safe to run against any domain.

What it checks:
  SPF      presence, duplicates, the `all` qualifier, >10 DNS-lookup limit
           (RFC 7208 PermError), deprecated `ptr`, void lookups
  DMARC    presence, policy (none/quarantine/reject), pct, sp, alignment,
           reporting addresses (RFC 7489)
  DKIM     common selectors (or --selector), key type, RSA key size, revoked keys
  MTA-STS  TXT record + HTTPS policy file, mode, MX coverage (RFC 8461)
  TLS-RPT  reporting record (RFC 8460)
  BIMI     record presence and VMC/CMC (logo display; needs DMARC enforcement)
  DNSSEC   AD flag from a validating resolver
  MX       presence, null MX (RFC 7505); with --smtp, live STARTTLS test

Usage:
  python email_security_checker.py --domain example.com
  python email_security_checker.py --domain example.com --selector s2024 --smtp
  python email_security_checker.py --domain example.com --output-json mail.json

Limitations:
  - DKIM selectors are not discoverable via DNS; only common names (and any
    you pass) are tried, so "no DKIM found" may be a false negative.
  - --smtp needs outbound TCP/25, which many ISPs and clouds block.
  - It cannot see what receivers actually do (use the DMARC aggregate reports).
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import secrets
import socket
import ssl
import struct
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, asdict, field
from typing import Dict, List, Optional, Tuple

QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}
SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

COMMON_SELECTORS = [
    "google", "selector1", "selector2", "default", "dkim", "mail", "k1", "k2", "k3", "s1", "s2",
    "smtp", "mx", "email", "everlytic", "mandrill", "mxvault", "zoho", "zmail", "protonmail",
    "protonmail2", "protonmail3", "fm1", "fm2", "fm3", "pm", "mailjet", "cm", "mte1", "sig1",
    "dkim1", "key1", "hs1", "hs2", "sendgrid", "smtpapi", "amazonses", "turbo-smtp", "ctct1",
    "ctct2", "krs", "litesrv", "200608", "20230601", "20221208", "20210112",
]


# ---------------------------------------------------------------------------
# Minimal DNS client (UDP + TCP fallback, full multi-string TXT, AD flag)
# ---------------------------------------------------------------------------


def _enc(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        b = label.encode("idna")
        out += bytes([len(b)]) + b
    return out + b"\0"


def _name(msg: bytes, off: int) -> Tuple[str, int]:
    labels, jumped, end = [], False, off
    for _ in range(128):
        ln = msg[off]
        if ln & 0xC0 == 0xC0:
            if not jumped:
                end = off + 2
            off = ((ln & 0x3F) << 8) | msg[off + 1]
            jumped = True
            continue
        if ln == 0:
            if not jumped:
                end = off + 1
            break
        labels.append(msg[off + 1:off + 1 + ln].decode("ascii", "replace"))
        off += 1 + ln
    return ".".join(labels), end


class DNS:
    def __init__(self, resolver: str = "1.1.1.1", timeout: float = 4.0):
        self.resolver, self.timeout = resolver, timeout
        self.cache: Dict[Tuple[str, str], Tuple[str, List[str], bool]] = {}

    def _send(self, pkt: bytes) -> bytes:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(self.timeout)
            s.sendto(pkt, (self.resolver, 53))
            data, _ = s.recvfrom(65535)
        if data[2] & 0x02:  # truncated -> TCP (large TXT sets are common for SPF)
            with socket.create_connection((self.resolver, 53), timeout=self.timeout) as t:
                t.sendall(struct.pack(">H", len(pkt)) + pkt)
                ln = struct.unpack(">H", t.recv(2))[0]
                data = b""
                while len(data) < ln:
                    chunk = t.recv(ln - len(data))
                    if not chunk:
                        break
                    data += chunk
        return data

    def query(self, name: str, qtype: str) -> Tuple[str, List[str], bool]:
        """Return (rcode, [rdata...], authenticated_data_flag)."""
        key = (name.lower(), qtype)
        if key in self.cache:
            return self.cache[key]
        qid = secrets.randbelow(65536)
        # flags 0x0120 = RD + AD (ask the resolver to report DNSSEC validation)
        pkt = struct.pack(">HHHHHH", qid, 0x0120, 1, 0, 0, 0) + _enc(name) + \
            struct.pack(">HH", QTYPES[qtype], 1)
        result: Tuple[str, List[str], bool] = ("TIMEOUT", [], False)
        for _ in range(2):
            try:
                msg = self._send(pkt)
            except OSError:
                continue
            if struct.unpack(">H", msg[:2])[0] != qid:
                continue
            flags, qd, an = struct.unpack(">HHH", msg[2:8])
            rcode = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN"}.get(flags & 0xF, str(flags & 0xF))
            ad = bool(flags & 0x0020)
            off = 12
            for _ in range(qd):
                _, off = _name(msg, off)
                off += 4
            out = []
            for _ in range(an):
                _, off = _name(msg, off)
                rtype, _, _, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
                off += 10
                rd = msg[off:off + rdlen]
                if rtype == QTYPES[qtype] == 16:
                    parts, i = [], 0
                    while i < len(rd):
                        parts.append(rd[i + 1:i + 1 + rd[i]].decode("utf-8", "replace"))
                        i += 1 + rd[i]
                    out.append("".join(parts))  # RFC 7208 3.3: concatenate strings
                elif rtype == QTYPES[qtype] == 15:
                    pref = struct.unpack(">H", rd[:2])[0]
                    out.append(f"{pref} {_name(msg, off + 2)[0]}")
                elif rtype == QTYPES[qtype] == 1 and rdlen == 4:
                    out.append(socket.inet_ntoa(rd))
                elif rtype == QTYPES[qtype] == 28 and rdlen == 16:
                    out.append(socket.inet_ntop(socket.AF_INET6, rd))
                elif rtype == 5 and qtype == "CNAME":
                    out.append(_name(msg, off)[0])
                off += rdlen
            result = (rcode, out, ad)
            break
        self.cache[key] = result
        return result

    def txt(self, name: str) -> List[str]:
        return self.query(name, "TXT")[1]


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    area: str
    severity: str
    message: str
    fix: str = ""


@dataclass
class Report:
    domain: str
    records: Dict[str, object] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    grade: str = ""

    def add(self, area: str, sev: str, msg: str, fix: str = "") -> None:
        self.findings.append(Finding(area, sev, msg, fix))


# ---------------------------------------------------------------------------
# SPF
# ---------------------------------------------------------------------------


def spf_lookups(dns: DNS, domain: str, depth: int = 0, seen: Optional[set] = None
                ) -> Tuple[int, int, List[str]]:
    """Count DNS-querying mechanisms recursively (RFC 7208 4.6.4 limit = 10).
    Returns (lookups, void_lookups, notes)."""
    seen = seen if seen is not None else set()
    if depth > 10 or domain in seen:
        return 0, 0, [f"loop/too deep at {domain}"]
    seen.add(domain)
    recs = [t for t in dns.txt(domain) if t.lower().startswith("v=spf1")]
    if not recs:
        return 0, 1, [f"{domain}: no SPF record (void)"]
    count, void, notes = 0, 0, []
    for term in recs[0].split()[1:]:
        t = term.lstrip("+-~?").lower()
        if t.startswith(("include:", "redirect=")):
            target = t.split(":", 1)[1] if ":" in t else t.split("=", 1)[1]
            count += 1
            c, v, n = spf_lookups(dns, target, depth + 1, seen)
            count, void, notes = count + c, void + v, notes + n
        elif t in ("a", "mx", "ptr") or t.startswith(("a:", "mx:", "ptr:", "a/", "mx/",
                                                       "exists:")):
            count += 1
            if t.startswith("mx"):
                mx = dns.query(t.split(":", 1)[1] if ":" in t else domain, "MX")[1]
                count += 0  # MX targets' A lookups count separately (max 10) - not added
                if not mx:
                    void += 1
    return count, void, notes


def check_spf(dns: DNS, rep: Report, has_mx: bool) -> None:
    recs = [t for t in dns.txt(rep.domain) if t.lower().startswith("v=spf1")]
    rep.records["spf"] = recs
    if not recs:
        rep.add("SPF", "HIGH", "No SPF record",
                "Publish one, e.g. `v=spf1 include:<provider> -all`; for domains that send "
                "no mail: `v=spf1 -all`.")
        return
    if len(recs) > 1:
        rep.add("SPF", "HIGH", f"{len(recs)} SPF records (RFC 7208 PermError: SPF fails)",
                "Merge into a single v=spf1 record.")
    spf = recs[0]
    m = re.search(r"\s([+\-~?]?)all\b", spf)
    if "redirect=" in spf and not m:
        pass
    elif not m:
        rep.add("SPF", "MEDIUM", "SPF has no `all` mechanism (defaults to neutral)",
                "End the record with -all (or ~all while rolling out).")
    else:
        q = m.group(1) or "+"
        if q == "+":
            rep.add("SPF", "CRITICAL", "SPF ends in +all: ANY server may send as this domain",
                    "Replace +all with -all.")
        elif q == "?":
            rep.add("SPF", "MEDIUM", "SPF ends in ?all (neutral) - provides no protection",
                    "Use -all or ~all.")
        elif q == "~":
            rep.add("SPF", "LOW", "SPF ends in ~all (softfail)",
                    "Fine with DMARC p=reject; otherwise prefer -all.")
    if re.search(r"(^|\s)[+]?ptr", spf):
        rep.add("SPF", "LOW", "Deprecated `ptr` mechanism", "RFC 7208 says do not use ptr.")
    lookups, voids, notes = spf_lookups(dns, rep.domain)
    rep.records["spf_dns_lookups"] = lookups
    if lookups > 10:
        rep.add("SPF", "HIGH", f"SPF needs {lookups} DNS lookups (>10 => PermError, SPF fails "
                "for every message)", "Flatten includes or move senders to subdomains.")
    elif lookups >= 8:
        rep.add("SPF", "LOW", f"SPF uses {lookups}/10 DNS lookups",
                "Close to the limit; a provider adding an include will break SPF.")
    if voids > 2:
        rep.add("SPF", "MEDIUM", f"{voids} void lookups (limit 2)", "Remove dead includes.")
    if not has_mx and "-all" not in spf:
        rep.add("SPF", "MEDIUM", "Domain has no MX but SPF is not `v=spf1 -all`",
                "Non-sending domains should publish `v=spf1 -all` to stop spoofing.")


# ---------------------------------------------------------------------------
# DMARC
# ---------------------------------------------------------------------------


def _tags(rec: str) -> Dict[str, str]:
    out = {}
    for part in rec.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip().lower()] = v.strip()
    return out


def check_dmarc(dns: DNS, rep: Report) -> Optional[str]:
    recs = [t for t in dns.txt(f"_dmarc.{rep.domain}") if t.lower().startswith("v=dmarc1")]
    org = rep.domain
    if not recs:
        # Fall back to the organisational domain (crude: last two labels,
        # or three for common multi-label suffixes).
        labels = rep.domain.split(".")
        n = 3 if len(labels) > 2 and labels[-2] in ("co", "com", "org", "net", "ac", "gov") \
            and len(labels[-1]) == 2 else 2
        org = ".".join(labels[-n:])
        if org != rep.domain:
            recs = [t for t in dns.txt(f"_dmarc.{org}") if t.lower().startswith("v=dmarc1")]
    rep.records["dmarc"] = recs
    if not recs:
        rep.add("DMARC", "HIGH", "No DMARC record",
                "Start with `v=DMARC1; p=none; rua=mailto:dmarc@<domain>`, review reports, "
                "then move to quarantine and reject. Required by Gmail/Yahoo for bulk senders.")
        return None
    if len(recs) > 1:
        rep.add("DMARC", "HIGH", "Multiple DMARC records (receivers ignore DMARC)",
                "Keep exactly one.")
    t = _tags(recs[0])
    p = t.get("p", "").lower()
    policy = t.get("sp", p).lower() if org != rep.domain else p
    if p not in ("none", "quarantine", "reject"):
        rep.add("DMARC", "HIGH", f"Invalid/missing p= tag ('{p}')", "Set p=quarantine or reject.")
    elif p == "none":
        rep.add("DMARC", "MEDIUM", "DMARC p=none: monitoring only, spoofed mail is still delivered",
                "Move to p=quarantine then p=reject once reports show legitimate mail aligns.")
    elif p == "quarantine":
        rep.add("DMARC", "LOW", "DMARC p=quarantine (spoofed mail goes to spam)",
                "p=reject is the end state.")
    if org != rep.domain:
        rep.add("DMARC", "INFO", f"Using organisational-domain record from _dmarc.{org} "
                f"(effective policy {policy})")
    sp = t.get("sp", "").lower()
    if sp == "none" and p in ("quarantine", "reject"):
        rep.add("DMARC", "MEDIUM", "sp=none leaves subdomains spoofable",
                "Remove sp or set sp=reject.")
    pct = t.get("pct", "100")
    if pct.isdigit() and int(pct) < 100 and p != "none":
        rep.add("DMARC", "LOW", f"pct={pct}: policy applied to only {pct}% of failing mail",
                "Raise to 100 (DMARCbis drops pct in favour of the t= flag).")
    if not t.get("rua"):
        rep.add("DMARC", "LOW", "No rua= aggregate reporting address",
                "Without reports you can't see who sends as you or safely reach p=reject.")
    if t.get("adkim") == "s" or t.get("aspf") == "s":
        rep.add("DMARC", "INFO", "Strict alignment configured (good, but check subdomain senders)")
    return p


# ---------------------------------------------------------------------------
# DKIM
# ---------------------------------------------------------------------------


def _rsa_bits(b64: str) -> Optional[int]:
    """Modulus size of an RSA SubjectPublicKeyInfo / PKCS#1 key, without libraries."""
    try:
        der = base64.b64decode(b64 + "=" * (-len(b64) % 4))
    except (ValueError, TypeError):
        return None

    def read(buf: bytes, i: int) -> Tuple[int, int, int]:
        tag, ln = buf[i], buf[i + 1]
        i += 2
        if ln & 0x80:
            n = ln & 0x7F
            ln = int.from_bytes(buf[i:i + n], "big")
            i += n
        return tag, i, ln

    try:
        # Find the first large INTEGER (the modulus) anywhere in the DER.
        i = 0
        while i < len(der) - 2:
            tag, start, ln = read(der, i)
            if tag == 0x02 and ln > 64:
                mod = der[start:start + ln].lstrip(b"\0")
                return len(mod) * 8 - (8 - mod[0].bit_length())
            if tag in (0x30, 0x03):
                i = start + (1 if tag == 0x03 else 0)
            else:
                i = start + ln
    except IndexError:
        return None
    return None


def check_dkim(dns: DNS, rep: Report, selectors: List[str]) -> None:
    found = {}
    # Why probe a random selector: zones with a wildcard *._domainkey record
    # (often a deliberate "p=" revoke-all) answer for every name, which would
    # otherwise look like dozens of real selectors.
    wildcard = [r for r in dns.txt(f"zz{secrets.token_hex(5)}._domainkey.{rep.domain}") if "p=" in r]
    if wildcard:
        state = "revoke-all (empty p=)" if not _tags(wildcard[0]).get("p") else "a key"
        rep.add("DKIM", "INFO", f"Wildcard *._domainkey record publishes {state}; "
                "selector probing ignores identical answers")
    for sel in selectors:
        name = f"{sel}._domainkey.{rep.domain}"
        rcode, recs, _ = dns.query(name, "TXT")
        dk = [r for r in recs if "p=" in r]
        if not dk:
            # Many providers CNAME the selector to their own zone
            _, cn, _ = dns.query(name, "CNAME")
            if cn:
                dk = [r for r in dns.txt(cn[0]) if "p=" in r]
        if dk and not (wildcard and dk[0] == wildcard[0]):
            found[sel] = dk[0]
    rep.records["dkim_selectors_found"] = sorted(found)
    if not found and wildcard and not _tags(wildcard[0]).get("p"):
        return  # deliberately revoked domain (non-sending), nothing more to say
    if not found:
        rep.add("DKIM", "MEDIUM", f"No DKIM key found at {len(selectors)} common selectors",
                "May be a false negative (selectors are not enumerable): pass --selector from a "
                "received message's DKIM-Signature s= tag. Gmail/Yahoo require DKIM for bulk mail.")
        return
    for sel, rec in found.items():
        t = _tags(rec)
        k = t.get("k", "rsa").lower()
        p = re.sub(r"\s", "", t.get("p", ""))
        if not p:
            rep.add("DKIM", "INFO", f"Selector '{sel}' is revoked (empty p=)")
            continue
        if k == "ed25519":
            rep.add("DKIM", "INFO", f"Selector '{sel}': Ed25519 key")
            continue
        bits = _rsa_bits(p)
        if bits is None:
            rep.add("DKIM", "LOW", f"Selector '{sel}': could not parse key")
        elif bits < 1024:
            rep.add("DKIM", "HIGH", f"Selector '{sel}': {bits}-bit RSA key (factorable; "
                    "signatures can be forged)", "Rotate to a 2048-bit key.")
        elif bits < 2048:
            rep.add("DKIM", "MEDIUM", f"Selector '{sel}': {bits}-bit RSA key",
                    "Rotate to 2048-bit (NIST deprecates <2048-bit RSA; RFC 8301 sets 1024 "
                    "as the floor only for verification).")
        else:
            rep.add("DKIM", "INFO", f"Selector '{sel}': {bits}-bit RSA key")
        if t.get("t", "").lower() == "y":
            rep.add("DKIM", "LOW", f"Selector '{sel}' is in testing mode (t=y)",
                    "Remove t=y once DKIM is verified working.")


# ---------------------------------------------------------------------------
# MTA-STS / TLS-RPT / BIMI / DNSSEC / MX
# ---------------------------------------------------------------------------


def _fetch(url: str, timeout: float = 10) -> Tuple[Optional[int], str]:
    req = urllib.request.Request(url, headers={"User-Agent": "email-security-checker/1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as r:
            return r.status, r.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, ""
    except (OSError, ValueError) as e:
        return None, str(e)


def check_mta_sts(dns: DNS, rep: Report, mx_hosts: List[str]) -> None:
    recs = [t for t in dns.txt(f"_mta-sts.{rep.domain}") if t.lower().startswith("v=stsv1")]
    rep.records["mta_sts_txt"] = recs
    if not recs:
        rep.add("MTA-STS", "MEDIUM" if mx_hosts else "INFO",
                "No MTA-STS: inbound SMTP TLS can be stripped by an on-path attacker",
                "Publish _mta-sts TXT + https://mta-sts.<domain>/.well-known/mta-sts.txt "
                "(start with mode: testing).")
        return
    status, body = _fetch(f"https://mta-sts.{rep.domain}/.well-known/mta-sts.txt")
    if status != 200:
        rep.add("MTA-STS", "HIGH", f"MTA-STS TXT exists but policy fetch failed ({status or body})",
                "Senders treat a missing/invalid policy as no policy; fix the HTTPS host/cert.")
        return
    pol = dict(line.split(":", 1) for line in body.splitlines() if ":" in line)
    pol = {k.strip().lower(): v.strip() for k, v in pol.items()}
    rep.records["mta_sts_policy"] = pol
    mode = pol.get("mode", "")
    if mode == "testing":
        rep.add("MTA-STS", "LOW", "MTA-STS mode is testing (not enforced)",
                "Switch to mode: enforce after TLS-RPT reports are clean.")
    elif mode == "none":
        rep.add("MTA-STS", "MEDIUM", "MTA-STS mode is none", "Use enforce.")
    patterns = [v.strip() for k, v in
                [line.split(":", 1) for line in body.splitlines() if line.lower().startswith("mx:")]]
    for mx in mx_hosts:
        ok = any(mx == p or (p.startswith("*.") and mx.endswith(p[1:]) and
                             mx.count(".") == p.count(".")) for p in patterns)
        if not ok:
            rep.add("MTA-STS", "HIGH", f"MX {mx} not covered by MTA-STS mx: patterns {patterns}",
                    "In enforce mode senders will refuse to deliver to it.")
    try:
        if int(pol.get("max_age", "0")) < 86400:
            rep.add("MTA-STS", "LOW", f"max_age {pol.get('max_age')} is short",
                    "Use at least 604800 (1 week) once stable.")
    except ValueError:
        pass


def check_smtp_starttls(rep: Report, mx_hosts: List[str], timeout: float = 8) -> None:
    for host in mx_hosts[:3]:
        try:
            with socket.create_connection((host, 25), timeout=timeout) as s:
                f = s.makefile("rb")
                f.readline()
                s.sendall(b"EHLO email-security-checker.invalid\r\n")
                caps = []
                while True:
                    line = f.readline().decode("ascii", "replace")
                    caps.append(line[4:].strip().upper())
                    if len(line) < 4 or line[3] != "-":
                        break
                if "STARTTLS" not in caps:
                    rep.add("SMTP", "HIGH", f"{host} does not offer STARTTLS",
                            "Enable TLS on inbound SMTP.")
                    continue
                s.sendall(b"STARTTLS\r\n")
                f.readline()
                ctx = ssl.create_default_context()
                try:
                    with ctx.wrap_socket(s, server_hostname=host) as tls:
                        rep.add("SMTP", "INFO", f"{host}: STARTTLS {tls.version()} "
                                f"{tls.cipher()[0]}, certificate valid for host")
                except ssl.SSLCertVerificationError as e:
                    rep.add("SMTP", "MEDIUM", f"{host}: certificate not valid ({e.verify_message})",
                            "MTA-STS enforce requires a publicly trusted cert matching the MX.")
        except OSError as e:
            rep.add("SMTP", "INFO", f"{host}:25 unreachable from here ({e}); outbound 25 is "
                    "often blocked")


def run(domain: str, resolver: str, selectors: List[str], smtp: bool) -> Report:
    dns = DNS(resolver)
    rep = Report(domain.lower().rstrip("."))
    rcode, mx, ad = dns.query(rep.domain, "MX")
    if rcode == "NXDOMAIN":
        rep.add("DNS", "HIGH", "Domain does not exist (NXDOMAIN)")
        return rep
    # "pref host"; a null MX (RFC 7505) has an empty host, i.e. just "0 ".
    pairs = sorted(((int(r.split()[0]), (r.split() + [""])[1].rstrip(".").lower()) for r in mx))
    mx_sorted = [f"{p} {h or '.'}" for p, h in pairs]
    mx_hosts = [h for _, h in pairs if h]
    rep.records["mx"] = mx_sorted
    null_mx = any(not h for _, h in pairs)
    if null_mx:
        rep.add("MX", "INFO", "Null MX (RFC 7505): domain accepts no mail")
    elif not mx_hosts:
        rep.add("MX", "INFO", "No MX records (domain does not receive mail)",
                "If it never sends mail either, lock it down: `v=spf1 -all`, DMARC p=reject, "
                "and a null MX.")
    rep.records["dnssec_ad"] = ad
    if not ad:
        rep.add("DNSSEC", "LOW", "Zone not DNSSEC-validated (AD flag not set)",
                "DNSSEC enables DANE for SMTP and protects these records from spoofing.")

    check_spf(dns, rep, bool(mx_hosts))
    policy = check_dmarc(dns, rep)
    check_dkim(dns, rep, selectors)
    check_mta_sts(dns, rep, mx_hosts)

    tlsrpt = [t for t in dns.txt(f"_smtp._tls.{rep.domain}") if t.lower().startswith("v=tlsrptv1")]
    rep.records["tls_rpt"] = tlsrpt
    if not tlsrpt and mx_hosts:
        rep.add("TLS-RPT", "LOW", "No TLS-RPT record",
                "Publish `v=TLSRPTv1; rua=mailto:tlsrpt@<domain>` to learn about TLS failures.")
    bimi = [t for t in dns.txt(f"default._bimi.{rep.domain}") if t.lower().startswith("v=bimi1")]
    rep.records["bimi"] = bimi
    if bimi:
        t = _tags(bimi[0])
        if policy not in ("quarantine", "reject"):
            rep.add("BIMI", "LOW", "BIMI published but DMARC is not enforcing; logo won't show")
        if not t.get("a"):
            rep.add("BIMI", "INFO", "BIMI without a VMC/CMC certificate (a=); Gmail and Apple "
                    "Mail require one to display the logo")
    if smtp and mx_hosts:
        check_smtp_starttls(rep, mx_hosts)

    # Grade: spoofability first. DMARC reject + valid SPF/DKIM is the bar.
    worst = max((SEV_RANK[f.severity] for f in rep.findings), default=0)
    if policy == "reject" and worst <= 2:
        rep.grade = "A" if worst <= 1 else "B"
    elif policy in ("reject", "quarantine"):
        rep.grade = "B" if worst <= 2 else "C"
    elif policy == "none":
        rep.grade = "D"
    else:
        rep.grade = "F"
    if any(f.severity == "CRITICAL" for f in rep.findings):
        rep.grade = "F"
    return rep


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(description="Audit SPF/DKIM/DMARC/MTA-STS/TLS-RPT/BIMI")
    ap.add_argument("--domain", required=True)
    ap.add_argument("--selector", action="append", default=[], help="DKIM selector (repeatable)")
    ap.add_argument("--resolver", default="1.1.1.1", help="Validating resolver (default 1.1.1.1)")
    ap.add_argument("--smtp", action="store_true", help="Live STARTTLS test on port 25")
    ap.add_argument("--output-json")
    args = ap.parse_args()

    selectors = args.selector + [s for s in COMMON_SELECTORS if s not in args.selector]
    rep = run(args.domain, args.resolver, selectors, args.smtp)
    print(f"=== Email Security Posture: {rep.domain} ===")
    for k in ("mx", "spf", "dmarc", "dkim_selectors_found", "mta_sts_txt", "tls_rpt", "bimi"):
        v = rep.records.get(k)
        print(f"  {k:<22}: {v if v else '-'}")
    print(f"  {'spf_dns_lookups':<22}: {rep.records.get('spf_dns_lookups', '-')}")
    print(f"  {'dnssec_validated':<22}: {rep.records.get('dnssec_ad')}\n")
    for f in sorted(rep.findings, key=lambda f: -SEV_RANK[f.severity]):
        print(f"  [{f.severity}] {f.area}: {f.message}")
        if f.fix:
            print(f"      fix: {f.fix}")
    print(f"\n  Spoofing-resistance grade: {rep.grade}")
    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as fh:
            json.dump(asdict(rep), fh, indent=2)
    return 1 if rep.grade in ("D", "F") else 0


if __name__ == "__main__":
    sys.exit(main())
