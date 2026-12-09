"""
SSL/TLS Certificate & Configuration Checker (v2)
======================================================
Inspects the certificate a server actually presents and the TLS protocol
versions it accepts, then grades the configuration A-F.

Why this tool exists (security reasoning):
  Expired, mis-issued or weakly-keyed certificates and legacy protocol support
  are still among the most common external findings. Since March 15 2026 the
  CA/Browser Forum (Ballot SC-081) caps public TLS certificate validity at
  200 days (100 days from March 2027, 47 days from 2029), so certificate
  *automation* (ACME) is now a hard operational requirement, not a nicety.

What changed in v2 (and why):
  - v1 read the certificate with verification disabled; in that mode Python's
    ssl.getpeercert() returns an EMPTY dict, so subject/issuer/expiry/SANs were
    always blank and every host was reported as "expires in 0 days".
    v2 parses the raw DER certificate with a small built-in ASN.1 decoder.
  - Real public-key size/curve extraction (v1 guessed RSA size from file size).
  - Active protocol probing: TLS 1.0 / 1.1 / 1.2 / 1.3 each tested separately.
  - Hostname/SAN matching (incl. wildcards), chain verification error text,
    Certificate Transparency SCTs, OCSP/CRL presence, OCSP Must-Staple.
  - Lifetime checks against the SC-081 schedule.
  - Forward-secrecy check for TLS 1.2 cipher suites.
  - --fail-under GRADE for CI pipelines (non-zero exit code).

Usage:
  python ssl_checker.py --domain example.com
  python ssl_checker.py --domains domains.txt --output-json report.json
  python ssl_checker.py --domain example.com --port 8443 --no-protocol-scan
  python ssl_checker.py --domain example.com --fail-under B      # CI gate

Limitations:
  - No full cipher-suite enumeration (use testssl.sh / sslyze for that).
  - Legacy protocol probing depends on the local OpenSSL build: if your
    OpenSSL cannot speak TLS 1.0 at all the result is reported as "untestable".
  - Does not query OCSP responders or CT logs; it only checks the certificate
    carries the relevant extensions.
  - Python 3.11's ssl module does not expose the negotiated key-exchange group,
    so post-quantum hybrid KEX (X25519MLKEM768) cannot be reported.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import socket
import ssl
import sys
import warnings
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Minimal ASN.1 DER decoder
# ---------------------------------------------------------------------------
# Why write one: the stdlib can only give a parsed cert for *verified*
# connections; to inspect broken/expired/self-signed certs we must decode the
# DER bytes ourselves. X.509 only needs TLV decoding + OID/time/int handling.


class DER:
    """One decoded TLV node."""

    __slots__ = ("tag", "cls", "constructed", "number", "value", "children")

    def __init__(self, tag: int, value: bytes):
        self.tag = tag
        self.cls = tag >> 6            # 0 universal, 2 context-specific
        self.constructed = bool(tag & 0x20)
        self.number = tag & 0x1F
        self.value = value
        self.children: List["DER"] = parse_der_all(value) if self.constructed else []

    def __repr__(self) -> str:  # pragma: no cover - debug helper
        return f"DER(tag=0x{self.tag:02x}, len={len(self.value)})"


def _read_tlv(data: bytes, pos: int) -> Tuple[int, bytes, int]:
    tag = data[pos]
    pos += 1
    length = data[pos]
    pos += 1
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4:
            raise ValueError("Unsupported DER length encoding")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    end = pos + length
    if end > len(data):
        raise ValueError("DER length overruns buffer")
    return tag, data[pos:end], end


def parse_der(data: bytes) -> DER:
    tag, value, _ = _read_tlv(data, 0)
    return DER(tag, value)


def parse_der_all(data: bytes) -> List[DER]:
    out, pos = [], 0
    while pos < len(data):
        tag, value, pos = _read_tlv(data, pos)
        out.append(DER(tag, value))
    return out


def decode_oid(raw: bytes) -> str:
    first = raw[0]
    parts = [str(first // 40), str(first % 40)]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(str(val))
            val = 0
    return ".".join(parts)


def decode_time(node: DER) -> datetime:
    s = node.value.decode("ascii")
    if node.tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
        dt = datetime.strptime(s, "%y%m%d%H%M%SZ")
    else:                 # GeneralizedTime YYYYMMDDHHMMSSZ
        dt = datetime.strptime(s, "%Y%m%d%H%M%SZ")
    return dt.replace(tzinfo=timezone.utc)


def decode_string(node: DER) -> str:
    if node.tag == 0x1E:  # BMPString
        return node.value.decode("utf-16-be", errors="replace")
    return node.value.decode("utf-8", errors="replace")


OID_NAMES = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
    "2.5.4.10": "O", "2.5.4.11": "OU", "1.2.840.113549.1.9.1": "emailAddress",
}

SIG_ALGS = {
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}

EC_CURVES = {
    "1.2.840.10045.3.1.7": ("P-256", 256),
    "1.3.132.0.34": ("P-384", 384),
    "1.3.132.0.35": ("P-521", 521),
}

OID_SAN = "2.5.29.17"
OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_EKU = "2.5.29.37"
OID_CRL_DP = "2.5.29.31"
OID_AIA = "1.3.6.1.5.5.7.1.1"
OID_OCSP = "1.3.6.1.5.5.7.48.1"
OID_SCT_LIST = "1.3.6.1.4.1.11129.2.4.2"
OID_TLS_FEATURE = "1.3.6.1.5.5.7.1.24"   # OCSP Must-Staple


def _name_to_dict(name: DER) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for rdn in name.children:            # SET
        for atv in rdn.children:         # SEQ {OID, value}
            if len(atv.children) >= 2:
                key = OID_NAMES.get(decode_oid(atv.children[0].value),
                                    decode_oid(atv.children[0].value))
                out[key] = decode_string(atv.children[1])
    return out


@dataclass
class ParsedCert:
    version: int
    serial_hex: str
    signature_algorithm: str
    issuer: Dict[str, str]
    subject: Dict[str, str]
    not_before: datetime
    not_after: datetime
    key_algorithm: str
    key_bits: int
    key_detail: str
    san_dns: List[str]
    san_ip: List[str]
    is_ca: bool
    has_sct: bool
    has_ocsp: bool
    has_crl: bool
    must_staple: bool
    eku: List[str]


def parse_certificate(der_bytes: bytes) -> ParsedCert:
    """Decode the fields of an X.509 v3 certificate we care about."""
    cert = parse_der(der_bytes)
    tbs = cert.children[0]
    sig_alg = decode_oid(cert.children[1].children[0].value)
    items = tbs.children
    idx = 0
    version = 1
    if items[0].cls == 2 and items[0].number == 0:   # [0] EXPLICIT version
        version = int.from_bytes(items[0].children[0].value, "big") + 1
        idx = 1
    serial = items[idx].value.hex()
    issuer = _name_to_dict(items[idx + 2])
    validity = items[idx + 3]
    not_before = decode_time(validity.children[0])
    not_after = decode_time(validity.children[1])
    subject = _name_to_dict(items[idx + 4])
    spki = items[idx + 5]

    # --- Public key ---
    alg_oid = decode_oid(spki.children[0].children[0].value)
    key_alg, key_bits, key_detail = "unknown", 0, alg_oid
    bitstring = spki.children[1].value[1:]  # skip unused-bits byte
    if alg_oid == "1.2.840.113549.1.1.1":
        rsa = parse_der(bitstring)
        n = int.from_bytes(rsa.children[0].value, "big")
        e = int.from_bytes(rsa.children[1].value, "big")
        key_alg, key_bits, key_detail = "RSA", n.bit_length(), f"e={e}"
    elif alg_oid == "1.2.840.10045.2.1":
        curve_oid = decode_oid(spki.children[0].children[1].value)
        name, bits = EC_CURVES.get(curve_oid, (curve_oid, 0))
        key_alg, key_bits, key_detail = "ECDSA", bits, name
    elif alg_oid == "1.3.101.112":
        key_alg, key_bits, key_detail = "Ed25519", 256, "Ed25519"
    elif alg_oid == "1.3.101.113":
        key_alg, key_bits, key_detail = "Ed448", 456, "Ed448"

    # --- Extensions ---
    san_dns: List[str] = []
    san_ip: List[str] = []
    is_ca = has_sct = has_ocsp = has_crl = must_staple = False
    eku: List[str] = []
    for node in items[idx + 6:]:
        if not (node.cls == 2 and node.number == 3):
            continue
        for ext in node.children[0].children:
            oid = decode_oid(ext.children[0].value)
            ext_value = ext.children[-1].value  # OCTET STRING wrapping the ext
            try:
                inner = parse_der(ext_value)
            except ValueError:
                continue
            if oid == OID_SAN:
                for gn in inner.children:
                    if gn.number == 2:
                        san_dns.append(gn.value.decode("ascii", errors="replace"))
                    elif gn.number == 7:
                        try:
                            san_ip.append(str(ipaddress.ip_address(gn.value)))
                        except ValueError:
                            pass
            elif oid == OID_BASIC_CONSTRAINTS:
                is_ca = bool(inner.children and inner.children[0].tag == 0x01
                             and inner.children[0].value != b"\x00")
            elif oid == OID_EKU:
                eku = [decode_oid(c.value) for c in inner.children]
            elif oid == OID_AIA:
                for ad in inner.children:
                    if decode_oid(ad.children[0].value) == OID_OCSP:
                        has_ocsp = True
            elif oid == OID_CRL_DP:
                has_crl = True
            elif oid == OID_SCT_LIST:
                has_sct = True
            elif oid == OID_TLS_FEATURE:
                must_staple = True

    return ParsedCert(
        version=version, serial_hex=serial, signature_algorithm=SIG_ALGS.get(sig_alg, sig_alg),
        issuer=issuer, subject=subject, not_before=not_before, not_after=not_after,
        key_algorithm=key_alg, key_bits=key_bits, key_detail=key_detail,
        san_dns=san_dns, san_ip=san_ip, is_ca=is_ca, has_sct=has_sct,
        has_ocsp=has_ocsp, has_crl=has_crl, must_staple=must_staple, eku=eku,
    )


# ---------------------------------------------------------------------------
# Hostname matching (RFC 6125)
# ---------------------------------------------------------------------------

def hostname_matches(host: str, dns_names: List[str], ip_names: List[str]) -> bool:
    """Match a hostname against SAN entries. CN is ignored (as browsers do)."""
    host = host.lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
        return host in ip_names
    except ValueError:
        pass
    for pattern in dns_names:
        pattern = pattern.lower().rstrip(".")
        if pattern == host:
            return True
        # Wildcard only in the left-most label and only matches one label
        if pattern.startswith("*.") and "." in host:
            if host.split(".", 1)[1] == pattern[2:]:
                return True
    return False


# ---------------------------------------------------------------------------
# Network probing
# ---------------------------------------------------------------------------

PROTOCOLS = [
    ("TLSv1.0", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
]


def probe_protocol(host: str, port: int, version: ssl.TLSVersion, timeout: float) -> str:
    """Return 'accepted', 'rejected' or 'untestable' for a single TLS version."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with warnings.catch_warnings():  # TLSv1/1.1 enums are deprecated on purpose
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = version
            ctx.maximum_version = version
        if version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
            # Legacy protocols need legacy ciphers + security level 0 locally
            ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return "untestable"
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host):
                return "accepted"
    except ssl.SSLError as e:
        msg = str(e).lower()
        if "no protocols available" in msg or ("unsupported protocol" in msg and "alert" not in msg):
            return "untestable"
        return "rejected"
    except (OSError, socket.timeout):
        return "rejected"


@dataclass
class TLSReport:
    domain: str
    ip_address: str
    port: int
    subject: Dict[str, str]
    issuer: Dict[str, str]
    serial_number: str
    not_before: str
    not_after: str
    days_until_expiry: int
    lifetime_days: int
    is_expired: bool
    is_self_signed: bool
    key_algorithm: str
    key_bits: int
    key_detail: str
    signature_algorithm: str
    san_names: List[str]
    hostname_match: bool
    chain_valid: Optional[bool]   # None = could not be tested (network error)
    chain_error: str
    negotiated_protocol: str
    cipher_name: str
    cipher_bits: int
    protocols: Dict[str, str]
    has_sct: bool
    has_ocsp: bool
    has_crl: bool
    must_staple: bool
    sha256_fingerprint: str
    grade: str
    score: int
    findings: List[Dict[str, str]] = field(default_factory=list)


def _finding(sev: str, issue: str, detail: str, fix: str) -> Dict[str, str]:
    return {"severity": sev, "issue": issue, "detail": detail, "remediation": fix}


def check_host(domain: str, port: int = 443, timeout: float = 10.0,
               protocol_scan: bool = True,
               now: Optional[datetime] = None) -> TLSReport:
    now = now or datetime.now(timezone.utc)
    try:
        ip_address = socket.getaddrinfo(domain, port, type=socket.SOCK_STREAM)[0][4][0]
    except socket.gaierror as e:
        raise ConnectionError(f"Could not resolve {domain}: {e}")

    # 1) Verified handshake -> chain validity + verification error text
    chain_valid: Optional[bool] = True
    chain_error = ""
    try:
        vctx = ssl.create_default_context()
        with socket.create_connection((domain, port), timeout=timeout) as raw:
            with vctx.wrap_socket(raw, server_hostname=domain):
                pass
    except ssl.SSLCertVerificationError as e:
        chain_valid, chain_error = False, getattr(e, "verify_message", "") or str(e)
    except (ssl.SSLError, OSError) as e:
        chain_valid, chain_error = None, f"verification handshake failed: {e}"

    # 2) Unverified handshake -> raw certificate + negotiated parameters
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((domain, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=domain) as s:
            der = s.getpeercert(binary_form=True)
            cipher = s.cipher() or ("unknown", "", 0)
            negotiated = s.version() or "unknown"
    if not der:
        raise ConnectionError("Server did not present a certificate")

    cert = parse_certificate(der)
    protocols: Dict[str, str] = {}
    if protocol_scan:
        for name, ver in PROTOCOLS:
            protocols[name] = probe_protocol(domain, port, ver, timeout)

    fp = hashlib.sha256(der).hexdigest().upper()
    report = TLSReport(
        domain=domain, ip_address=ip_address, port=port,
        subject=cert.subject, issuer=cert.issuer, serial_number=cert.serial_hex,
        not_before=cert.not_before.isoformat(), not_after=cert.not_after.isoformat(),
        days_until_expiry=(cert.not_after - now).days,
        lifetime_days=(cert.not_after - cert.not_before).days,
        is_expired=now > cert.not_after,
        is_self_signed=cert.subject == cert.issuer,
        key_algorithm=cert.key_algorithm, key_bits=cert.key_bits, key_detail=cert.key_detail,
        signature_algorithm=cert.signature_algorithm,
        san_names=cert.san_dns + cert.san_ip,
        hostname_match=hostname_matches(domain, cert.san_dns, cert.san_ip),
        chain_valid=chain_valid, chain_error=chain_error,
        negotiated_protocol=negotiated, cipher_name=cipher[0], cipher_bits=cipher[2] or 0,
        protocols=protocols, has_sct=cert.has_sct, has_ocsp=cert.has_ocsp,
        has_crl=cert.has_crl, must_staple=cert.must_staple,
        sha256_fingerprint=":".join(fp[i:i + 2] for i in range(0, len(fp), 2)),
        grade="", score=0,
    )
    report.findings = analyze(report, cert, now)
    report.score, report.grade = grade(report.findings)
    return report


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

SC081_200_DAYS = datetime(2026, 3, 15, tzinfo=timezone.utc)
SC081_100_DAYS = datetime(2027, 3, 15, tzinfo=timezone.utc)


def analyze(r: TLSReport, cert: ParsedCert, now: datetime) -> List[Dict[str, str]]:
    f: List[Dict[str, str]] = []

    # --- Validity ---
    if r.is_expired:
        f.append(_finding("CRITICAL", "Certificate expired",
                          f"Expired {-r.days_until_expiry} day(s) ago ({r.not_after})",
                          "Renew now and automate renewal with ACME (certbot, cert-manager, Caddy)"))
    elif now < cert.not_before:
        f.append(_finding("CRITICAL", "Certificate not yet valid",
                          f"notBefore is {r.not_before}", "Check server clock / certificate issuance"))
    elif r.days_until_expiry <= 7:
        f.append(_finding("HIGH", "Certificate expires within 7 days",
                          f"{r.days_until_expiry} day(s) left", "Renew immediately; automate with ACME"))
    elif r.days_until_expiry <= 21:
        f.append(_finding("MEDIUM", "Certificate expires within 21 days",
                          f"{r.days_until_expiry} day(s) left",
                          "Renewal should already have happened if automated (renew at ~2/3 of lifetime)"))

    # --- Lifetime vs CA/B Forum SC-081 ---
    if not r.is_self_signed:
        limit = 100 if cert.not_before >= SC081_100_DAYS else 200 if cert.not_before >= SC081_200_DAYS else 398
        if r.lifetime_days > limit:
            f.append(_finding("MEDIUM", "Lifetime exceeds CA/B Forum maximum",
                              f"{r.lifetime_days}-day lifetime; public CAs may issue max {limit} days for this issuance date",
                              "Certificate is likely from a private CA or mis-issued; browsers will reject publicly-trusted certs over the limit"))
        if limit >= 200 and r.lifetime_days > 100:
            f.append(_finding("INFO", "Prepare for 100-day / 47-day certificates",
                              "SC-081: 100-day max from 2027-03-15, 47 days from 2029-03-15",
                              "Ensure issuance is fully automated (ACME + ARI)"))

    # --- Trust ---
    if r.is_self_signed:
        f.append(_finding("HIGH", "Self-signed certificate", "Subject == Issuer",
                          "Use a publicly-trusted CA (e.g. Let's Encrypt) for internet-facing services"))
    elif r.chain_valid is False:
        hint = ""
        if "local issuer" in r.chain_error:
            hint = " (missing intermediate on the server, OR the issuing root is absent from this machine's trust store)"
        f.append(_finding("HIGH", "Chain verification failed", (r.chain_error or "unknown error") + hint,
                          "Serve the full intermediate chain and use a trusted CA"))
    if not r.hostname_match:
        f.append(_finding("HIGH", "Hostname not covered by certificate SANs",
                          f"{r.domain} not in {', '.join(r.san_names[:6]) or '(no SANs)'}",
                          "Reissue with the correct SAN entries (CN is ignored by browsers)"))
    if cert.is_ca:
        f.append(_finding("MEDIUM", "Leaf certificate has CA:TRUE",
                          "basicConstraints marks the server cert as a CA", "Reissue as an end-entity certificate"))

    # --- Key & signature ---
    if r.key_algorithm == "RSA":
        if r.key_bits < 2048:
            f.append(_finding("CRITICAL", f"Weak RSA key ({r.key_bits}-bit)", "RSA < 2048 is factorable",
                              "Use ECDSA P-256 or RSA >= 2048"))
        elif r.key_bits < 3072:
            f.append(_finding("INFO", "RSA-2048 key", "112-bit security; NIST IR 8547 deprecates it after 2030",
                              "Prefer ECDSA P-256 (faster, smaller) or RSA-3072"))
    elif r.key_algorithm == "unknown":
        f.append(_finding("LOW", "Unrecognised public key algorithm", r.key_detail, "Verify key type"))
    sig = r.signature_algorithm.lower()
    if "sha1" in sig or "md5" in sig:
        f.append(_finding("HIGH", "Weak signature algorithm", r.signature_algorithm,
                          "Reissue with SHA-256 or stronger (SHA-1 collisions are practical)"))

    # --- Protocols ---
    for legacy in ("TLSv1.0", "TLSv1.1"):
        if r.protocols.get(legacy) == "accepted":
            f.append(_finding("HIGH", f"{legacy} accepted", "Deprecated by RFC 8996; fails PCI DSS 4.0",
                              "Disable TLS 1.0/1.1; allow only TLS 1.2 and 1.3"))
    if r.protocols and r.protocols.get("TLSv1.3") != "accepted":
        f.append(_finding("MEDIUM", "TLS 1.3 not supported", f"TLSv1.3: {r.protocols.get('TLSv1.3')}",
                          "Enable TLS 1.3 (faster handshake, only AEAD ciphers, always forward-secret)"))
    if r.negotiated_protocol in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
        f.append(_finding("CRITICAL", f"Server negotiated {r.negotiated_protocol} by default", "",
                          "Disable legacy protocols"))

    # --- Cipher ---
    c = r.cipher_name.upper()
    if any(w in c for w in ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "ANON", "MD5")):
        f.append(_finding("HIGH", "Weak cipher negotiated", r.cipher_name,
                          "Use AES-GCM or CHACHA20-POLY1305 suites only"))
    if r.negotiated_protocol == "TLSv1.2" and not any(k in c for k in ("ECDHE", "DHE")):
        f.append(_finding("MEDIUM", "No forward secrecy", f"{r.cipher_name} uses static RSA key exchange",
                          "Prefer ECDHE key exchange"))
    if r.negotiated_protocol == "TLSv1.2" and "GCM" not in c and "CHACHA" not in c:
        f.append(_finding("LOW", "CBC-mode cipher preferred", r.cipher_name, "Prefer AEAD (GCM/ChaCha20) suites"))

    # --- Revocation / transparency ---
    if not r.is_self_signed and not r.has_sct:
        f.append(_finding("LOW", "No embedded SCTs", "Certificate Transparency proof not embedded in cert",
                          "Publicly-trusted certs should carry SCTs (Chrome/Safari CT policy)"))
    if not r.is_self_signed and not (r.has_ocsp or r.has_crl):
        f.append(_finding("LOW", "No revocation information", "Neither OCSP nor CRL distribution point present",
                          "Note: Let's Encrypt ended OCSP in 2025 and relies on CRLs"))
    return f


PENALTY = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 10, "LOW": 3, "INFO": 0}


def grade(findings: List[Dict[str, str]]) -> Tuple[int, str]:
    score = max(0, 100 - sum(PENALTY.get(x["severity"], 0) for x in findings))
    # Any CRITICAL caps the grade at F, any HIGH at C (mirrors SSL Labs caps)
    if any(x["severity"] == "CRITICAL" for x in findings):
        score = min(score, 30)
    elif any(x["severity"] == "HIGH" for x in findings):
        score = min(score, 64)
    for limit, letter in ((90, "A"), (80, "B"), (65, "C"), (50, "D")):
        if score >= limit:
            return score, letter
    return score, "F"


GRADE_ORDER = "ABCDF"

# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------


def print_report(r: TLSReport) -> None:
    print(f"=== SSL/TLS Checker: {r.domain}:{r.port} ({r.ip_address}) ===")
    print(f"  Grade        : {r.grade} ({r.score}/100)")
    print(f"  Subject CN   : {r.subject.get('CN', '-')}")
    print(f"  Issuer       : {r.issuer.get('O', '-')} / {r.issuer.get('CN', '-')}")
    print(f"  Valid        : {r.not_before[:10]} -> {r.not_after[:10]} "
          f"({r.lifetime_days}-day lifetime, {r.days_until_expiry} days left)")
    print(f"  Key          : {r.key_algorithm} {r.key_bits}-bit ({r.key_detail})")
    print(f"  Signature    : {r.signature_algorithm}")
    print(f"  Hostname OK  : {'yes' if r.hostname_match else 'NO'}")
    chain = {True: "yes", False: "NO - " + r.chain_error, None: "untested - " + r.chain_error}[r.chain_valid]
    print(f"  Chain valid  : {chain}")
    print(f"  Negotiated   : {r.negotiated_protocol} / {r.cipher_name} ({r.cipher_bits}-bit)")
    if r.protocols:
        print("  Protocols    : " + ", ".join(f"{k}={v}" for k, v in r.protocols.items()))
    print(f"  CT SCTs      : {'yes' if r.has_sct else 'no'} | OCSP: {'yes' if r.has_ocsp else 'no'}"
          f" | CRL: {'yes' if r.has_crl else 'no'} | Must-Staple: {'yes' if r.must_staple else 'no'}")
    sans = r.san_names
    print(f"  SANs ({len(sans)})    : {', '.join(sans[:8])}{' ...' if len(sans) > 8 else ''}")
    print(f"  SHA-256      : {r.sha256_fingerprint}")
    print()
    if r.findings:
        print("  Findings:")
        order = list(PENALTY)
        for x in sorted(r.findings, key=lambda x: order.index(x["severity"])):
            print(f"    [{x['severity']}] {x['issue']}")
            if x["detail"]:
                print(f"        {x['detail']}")
            if x["severity"] != "INFO":
                print(f"        Fix: {x['remediation']}")
    else:
        print("  No issues found.")
    print()


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspect TLS certificates and protocol support")
    parser.add_argument("--domain", help="Host to check")
    parser.add_argument("--domains", help="File with one host per line")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--no-protocol-scan", action="store_true",
                        help="Skip per-version TLS probing (4 extra handshakes)")
    parser.add_argument("--fail-under", choices=list(GRADE_ORDER),
                        help="Exit 1 if any host grades worse than this (CI gate)")
    parser.add_argument("--output-json", help="Write JSON report to file")
    args = parser.parse_args()

    hosts: List[str] = []
    if args.domain:
        hosts.append(args.domain)
    if args.domains:
        with open(args.domains, encoding="utf-8") as fh:
            hosts += [l.strip() for l in fh if l.strip() and not l.startswith("#")]
    if not hosts:
        parser.error("Provide --domain or --domains")

    reports: List[TLSReport] = []
    failed = False
    for host in hosts:
        try:
            r = check_host(host, args.port, args.timeout, not args.no_protocol_scan)
            reports.append(r)
            print_report(r)
            if args.fail_under and GRADE_ORDER.index(r.grade) > GRADE_ORDER.index(args.fail_under):
                failed = True
        except Exception as e:  # noqa: BLE001 - report per-host failures and continue
            print(f"  [ERROR] {host}: {e}\n")
            failed = failed or bool(args.fail_under)

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as fh:
            json.dump([asdict(r) for r in reports], fh, indent=2)
        print(f"JSON report written to {args.output_json}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
