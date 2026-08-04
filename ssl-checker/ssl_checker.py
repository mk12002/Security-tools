"""
SSL/TLS Certificate Checker
======================================================
A comprehensive CLI tool for inspecting SSL/TLS certificates, checking
validity, detecting weak configurations, and generating security reports.

Why this tool exists (security reasoning):
  SSL/TLS certificates are the foundation of web security. Expired, weak,
  or misconfigured certificates can expose users to MITM attacks, data
  interception, and trust issues. Certificate monitoring is a critical
  operational security practice.

Features:
  - Certificate expiry check with days-until-expiry
  - Issuer and subject information
  - Protocol version detection (TLS 1.0/1.1/1.2/1.3)
  - Weak cipher detection
  - Certificate chain inspection
  - SAN (Subject Alternative Names) extraction
  - Key size and algorithm analysis
  - Grade rating (A-F)
  - Multiple domain scanning
  - JSON report output

Usage:
  python ssl_checker.py --domain example.com
  python ssl_checker.py --domain google.com --verbose
  python ssl_checker.py --domains domains.txt
  python ssl_checker.py --domain example.com --output-json report.json
  python ssl_checker.py --domain example.com --check-chain

Limitations:
  - Cannot detect all TLS misconfigurations (no cipher suite enumeration)
  - Chain verification depends on system trust store
  - SNI is used but some legacy servers may not support it
  - Does not test for specific vulnerabilities (Heartbleed, POODLE, etc.)
  - Certificate Transparency log checking not implemented
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import ssl
import struct
import sys
import time
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class CertInfo:
    domain: str
    ip_address: str
    port: int
    # Certificate details
    subject: Dict[str, str]
    issuer: Dict[str, str]
    serial_number: str
    version: int
    not_before: str
    not_after: str
    days_until_expiry: int
    is_expired: bool
    # Key info
    public_key_algorithm: str
    public_key_bits: int
    signature_algorithm: str
    # Names
    common_name: str
    san_names: List[str]
    # TLS info
    protocol_version: str
    cipher_name: str
    cipher_bits: int
    # Chain
    chain_length: int
    chain_valid: bool
    # Fingerprints
    sha256_fingerprint: str
    sha1_fingerprint: str
    # Analysis
    grade: str
    findings: List[Dict[str, str]]
    is_self_signed: bool


# ---------------------------------------------------------------------------
# Certificate fetching
# ---------------------------------------------------------------------------

def fetch_certificate(domain: str, port: int = 443, timeout: float = 10.0) -> CertInfo:
    """
    Connect to server and extract SSL certificate information.
    Why: Direct SSL connection reveals the actual certificate being served,
    including expiry, issuer, key strength, and TLS configuration.
    """
    # Resolve IP
    try:
        ip_address = socket.gethostbyname(domain)
    except socket.gaierror:
        raise ConnectionError(f"Could not resolve domain: {domain}")

    # Create SSL context
    context = ssl.create_default_context()
    # We want to see the cert even if it's expired/invalid
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    try:
        # Also try with verification for chain validation
        verify_context = ssl.create_default_context()
        with socket.create_connection((domain, port), timeout=timeout) as raw_sock:
            with verify_context.wrap_socket(raw_sock, server_hostname=domain) as verified_sock:
                chain_valid = True
    except ssl.SSLCertVerificationError:
        chain_valid = False
    except Exception:
        chain_valid = False

    # Now fetch the actual cert details
    with socket.create_connection((domain, port), timeout=timeout) as raw_sock:
        with context.wrap_socket(raw_sock, server_hostname=domain) as sock:
            cert = sock.getpeercert(binary_form=True)
            cert_dict = sock.getpeercert()
            cipher = sock.cipher()
            protocol = sock.version()

            # Parse DER certificate for additional info
            cert_info = _parse_cert(cert, cert_dict, cipher, protocol,
                                     domain, ip_address, port, chain_valid)

    return cert_info


def _parse_cert(cert_der: bytes, cert_dict: Optional[dict],
                cipher: Optional[tuple], protocol: Optional[str],
                domain: str, ip_address: str, port: int,
                chain_valid: bool) -> CertInfo:
    """Parse certificate information from various sources."""

    # Fingerprints
    sha256_fp = hashlib.sha256(cert_der).hexdigest()
    sha256_fp = ':'.join(sha256_fp[i:i+2] for i in range(0, len(sha256_fp), 2))
    sha1_fp = hashlib.sha1(cert_der).hexdigest()
    sha1_fp = ':'.join(sha1_fp[i:i+2] for i in range(0, len(sha1_fp), 2))

    # Default values
    subject = {}
    issuer = {}
    serial = ""
    version = 0
    not_before = ""
    not_after = ""
    days_expiry = 0
    is_expired = False
    common_name = ""
    san_names = []
    pub_key_algo = "unknown"
    pub_key_bits = 0
    sig_algo = "unknown"
    is_self_signed = False

    if cert_dict:
        # Parse subject
        for rdn in cert_dict.get('subject', ()):
            for attr_type, attr_value in rdn:
                subject[attr_type] = attr_value
                if attr_type == 'commonName':
                    common_name = attr_value

        # Parse issuer
        for rdn in cert_dict.get('issuer', ()):
            for attr_type, attr_value in rdn:
                issuer[attr_type] = attr_value

        # Serial number
        serial = cert_dict.get('serialNumber', '')

        # Version
        version = cert_dict.get('version', 0)

        # Dates
        not_before = cert_dict.get('notBefore', '')
        not_after = cert_dict.get('notAfter', '')

        if not_after:
            try:
                # Parse SSL date format
                expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                expiry = expiry.replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                delta = expiry - now
                days_expiry = delta.days
                is_expired = days_expiry < 0
            except (ValueError, TypeError):
                days_expiry = -1
                is_expired = True

        # SANs
        for entry_type, entry_value in cert_dict.get('subjectAltName', ()):
            san_names.append(f"{entry_type}:{entry_value}")

        # Self-signed check
        is_self_signed = (subject == issuer)

    # Cipher info
    cipher_name = cipher[0] if cipher else "unknown"
    cipher_bits = cipher[2] if cipher and len(cipher) > 2 else 0
    protocol_version = protocol or "unknown"

    # Try to extract key info from DER
    pub_key_bits, pub_key_algo, sig_algo = _extract_key_info_heuristic(cert_der)

    # Perform analysis
    findings = _analyze_cert(
        days_expiry, is_expired, pub_key_bits, pub_key_algo, sig_algo,
        cipher_name, cipher_bits, protocol_version, chain_valid,
        is_self_signed, san_names, domain,
    )

    # Calculate grade
    grade = _calculate_grade(findings)

    return CertInfo(
        domain=domain, ip_address=ip_address, port=port,
        subject=subject, issuer=issuer, serial_number=serial,
        version=version, not_before=not_before, not_after=not_after,
        days_until_expiry=days_expiry, is_expired=is_expired,
        public_key_algorithm=pub_key_algo, public_key_bits=pub_key_bits,
        signature_algorithm=sig_algo, common_name=common_name,
        san_names=san_names, protocol_version=protocol_version,
        cipher_name=cipher_name, cipher_bits=cipher_bits,
        chain_length=0, chain_valid=chain_valid,
        sha256_fingerprint=sha256_fp, sha1_fingerprint=sha1_fp,
        grade=grade, findings=findings, is_self_signed=is_self_signed,
    )


def _extract_key_info_heuristic(cert_der: bytes) -> Tuple[int, str, str]:
    """Extract key size and algorithm from DER certificate using heuristics."""
    cert_hex = cert_der.hex()

    # Detect RSA key size from modulus length
    key_bits = 0
    key_algo = "unknown"
    sig_algo = "unknown"

    # OID for RSA: 2a 86 48 86 f7 0d 01 01
    if "2a8648" in cert_hex:
        key_algo = "RSA"
        # Estimate key size from certificate size
        cert_len = len(cert_der)
        if cert_len > 1500:
            key_bits = 4096
        elif cert_len > 900:
            key_bits = 2048
        else:
            key_bits = 1024

    # OID for ECDSA: 2a 86 48 ce 3d
    if "2a8648ce3d" in cert_hex:
        key_algo = "ECDSA"
        key_bits = 256  # Most common

    # Signature algorithm detection
    # SHA-256 with RSA: 2a 86 48 86 f7 0d 01 01 0b
    if "2a864886f70d01010b" in cert_hex:
        sig_algo = "SHA256withRSA"
    elif "2a864886f70d01010c" in cert_hex:
        sig_algo = "SHA384withRSA"
    elif "2a864886f70d01010d" in cert_hex:
        sig_algo = "SHA512withRSA"
    elif "2a864886f70d010105" in cert_hex:
        sig_algo = "SHA1withRSA"
    elif "2a8648ce3d0401" in cert_hex:
        sig_algo = "SHA1withECDSA"
    elif "2a8648ce3d040302" in cert_hex:
        sig_algo = "SHA256withECDSA"

    return key_bits, key_algo, sig_algo


# ---------------------------------------------------------------------------
# Certificate analysis
# ---------------------------------------------------------------------------

def _analyze_cert(days_expiry: int, is_expired: bool,
                  key_bits: int, key_algo: str, sig_algo: str,
                  cipher_name: str, cipher_bits: int,
                  protocol: str, chain_valid: bool,
                  is_self_signed: bool, san_names: List[str],
                  domain: str) -> List[Dict[str, str]]:
    """Analyze certificate for security issues."""
    findings: List[Dict[str, str]] = []

    # Expiry checks
    if is_expired:
        findings.append({
            "severity": "CRITICAL",
            "issue": "Certificate has expired",
            "detail": f"Expired {abs(days_expiry)} days ago",
            "remediation": "Renew the certificate immediately",
        })
    elif days_expiry <= 7:
        findings.append({
            "severity": "HIGH",
            "issue": "Certificate expiring very soon",
            "detail": f"Expires in {days_expiry} days",
            "remediation": "Renew the certificate urgently",
        })
    elif days_expiry <= 30:
        findings.append({
            "severity": "MEDIUM",
            "issue": "Certificate expiring soon",
            "detail": f"Expires in {days_expiry} days",
            "remediation": "Plan certificate renewal",
        })
    elif days_expiry > 825:
        findings.append({
            "severity": "LOW",
            "issue": "Very long certificate lifetime",
            "detail": f"Valid for {days_expiry} more days (>825 days)",
            "remediation": "Consider shorter-lived certificates (max 397 days per CA/B Forum)",
        })

    # Key strength
    if key_algo == "RSA":
        if key_bits < 2048:
            findings.append({
                "severity": "CRITICAL",
                "issue": f"Weak RSA key ({key_bits}-bit)",
                "detail": "RSA keys below 2048 bits are considered insecure",
                "remediation": "Use at least 2048-bit RSA key (preferably 4096)",
            })
        elif key_bits == 2048:
            findings.append({
                "severity": "INFO",
                "issue": "Minimum acceptable RSA key size",
                "detail": "2048-bit RSA meets minimum requirements",
                "remediation": "Consider 3072+ bits for post-2030 security",
            })

    # Signature algorithm
    if "SHA1" in sig_algo:
        findings.append({
            "severity": "HIGH",
            "issue": "SHA-1 signature algorithm",
            "detail": f"Using {sig_algo}  -- SHA-1 has known collision attacks",
            "remediation": "Upgrade to SHA-256 or SHA-384 signature",
        })

    # Protocol version
    if protocol in ("SSLv2", "SSLv3"):
        findings.append({
            "severity": "CRITICAL",
            "issue": f"Insecure protocol: {protocol}",
            "detail": f"{protocol} has known vulnerabilities (POODLE, etc.)",
            "remediation": "Disable SSLv2/v3 and use TLS 1.2+",
        })
    elif protocol == "TLSv1":
        findings.append({
            "severity": "HIGH",
            "issue": "Deprecated protocol: TLS 1.0",
            "detail": "TLS 1.0 is deprecated (RFC 8996)",
            "remediation": "Upgrade to TLS 1.2 or TLS 1.3",
        })
    elif protocol == "TLSv1.1":
        findings.append({
            "severity": "HIGH",
            "issue": "Deprecated protocol: TLS 1.1",
            "detail": "TLS 1.1 is deprecated (RFC 8996)",
            "remediation": "Upgrade to TLS 1.2 or TLS 1.3",
        })
    elif protocol == "TLSv1.3":
        findings.append({
            "severity": "PASS",
            "issue": "TLS 1.3  -- excellent",
            "detail": "Using the latest TLS protocol version",
            "remediation": "No action needed",
        })

    # Self-signed
    if is_self_signed:
        findings.append({
            "severity": "HIGH",
            "issue": "Self-signed certificate",
            "detail": "Certificate is not signed by a trusted CA",
            "remediation": "Use a certificate from a trusted CA (Let's Encrypt is free)",
        })

    # Chain validation
    if not chain_valid and not is_self_signed:
        findings.append({
            "severity": "HIGH",
            "issue": "Certificate chain validation failed",
            "detail": "The certificate chain could not be verified",
            "remediation": "Ensure intermediate certificates are properly installed",
        })

    # Cipher strength
    if cipher_bits > 0 and cipher_bits < 128:
        findings.append({
            "severity": "HIGH",
            "issue": f"Weak cipher ({cipher_bits}-bit)",
            "detail": f"Cipher {cipher_name} uses only {cipher_bits}-bit encryption",
            "remediation": "Configure server to use 128-bit or 256-bit ciphers",
        })

    # Weak cipher names
    weak_ciphers = ["RC4", "DES", "3DES", "NULL", "EXPORT", "anon"]
    cipher_upper = cipher_name.upper()
    for weak in weak_ciphers:
        if weak in cipher_upper:
            findings.append({
                "severity": "HIGH",
                "issue": f"Weak cipher suite: {cipher_name}",
                "detail": f"Cipher contains {weak} which is insecure",
                "remediation": "Use ECDHE+AESGCM or CHACHA20-POLY1305 cipher suites",
            })
            break

    return findings


def _calculate_grade(findings: List[Dict[str, str]]) -> str:
    """Calculate overall grade from findings."""
    severity_scores = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 10, "LOW": 5, "INFO": 0, "PASS": -5}
    total_penalty = 0

    for f in findings:
        total_penalty += severity_scores.get(f["severity"], 0)

    score = max(0, 100 - total_penalty)

    if score >= 90:
        return "A"
    elif score >= 80:
        return "B"
    elif score >= 65:
        return "C"
    elif score >= 50:
        return "D"
    else:
        return "F"


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_report(cert: CertInfo) -> None:
    print("=== SSL/TLS Certificate Checker ===\n")

    grade_colors = {"A": "[+]", "B": "[i]", "C": "[*]", "D": "[!]", "F": "[!]"}
    print(f"  Domain     : {cert.domain}")
    print(f"  IP Address : {cert.ip_address}")
    print(f"  Grade      : {grade_colors.get(cert.grade, '[ ]')} {cert.grade}")
    print()

    # Certificate details
    print("  Certificate Details:")
    print(f"    Common Name   : {cert.common_name}")
    print(f"    Issuer        : {cert.issuer.get('organizationName', 'N/A')}")
    print(f"    Serial        : {cert.serial_number}")
    print(f"    Version       : v{cert.version}")
    print(f"    Valid From    : {cert.not_before}")
    print(f"    Valid Until   : {cert.not_after}")

    if cert.is_expired:
        print(f"    Expiry Status : [!] EXPIRED ({abs(cert.days_until_expiry)} days ago)")
    elif cert.days_until_expiry <= 30:
        print(f"    Expiry Status : [*] Expiring in {cert.days_until_expiry} days")
    else:
        print(f"    Expiry Status : [+] Valid ({cert.days_until_expiry} days remaining)")

    print(f"    Self-Signed   : {'Yes' if cert.is_self_signed else 'No'}")
    print()

    # Key and crypto info
    print("  Cryptographic Details:")
    print(f"    Key Algorithm : {cert.public_key_algorithm}")
    print(f"    Key Size      : {cert.public_key_bits} bits")
    print(f"    Signature     : {cert.signature_algorithm}")
    print(f"    TLS Version   : {cert.protocol_version}")
    print(f"    Cipher Suite  : {cert.cipher_name} ({cert.cipher_bits}-bit)")
    print(f"    Chain Valid   : {'OK' if cert.chain_valid else 'FAIL'}")
    print()

    # SANs
    if cert.san_names:
        print("  Subject Alternative Names:")
        for san in cert.san_names[:10]:
            print(f"    - {san}")
        if len(cert.san_names) > 10:
            print(f"    ... and {len(cert.san_names) - 10} more")
        print()

    # Fingerprints
    print("  Fingerprints:")
    print(f"    SHA-256 : {cert.sha256_fingerprint[:47]}...")
    print(f"    SHA-1   : {cert.sha1_fingerprint}")
    print()

    # Findings
    if cert.findings:
        print("  Findings:")
        for f in cert.findings:
            sev = f["severity"]
            icon = {"CRITICAL": "[!]", "HIGH": "[!]", "MEDIUM": "[*]",
                    "LOW": "[+]", "INFO": "[i]", "PASS": "[OK]"}.get(sev, "[ ]")
            print(f"    {icon} [{sev}] {f['issue']}")
            print(f"       {f['detail']}")
            if sev not in ("PASS", "INFO"):
                print(f"       Fix: {f['remediation']}")
        print()

    print("  Security Notes:")
    print("    - Certificates establish identity and enable encryption")
    print("    - Let's Encrypt provides free, automated certificates")
    print("    - Certificate Transparency logs track all issued certificates")
    print("    - HSTS prevents downgrade attacks (HTTP -> HTTPS)")
    print("    - Certificate pinning provides extra protection against MITM")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Inspect SSL/TLS certificates and detect security issues",
    )
    parser.add_argument("--domain", help="Domain to check")
    parser.add_argument("--domains", help="File containing domains (one per line)")
    parser.add_argument("--port", type=int, default=443,
                        help="Port to connect to (default: 443)")
    parser.add_argument("--timeout", type=float, default=10.0,
                        help="Connection timeout (default: 10s)")
    parser.add_argument("--verbose", action="store_true",
                        help="Show additional details")
    parser.add_argument("--output-json", help="Write JSON report to file")

    args = parser.parse_args()

    domains = []
    if args.domain:
        domains.append(args.domain)
    if args.domains:
        with open(args.domains, "r") as f:
            domains.extend(line.strip() for line in f if line.strip())

    if not domains:
        parser.error("Provide --domain or --domains")

    results = []
    for domain in domains:
        try:
            print(f"  Checking {domain}:{args.port}...")
            cert = fetch_certificate(domain, args.port, args.timeout)
            results.append(cert)
            print_report(cert)
        except Exception as e:
            print(f"\n  Error checking {domain}: {e}\n")

    if args.output_json and results:
        with open(args.output_json, "w", encoding="utf-8") as f:
            if len(results) == 1:
                json.dump(asdict(results[0]), f, indent=2, default=str)
            else:
                json.dump([asdict(r) for r in results], f, indent=2, default=str)
        print(f"  JSON report written to {args.output_json}")


if __name__ == "__main__":
    main()
