"""
Phishing URL Detector
======================================================
A comprehensive CLI tool for analyzing URLs to detect potential phishing
attempts using heuristic analysis, domain reputation, and risk scoring.

Why this tool exists (security reasoning):
  Phishing is the #1 attack vector for credential theft. Attackers create
  convincing replicas of legitimate websites using deceptive URLs. This tool
  applies the same heuristics that email gateways, browser extensions, and
  SOC analysts use to identify phishing URLs.

Features:
  - URL structure heuristic analysis (20+ signals)
  - Suspicious TLD detection
  - IP address in URL detection
  - Homoglyph/typosquatting detection
  - Excessive subdomain detection
  - URL length analysis
  - Keyword-based brand impersonation detection
  - WHOIS lookup (domain age)
  - HTTPS verification
  - Shortened URL detection
  - Risk score (0-100) with classification
  - Batch URL analysis
  - JSON report output

Usage:
  python phishing_detector.py --url "http://paypal-secure-login.tk/verify"
  python phishing_detector.py --url "https://google.com"
  python phishing_detector.py --urls suspicious_urls.txt
  python phishing_detector.py --url "http://192.168.1.1/login" --output-json report.json

Limitations:
  - Heuristic-based; cannot detect visually perfect clones with clean URLs
  - WHOIS lookup requires network access and may be rate-limited
  - No ML model (uses rule-based scoring)
  - Legitimate URLs may trigger false positives (new domains, IP-based services)
  - Cannot analyze page content or visual similarity
  - Does not check against Google Safe Browsing or PhishTank
"""

from __future__ import annotations

import argparse
import sys
import urllib.request
import unicodedata
import json
import os
import re
import socket
import ssl
import time
from dataclasses import dataclass, asdict, field
from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse, parse_qs


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class PhishingSignal:
    name: str
    severity: str       # CRITICAL, HIGH, MEDIUM, LOW, INFO
    weight: float       # Score contribution (0-15)
    description: str
    evidence: str


@dataclass
class PhishingResult:
    url: str
    parsed_domain: str
    risk_score: float       # 0-100
    risk_label: str         # SAFE, LOW, MEDIUM, HIGH, CRITICAL
    is_phishing: bool       # Score > 50
    signals: List[PhishingSignal]
    domain_info: Dict[str, object]
    recommendations: List[str]


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Suspicious TLDs commonly used in phishing
SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq",  # Free TLDs
    ".xyz", ".top", ".club", ".work", ".click",
    ".loan", ".racing", ".download", ".stream",
    ".bid", ".win", ".review", ".date", ".trade",
    ".science", ".party", ".gdn", ".accountant",
    ".cricket", ".faith", ".webcam",
}

# File-extension TLDs (2023+): "invoice.zip" in an email looks like an attachment
FILE_LIKE_TLDS = {".zip", ".mov"}
SUSPICIOUS_TLDS |= {".icu", ".cyou", ".sbs", ".rest", ".country", ".kim", ".men", ".support", ".cfd", ".bond"}

# Multi-part public suffixes (subset of the Public Suffix List) for registrable-domain logic
MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "com.au", "net.au", "org.au", "co.nz",
    "co.jp", "ne.jp", "or.jp", "co.in", "net.in", "org.in", "com.br", "com.cn", "com.mx", "com.tr",
    "co.za", "com.sg", "com.hk", "co.kr", "com.ar", "com.tw", "co.id", "com.my", "com.ph", "com.vn",
}

# Free/abuse-prone hosting & tunnelling platforms: legitimate services, but phishing
# kits are routinely hosted on them because they come with free HTTPS and a trusted parent domain.
ABUSED_HOSTING = {
    "pages.dev", "workers.dev", "r2.dev", "web.app", "firebaseapp.com", "netlify.app", "vercel.app",
    "github.io", "glitch.me", "weebly.com", "wixsite.com", "000webhostapp.com", "ngrok.io",
    "ngrok-free.app", "trycloudflare.com", "blogspot.com", "herokuapp.com", "onrender.com", "replit.app",
    "azurewebsites.net", "web.core.windows.net", "firebasestorage.googleapis.com", "ipfs.io",
    "dweb.link", "sites.google.com", "forms.gle", "typedream.app", "webflow.io", "framer.app",
}

# URL shortener domains
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly",
    "is.gd", "buff.ly", "adf.ly", "j.mp", "rb.gy",
    "cutt.ly", "shorturl.at", "tiny.cc",
}

# Brands commonly targeted by phishing
TARGET_BRANDS = {
    "paypal", "apple", "google", "microsoft", "amazon", "netflix",
    "facebook", "instagram", "twitter", "linkedin", "dropbox",
    "chase", "wells", "citi", "bank", "outlook", "office365",
    "yahoo", "gmail", "icloud", "coinbase", "blockchain",
    "steam", "epic", "roblox", "discord", "whatsapp", "telegram",
    "adobe", "spotify", "uber", "airbnb", "fedex", "usps", "dhl",
    "irs", "hmrc", "cra",  # Tax agencies
}

# Common phishing keywords in URLs
PHISHING_KEYWORDS = {
    "login", "signin", "sign-in", "verify", "verification",
    "secure", "security", "update", "confirm", "account",
    "suspended", "locked", "unusual", "unauthorized",
    "restore", "recover", "validate", "authenticate",
    "billing", "payment", "invoice", "receipt",
    "click-here", "urgent", "immediately", "expire",
}

# Homoglyph mappings (characters that look similar)
HOMOGLYPHS: Dict[str, str] = {
    'а': 'a', 'е': 'e', 'і': 'i', 'о': 'o', 'р': 'p',
    'с': 'c', 'у': 'y', 'х': 'x', 'ѕ': 's', 'ω': 'w',
    'ı': 'i', 'ɡ': 'g', 'ɑ': 'a',   # digits are handled by the number-substitution check
    'ν': 'v', 'ʀ': 'r', 'ᴍ': 'm', 'ᴛ': 't', 'ⅰ': 'i',
}


ONLINE = False

# ---------------------------------------------------------------------------
# URL Analysis Functions
# ---------------------------------------------------------------------------

def analyze_url(url: str) -> PhishingResult:
    """
    Perform comprehensive phishing analysis on a URL.
    Returns risk score, signals, and recommendations.
    """
    signals: List[PhishingSignal] = []

    # Dangerous non-network schemes must be checked BEFORE normalisation
    # (v1 prepended http:// first, so this check could never fire).
    low = url.strip().lower()
    if low.startswith(('data:', 'javascript:', 'vbscript:', 'file:', 'blob:')):
        sig = PhishingSignal(
            name="Dangerous URI scheme", severity="CRITICAL", weight=60.0,
            description="data:/javascript:/file: URIs render or execute content without a real website "
                        "(used for HTML-smuggling credential pages)",
            evidence=f"Scheme: {low.split(':', 1)[0]}:",
        )
        return PhishingResult(url, "", 60.0, "HIGH", True, [sig], {"scheme": low.split(':', 1)[0]},
                              _generate_recommendations([sig], 60.0))

    # Normalize URL
    if '://' not in url:
        url = 'http://' + url

    parsed = urlparse(url)
    domain = (parsed.hostname or "").lower()
    # IDN: decode punycode so homoglyph checks see the real characters
    try:
        unicode_domain = domain.encode("ascii").decode("idna") if "xn--" in domain else domain
    except UnicodeError:
        unicode_domain = domain
    registered = _registered_domain(domain)
    path = parsed.path.lower()
    full_url = url.lower()

    # Remove port from domain
    if ':' in domain:
        domain = domain.split(':')[0]

    # --- Signal checks ---

    # 1. IP address in URL
    if _is_ip_address(domain):
        signals.append(PhishingSignal(
            name="IP address in URL",
            severity="HIGH", weight=12.0,
            description="Legitimate sites use domain names, not IP addresses",
            evidence=f"Domain is an IP: {domain}",
        ))

    # 2. HTTPS check
    if parsed.scheme != "https":
        signals.append(PhishingSignal(
            name="No HTTPS",
            severity="MEDIUM", weight=8.0,
            description="Legitimate login pages use HTTPS encryption",
            evidence=f"Protocol: {parsed.scheme}",
        ))

    # 3. Suspicious TLD
    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld):
            signals.append(PhishingSignal(
                name="Suspicious TLD",
                severity="HIGH", weight=10.0,
                description=f"TLD '{tld}' is commonly used in phishing campaigns",
                evidence=f"Domain: {domain}",
            ))
            break

    # 4. URL shortener
    for shortener in SHORTENER_DOMAINS:
        if domain == shortener or domain.endswith("." + shortener):
            signals.append(PhishingSignal(
                name="URL shortener",
                severity="MEDIUM", weight=7.0,
                description="URL shorteners hide the real destination  -- commonly used in phishing",
                evidence=f"Shortener service: {domain}",
            ))
            break

    # 5. Brand impersonation (token-based; v1 matched substrings, so "cra" hit craigslist.org)
    tokens = re.split(r"[.\-_]", domain)
    for brand in sorted(TARGET_BRANDS, key=len, reverse=True):
        hit = brand in tokens if len(brand) <= 4 else any(brand in t for t in tokens)
        if hit and not _is_legitimate_brand_domain(domain, brand):
            signals.append(PhishingSignal(
                name="Brand name in suspicious domain",
                severity="HIGH", weight=12.0,
                description=f"Domain contains '{brand}' but is not the official domain",
                evidence=f"Domain: {domain}",
            ))
            break

    # 6. Phishing keywords in URL
    found_keywords = []
    for keyword in PHISHING_KEYWORDS:
        if keyword in path or keyword in domain:
            found_keywords.append(keyword)
    if found_keywords:
        weight = min(10.0, 3.0 * len(found_keywords))
        signals.append(PhishingSignal(
            name="Phishing keywords in URL",
            severity="MEDIUM", weight=weight,
            description="URL contains words commonly used in phishing",
            evidence=f"Keywords: {', '.join(found_keywords[:5])}",
        ))

    # 7. Excessive subdomains (relative to the registrable domain)
    subdomain_count = max(0, domain.count('.') - registered.count('.'))
    if subdomain_count >= 3 and not _is_ip_address(domain):
        signals.append(PhishingSignal(
            name="Excessive subdomains",
            severity="MEDIUM", weight=8.0,
            description="Multiple subdomains are used to make URLs look legitimate",
            evidence=f"Subdomain depth: {subdomain_count} (domain: {domain})",
        ))

    # 8. URL length
    if len(url) > 100:
        weight = min(8.0, (len(url) - 100) / 20)
        signals.append(PhishingSignal(
            name="Excessively long URL",
            severity="LOW", weight=weight,
            description="Phishing URLs tend to be longer than legitimate ones",
            evidence=f"URL length: {len(url)} characters",
        ))

    # 9. Special characters in domain
    special_chars = sum(1 for c in unicode_domain.replace("xn--", "") if c in '-_')
    if special_chars >= 3:
        signals.append(PhishingSignal(
            name="Many special characters in domain",
            severity="MEDIUM", weight=7.0,
            description="Excessive hyphens/underscores are a phishing indicator",
            evidence=f"Special characters: {special_chars} in {domain}",
        ))

    # 10. Suspicious port
    if parsed.port and parsed.port not in (80, 443, 8080, 8443):
        signals.append(PhishingSignal(
            name="Unusual port",
            severity="LOW", weight=5.0,
            description="Legitimate sites typically use standard ports (80/443)",
            evidence=f"Port: {parsed.port}",
        ))

    # 11. @ symbol in URL (URL authority confusion)
    if '@' in url:
        signals.append(PhishingSignal(
            name="@ symbol in URL",
            severity="HIGH", weight=12.0,
            description="@ in URLs can redirect to a different domain than displayed",
            evidence=f"URL contains @: potential URL authority confusion attack",
        ))

    # 12. Abuse-prone free hosting / tunnels
    host_platform = next((h for h in ABUSED_HOSTING if domain == h or domain.endswith("." + h)), None)
    if host_platform:
        brandish = any(b in domain for b in TARGET_BRANDS if len(b) > 4)
        signals.append(PhishingSignal(
            name="Hosted on free/abuse-prone platform",
            severity="HIGH" if brandish else "MEDIUM", weight=14.0 if brandish else 6.0,
            description="Phishing kits favour free hosting/tunnels (trusted parent domain, free TLS)",
            evidence=f"Platform: {host_platform}" + (" + brand name in subdomain" if brandish else ""),
        ))

    # 12b. File-extension TLDs (.zip/.mov)
    tld_now = _extract_tld(domain)
    if tld_now in FILE_LIKE_TLDS:
        signals.append(PhishingSignal(
            name="File-extension TLD", severity="MEDIUM", weight=8.0,
            description=f"'{tld_now}' domains can masquerade as file names in emails/chats",
            evidence=f"Domain: {domain}",
        ))

    # 13. Double slashes in path
    if '//' in path[1:]:
        signals.append(PhishingSignal(
            name="Double slashes in path",
            severity="LOW", weight=4.0,
            description="Unusual URL structure may indicate obfuscation",
            evidence=f"Path: {path}",
        ))

    # 14. Encoded characters
    encoded_count = url.count('%')
    if encoded_count > 5:
        signals.append(PhishingSignal(
            name="Heavy URL encoding",
            severity="MEDIUM", weight=6.0,
            description="Excessive URL encoding is used to hide the real URL content",
            evidence=f"Encoded sequences: {encoded_count}",
        ))

    # 15. Homoglyphs
    homoglyph_found = _check_homoglyphs(unicode_domain)
    if homoglyph_found:
        signals.append(PhishingSignal(
            name="Homoglyph characters detected",
            severity="CRITICAL", weight=15.0,
            description="Domain uses characters that visually mimic Latin letters (IDN homograph attack)",
            evidence=f"Suspicious characters: {homoglyph_found}",
        ))

    # 16. Typosquatting patterns
    typosquat = _check_typosquatting(registered)
    if typosquat:
        signals.append(PhishingSignal(
            name="Possible typosquatting",
            severity="HIGH", weight=11.0,
            description=f"Domain appears to be a typo of '{typosquat}'",
            evidence=f"Domain: {domain} -> may be impersonating: {typosquat}",
        ))

    # 17. Number substitution
    if re.search(r'\d', domain.split('.')[0]) and not _is_ip_address(domain):
        # Check if numbers replace letters (e.g., g00gle, amaz0n)
        base_domain = domain.split('.')[0]
        letter_subs = base_domain.translate(str.maketrans('013578', 'oissrb'))
        for brand in TARGET_BRANDS:
            if brand in letter_subs and brand not in base_domain:
                signals.append(PhishingSignal(
                    name="Number-letter substitution",
                    severity="HIGH", weight=10.0,
                    description="Numbers used to mimic brand name letters",
                    evidence=f"'{base_domain}' may impersonate '{brand}'",
                ))
                break

    # --- Calculate risk score ---
    total_weight = sum(s.weight for s in signals)
    risk_score = min(100.0, _floor(signals, total_weight))

    if risk_score >= 70:
        risk_label = "CRITICAL"
    elif risk_score >= 50:
        risk_label = "HIGH"
    elif risk_score >= 30:
        risk_label = "MEDIUM"
    elif risk_score >= 10:
        risk_label = "LOW"
    else:
        risk_label = "SAFE"

    # Domain info
    domain_info: Dict[str, object] = {
        "domain": domain,
        "tld": _extract_tld(domain),
        "subdomain_count": subdomain_count,
        "url_length": len(url),
        "has_https": parsed.scheme == "https",
    }

    domain_info["registered_domain"] = registered
    if unicode_domain != domain:
        domain_info["unicode_domain"] = unicode_domain
    # Domain age via RDAP (opt-in network lookup)
    domain_age = _check_domain_age(registered) if ONLINE and not _is_ip_address(domain) else None
    if domain_age is not None:
        domain_info["domain_age_days"] = domain_age
        if domain_age < 30:
            signals.append(PhishingSignal(
                name="Very new domain",
                severity="HIGH", weight=10.0,
                description="Domain registered less than 30 days ago",
                evidence=f"Domain age: ~{domain_age} days",
            ))
            # Recalculate score
            total_weight = sum(s.weight for s in signals)
            risk_score = min(100.0, _floor(signals, total_weight))

    # Recommendations
    recommendations = _generate_recommendations(signals, risk_score)

    return PhishingResult(
        url=url, parsed_domain=domain,
        risk_score=round(risk_score, 1),
        risk_label=risk_label,
        is_phishing=risk_score > 50,
        signals=signals,
        domain_info=domain_info,
        recommendations=recommendations,
    )


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def _is_ip_address(domain: str) -> bool:
    """Check if domain is an IP address."""
    try:
        socket.inet_aton(domain)
        return True
    except socket.error:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, domain)
        return True
    except (socket.error, OSError):
        pass
    return False


def _extract_tld(domain: str) -> str:
    """Extract TLD from domain."""
    parts = domain.split('.')
    if len(parts) >= 2:
        return '.' + parts[-1]
    return domain


def _is_legitimate_brand_domain(domain: str, brand: str) -> bool:
    """Check if domain is the legitimate brand domain."""
    legitimate_domains = {
        "paypal": ["paypal.com", "paypal.me", "paypalobjects.com"],
        "linkedin": ["linkedin.com", "lnkd.in"], "dropbox": ["dropbox.com", "dropboxusercontent.com"],
        "instagram": ["instagram.com"], "whatsapp": ["whatsapp.com", "whatsapp.net", "wa.me"],
        "outlook": ["outlook.com", "live.com", "office.com"], "office365": ["office365.com", "office.com"],
        "yahoo": ["yahoo.com", "yahoo.co.jp"], "gmail": ["gmail.com", "google.com"],
        "icloud": ["icloud.com", "apple.com"], "coinbase": ["coinbase.com"], "steam": ["steampowered.com", "steamcommunity.com"],
        "discord": ["discord.com", "discord.gg", "discordapp.com"], "telegram": ["telegram.org", "t.me"],
        "adobe": ["adobe.com"], "spotify": ["spotify.com"], "uber": ["uber.com"], "airbnb": ["airbnb.com"],
        "fedex": ["fedex.com"], "usps": ["usps.com"], "dhl": ["dhl.com", "dhl.de"], "irs": ["irs.gov"],
        "hmrc": ["hmrc.gov.uk", "gov.uk"], "chase": ["chase.com"], "roblox": ["roblox.com"],
        "epic": ["epicgames.com"], "citi": ["citi.com", "citibank.com"], "wells": ["wellsfargo.com"],
        "blockchain": ["blockchain.com"], "cra": ["canada.ca"],
        "google": ["google.com", "google.co.uk", "googleapis.com"],
        "microsoft": ["microsoft.com", "live.com", "outlook.com"],
        "apple": ["apple.com", "icloud.com"],
        "amazon": ["amazon.com", "amazon.co.uk", "aws.amazon.com"],
        "facebook": ["facebook.com", "fb.com"],
        "netflix": ["netflix.com"],
        "twitter": ["twitter.com", "x.com"],
    }

    legit = legitimate_domains.get(brand, [])
    return any(domain == d or domain.endswith("." + d) for d in legit)


def _script(ch: str) -> str:
    if ch.isascii():
        return "latin" if ch.isalpha() else "common"
    name = unicodedata.name(ch, "")
    for sc in ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"):
        if name.startswith(sc):
            return sc.lower()
    return "other"


def _check_homoglyphs(domain: str) -> str:
    """Flag labels that MIX scripts (e.g. Latin + Cyrillic) or use known
    confusables. A label written entirely in one non-Latin script is normal IDN
    usage and is not flagged on its own."""
    found = []
    for label in domain.split("."):
        scripts = {_script(c) for c in label} - {"common"}
        if len(scripts) > 1:
            found.append(f"mixed scripts {sorted(scripts)} in '{label}'")
        for char in label:
            if char in HOMOGLYPHS:
                found.append(f"'{char}' (U+{ord(char):04X}) looks like '{HOMOGLYPHS[char]}'")
    return ", ".join(dict.fromkeys(found)) if found else ""


def _floor(signals: List[PhishingSignal], total: float) -> float:
    """Why: additive weights let one decisive signal (a homograph) drown in a
    low total. Severity floors keep strong evidence from being scored as LOW."""
    sev = [x.severity for x in signals]
    if "CRITICAL" in sev:
        total = max(total, 70.0)
    elif sev.count("HIGH") >= 2:
        total = max(total, 50.0)
    return total


def _registered_domain(domain: str) -> str:
    parts = domain.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


def _check_typosquatting(domain: str) -> Optional[str]:
    """Check if domain is a typo of a well-known domain."""
    known_domains = {
        "google.com", "facebook.com", "amazon.com", "apple.com",
        "microsoft.com", "paypal.com", "netflix.com", "twitter.com",
    }

    base = domain.split('.')[0] + '.' + domain.split('.')[-1] if '.' in domain else domain

    for known in known_domains:
        known_base = known.split('.')[0]
        domain_base = domain.split('.')[0]

        # Levenshtein distance = 1
        if _levenshtein_distance(domain_base, known_base) == 1:
            return known

        # Character swap
        if len(domain_base) == len(known_base) and len(domain_base) > 3:
            diffs = sum(1 for a, b in zip(domain_base, known_base) if a != b)
            if diffs == 1:
                return known

    return None


def _levenshtein_distance(s1: str, s2: str) -> int:
    """Compute Levenshtein edit distance."""
    if len(s1) < len(s2):
        return _levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    prev_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        curr_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = prev_row[j + 1] + 1
            deletions = curr_row[j] + 1
            substitutions = prev_row[j] + (c1 != c2)
            curr_row.append(min(insertions, deletions, substitutions))
        prev_row = curr_row

    return prev_row[-1]


def _check_domain_age(domain: str) -> Optional[int]:
    """
    Domain registration age via RDAP (the JSON successor to WHOIS, mandatory
    for gTLD registries since 2019). rdap.org redirects to the right registry.
    Why not the TLS certificate: v1 used getpeercert() under CERT_NONE, which
    returns {} -- and certificates are re-issued every few weeks anyway.
    """
    try:
        req = urllib.request.Request(f"https://rdap.org/domain/{domain}",
                                     headers={"Accept": "application/rdap+json",
                                              "User-Agent": "phishing-detector/2"})
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.loads(r.read())
        for ev in data.get("events", []):
            if ev.get("eventAction") == "registration":
                reg = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                return (datetime.now(reg.tzinfo) - reg).days
    except (OSError, ValueError, KeyError):
        pass
    return None


def _generate_recommendations(signals: List[PhishingSignal], score: float) -> List[str]:
    """Generate actionable recommendations based on findings."""
    recs = []

    if score >= 50:
        recs.append("[!] DO NOT enter any credentials or personal information on this site")
        recs.append("Report this URL to your IT security team or phishing@domain.com")
    if score >= 30:
        recs.append("Verify the URL manually by typing the known domain directly in your browser")
        recs.append("Check for an SSL certificate from a trusted Certificate Authority")

    severity_set = {s.severity for s in signals}
    if "CRITICAL" in severity_set:
        recs.append("This URL shows strong phishing indicators  -- avoid it completely")
    if any(s.name == "No HTTPS" for s in signals):
        recs.append("Never enter passwords on non-HTTPS pages")
    if any(s.name == "URL shortener" for s in signals):
        recs.append("Expand shortened URLs using a preview service before clicking")

    if score < 10:
        recs.append("URL appears legitimate  -- but always verify before entering sensitive data")

    return recs


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_report(result: PhishingResult) -> None:
    print("=== Phishing URL Detector ===\n")

    risk_icons = {
        "SAFE": "[OK]", "LOW": "[+]", "MEDIUM": "[*]",
        "HIGH": "[!]", "CRITICAL": "[!]",
    }
    print(f"  URL         : {result.url}")
    print(f"  Domain      : {result.parsed_domain}")
    print(f"  Risk Score  : {result.risk_score}/100")
    print(f"  Risk Level  : {risk_icons.get(result.risk_label, '[ ]')} {result.risk_label}")
    print(f"  Phishing    : {'YES  -- likely phishing' if result.is_phishing else 'No strong indicators'}")
    print()

    # Domain info
    di = result.domain_info
    print("  Domain Info:")
    print(f"    TLD            : {di.get('tld', 'N/A')}")
    print(f"    Subdomains     : {di.get('subdomain_count', 0)}")
    print(f"    HTTPS          : {'Yes' if di.get('has_https') else 'No'}")
    if 'domain_age_days' in di:
        print(f"    Domain Age     : ~{di['domain_age_days']} days")
    print()

    # Signals
    if result.signals:
        print(f"  Signals ({len(result.signals)}):")
        for s in sorted(result.signals, key=lambda x: x.weight, reverse=True):
            icon = {"CRITICAL": "[!]", "HIGH": "[!]", "MEDIUM": "[*]",
                    "LOW": "[+]", "INFO": "[i]"}.get(s.severity, "[ ]")
            print(f"    {icon} [{s.severity}] {s.name} (weight: {s.weight})")
            print(f"       {s.description}")
            print(f"       Evidence: {s.evidence}")
        print()

    # Recommendations
    if result.recommendations:
        print("  Recommendations:")
        for rec in result.recommendations:
            print(f"    -> {rec}")
        print()

    print("  Security Notes:")
    print("    - This tool uses heuristic analysis  -- not 100% accurate")
    print("    - False positives: new/small legitimate businesses may trigger alerts")
    print("    - False negatives: sophisticated phishing with clean URLs exists")
    print("    - Always verify URLs manually for sensitive operations")
    print("    - Report confirmed phishing: phishtank.com, safebrowsing.google.com")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Detect potential phishing URLs using heuristic analysis",
    )
    parser.add_argument("--url", help="URL to analyze")
    parser.add_argument("--urls", help="File containing URLs (one per line)")
    parser.add_argument("--output-json", help="Write JSON report to file")

    parser.add_argument("--online", action="store_true",
                        help="Look up domain registration age via RDAP (network)")
    args = parser.parse_args()
    global ONLINE
    ONLINE = args.online
    try:
        sys.stdout.reconfigure(errors="replace")   # IDN output on legacy consoles
    except AttributeError:
        pass

    urls = []
    if args.url:
        urls.append(args.url)
    if args.urls:
        with open(args.urls, "r") as f:
            urls.extend(line.strip() for line in f if line.strip())

    if not urls:
        parser.error("Provide --url or --urls")

    results = []
    for url in urls:
        result = analyze_url(url)
        results.append(result)
        print_report(result)
        if len(urls) > 1:
            print("=" * 60 + "\n")

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as f:
            if len(results) == 1:
                json.dump(asdict(results[0]), f, indent=2, default=str)
            else:
                json.dump([asdict(r) for r in results], f, indent=2, default=str)
        print(f"  JSON report written to {args.output_json}")


if __name__ == "__main__":
    main()
