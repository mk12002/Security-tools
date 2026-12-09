"""
TOOL 3  -- JWT Analyzer (Security Review)
========================================
A production-quality CLI tool for analyzing JSON Web Tokens (JWTs) without
performing exploitation. Designed for backend security reviewers and SOC analysts.

JWT structure (interview-ready explanation):
  A JWT is three Base64URL-encoded segments separated by dots:
    <header>.<payload>.<signature>
  - Header:    algorithm (alg), token type (typ), key hints (kid, jku, jwk, x5u)
  - Payload:   claims  -- identity (sub, iss, aud), timing (exp, iat, nbf), anti-replay (jti)
  - Signature: HMAC or RSA/EC proof that header+payload have not been tampered with

Common JWT attacks this tool detects:
  1. alg=none bypass  -- token is unsigned, server may accept it if alg validation is missing
  2. HS/RS confusion  -- server expects RS256 (asymmetric) but attacker switches to HS256
     and signs with the public key as HMAC secret
  3. jku/jwk/x5u injection  -- attacker points to their own key server via header fields
  4. Stripped signature  -- alg says HS256 but signature segment is empty
  5. Expired / not-yet-valid tokens  -- exp/nbf timing issues
  6. Excessive lifetime  -- tokens valid for days/weeks increase replay window
  7. Sensitive data in payload  -- PII, secrets, or credentials in the unencrypted payload

Usage examples:
  python jwt_analyzer.py --token eyJhbGciOiJI...
  python jwt_analyzer.py --token-file token.txt
  echo "eyJhbGci..." | python jwt_analyzer.py --token -
  python jwt_analyzer.py --token eyJ... --output-json report.json
  python jwt_analyzer.py --generate-sample

Sample output:
------------------------------------------------
=== JWT Analyzer ===

-- Header --
  alg : HS256
  typ : JWT
  kid : key-1

-- Payload (standard claims) --
  iss : https://id.example.com
  sub : user-123
  aud : api
  exp : 2026-04-29T12:30:00Z (EXPIRED  -- 2h ago)
  iat : 2026-04-28T12:30:00Z
  jti : (missing)

-- Payload (custom claims) --
  role  : admin
  email : alice@example.com

-- Findings --
  [CRITICAL] Token is expired (exp was 2h ago)
  [WARN]     Symmetric algorithm (HS256)  -- ensure secret is strong (>=256-bit)
  [WARN]     Missing claim: jti  -- no replay protection
  [WARN]     Sensitive key in payload: "email" may contain PII
  [INFO]     Token lifetime: 24h 0m (consider shorter for high-privilege tokens)

Limitations:
- No cryptographic verification without a secret/key  -- structural analysis only.
- HS/RS confusion is heuristic; actual risk depends on server implementation.
- PII detection uses keyword matching, not content inspection.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import hmac
import json
import re
import sys
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class Finding:
    """Single security finding with severity for triage."""
    level: str      # INFO / WARN / CRITICAL
    message: str


# ---------------------------------------------------------------------------
# JWT decoding
# ---------------------------------------------------------------------------
def _b64url_decode(segment: str) -> bytes:
    """Base64URL-decode a JWT segment.

    Why: JWTs use Base64URL encoding without padding. Standard base64
    decoders choke without the padding, so we restore it.
    """
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def parse_jwt(token: str) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
    """Split and decode a JWT into (header, payload, raw_signature).

    No cryptographic verification  -- purely structural decoding.
    Why: We want to inspect tokens the same way an attacker would: decode
    without needing the secret, then assess what's exposed.
    """
    token = token.strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    parts = token.split(".")
    if len(parts) == 5:
        # JWE (RFC 7516): header.encrypted_key.iv.ciphertext.tag -- payload is encrypted
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8", errors="ignore"))
        raise JWEToken(header)
    if len(parts) != 3:
        raise ValueError(
            f"JWT must have 3 dot-separated parts (got {len(parts)}). "
            "Format: header.payload.signature"
        )

    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8", errors="ignore"))
    except Exception as exc:
        raise ValueError(f"Cannot decode JWT header: {exc}") from exc

    try:
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8", errors="ignore"))
    except Exception as exc:
        raise ValueError(f"Cannot decode JWT payload: {exc}") from exc

    return header, payload, parts[2]


class JWEToken(Exception):
    """Raised when the token is an encrypted JWE (5 parts)."""
    def __init__(self, header: Dict[str, Any]):
        super().__init__("JWE")
        self.header = header


def analyze_jwe(header: Dict[str, Any]) -> List[Finding]:
    f = [Finding("INFO", f"Encrypted JWE: alg={header.get('alg')} enc={header.get('enc')} "
                         "(claims not readable without the key)")]
    alg = str(header.get("alg", ""))
    if alg == "RSA1_5":
        f.append(Finding("WARN", "RSA1_5 key wrapping is vulnerable to Bleichenbacher padding-oracle "
                                 "attacks; use RSA-OAEP-256 or ECDH-ES (RFC 8725 s3.2)"))
    if alg == "dir":
        f.append(Finding("INFO", "alg=dir: content encrypted directly with a shared key"))
    if header.get("zip"):
        f.append(Finding("WARN", "zip (compression) before encryption can leak plaintext length "
                                 "(CRIME/BREACH-style; RFC 8725 s3.6)"))
    if str(header.get("alg", "")).startswith("PBES2") and int(header.get("p2c", 0) or 0) > 1_000_000:
        f.append(Finding("CRITICAL", f"p2c={header['p2c']}: attacker-chosen PBES2 iteration count "
                                     "can DoS the server (CVE-2022-36083 class); cap it"))
    return f


# ---------------------------------------------------------------------------
# Detection logic
# ---------------------------------------------------------------------------

# Standard registered claims (RFC 7519 s4.1)
_REGISTERED_CLAIMS = {"iss", "sub", "aud", "exp", "nbf", "iat", "jti"}

# Keys in the payload that hint at sensitive / PII data
_SENSITIVE_KEYS = {
    "password", "passwd", "secret", "ssn", "credit_card", "cc_number",
    "email", "phone", "address", "dob", "date_of_birth", "national_id",
    "api_key", "apikey", "access_token", "refresh_token",
}

# Header fields that, if present, allow attacker-controlled key sources
_DANGEROUS_HEADER_FIELDS = {
    "jku": "JSON Web Key Set URL  -- attacker can point to their own key server",
    "jwk": "Embedded JSON Web Key  -- attacker can embed their own public key",
    "x5u": "X.509 URL  -- attacker can supply their own certificate chain",
}


def _utcnow() -> dt.datetime:
    """Naive UTC 'now' (datetime.utcnow() is deprecated since Python 3.12)."""
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)


def _format_epoch(epoch: Any) -> Optional[dt.datetime]:
    """Convert a numeric epoch to datetime, or None on failure."""
    try:
        return dt.datetime.fromtimestamp(int(epoch), dt.timezone.utc).replace(tzinfo=None)
    except Exception:
        return None


def _human_delta(delta: dt.timedelta) -> str:
    """Render a timedelta as a human-friendly string like '2h 15m'."""
    total_seconds = int(abs(delta.total_seconds()))
    days, remainder = divmod(total_seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, _ = divmod(remainder, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    parts.append(f"{minutes}m")
    return " ".join(parts)


def analyze_header(header: Dict[str, Any]) -> List[Finding]:
    """Analyze the JWT header for algorithm and key-source risks."""
    findings: List[Finding] = []
    alg = str(header.get("alg", "")).strip()
    alg_upper = alg.upper()

    # -- alg=none (unsigned token) --
    # Why critical: if the server accepts alg=none it skips signature
    # verification entirely, letting anyone forge tokens.
    if alg_upper == "NONE" or alg == "":
        variant = f" (case variant '{alg}' used to evade naive blocklists)" if alg not in ("none", "") else ""
        findings.append(Finding(
            "CRITICAL",
            f'alg=none / empty{variant}  -- token is unsigned; server MUST reject these (RFC 8725 s3.1)',
        ))

    # -- Symmetric algorithms (HS*) --
    # Why: the signing secret must be kept private and strong (>=256-bit).
    # If the server also holds an RSA public key, HS/RS confusion is possible.
    elif alg_upper.startswith("HS"):
        findings.append(Finding(
            "WARN",
            f"Symmetric algorithm ({alg})  -- ensure secret is strong (>=256-bit) and never exposed",
        ))
        findings.append(Finding(
            "INFO",
            "If this API also accepts RS*/ES* tokens, verify the server pins the expected "
            "algorithm per key; otherwise HS/RS key confusion is possible (CVE-2016-10555 class)",
        ))

    # -- Dangerous header fields (jku, jwk, x5u) --
    # Why: these let the token point to an external key source. If the server
    # fetches and trusts them without allowlisting, an attacker forges tokens.
    for field, desc in _DANGEROUS_HEADER_FIELDS.items():
        if field in header:
            findings.append(Finding(
                "CRITICAL",
                f'Header contains "{field}": {desc}. Value: {str(header[field])[:120]}',
            ))
    if "x5c" in header:
        findings.append(Finding("WARN", "x5c embeds a certificate chain: the server must validate it against "
                                        "a pinned trust anchor, or anyone can self-sign"))

    # kid is an attacker-controlled string that servers often feed to file
    # paths, SQL queries or shell commands to look up the key.
    kid = str(header.get("kid", ""))
    if kid:
        if re.search(r"\.\./|\.\.\\|^/|/dev/null|\x00", kid):
            findings.append(Finding("CRITICAL", f"kid looks like path traversal ({kid!r}): e.g. /dev/null "
                                                "yields an empty HMAC key"))
        if re.search(r"['\";]|--|\bunion\b|\bselect\b", kid, re.I):
            findings.append(Finding("CRITICAL", f"kid contains SQL metacharacters ({kid!r}): kid SQL injection"))
        if re.search(r"[|`$]|\$\(", kid):
            findings.append(Finding("CRITICAL", f"kid contains shell metacharacters ({kid!r})"))
        if kid.lower().startswith(("http://", "https://")):
            findings.append(Finding("WARN", "kid is a URL: never fetch keys from token-supplied locations"))
    if "crit" in header:
        findings.append(Finding("WARN", f"crit header {header['crit']}: server must reject unknown critical "
                                        "extensions (RFC 7515 s4.1.11)"))
    if header.get("b64") is False:
        findings.append(Finding("INFO", "b64=false (RFC 7797 unencoded payload); ensure libraries support it"))
    if header.get("zip"):
        findings.append(Finding("WARN", "zip on a JWS is non-standard; decompression bombs possible"))
    if str(header.get("typ", "")).lower() not in ("", "jwt", "at+jwt", "application/at+jwt", "dpop+jwt"):
        findings.append(Finding("INFO", f"typ={header.get('typ')}: use explicit typing to prevent token "
                                        "substitution across contexts (RFC 8725 s3.11)"))
    return findings


def analyze_payload(payload: Dict[str, Any]) -> List[Finding]:
    """Analyze the JWT payload for timing, claim, and data-exposure risks."""
    findings: List[Finding] = []
    now = _utcnow()

    # -- Expiration (exp) --
    exp_val = payload.get("exp")
    if exp_val is None:
        findings.append(Finding("WARN", "Missing exp claim  -- token may never expire"))
    else:
        exp_dt = _format_epoch(exp_val)
        if exp_dt is None:
            findings.append(Finding("WARN", "exp is not a valid numeric timestamp"))
        elif exp_dt < now:
            ago = _human_delta(now - exp_dt)
            findings.append(Finding("CRITICAL", f"Token is expired (exp was {ago} ago)"))

    # -- Not-before (nbf) --
    nbf_val = payload.get("nbf")
    if nbf_val is not None:
        nbf_dt = _format_epoch(nbf_val)
        if nbf_dt and nbf_dt > now:
            until = _human_delta(nbf_dt - now)
            findings.append(Finding("WARN", f"Token not yet valid (nbf is {until} in the future)"))

    # -- Lifetime analysis (exp - iat) --
    # Why: long-lived tokens widen the replay window. For high-privilege
    # tokens (admin roles, write scopes) shorter lifetimes are best practice.
    iat_val = payload.get("iat")
    if exp_val is not None and iat_val is not None:
        exp_dt = _format_epoch(exp_val)
        iat_dt = _format_epoch(iat_val)
        if exp_dt and iat_dt:
            lifetime = exp_dt - iat_dt
            lifetime_hours = lifetime.total_seconds() / 3600
            msg = f"Token lifetime: {_human_delta(lifetime)}"
            if lifetime_hours > 24:
                findings.append(Finding("WARN", f"{msg}  -- excessively long; consider <=1h for sensitive ops"))
            elif lifetime_hours > 1:
                findings.append(Finding("INFO", f"{msg} (consider shorter for high-privilege tokens)"))
            else:
                findings.append(Finding("INFO", msg))

    # -- Missing standard claims --
    for claim in ["iss", "sub", "aud", "iat", "jti"]:
        if claim not in payload:
            reason = {
                "iss": "no issuer verification possible",
                "sub": "no subject binding",
                "aud": "no audience restriction  -- token accepted anywhere",
                "iat": "no issuance time for freshness checks",
                "jti": "no replay protection",
            }.get(claim, "")
            findings.append(Finding("WARN", f"Missing claim: {claim}  -- {reason}"))

    # -- Sensitive data exposure --
    # Why: the JWT payload is only Base64URL-encoded, NOT encrypted. Any PII
    # or secrets are readable by anyone who intercepts the token.
    for key in payload:
        if key.lower() in _SENSITIVE_KEYS:
            findings.append(Finding(
                "WARN",
                f'Sensitive key in payload: "{key}" may contain PII/secrets '
                "(payload is Base64-encoded, not encrypted)",
            ))

    return findings


def analyze_signature(header: Dict[str, Any], signature: str) -> List[Finding]:
    """Check for stripped-signature attacks.

    Why: An attacker can change alg to HS256, empty the signature, and if the
    server has a bug in its verification path, the token may be accepted.
    """
    findings: List[Finding] = []
    alg_upper = str(header.get("alg", "")).upper()

    if not signature and alg_upper != "NONE":
        findings.append(Finding(
            "CRITICAL",
            f"Signature segment is EMPTY but alg={header.get('alg')}  -- possible stripped-signature attack",
        ))
        return findings
    try:
        sig = _b64url_decode(signature)
    except Exception:  # noqa: BLE001
        findings.append(Finding("WARN", "Signature is not valid base64url"))
        return findings
    expected = {"HS256": 32, "HS384": 48, "HS512": 64, "ES256": 64, "ES384": 96, "ES512": 132,
                "EDDSA": 64, "ES256K": 64}
    if alg_upper in expected and len(sig) != expected[alg_upper]:
        findings.append(Finding("WARN", f"Signature is {len(sig)} bytes; {alg_upper} produces "
                                        f"{expected[alg_upper]} (tampered, or DER-encoded ECDSA)"))
    if alg_upper.startswith(("RS", "PS")) and len(sig) < 256:
        findings.append(Finding("WARN", f"{alg_upper} signature is {len(sig) * 8} bits: RSA key < 2048 bits"))
    # CVE-2022-21449 "psychic signatures": Java 15-18 accepted ECDSA r=s=0
    if alg_upper.startswith("ES") and sig and (not any(sig[:len(sig) // 2]) or not any(sig[len(sig) // 2:])):
        findings.append(Finding("CRITICAL", "ECDSA signature has r=0 or s=0: 'psychic signature' forgery "
                                            "(CVE-2022-21449); vulnerable verifiers accept it for ANY payload"))
    return findings


# Secrets seen in tutorials, framework defaults and leaked .env files
WEAK_SECRETS = ["secret", "your-256-bit-secret", "your-secret-key", "changeme", "password", "jwt_secret",
                "jwtsecret", "secretkey", "secret_key", "key", "test", "123456", "supersecret", "mysecret",
                "s3cr3t", "default", "shhhhh", "keyboard cat", "your_jwt_secret", "secret123", "admin",
                "qwerty", "jwt", "token", "hello", "development", "dev", "app_secret", "SECRET_KEY",
                "my_super_secret_key", "thisismysecret", "notasecret", "example", "gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr9C"]


def check_weak_hmac(token: str, header: Dict[str, Any], wordlist: Optional[str]) -> List[Finding]:
    """Offline check: does the HMAC verify with a well-known/guessable secret?
    Why: weak HS256 secrets are cracked offline in seconds (hashcat -m 16500)."""
    alg = str(header.get("alg", "")).upper()
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}.get(alg)
    if not digest:
        return []
    signing_input, _, sig_b64 = token.rpartition(".")
    try:
        sig = _b64url_decode(sig_b64)
    except Exception:  # noqa: BLE001
        return []
    candidates = list(WEAK_SECRETS)
    if wordlist:
        with open(wordlist, encoding="utf-8", errors="ignore") as fh:
            candidates += [ln.rstrip("\r\n") for ln in fh]
    for cand in candidates:
        if hmac.compare_digest(hmac.new(cand.encode(), signing_input.encode(), digest).digest(), sig):
            return [Finding("CRITICAL", f"HMAC secret is guessable: {cand!r} -- anyone can forge tokens. "
                                        "Use >= 256 random bits (RFC 8725 s3.5)")]
    return [Finding("INFO", f"HMAC secret not in {len(candidates)} common/wordlist candidates")]


def _int(b64: str) -> int:
    return int.from_bytes(_b64url_decode(b64), "big")


def load_rsa_key(path: str, kid: Optional[str]) -> Optional[Tuple[int, int]]:
    """Load (n, e) from a JWK, a JWKS (matched by kid), or a PEM public key."""
    raw = open(path, encoding="utf-8").read()
    if raw.lstrip().startswith("{"):
        data = json.loads(raw)
        keys = data.get("keys", [data])
        for k in keys:
            if k.get("kty") == "RSA" and (not kid or k.get("kid") in (None, kid)):
                return _int(k["n"]), _int(k["e"])
        return None
    der = base64.b64decode("".join(l for l in raw.splitlines() if l and not l.startswith("-----")))
    # Minimal DER walk: find the last two INTEGERs of the RSAPublicKey inside SPKI/PKCS#1
    ints, i = [], 0
    while i < len(der):
        tag = der[i]
        ln = der[i + 1]
        j = i + 2
        if ln & 0x80:
            nb = ln & 0x7F
            ln = int.from_bytes(der[j:j + nb], "big")
            j += nb
        if tag == 0x02:
            ints.append(int.from_bytes(der[j:j + ln], "big"))
            i = j + ln
        elif tag in (0x30, 0x03):
            i = j + (1 if tag == 0x03 else 0)
        else:
            i = j + ln
    return (ints[-2], ints[-1]) if len(ints) >= 2 else None


def verify_rs(token: str, header: Dict[str, Any], n: int, e: int) -> bool:
    """RSASSA-PKCS1-v1_5 verification for RS256/384/512 (RFC 8017 s8.2.2)."""
    alg = str(header.get("alg", "")).upper()
    h = {"RS256": ("sha256", "3031300d060960864801650304020105000420"),
         "RS384": ("sha384", "3041300d060960864801650304020205000430"),
         "RS512": ("sha512", "3051300d060960864801650304020305000440")}.get(alg)
    if not h:
        raise ValueError(f"verification supports RS256/384/512, not {alg}")
    signing_input, _, sig_b64 = token.rpartition(".")
    k = (n.bit_length() + 7) // 8
    s = int.from_bytes(_b64url_decode(sig_b64), "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    t = bytes.fromhex(h[1]) + hashlib.new(h[0], signing_input.encode()).digest()
    expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return hmac.compare_digest(em, expected)


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
def _ts_display(payload: Dict[str, Any], key: str, now: dt.datetime) -> str:
    """Format a timestamp claim with a human-readable annotation."""
    val = payload.get(key)
    if val is None:
        return "(missing)"
    d = _format_epoch(val)
    if d is None:
        return str(val)
    formatted = d.strftime("%Y-%m-%dT%H:%M:%SZ")
    if key == "exp" and d < now:
        return f"{formatted}  (EXPIRED  -- {_human_delta(now - d)} ago)"
    if key == "nbf" and d > now:
        return f"{formatted}  (NOT YET VALID  -- {_human_delta(d - now)} from now)"
    return formatted


def print_report(
    header: Dict[str, Any],
    payload: Dict[str, Any],
    findings: List[Finding],
) -> None:
    """Human-readable, interview-presentable output."""
    now = _utcnow()

    print("=== JWT Analyzer ===\n")

    # Header
    print("-- Header --")
    for k, v in header.items():
        print(f"  {k:10s}: {v}")

    # Payload  -- standard claims
    print("\n-- Payload (standard claims) --")
    for claim in ["iss", "sub", "aud", "exp", "iat", "nbf", "jti"]:
        if claim in ("exp", "iat", "nbf"):
            print(f"  {claim:10s}: {_ts_display(payload, claim, now)}")
        elif claim in payload:
            print(f"  {claim:10s}: {payload[claim]}")
        else:
            print(f"  {claim:10s}: (missing)")

    # Payload  -- custom (non-registered) claims
    custom = {k: v for k, v in payload.items() if k not in _REGISTERED_CLAIMS}
    if custom:
        print("\n-- Payload (custom claims) --")
        for k, v in custom.items():
            # Truncate long values to keep output readable
            display = str(v)
            if len(display) > 80:
                display = display[:77] + "..."
            print(f"  {k:10s}: {display}")

    # Findings grouped by severity
    print("\n-- Findings --")
    severity_order = {"CRITICAL": 0, "WARN": 1, "INFO": 2}
    sorted_findings = sorted(findings, key=lambda f: severity_order.get(f.level, 9))

    if not sorted_findings:
        print("  No issues found.")
    for f in sorted_findings:
        tag = f"[{f.level}]"
        print(f"  {tag:12s} {f.message}")

    print()


# ---------------------------------------------------------------------------
# Sample token generator
# ---------------------------------------------------------------------------
def generate_sample_tokens() -> List[Tuple[str, str]]:
    """Create sample JWTs for testing. No real signing  -- signature is dummy.

    Returns list of (label, token_string).
    """
    def _encode(header: dict, payload: dict, sig: str = "fakesig") -> str:
        h = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()
        p = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
        return f"{h}.{p}.{sig}"

    now_ts = int(_utcnow().timestamp())
    samples = []

    # 1. Normal token
    samples.append(("Normal HS256 token", _encode(
        {"alg": "HS256", "typ": "JWT"},
        {"iss": "https://id.example.com", "sub": "user-123", "aud": "api",
         "exp": now_ts + 3600, "iat": now_ts, "jti": "abc-123", "role": "user"},
    )))

    # 2. Expired token
    samples.append(("Expired token", _encode(
        {"alg": "HS256", "typ": "JWT"},
        {"iss": "https://id.example.com", "sub": "user-456",
         "exp": now_ts - 7200, "iat": now_ts - 10800},
    )))

    # 3. alg=none
    samples.append(("alg=none (unsigned)", _encode(
        {"alg": "none", "typ": "JWT"},
        {"sub": "admin", "role": "admin", "exp": now_ts + 3600},
        sig="",
    )))

    # 4. Token with sensitive data + jku
    samples.append(("Sensitive data + jku injection", _encode(
        {"alg": "RS256", "typ": "JWT", "jku": "https://evil.com/jwks.json"},
        {"sub": "user-789", "email": "alice@corp.com", "password": "hunter2",
         "exp": now_ts + 86400 * 30, "iat": now_ts},
    )))

    # 5. Stripped signature
    samples.append(("Stripped signature attack", _encode(
        {"alg": "HS256", "typ": "JWT"},
        {"sub": "admin", "exp": now_ts + 3600, "iat": now_ts},
        sig="",
    )))

    return samples


# ---------------------------------------------------------------------------
# CLI / main
# ---------------------------------------------------------------------------
def _read_token(args) -> Optional[str]:
    """Read a JWT from --token, --token-file, or stdin (--token -)."""
    if args.token:
        if args.token == "-":
            return sys.stdin.read().strip()
        return args.token.strip()
    if args.token_file:
        with open(args.token_file, "r", encoding="utf-8") as f:
            return f.read().strip()
    return None


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Analyze JWTs for common security risks (no exploitation)",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--token", help='JWT string to analyze (use "-" to read from stdin)')
    group.add_argument("--token-file", help="Read JWT from a file")
    group.add_argument(
        "--generate-sample",
        action="store_true",
        help="Print sample JWTs for testing and exit",
    )
    parser.add_argument("--wordlist", help="Extra candidate HMAC secrets, one per line (offline check)")
    parser.add_argument("--no-secret-check", action="store_true", help="Skip the weak-HMAC-secret check")
    parser.add_argument("--verify-key", help="JWK / JWKS / PEM public key to verify an RS256/384/512 signature")
    parser.add_argument("--output-json", help="Write findings to JSON file")

    args = parser.parse_args()

    # -- Sample generation mode --
    if args.generate_sample:
        samples = generate_sample_tokens()
        for label, tok in samples:
            print(f"# {label}")
            print(tok)
            print()
        return

    # -- Normal analysis mode --
    token = _read_token(args)
    if not token:
        parser.error("Provide --token, --token-file, or --generate-sample")

    try:
        header, payload, signature = parse_jwt(token)
    except JWEToken as jwe:
        print("=== JWT Analyzer: encrypted token (JWE) ===")
        for k, v in jwe.header.items():
            print(f"  {k:10s}: {v}")
        for f in analyze_jwe(jwe.header):
            print(f"  [{f.level}] {f.message}")
        return
    except ValueError as exc:
        print(f"[ERROR] {exc}")
        sys.exit(2)

    # Run all detectors
    findings: List[Finding] = []
    findings.extend(analyze_header(header))
    findings.extend(analyze_payload(payload))
    findings.extend(analyze_signature(header, signature))
    token_clean = token.strip()[7:].strip() if token.strip().lower().startswith("bearer ") else token.strip()
    if not args.no_secret_check:
        findings.extend(check_weak_hmac(token_clean, header, args.wordlist))
    if args.verify_key:
        key = load_rsa_key(args.verify_key, header.get("kid"))
        if not key:
            findings.append(Finding("WARN", "No matching RSA key found in --verify-key"))
        else:
            try:
                ok = verify_rs(token_clean, header, *key)
                findings.append(Finding("INFO" if ok else "CRITICAL",
                                        "Signature VERIFIED with supplied key" if ok
                                        else "Signature does NOT verify with supplied key (forged or wrong key)"))
            except ValueError as exc:
                findings.append(Finding("INFO", str(exc)))

    # Human-readable report
    print_report(header, payload, findings)

    # Optional JSON output
    if args.output_json:
        report = {
            "header": header,
            "payload": {k: str(v) for k, v in payload.items()},
            "findings": [asdict(f) for f in findings],
        }
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"Report written to {args.output_json}")
    sys.exit(1 if any(f.level == "CRITICAL" for f in findings) else 0)


if __name__ == "__main__":
    main()
