"""
Password Strength + Hash Analyzer (Upgraded)
=====================================================
A comprehensive, interview-ready CLI tool that evaluates password strength,
estimates offline crack time, and demonstrates why slow hashing matters.

Why this tool exists:
  Passwords are the #1 attack surface. Attackers target leaked hashes offline,
  where fast hashes (MD5/SHA-256) allow billions of guesses/sec on consumer GPUs.
  Understanding entropy, pattern weaknesses, and hash cost is fundamental to
  any security engineer role.

Usage:
  python password_analyzer.py --password "Summer2024!"
  python password_analyzer.py --password "correct horse battery staple" --output-json report.json
  python password_analyzer.py --password "abc123" --bcrypt-cost 14

Sample output:
  === Password Strength + Hash Analyzer ===

  Strength Analysis:
    Length              : 11
    Character Classes   : upper, lower, digit, symbol (4/4)
    Estimated Entropy   : 55.3 bits
    Crack Time (SHA-256): ~11 hours (10B guesses/sec GPU)
    Crack Time (bcrypt) : ~350 years (cost=12, 100 guesses/sec)
    Strength Score      : 62 / 100 (MED)
    Findings:
      - Looks like a seasonal word + year pattern
      - Contains a common password word

  Hash Demonstration:
    MD5  (broken)  : d41d8cd9... | 0.002 ms
    SHA-256 (fast) : 9f86d08... | 0.003 ms
    bcrypt (slow)  : $2b$12$... | 287.4 ms
    Slowdown factor: ~95,800x slower than SHA-256

  Security Explanation:
    - Fast hashes: 10B SHA-256/sec on RTX 4090 -> crack 8-char in seconds
    - Slow hashes: bcrypt cost=12 -> ~100 guesses/sec -> years for same password
    - Rainbow tables: precomputed hash->password maps; unique salts defeat them
    - Salt demo: SHA-256("pass") vs SHA-256("randomsalt" + "pass") differ completely
    - Best practice: Argon2id > bcrypt > scrypt >> PBKDF2 >> SHA-256/MD5

Limitations:
  - Entropy is pattern-aware but heuristic; it cannot see personal info.
  - Crack time assumes specific hardware; real speed varies.
  - No dictionary file bundled; pattern detection is heuristic.
  - Does not evaluate server-side controls (lockout, MFA, rate limits).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import time
from dataclasses import dataclass, asdict
from typing import List, Optional, Tuple


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class StrengthResult:
    length: int
    char_classes: List[str]
    entropy_bits: float
    crack_time_fast: str       # human-readable, assuming 10B/sec GPU (SHA-256)
    crack_time_slow: str       # human-readable, assuming 100/sec (bcrypt cost=12)
    score: int
    severity: str              # LOW / MED / HIGH / VERY HIGH
    findings: List[str]
    suggestions: List[str]     # actionable improvement suggestions


@dataclass
class HashResult:
    md5_hex: str
    md5_time_ms: float
    sha256_hex: str
    sha256_time_ms: float
    sha256_salted_hex: str     # demonstrates salt impact
    salt_used: str
    bcrypt_hash: Optional[str]
    bcrypt_time_ms: Optional[float]
    bcrypt_cost: Optional[int]
    bcrypt_available: bool
    slowdown_factor: Optional[float]  # bcrypt_time / sha256_time
    scrypt_hex: str = ""              # OWASP params N=2^17, r=8, p=1 (128 MiB)
    scrypt_time_ms: float = 0.0
    pbkdf2_hex: str = ""              # OWASP 600,000 iterations of HMAC-SHA256
    pbkdf2_time_ms: float = 0.0


# ---------------------------------------------------------------------------
# Common password patterns & dictionary
# ---------------------------------------------------------------------------
# Why a built-in list: interview shows you understand that attackers use
# dictionaries (rockyou, etc.); we embed a representative top-100 subset.
COMMON_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "abc123", "monkey", "1234567",
    "letmein", "trustno1", "dragon", "baseball", "iloveyou", "master",
    "sunshine", "ashley", "michael", "shadow", "123123", "654321", "football",
    "charlie", "access", "thunder", "welcome", "hello", "admin", "princess",
    "starwars", "passw0rd", "whatever", "superman", "summer", "winter",
    "spring", "autumn", "password1", "password123", "qwerty123", "login",
    "1q2w3e4r", "zaq1zaq1", "p@ssw0rd", "changeme", "letmein1",
}

KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]
SEQUENCES = "abcdefghijklmnopqrstuvwxyz0123456789"

SEASON_YEAR_RE = re.compile(r"(spring|summer|autumn|fall|winter)\d{2,4}", re.I)
REPEATED_RE = re.compile(r"(.)\1{2,}")
DATE_RE = re.compile(r"(19|20)\d{2}(0[1-9]|1[0-2])?(0[1-9]|[12]\d|3[01])?")


def _is_keyboard_walk(password: str, min_run: int = 4) -> bool:
    """Detect keyboard walks like 'qwerty', 'asdf', '1234'.
    Why: These are in every cracking dictionary and have near-zero entropy."""
    lower = password.lower()
    for row in KEYBOARD_ROWS:
        for i in range(len(row) - min_run + 1):
            if row[i:i + min_run] in lower:
                return True
    return False


def _has_sequential(password: str, min_run: int = 4) -> bool:
    """Detect sequential characters like 'abcd' or '3456'.
    Why: Sequential runs are trivially guessable."""
    lower = password.lower()
    for i in range(len(SEQUENCES) - min_run + 1):
        if SEQUENCES[i:i + min_run] in lower:
            return True
        # Also check reverse
        if SEQUENCES[i:i + min_run][::-1] in lower:
            return True
    return False


# ---------------------------------------------------------------------------
# Strength analysis
# ---------------------------------------------------------------------------

LEET = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o",
                      "$": "s", "5": "s", "7": "t", "+": "t", "8": "b", "9": "g"})
DICT_WORDS = COMMON_PASSWORDS | {
    "love", "pass", "word", "secret", "dragon", "monkey", "hello", "admin", "user",
    "test", "guest", "root", "company", "welcome", "qwerty", "football", "soccer",
    "hockey", "jordan", "hunter", "ranger", "tigger", "pepper", "cookie", "batman",
}


def _pool_size(password: str) -> Tuple[int, List[str]]:
    pool, classes = 0, []
    for rx, size, name in ((r"[a-z]", 26, "lower"), (r"[A-Z]", 26, "upper"),
                           (r"[0-9]", 10, "digit"), (r"[^a-zA-Z0-9]", 33, "symbol")):
        if re.search(rx, password):
            pool += size
            classes.append(name)
    return pool, classes


def estimate_entropy(password: str) -> Tuple[float, List[str]]:
    """
    Estimate *effective* entropy in bits, returning (bits, class_names).

    Why not just length*log2(pool): "P@ssw0rd2024!" scores ~85 bits that way
    but falls in seconds to a dictionary + rules attack. We charge each
    recognised chunk what an attacker actually pays to guess it (zxcvbn-style,
    simplified): a dictionary word ~ log2(dict) + leet/case bits, a keyboard
    or alphabet run ~ log2(start*len), a year ~ log2(200), a repeat ~ the
    char plus its count; leftover characters pay the full pool cost.
    """
    pool, classes = _pool_size(password)
    if pool == 0:
        return 0.0, classes
    per_char = math.log2(pool)
    lower = password.lower()
    deleet = lower.translate(LEET)
    if deleet in COMMON_PASSWORDS or lower in COMMON_PASSWORDS:
        return math.log2(len(COMMON_PASSWORDS)) + 1, classes

    covered = [False] * len(password)
    bits = 0.0

    def cover(start: int, end: int, cost: float) -> None:
        nonlocal bits
        if any(covered[start:end]):
            return
        for i in range(start, end):
            covered[i] = True
        bits += cost

    for w in sorted(DICT_WORDS, key=len, reverse=True):
        if len(w) < 4:
            continue
        for src, extra in ((lower, 0.0), (deleet, 2.0)):
            idx = src.find(w)
            if idx >= 0:
                case_bits = 1.0 if password[idx:idx + len(w)] != lower[idx:idx + len(w)] else 0
                cover(idx, idx + len(w), 14 + extra + case_bits)
    for m in re.finditer(r"(19|20)\d{2}", password):
        cover(m.start(), m.end(), math.log2(200))
    for row in KEYBOARD_ROWS + [SEQUENCES]:
        for n in range(len(row), 3, -1):
            for i in range(len(row) - n + 1):
                for seq in (row[i:i + n], row[i:i + n][::-1]):
                    idx = lower.find(seq)
                    if idx >= 0:
                        cover(idx, idx + n, math.log2(len(row) * n * 2))
    for m in REPEATED_RE.finditer(password):
        cover(m.start(), m.end(), per_char + math.log2(len(m.group())))
    bits += sum(per_char for c in covered if not c)
    return min(bits, len(password) * per_char), classes


def crack_time_human(entropy_bits: float, guesses_per_sec: float) -> str:
    """Convert entropy to human-readable crack time at given speed.
    Why: Makes abstract entropy concrete for interviews and reports."""
    if entropy_bits <= 0:
        return "instant"

    total_guesses = 2 ** entropy_bits
    # On average, attacker finds password at 50% of keyspace
    seconds = (total_guesses / 2) / guesses_per_sec

    if seconds < 1:
        return "instant"
    elif seconds < 60:
        return f"~{seconds:.0f} seconds"
    elif seconds < 3600:
        return f"~{seconds / 60:.0f} minutes"
    elif seconds < 86400:
        return f"~{seconds / 3600:.1f} hours"
    elif seconds < 86400 * 365:
        return f"~{seconds / 86400:.0f} days"
    elif seconds < 86400 * 365 * 1e6:
        return f"~{seconds / (86400 * 365):.0f} years"
    else:
        return f"~{seconds / (86400 * 365):.1e} years"


def detect_patterns(password: str) -> List[str]:
    """
    Identify patterns that reduce effective entropy below the theoretical max.
    Why: Human passwords are structured; pattern detection reflects real cracking.
    """
    findings: List[str] = []
    lower = password.lower()
    deleet = lower.translate(LEET)

    if lower in COMMON_PASSWORDS:
        findings.append("Exact match in common password list")
    elif deleet in COMMON_PASSWORDS:
        findings.append("Leetspeak variant of a common password (rules crack this instantly)")
    elif any(word in lower or word in deleet for word in COMMON_PASSWORDS if len(word) >= 4):
        findings.append("Contains a common password word")

    if SEASON_YEAR_RE.search(lower):
        findings.append("Seasonal word + year pattern (e.g., Summer2024)")
    if _is_keyboard_walk(password):
        findings.append("Keyboard walk detected (e.g., qwerty, asdf)")
    if _has_sequential(password):
        findings.append("Sequential characters (e.g., abcd, 1234, or reversed)")
    if re.fullmatch(r"\d+", password):
        findings.append("All digits  -- extremely limited keyspace")
    if REPEATED_RE.search(password):
        findings.append("Repeated characters (e.g., 'aaa', '111')")
    if DATE_RE.search(password):
        findings.append("Date-like pattern detected (birth dates are common)")
    if re.search(r"^[A-Za-z]+\d{1,4}[!@#$%^&*.?]?$", password):
        findings.append("Word + trailing digits/symbol  -- the most common 'complex' shape")

    # NIST SP 800-63B-4 (2025): 15 chars minimum when the password is the only
    # factor, 8 when used with MFA.
    if len(password) < 8:
        findings.append("Shorter than 8  -- below NIST minimum even with MFA")
    elif len(password) < 15:
        findings.append("Shorter than 15  -- below NIST 800-63B-4 single-factor minimum")

    return list(dict.fromkeys(findings))


def generate_suggestions(password: str, classes: List[str], score: int) -> List[str]:
    """
    Generate actionable improvement suggestions based on current password.

    Why no "add a symbol" advice: NIST SP 800-63B-4 says verifiers SHALL NOT
    impose composition rules - they push users to predictable P@ssw0rd!
    shapes. Length and unpredictability are what count.
    """
    suggestions: List[str] = []
    lower = password.lower()

    if lower in COMMON_PASSWORDS or lower.translate(LEET) in COMMON_PASSWORDS:
        suggestions.append("CRITICAL: known/derived common password  -- change it everywhere")
    if len(password) < 15:
        suggestions.append(f"Add {15 - len(password)}+ characters: length is the main "
                           f"strength lever (NIST 800-63B-4 minimum is 15 without MFA)")
    if re.search(r"^[A-Za-z]+\d{1,4}[!@#$%^&*.?]?$", password):
        suggestions.append("Don't 'decorate' a word with digits/symbols  -- cracking rules "
                           "try those first")
    if SEASON_YEAR_RE.search(lower) or re.search(r"(19|20)\d{2}", password):
        suggestions.append("Drop years and dates  -- they add ~8 bits, not ~13")
    if score < 60:
        suggestions.append("Use a generated passphrase of 5-6 random words, or a password "
                           "manager-generated 16+ char password")
    suggestions.append("Check it against breach corpora (run with --hibp)")
    if score < 80:
        suggestions.append("Enable MFA, ideally phishing-resistant (passkeys/FIDO2)")
    return suggestions


# Attacker speeds, hashcat on ONE RTX 4090 (public benchmarks):
# MD5 ~164 GH/s, SHA-256 ~22 GH/s, bcrypt cost 5 ~184 kH/s -> cost 12 ~1.4 kH/s.
MD5_RATE = 164e9
SHA256_RATE = 22e9
BCRYPT_COST12_RATE = 1.4e3


def score_strength(password: str, bcrypt_cost: int = 12) -> StrengthResult:
    """
    Compute composite strength score (0-100) from effective entropy.
    Why: the pattern-aware entropy already charges for weaknesses, so the
    score is not penalised twice; findings explain *why* it is low.
    """
    entropy, classes = estimate_entropy(password)
    findings = detect_patterns(password)

    score = int(min(100, (entropy / 80.0) * 100))
    if len(password) < 8:
        score = min(score, 20)
    score = max(0, min(100, score))

    if score >= 85:
        severity = "VERY HIGH"
    elif score >= 65:
        severity = "HIGH"
    elif score >= 40:
        severity = "MED"
    else:
        severity = "LOW"

    slow_speed = BCRYPT_COST12_RATE * (2 ** (12 - bcrypt_cost))
    suggestions = generate_suggestions(password, classes, score)

    return StrengthResult(
        length=len(password),
        char_classes=classes,
        entropy_bits=round(entropy, 1),
        crack_time_fast=crack_time_human(entropy, SHA256_RATE),
        crack_time_slow=crack_time_human(entropy, slow_speed),
        score=score,
        severity=severity,
        findings=findings,
        suggestions=suggestions,
    )


def hibp_check(password: str, timeout: float = 10.0) -> Optional[int]:
    """Return how often the password appears in Have I Been Pwned breaches.

    k-anonymity: only the first 5 hex chars of the SHA-1 leave the machine;
    the 'Add-Padding' header hides the response size too.
    Returns None on network error.
    """
    import urllib.request
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    req = urllib.request.Request(f"https://api.pwnedpasswords.com/range/{sha1[:5]}",
                                 headers={"User-Agent": "password-analyzer",
                                          "Add-Padding": "true"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode()
    except OSError:
        return None
    for line in body.splitlines():
        suffix, _, count = line.partition(":")
        if suffix == sha1[5:]:
            return int(count)
    return 0


# ---------------------------------------------------------------------------
# Hash demonstration
# ---------------------------------------------------------------------------

def run_hash_demo(password: str, bcrypt_cost: int) -> HashResult:
    """
    Hash the password with MD5, SHA-256, salted SHA-256, and bcrypt.
    Why: Shows the speed difference and demonstrates salt's effect.
    """
    # MD5  -- broken, but still found in legacy systems
    start = time.perf_counter()
    md5_hex = hashlib.md5(password.encode()).hexdigest()
    md5_ms = (time.perf_counter() - start) * 1000

    # SHA-256  -- fast, not designed for passwords
    start = time.perf_counter()
    sha_hex = hashlib.sha256(password.encode()).hexdigest()
    sha_ms = (time.perf_counter() - start) * 1000

    # Salted SHA-256  -- demonstrates how salt changes output completely
    salt = os.urandom(16).hex()
    sha_salted = hashlib.sha256((salt + password).encode()).hexdigest()

    # bcrypt  -- slow by design
    bcrypt_hash: Optional[str] = None
    bcrypt_ms: Optional[float] = None
    bcrypt_avail = False
    slowdown: Optional[float] = None

    try:
        import bcrypt as _bcrypt  # type: ignore
        bcrypt_avail = True
        start = time.perf_counter()
        hashed = _bcrypt.hashpw(password.encode(), _bcrypt.gensalt(rounds=bcrypt_cost))
        bcrypt_ms = (time.perf_counter() - start) * 1000
        bcrypt_hash = hashed.decode()
        if sha_ms > 0:
            slowdown = bcrypt_ms / sha_ms
    except ImportError:
        pass

    # scrypt and PBKDF2 are in the standard library, so the slow-hash lesson
    # works even without the optional bcrypt package.
    salt_b = os.urandom(16)
    start = time.perf_counter()
    try:
        scrypt_hex = hashlib.scrypt(password.encode(), salt=salt_b, n=2 ** 17, r=8, p=1,
                                    maxmem=256 * 1024 * 1024, dklen=32).hex()
    except (ValueError, MemoryError):
        scrypt_hex = "unavailable (needs 128 MiB)"
    scrypt_ms = (time.perf_counter() - start) * 1000
    start = time.perf_counter()
    pbkdf2_hex = hashlib.pbkdf2_hmac("sha256", password.encode(), salt_b, 600_000).hex()
    pbkdf2_ms = (time.perf_counter() - start) * 1000

    return HashResult(
        scrypt_hex=scrypt_hex,
        scrypt_time_ms=scrypt_ms,
        pbkdf2_hex=pbkdf2_hex,
        pbkdf2_time_ms=pbkdf2_ms,
        md5_hex=md5_hex,
        md5_time_ms=md5_ms,
        sha256_hex=sha_hex,
        sha256_time_ms=sha_ms,
        sha256_salted_hex=sha_salted,
        salt_used=salt,
        bcrypt_hash=bcrypt_hash,
        bcrypt_time_ms=bcrypt_ms,
        bcrypt_cost=bcrypt_cost,
        bcrypt_available=bcrypt_avail,
        slowdown_factor=slowdown,
    )


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_report(strength: StrengthResult, hashes: HashResult) -> None:
    print("=== Password Strength + Hash Analyzer ===\n")

    # --- Strength section ---
    print("Strength Analysis:")
    print(f"  Length              : {strength.length}")
    print(f"  Character Classes   : {', '.join(strength.char_classes)} ({len(strength.char_classes)}/4)")
    print(f"  Effective Entropy   : {strength.entropy_bits:.1f} bits (pattern-aware)")
    print(f"  Crack Time (SHA-256): {strength.crack_time_fast} (~22B guesses/sec, 1x RTX 4090)")
    print(f"  Crack Time (bcrypt) : {strength.crack_time_slow} (cost={hashes.bcrypt_cost})")
    print(f"  Strength Score      : {strength.score} / 100 ({strength.severity})")

    # Visual strength meter
    bar_len = strength.score // 2  # 0-50 chars
    if strength.score >= 85:
        bar_char, label = "#", "VERY HIGH"
    elif strength.score >= 65:
        bar_char, label = "#", "HIGH"
    elif strength.score >= 40:
        bar_char, label = "=", "MEDIUM"
    else:
        bar_char, label = "-", "LOW"
    meter = bar_char * bar_len + "." * (50 - bar_len)
    print(f"  Strength Meter      : [{meter}] {strength.score}%")

    print("  Findings:")
    if strength.findings:
        for f in strength.findings:
            print(f"    - {f}")
    else:
        print("    - None detected  -- good entropy and no common patterns")

    print("  Improvement Suggestions:")
    for s in strength.suggestions:
        print(f"    -> {s}")
    print()

    # --- Hash section ---
    print("Hash Demonstration:")
    print(f"  MD5  (broken)      : {hashes.md5_hex} | {hashes.md5_time_ms:.3f} ms")
    print(f"  SHA-256 (fast)     : {hashes.sha256_hex} | {hashes.sha256_time_ms:.3f} ms")
    print(f"  SHA-256 + salt     : {hashes.sha256_salted_hex}")
    print(f"    (salt={hashes.salt_used})")

    if hashes.bcrypt_available:
        print(f"  bcrypt (slow)      : {hashes.bcrypt_hash} | {hashes.bcrypt_time_ms:.1f} ms")
        if hashes.slowdown_factor:
            print(f"  Slowdown factor    : ~{hashes.slowdown_factor:,.0f}x slower than SHA-256")
    else:
        print("  bcrypt (slow)      : unavailable (pip install bcrypt)")
    print(f"  scrypt N=2^17,r=8  : {hashes.scrypt_hex[:32]}... | {hashes.scrypt_time_ms:.0f} ms")
    print(f"  PBKDF2-SHA256 600k : {hashes.pbkdf2_hex[:32]}... | {hashes.pbkdf2_time_ms:.0f} ms")
    print()

    # --- Educational section ---
    print("Security Explanation:")
    print("  Why fast hashes are dangerous (hashcat, one RTX 4090):")
    print("    - MD5 ~164 billion/sec, SHA-256 ~22 billion/sec")
    print("    - Every 8-char printable password falls to MD5 in about 6 hours")
    print()
    print("  Why slow hashes protect:")
    print("    - bcrypt cost 12: ~1,400 guesses/sec on the same GPU")
    print("    - Argon2id (m=19 MiB, t=2) is the OWASP first choice; scrypt and")
    print("      PBKDF2-SHA256 (600k iterations) are the stdlib fallbacks shown above")
    print("    - Each +1 bcrypt cost doubles attacker time")
    print()
    print("  Rainbow tables:")
    print("    - Defeated by unique per-user salts (all modern KDFs include one)")
    print(f"    - Salt demo: SHA-256('pass') != SHA-256('{hashes.salt_used}' + 'pass')")
    print()
    print("  Best practices (NIST SP 800-63B-4, OWASP):")
    print("    - Minimum 15 chars single-factor (8 with MFA); allow 64+ and all Unicode")
    print("    - No composition rules, no forced periodic rotation")
    print("    - Block passwords found in breach corpora (HIBP k-anonymity API)")
    print("    - Prefer passkeys/FIDO2; they remove the password entirely")
    print()
    print("  Limitations:")
    print("    - Pattern-aware entropy is a heuristic (simplified zxcvbn); it")
    print("      cannot know about personal info such as names or pet names")
    print("    - Crack time is theoretical; targeted attacks use dictionaries first")
    print("    - This tool does not check server-side controls (lockout, MFA)")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Analyze password strength, demonstrate hashing, estimate crack time",
    )
    parser.add_argument("--password",
                        help="Password to analyze (visible in shell history / process "
                             "list - prefer the prompt or --stdin)")
    parser.add_argument("--stdin", action="store_true", help="Read password from stdin")
    parser.add_argument("--hibp", action="store_true",
                        help="Check Have I Been Pwned (k-anonymity: sends 5 hex chars)")
    parser.add_argument("--bcrypt-cost", type=int, default=12,
                        help="bcrypt cost factor (default: 12)")
    parser.add_argument("--no-hash-demo", action="store_true",
                        help="Skip the hash demo (scrypt demo uses 128 MiB and ~0.5 s)")
    parser.add_argument("--output-json", help="Write JSON report to file")

    args = parser.parse_args()
    if args.stdin:
        import sys
        password = sys.stdin.readline().rstrip("\r\n")
    elif args.password is not None:
        password = args.password
    else:
        import getpass
        password = getpass.getpass("Password to analyze: ")
    if not password:
        parser.error("empty password")
    if not 4 <= args.bcrypt_cost <= 31:
        parser.error("--bcrypt-cost must be 4..31")

    strength = score_strength(password, args.bcrypt_cost)
    breach_count = None
    if args.hibp:
        breach_count = hibp_check(password)
        if breach_count:
            strength.findings.insert(0, f"Found {breach_count:,} times in breach corpora (HIBP)")
            strength.score = min(strength.score, 5)
            strength.severity = "LOW"
    if args.no_hash_demo:
        hashes = HashResult("", 0, "", 0, "", "", None, None, args.bcrypt_cost, False, None)
    else:
        hashes = run_hash_demo(password, args.bcrypt_cost)

    if args.hibp:
        print(f"HIBP breach check     : "
              + ("network error" if breach_count is None
                 else f"FOUND {breach_count:,} times" if breach_count else "not found"))
    print_report(strength, hashes)

    if args.output_json:
        report = {
            "strength": asdict(strength),
            "hibp_count": breach_count,
            "hashes": {
                "md5": hashes.md5_hex,
                "sha256": hashes.sha256_hex,
                "sha256_salted": hashes.sha256_salted_hex,
                "salt": hashes.salt_used,
                "bcrypt": hashes.bcrypt_hash,
                "bcrypt_cost": hashes.bcrypt_cost,
                "bcrypt_available": hashes.bcrypt_available,
                "slowdown_factor": hashes.slowdown_factor,
                "scrypt_ms": hashes.scrypt_time_ms,
                "pbkdf2_600k_ms": hashes.pbkdf2_time_ms,
            },
        }
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"\n  JSON report written to {args.output_json}")


if __name__ == "__main__":
    main()
