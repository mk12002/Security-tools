"""
RSA Key Pair Generator & Weak-Key Auditor (v2)
======================================================
Generates RSA key pairs following FIPS 186-5 style constraints, and audits
existing RSA public keys for the weaknesses that have broken real deployments.

Why this tool exists (security reasoning):
  RSA is still everywhere (TLS certs, SSH, code signing, JWT RS256). The math
  is simple, but generating keys *safely* is not: v1 of this tool used Python's
  `random` module (a Mersenne Twister, fully predictable after 624 outputs),
  which is exactly the class of bug behind Debian's 2008 OpenSSL disaster.
  The audit mode detects the real-world failures:
    - ROCA (CVE-2017-15361): Infineon TPM/smartcard keys with structured primes
    - Shared primes across keys (bad entropy at boot; "Mining your Ps and Qs")
    - Close primes |p-q| small -> Fermat factorisation (CVE-2022-26320, Canon/Fujifilm)
    - Small modulus / small or unusual public exponent

Features:
  - CSPRNG (`secrets`) prime generation with small-prime sieve + Miller-Rabin
  - FIPS 186-5 checks: top two bits set, |p-q| > 2^(nlen/2-100), d > 2^(nlen/2),
    gcd(e, p-1) = 1, d computed modulo lambda(n) (Carmichael)
  - Pairwise-consistency + RSASSA-PSS (SHA-256) sign/verify self-test
  - Exports: PKCS#1 private key (0600 perms), SPKI public key (BEGIN PUBLIC KEY),
    real OpenSSH public key (ssh-rsa ...) with SHA256 fingerprint like ssh-keygen
  - --audit: ROCA fingerprint, Fermat, shared-prime GCD, trial division, size/e checks
  - Post-quantum guidance (NIST IR 8547: RSA deprecated 2030, disallowed 2035)

Usage:
  python rsa_keygen.py --bits 3072
  python rsa_keygen.py --bits 4096 --output-dir ./keys --comment me@host
  python rsa_keygen.py --bits 2048 --view-components
  python rsa_keygen.py --audit keys/*.pub server.pem
  python rsa_keygen.py --bits 3072 --output-json report.json

Limitations:
  - Pure Python: 4096-bit generation can take tens of seconds; not constant-time
    (side-channel leakage). For production use `ssh-keygen -t ed25519`,
    `openssl genpkey`, or the `cryptography` library.
  - Private keys are written UNENCRYPTED (PKCS#1). Protect them with
    `ssh-keygen -p -f id_rsa` or `openssl pkcs8 -topk8 -v2 aes-256-cbc`.
  - Audit Fermat check only finds primes that are extremely close (by design:
    it is a fast screen, not a factoring tool). Shared-prime check is O(k^2)
    pairwise GCD (fine for hundreds of keys; use batch-GCD for millions).
"""

from __future__ import annotations

import argparse
import base64
import glob
import hashlib
import json
import math
import os
import secrets
import struct
import sys
import time
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Tuple

_rng = secrets.SystemRandom()   # Why: OS CSPRNG. NEVER `random` for key material.

SMALL_PRIMES = [p for p in range(3, 2000) if all(p % d for d in range(2, int(p ** 0.5) + 1))]


# ---------------------------------------------------------------------------
# Number theory
# ---------------------------------------------------------------------------
def is_probable_prime(n: int, rounds: int = 0) -> bool:
    """Miller-Rabin with CSPRNG witnesses. Rounds per FIPS 186-5 Table B.1."""
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    if not rounds:
        bits = n.bit_length()
        rounds = 4 if bits >= 1536 else 5 if bits >= 1024 else 8 if bits >= 512 else 40
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    for _ in range(rounds):
        a = _rng.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int, e: int) -> int:
    """Random prime with the top TWO bits set (so p*q has exactly 2*bits bits)
    and gcd(e, p-1) == 1 (otherwise no private exponent exists; v1 crashed here)."""
    while True:
        cand = secrets.randbits(bits) | (0b11 << (bits - 2)) | 1
        if math.gcd(e, cand - 1) != 1:
            continue
        if is_probable_prime(cand):
            return cand


def generate_rsa_keypair(bits: int, e: int = 65537) -> Dict[str, int]:
    """
    n = p*q ; lambda(n) = lcm(p-1, q-1) ; d = e^-1 mod lambda(n)
    Why lambda instead of phi: FIPS 186-5 specifies the Carmichael function,
    giving the smallest valid d. Both work mathematically.
    """
    if e < 65537 or e % 2 == 0:
        raise ValueError("e must be odd and >= 65537 (FIPS 186-5)")
    half = bits // 2
    while True:
        p = generate_prime(half, e)
        q = generate_prime(bits - half, e)
        # Why: close primes fall to Fermat factorisation in milliseconds.
        if abs(p - q) <= (1 << (half - 100)):
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        lam = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
        d = pow(e, -1, lam)
        if d <= (1 << half):          # Why: tiny d -> Wiener/Boneh-Durfee attacks
            continue
        if p < q:
            p, q = q, p
        return {"n": n, "e": e, "d": d, "p": p, "q": q,
                "dp": d % (p - 1), "dq": d % (q - 1), "qinv": pow(q, -1, p)}


def rsa_private_op(k: Dict[str, int], c: int) -> int:
    """CRT decryption/signing (~4x faster than pow(c, d, n))."""
    m1 = pow(c, k["dp"], k["p"])
    m2 = pow(c, k["dq"], k["q"])
    h = (k["qinv"] * (m1 - m2)) % k["p"]
    return m2 + h * k["q"]


# ---------------------------------------------------------------------------
# RSASSA-PSS (RFC 8017 s9.1) with SHA-256 / MGF1-SHA-256 -- self-test only
# ---------------------------------------------------------------------------
def _mgf1(seed: bytes, length: int) -> bytes:
    out = b""
    for c in range(math.ceil(length / 32)):
        out += hashlib.sha256(seed + struct.pack(">I", c)).digest()
    return out[:length]


def pss_sign(k: Dict[str, int], msg: bytes) -> bytes:
    nbits = k["n"].bit_length()
    em_bits = nbits - 1
    em_len = math.ceil(em_bits / 8)
    mhash = hashlib.sha256(msg).digest()
    salt = secrets.token_bytes(32)
    h = hashlib.sha256(b"\x00" * 8 + mhash + salt).digest()
    db = b"\x00" * (em_len - 32 - 32 - 2) + b"\x01" + salt
    masked = bytes(a ^ b for a, b in zip(db, _mgf1(h, em_len - 33)))
    masked = bytes([masked[0] & (0xFF >> (8 * em_len - em_bits))]) + masked[1:]
    em = int.from_bytes(masked + h + b"\xbc", "big")
    return rsa_private_op(k, em).to_bytes(math.ceil(nbits / 8), "big")


def pss_verify(n: int, e: int, msg: bytes, sig: bytes) -> bool:
    nbits = n.bit_length()
    em_bits = nbits - 1
    em_len = math.ceil(em_bits / 8)
    s = int.from_bytes(sig, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(em_len, "big")
    if em[-1] != 0xBC:
        return False
    masked, h = em[:em_len - 33], em[em_len - 33:-1]
    if masked[0] & ~(0xFF >> (8 * em_len - em_bits)) & 0xFF:
        return False
    db = bytes(a ^ b for a, b in zip(masked, _mgf1(h, em_len - 33)))
    db = bytes([db[0] & (0xFF >> (8 * em_len - em_bits))]) + db[1:]
    sep = db.find(b"\x01")
    if sep < 0 or any(db[:sep]):
        return False
    salt = db[sep + 1:]
    return secrets.compare_digest(
        h, hashlib.sha256(b"\x00" * 8 + hashlib.sha256(msg).digest() + salt).digest())


def self_test(k: Dict[str, int]) -> Dict[str, bool]:
    m = secrets.randbelow(k["n"] - 2) + 2
    pairwise = pow(rsa_private_op(k, pow(m, k["e"], k["n"])), 1, k["n"]) == m
    sig = pss_sign(k, b"self-test")
    return {
        "pairwise_consistency": pairwise,
        "pss_sign_verify": pss_verify(k["n"], k["e"], b"self-test", sig),
        "pss_rejects_tampered": not pss_verify(k["n"], k["e"], b"self-tesT", sig),
    }


# ---------------------------------------------------------------------------
# DER / PEM / OpenSSH encoding
# ---------------------------------------------------------------------------
def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _der_int(v: int) -> bytes:
    b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big")   # +8 keeps sign bit clear
    return _der(0x02, b)


RSA_OID = bytes.fromhex("06092a864886f70d0101010500")   # rsaEncryption + NULL


def pkcs1_public_der(n: int, e: int) -> bytes:
    return _der(0x30, _der_int(n) + _der_int(e))


def spki_der(n: int, e: int) -> bytes:
    return _der(0x30, _der(0x30, RSA_OID) + _der(0x03, b"\x00" + pkcs1_public_der(n, e)))


def pkcs1_private_der(k: Dict[str, int]) -> bytes:
    return _der(0x30, b"".join(_der_int(x) for x in (
        0, k["n"], k["e"], k["d"], k["p"], k["q"], k["dp"], k["dq"], k["qinv"])))


def pem(label: str, der: bytes) -> str:
    b64 = base64.b64encode(der).decode()
    return "\n".join([f"-----BEGIN {label}-----"] + [b64[i:i + 64] for i in range(0, len(b64), 64)]
                     + [f"-----END {label}-----"]) + "\n"


def _ssh_str(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _ssh_mpint(v: int) -> bytes:
    return _ssh_str(v.to_bytes((v.bit_length() + 8) // 8, "big") if v else b"")


def openssh_public_blob(n: int, e: int) -> bytes:
    return _ssh_str(b"ssh-rsa") + _ssh_mpint(e) + _ssh_mpint(n)


def openssh_fingerprint(blob: bytes) -> str:
    """Same format as `ssh-keygen -lf`: SHA256:<unpadded base64>."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def write_private(path: str, data: str) -> None:
    """Create with 0600 from the start (no window where the key is world-readable)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", newline="\n") as f:
        f.write(data)


# ---------------------------------------------------------------------------
# Parsing existing public keys (for --audit)
# ---------------------------------------------------------------------------
def _read_tlv(buf: bytes, i: int) -> Tuple[int, bytes, int]:
    tag = buf[i]
    ln = buf[i + 1]
    i += 2
    if ln & 0x80:
        nb = ln & 0x7F
        ln = int.from_bytes(buf[i:i + nb], "big")
        i += nb
    return tag, buf[i:i + ln], i + ln


def _seq_items(content: bytes) -> List[Tuple[int, bytes]]:
    out, i = [], 0
    while i < len(content):
        t, v, i = _read_tlv(content, i)
        out.append((t, v))
    return out


def parse_rsa_der(der: bytes) -> Optional[Tuple[int, int]]:
    """Accept SPKI, PKCS#1 public, PKCS#1 private, or an X.509 certificate."""
    try:
        tag, body, _ = _read_tlv(der, 0)
        items = _seq_items(body)
        # PKCS#1 public: SEQ{INT n, INT e}
        if len(items) == 2 and items[0][0] == 0x02 and items[1][0] == 0x02:
            return int.from_bytes(items[0][1], "big"), int.from_bytes(items[1][1], "big")
        # PKCS#1 private: SEQ{0, n, e, d, ...}
        if len(items) >= 9 and all(t == 0x02 for t, _ in items[:3]):
            return int.from_bytes(items[1][1], "big"), int.from_bytes(items[2][1], "big")
        # SPKI: SEQ{SEQ{OID,...}, BITSTRING}
        if len(items) == 2 and items[0][0] == 0x30 and items[1][0] == 0x03:
            if b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01" not in items[0][1]:
                return None
            return parse_rsa_der(items[1][1][1:])
        # Certificate: SEQ{tbs, alg, sig}; SPKI is the SEQ in tbs containing rsaEncryption
        if len(items) == 3 and items[0][0] == 0x30:
            for t, v in _seq_items(items[0][1]):
                if t == 0x30 and b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01" in v[:20]:
                    return parse_rsa_der(_der(0x30, v))
    except (IndexError, ValueError):
        pass
    return None


def load_keys(path: str) -> List[Tuple[str, int, int]]:
    """Return [(label, n, e)] from PEM (any count), ssh-rsa lines, or raw DER."""
    raw = open(path, "rb").read()
    out = []
    text = raw.decode("latin-1")
    if "-----BEGIN" in text:
        blocks = text.split("-----BEGIN ")[1:]
        for i, blk in enumerate(blocks):
            body = blk.split("-----", 1)[1].split("-----END", 1)[0]
            try:
                r = parse_rsa_der(base64.b64decode("".join(body.split())))
            except ValueError:
                r = None
            if r:
                out.append((f"{path}#{i}", *r))
    for ln, line in enumerate(text.splitlines()):
        parts = line.split()
        idx = next((j for j, p in enumerate(parts) if p == "ssh-rsa"), None)
        if idx is not None and idx + 1 < len(parts):
            try:
                blob = base64.b64decode(parts[idx + 1])
                fields, i = [], 0
                while i < len(blob):
                    L = struct.unpack(">I", blob[i:i + 4])[0]
                    fields.append(blob[i + 4:i + 4 + L])
                    i += 4 + L
                out.append((f"{path}:{ln + 1}", int.from_bytes(fields[2], "big"),
                            int.from_bytes(fields[1], "big")))
            except (ValueError, IndexError, struct.error):
                pass
    if not out and raw[:1] == b"\x30":
        r = parse_rsa_der(raw)
        if r:
            out.append((path, *r))
    return out


# ---------------------------------------------------------------------------
# Weak-key checks
# ---------------------------------------------------------------------------
# ROCA (CVE-2017-15361): Infineon primes are p = k*M + (65537^a mod M), so
# n mod r always lies in the subgroup generated by 65537 mod r for these primes.
# Same test as the published detector (Nemec et al., CCS 2017).
ROCA_PRIMES = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73,
               79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167]
_ROCA_SUBGROUPS = {}
for _r in ROCA_PRIMES:
    _s, _x = set(), 1
    while _x not in _s:
        _s.add(_x)
        _x = (_x * 65537) % _r
    _ROCA_SUBGROUPS[_r] = _s


def roca_vulnerable(n: int) -> bool:
    return all((n % r) in _ROCA_SUBGROUPS[r] for r in ROCA_PRIMES)


def fermat_factor(n: int, iterations: int = 100_000) -> Optional[Tuple[int, int]]:
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(iterations):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b, a + b
        a += 1
    return None


@dataclass
class KeyAudit:
    source: str
    bits: int
    e: int
    openssh_fp: str
    issues: List[Dict[str, str]] = field(default_factory=list)


def audit_keys(keys: List[Tuple[str, int, int]], fermat_iters: int) -> List[KeyAudit]:
    audits = []
    for src, n, e in keys:
        a = KeyAudit(src, n.bit_length(), e, openssh_fingerprint(openssh_public_blob(n, e)))

        def add(sev: str, title: str, detail: str) -> None:
            a.issues.append({"severity": sev, "title": title, "detail": detail})

        if a.bits < 2048:
            add("CRITICAL" if a.bits <= 1024 else "HIGH", f"{a.bits}-bit modulus",
                "RSA-1024 is within reach of well-funded attackers; RSA-829 was factored publicly in 2020")
        elif a.bits < 3072:
            add("INFO", "RSA-2048 (112-bit security)",
                "NIST IR 8547: deprecated after 2030, disallowed after 2035 -- plan migration (3072+ or PQC/hybrid)")
        if e < 65537:
            add("HIGH" if e == 3 else "MEDIUM", f"Small public exponent e={e}",
                "Low e enables Coppersmith/Hastad attacks when padding is weak; use 65537")
        if e % 2 == 0 or e == 1:
            add("CRITICAL", f"Invalid public exponent e={e}", "Key is malformed or deliberately broken")
        small = next((p for p in SMALL_PRIMES if n % p == 0), None)
        if small:
            add("CRITICAL", "Modulus has a small factor", f"n divisible by {small}")
        if roca_vulnerable(n):
            add("CRITICAL", "ROCA fingerprint (CVE-2017-15361)",
                "Generated by a vulnerable Infineon library; factorable -- revoke and regenerate")
        f = fermat_factor(n, fermat_iters)
        if f:
            add("CRITICAL", "Close primes -- factored with Fermat's method",
                f"p={hex(f[0])[:18]}..., q={hex(f[1])[:18]}... (CVE-2022-26320 class)")
        audits.append(a)

    # Shared primes across different moduli (pairwise GCD)
    for i in range(len(keys)):
        for j in range(i + 1, len(keys)):
            ni, nj = keys[i][1], keys[j][1]
            if ni == nj:
                audits[j].issues.append({"severity": "MEDIUM", "title": "Duplicate key",
                                         "detail": f"Same modulus as {keys[i][0]}"})
                continue
            g = math.gcd(ni, nj)
            if g > 1:
                for k, other in ((i, j), (j, i)):
                    audits[k].issues.append({
                        "severity": "CRITICAL", "title": "Shares a prime with another key",
                        "detail": f"gcd with {keys[other][0]} is nontrivial -> both keys factored"})
    return audits


def analyze_strength(bits: int) -> Dict[str, object]:
    """NIST SP 800-57 strengths + NIST IR 8547 (draft, 2024) PQC transition dates."""
    table = {1024: (80, "INSECURE", "Do not use"),
             2048: (112, "ACCEPTABLE", "OK until 2030 (NIST IR 8547), disallowed 2035"),
             3072: (128, "STRONG", "Classically strong; still quantum-vulnerable (disallowed 2035)"),
             4096: (152, "STRONG", "Slower ops; still quantum-vulnerable (disallowed 2035)")}
    sym, level, rec = table.get(bits, (0, "UNKNOWN", ""))
    return {"key_bits": bits, "symmetric_equivalent_bits": sym, "level": level,
            "recommendation": rec,
            "post_quantum": "Shor's algorithm breaks all RSA sizes. For new systems prefer "
                            "ML-KEM (FIPS 203) / ML-DSA (FIPS 204), or hybrid X25519MLKEM768 in TLS. "
                            "For SSH user keys today, Ed25519 is the pragmatic choice."}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def cmd_generate(args: argparse.Namespace) -> int:
    if args.bits < 2048 and not args.allow_insecure:
        print("Refusing to generate <2048-bit keys without --allow-insecure (educational use only).")
        return 2
    print(f"  Generating {args.bits}-bit RSA key with the OS CSPRNG... ", end="", flush=True)
    t0 = time.perf_counter()
    k = generate_rsa_keypair(args.bits)
    ms = (time.perf_counter() - t0) * 1000
    print(f"done ({ms:.0f} ms)")
    tests = self_test(k)
    if not all(tests.values()):
        print(f"  SELF-TEST FAILED: {tests} -- key discarded")
        return 1

    blob = openssh_public_blob(k["n"], k["e"])
    ssh_line = f"ssh-rsa {base64.b64encode(blob).decode()} {args.comment}".rstrip() + "\n"
    spki = pem("PUBLIC KEY", spki_der(k["n"], k["e"]))
    priv = pem("RSA PRIVATE KEY", pkcs1_private_der(k))
    fp = openssh_fingerprint(blob)
    strength = analyze_strength(args.bits)

    files = {}
    if args.output_dir:
        os.makedirs(args.output_dir, exist_ok=True)
        base = os.path.join(args.output_dir, args.name)
        for p in (base, base + ".pub", base + ".pem.pub"):
            if os.path.exists(p) and not args.force:
                print(f"  {p} exists; use --force to overwrite")
                return 2
        write_private(base, priv)
        with open(base + ".pub", "w", newline="\n") as f:
            f.write(ssh_line)
        with open(base + ".pem.pub", "w", newline="\n") as f:
            f.write(spki)
        files = {"private_pkcs1": base, "public_openssh": base + ".pub", "public_spki": base + ".pem.pub"}

    print("\n=== RSA Key Pair ===")
    print(f"  Size        : {args.bits} bits (e = {k['e']})")
    print(f"  Fingerprint : {fp}  (matches `ssh-keygen -lf`)")
    print(f"  Self-test   : " + ", ".join(f"{t}={'ok' if v else 'FAIL'}" for t, v in tests.items()))
    print(f"  Strength    : {strength['level']} (~{strength['symmetric_equivalent_bits']}-bit) -- {strength['recommendation']}")
    print(f"  PQC         : {strength['post_quantum']}")
    if files:
        for kind, p in files.items():
            print(f"  {kind:<14}: {p}")
        print("  NOTE: private key is unencrypted; protect it with `ssh-keygen -p -f "
              f"{files['private_pkcs1']}`")
    else:
        print("\n" + ssh_line + spki)
        print("  (private key not printed; use --output-dir to save it, or --show-private)")
        if args.show_private:
            print(priv)
    if args.view_components:
        print("\n  Components (hex, truncated):")
        for c in ("n", "e", "d", "p", "q"):
            h = hex(k[c])
            print(f"    {c:<2}: {h if len(h) < 50 else h[:34] + '...' + h[-8:]}")
        print(f"    |p-q| bits: {abs(k['p'] - k['q']).bit_length()} (must exceed {args.bits // 2 - 100})")

    if args.output_json:
        rep = {"bits": args.bits, "generation_ms": round(ms, 1), "fingerprint": fp,
               "self_test": tests, "files": files, "strength": strength,
               "public_openssh": ssh_line.strip(), "public_spki_pem": spki}
        if args.view_components:
            rep["public_components"] = {"n": hex(k["n"]), "e": k["e"]}
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(rep, f, indent=2)
        print(f"\n  JSON report written to {args.output_json} (private key material excluded)")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    paths = [p for pat in args.audit for p in (glob.glob(pat) or [pat])]
    keys = []
    for p in paths:
        try:
            found = load_keys(p)
        except OSError as exc:
            print(f"  [!] {p}: {exc}")
            continue
        if not found:
            print(f"  [!] {p}: no RSA public key found")
        keys.extend(found)
    audits = audit_keys(keys, args.fermat_iterations)
    print(f"=== RSA Weak-Key Audit: {len(audits)} key(s) ===\n")
    worst = 0
    rank = {"INFO": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    for a in audits:
        status = "OK" if not [i for i in a.issues if i["severity"] != "INFO"] else "WEAK"
        print(f"  [{status}] {a.source}  {a.bits}-bit e={a.e}  {a.openssh_fp}")
        for i in a.issues:
            print(f"      [{i['severity']}] {i['title']}: {i['detail']}")
            worst = max(worst, rank[i["severity"]])
    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump([asdict(a) for a in audits], f, indent=2)
        print(f"\n  JSON report written to {args.output_json}")
    return 1 if worst >= 2 else 0


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate RSA key pairs safely, or audit existing RSA keys")
    ap.add_argument("--bits", type=int, default=3072, choices=[1024, 2048, 3072, 4096],
                    help="Key size (default 3072 = 128-bit security)")
    ap.add_argument("--allow-insecure", action="store_true", help="Permit 1024-bit (education only)")
    ap.add_argument("--output-dir", help="Write <name>, <name>.pub (OpenSSH), <name>.pem.pub (SPKI)")
    ap.add_argument("--name", default="id_rsa", help="Base filename (default id_rsa)")
    ap.add_argument("--comment", default="", help="Comment for the OpenSSH public key")
    ap.add_argument("--force", action="store_true", help="Overwrite existing key files")
    ap.add_argument("--show-private", action="store_true", help="Print the private key to stdout")
    ap.add_argument("--view-components", action="store_true", help="Show n, e, d, p, q (truncated)")
    ap.add_argument("--audit", nargs="+", metavar="FILE", help="Audit PEM/DER/ssh-rsa/cert files instead of generating")
    ap.add_argument("--fermat-iterations", type=int, default=100_000)
    ap.add_argument("--output-json", help="Write JSON report")
    args = ap.parse_args()
    sys.exit(cmd_audit(args) if args.audit else cmd_generate(args))


if __name__ == "__main__":
    main()
