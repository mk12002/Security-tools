"""
RSA Key Pair Generator
======================================================
A comprehensive CLI tool for generating RSA public/private key pairs
with configurable key sizes and PEM export.

Why this tool exists (security reasoning):
  RSA is the foundation of public-key cryptography. It enables secure key
  exchange, digital signatures, and certificate-based authentication (TLS/SSL).
  Understanding RSA key generation, the math behind it, and key size implications
  is critical for any security engineer.

Features:
  - 1024/2048/4096-bit RSA key generation
  - PEM format export (PKCS#1)
  - View key components (n, e, d, p, q)
  - Key strength analysis
  - Pure Python implementation (educational)
  - JSON report output

Usage:
  python rsa_keygen.py --bits 2048
  python rsa_keygen.py --bits 4096 --output-dir ./keys
  python rsa_keygen.py --bits 2048 --view-components
  python rsa_keygen.py --bits 2048 --output-json report.json

Limitations:
  - Pure-Python: significantly slower than OpenSSL for large keys
  - 1024-bit keys are INSECURE  -- included only for educational purposes
  - No certificate generation (just raw key pairs)
  - Not side-channel resistant
  - For production: use `openssl genrsa` or the `cryptography` library
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import os
import random
import struct
import sys
import time
from dataclasses import dataclass, asdict
from typing import List, Optional, Tuple


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class RSAKeyResult:
    bits: int
    generation_time_ms: float
    public_key_pem: str
    private_key_pem: str
    public_key_file: Optional[str]
    private_key_file: Optional[str]
    fingerprint_sha256: str
    components: Optional[dict]  # n, e, d, p, q if --view-components
    strength_analysis: dict


# ---------------------------------------------------------------------------
# Number theory utilities
# ---------------------------------------------------------------------------

def _is_probable_prime(n: int, k: int = 20) -> bool:
    """
    Miller-Rabin primality test.
    Why: RSA needs large primes; probabilistic tests are efficient for
    cryptographic-size numbers. k=20 gives error probability < 4^(-20).
    """
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False

    # Write n-1 as 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    # Witness loop
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)

        if x == 1 or x == n - 1:
            continue

        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False

    return True


def _generate_prime(bits: int) -> int:
    """
    Generate a random prime of specified bit length.
    Why: RSA requires two large primes p and q; n = p * q is the modulus.
    """
    while True:
        # Generate random odd number of correct bit length
        n = random.getrandbits(bits)
        n |= (1 << (bits - 1)) | 1  # Set MSB and LSB

        if _is_probable_prime(n):
            return n


def _extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
    """Extended Euclidean Algorithm: returns (gcd, x, y) where ax + by = gcd."""
    if a == 0:
        return b, 0, 1
    gcd, x1, y1 = _extended_gcd(b % a, a)
    return gcd, y1 - (b // a) * x1, x1


def _mod_inverse(e: int, phi: int) -> int:
    """
    Compute modular inverse: d such that e*d ≡ 1 (mod phi).
    Why: d is the private exponent; it "undoes" encryption with public exponent e.
    """
    gcd, x, _ = _extended_gcd(e % phi, phi)
    if gcd != 1:
        raise ValueError("Modular inverse does not exist")
    return x % phi


# ---------------------------------------------------------------------------
# RSA key generation
# ---------------------------------------------------------------------------

def generate_rsa_keypair(bits: int) -> Tuple[dict, dict]:
    """
    Generate RSA key pair.

    Math:
      1. Choose two large primes p, q
      2. Compute n = p * q (modulus)
      3. Compute φ(n) = (p-1)(q-1) (Euler's totient)
      4. Choose e = 65537 (standard public exponent)
      5. Compute d = e^(-1) mod φ(n) (private exponent)
      6. Public key = (n, e), Private key = (n, d)

    Why e = 65537:
      - Prime, so gcd(e, φ(n)) = 1 is likely
      - Binary: 10000000000000001  -- only 2 set bits -> fast exponentiation
      - Standard across all major implementations (OpenSSL, GPG, etc.)
    """
    half_bits = bits // 2

    # Generate two distinct primes
    p = _generate_prime(half_bits)
    q = _generate_prime(half_bits)
    while q == p:
        q = _generate_prime(half_bits)

    # Ensure p > q (convention)
    if p < q:
        p, q = q, p

    n = p * q
    phi = (p - 1) * (q - 1)

    e = 65537  # Standard public exponent
    d = _mod_inverse(e, phi)

    # CRT components (for faster decryption)
    dp = d % (p - 1)
    dq = d % (q - 1)
    qinv = _mod_inverse(q, p)

    public_key = {"n": n, "e": e}
    private_key = {
        "n": n, "e": e, "d": d,
        "p": p, "q": q,
        "dp": dp, "dq": dq, "qinv": qinv,
    }

    return public_key, private_key


# ---------------------------------------------------------------------------
# PEM encoding (simplified PKCS#1)
# ---------------------------------------------------------------------------

def _int_to_der_integer(value: int) -> bytes:
    """Encode integer as DER INTEGER."""
    if value == 0:
        content = b'\x00'
    else:
        hex_str = format(value, 'x')
        if len(hex_str) % 2:
            hex_str = '0' + hex_str
        content = bytes.fromhex(hex_str)
        # Add leading zero if high bit set (positive number)
        if content[0] & 0x80:
            content = b'\x00' + content

    return b'\x02' + _der_length(len(content)) + content


def _der_length(length: int) -> bytes:
    """Encode length in DER format."""
    if length < 0x80:
        return bytes([length])
    elif length < 0x100:
        return b'\x81' + bytes([length])
    elif length < 0x10000:
        return b'\x82' + struct.pack(">H", length)
    else:
        return b'\x83' + struct.pack(">I", length)[1:]


def _der_sequence(contents: bytes) -> bytes:
    """Wrap contents in DER SEQUENCE."""
    return b'\x30' + _der_length(len(contents)) + contents


def public_key_to_pem(pub: dict) -> str:
    """Convert public key to PEM format (PKCS#1 RSAPublicKey)."""
    # RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
    contents = _int_to_der_integer(pub["n"]) + _int_to_der_integer(pub["e"])
    der = _der_sequence(contents)
    b64 = base64.b64encode(der).decode('ascii')

    lines = ["-----BEGIN RSA PUBLIC KEY-----"]
    for i in range(0, len(b64), 64):
        lines.append(b64[i:i+64])
    lines.append("-----END RSA PUBLIC KEY-----")

    return '\n'.join(lines)


def private_key_to_pem(priv: dict) -> str:
    """Convert private key to PEM format (PKCS#1 RSAPrivateKey)."""
    # RSAPrivateKey ::= SEQUENCE {
    #   version INTEGER, modulus INTEGER, publicExponent INTEGER,
    #   privateExponent INTEGER, prime1 INTEGER, prime2 INTEGER,
    #   exponent1 INTEGER, exponent2 INTEGER, coefficient INTEGER
    # }
    contents = (
        _int_to_der_integer(0) +  # version
        _int_to_der_integer(priv["n"]) +
        _int_to_der_integer(priv["e"]) +
        _int_to_der_integer(priv["d"]) +
        _int_to_der_integer(priv["p"]) +
        _int_to_der_integer(priv["q"]) +
        _int_to_der_integer(priv["dp"]) +
        _int_to_der_integer(priv["dq"]) +
        _int_to_der_integer(priv["qinv"])
    )
    der = _der_sequence(contents)
    b64 = base64.b64encode(der).decode('ascii')

    lines = ["-----BEGIN RSA PRIVATE KEY-----"]
    for i in range(0, len(b64), 64):
        lines.append(b64[i:i+64])
    lines.append("-----END RSA PRIVATE KEY-----")

    return '\n'.join(lines)


def key_fingerprint(pem: str) -> str:
    """Compute SHA-256 fingerprint of a PEM key."""
    # Hash the DER content (between BEGIN/END markers)
    lines = [l for l in pem.strip().split('\n') if not l.startswith('-----')]
    der = base64.b64decode(''.join(lines))
    digest = hashlib.sha256(der).hexdigest()
    # Format as colon-separated pairs
    return ':'.join(digest[i:i+2] for i in range(0, len(digest), 2))


def analyze_strength(bits: int) -> dict:
    """Analyze the security strength of the key size."""
    analysis = {
        "key_bits": bits,
        "security_level": "",
        "equivalent_symmetric_bits": 0,
        "recommendation": "",
        "estimated_crack_time": "",
    }

    if bits <= 1024:
        analysis["security_level"] = "INSECURE"
        analysis["equivalent_symmetric_bits"] = 80
        analysis["recommendation"] = "DO NOT USE  -- factorable with modern hardware"
        analysis["estimated_crack_time"] = "Hours to days (academic factoring)"
    elif bits <= 2048:
        analysis["security_level"] = "ACCEPTABLE"
        analysis["equivalent_symmetric_bits"] = 112
        analysis["recommendation"] = "Minimum for current use; migrate to 3072+ by 2030"
        analysis["estimated_crack_time"] = "Decades with current technology"
    elif bits <= 3072:
        analysis["security_level"] = "STRONG"
        analysis["equivalent_symmetric_bits"] = 128
        analysis["recommendation"] = "Good for most applications through 2030+"
        analysis["estimated_crack_time"] = "Computationally infeasible"
    else:
        analysis["security_level"] = "VERY STRONG"
        analysis["equivalent_symmetric_bits"] = 152
        analysis["recommendation"] = "Maximum practical security; slower operations"
        analysis["estimated_crack_time"] = "Computationally infeasible"

    return analysis


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_report(result: RSAKeyResult) -> None:
    print("=== RSA Key Pair Generator ===\n")

    print(f"  Key Size        : {result.bits} bits")
    print(f"  Generation Time : {result.generation_time_ms:.0f} ms")
    print(f"  Fingerprint     : SHA256:{result.fingerprint_sha256[:47]}...")
    print()

    # Strength analysis
    sa = result.strength_analysis
    print(f"  Security Level  : {sa['security_level']}")
    print(f"  Symmetric Equiv : ~{sa['equivalent_symmetric_bits']} bits")
    print(f"  Recommendation  : {sa['recommendation']}")
    print(f"  Crack Time      : {sa['estimated_crack_time']}")
    print()

    if result.public_key_file:
        print(f"  Public Key  : {result.public_key_file}")
        print(f"  Private Key : {result.private_key_file}")
    else:
        print("  Public Key (PEM):")
        for line in result.public_key_pem.split('\n'):
            print(f"    {line}")
        print()
        print("  Private Key (PEM):")
        priv_lines = result.private_key_pem.split('\n')
        # Show first 3 and last 2 lines for brevity
        for line in priv_lines[:3]:
            print(f"    {line}")
        if len(priv_lines) > 5:
            print(f"    ... ({len(priv_lines) - 5} lines omitted) ...")
        for line in priv_lines[-2:]:
            print(f"    {line}")

    if result.components:
        print("\n  Key Components:")
        n_hex = hex(result.components["n"])
        print(f"    n (modulus)  : {n_hex[:40]}...{n_hex[-8:]} ({result.bits} bits)")
        print(f"    e (public)   : {result.components['e']}")
        d_hex = hex(result.components["d"])
        print(f"    d (private)  : {d_hex[:40]}...{d_hex[-8:]}")
        p_hex = hex(result.components["p"])
        print(f"    p (prime 1)  : {p_hex[:40]}...{p_hex[-8:]}")
        q_hex = hex(result.components["q"])
        print(f"    q (prime 2)  : {q_hex[:40]}...{q_hex[-8:]}")

    print("\n  Security Notes:")
    print("    - RSA security relies on the difficulty of factoring large numbers")
    print("    - e = 65537 is the standard public exponent (fast, secure)")
    print("    - Private key must NEVER be shared or stored unprotected")
    print("    - 2048-bit minimum for current use; NIST recommends 3072+ post-2030")
    print("    - Quantum computers (Shor's algorithm) will break RSA  -- plan for PQC")
    print("    - For production: use `openssl genrsa` or Python `cryptography` library")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate RSA public/private key pairs",
    )
    parser.add_argument("--bits", type=int, default=2048,
                        choices=[1024, 2048, 3072, 4096],
                        help="Key size in bits (default: 2048)")
    parser.add_argument("--output-dir", help="Directory to save key files")
    parser.add_argument("--view-components", action="store_true",
                        help="Display key mathematical components")
    parser.add_argument("--output-json", help="Write JSON report to file")

    args = parser.parse_args()

    print(f"  Generating {args.bits}-bit RSA key pair... ", end="", flush=True)
    start = time.perf_counter()
    pub, priv = generate_rsa_keypair(args.bits)
    gen_time = (time.perf_counter() - start) * 1000
    print(f"done ({gen_time:.0f} ms)\n")

    pub_pem = public_key_to_pem(pub)
    priv_pem = private_key_to_pem(priv)
    fp = key_fingerprint(pub_pem)
    strength = analyze_strength(args.bits)

    pub_file = None
    priv_file = None
    if args.output_dir:
        os.makedirs(args.output_dir, exist_ok=True)
        pub_file = os.path.join(args.output_dir, "id_rsa.pub")
        priv_file = os.path.join(args.output_dir, "id_rsa")
        with open(pub_file, "w") as f:
            f.write(pub_pem + "\n")
        with open(priv_file, "w") as f:
            f.write(priv_pem + "\n")

    components = None
    if args.view_components:
        components = {
            "n": priv["n"], "e": priv["e"], "d": priv["d"],
            "p": priv["p"], "q": priv["q"],
        }

    result = RSAKeyResult(
        bits=args.bits,
        generation_time_ms=round(gen_time, 2),
        public_key_pem=pub_pem,
        private_key_pem=priv_pem,
        public_key_file=pub_file,
        private_key_file=priv_file,
        fingerprint_sha256=fp,
        components=components,
        strength_analysis=strength,
    )

    print_report(result)

    if args.output_json:
        # Don't include full key components in JSON (too large)
        export = asdict(result)
        if export.get("components"):
            export["components"] = {
                k: hex(v) if isinstance(v, int) else v
                for k, v in export["components"].items()
            }
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(export, f, indent=2, default=str)
        print(f"\n  JSON report written to {args.output_json}")


if __name__ == "__main__":
    main()
