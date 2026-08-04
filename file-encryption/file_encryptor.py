"""
File Encryption & Decryption Tool (AES-256 + Fernet)
======================================================
A comprehensive CLI tool for encrypting and decrypting files using
industry-standard symmetric encryption algorithms.

Why this tool exists (security reasoning):
  Data at rest must be encrypted to protect against unauthorized access.
  AES-256 is the gold standard for symmetric encryption, used by governments
  and enterprises worldwide. Fernet (built on AES-128-CBC + HMAC) provides
  authenticated encryption with a simpler API. Understanding key derivation,
  IV/nonce handling, and authenticated encryption is fundamental to any
  security engineer role.

Features:
  - AES-256-CBC encryption/decryption with PKCS7 padding
  - Fernet (AES-128-CBC + HMAC-SHA256) authenticated encryption
  - Password-derived keys using PBKDF2-HMAC-SHA256 (100,000 iterations)
  - Random key generation
  - Progress indicator for large files
  - Secure salt storage in encrypted file header
  - File integrity verification (HMAC for AES, built-in for Fernet)

Usage:
  python file_encryptor.py --mode encrypt --algorithm aes256 --file secret.txt --password "MyP@ss"
  python file_encryptor.py --mode decrypt --algorithm aes256 --file secret.txt.enc --password "MyP@ss"
  python file_encryptor.py --mode encrypt --algorithm fernet --file data.pdf --password "MyP@ss"
  python file_encryptor.py --mode decrypt --algorithm fernet --file data.pdf.enc --password "MyP@ss"
  python file_encryptor.py --mode genkey --algorithm aes256
  python file_encryptor.py --mode genkey --algorithm fernet

File format (AES-256):
  [8-byte magic "AES256v1"] [16-byte salt] [16-byte IV] [32-byte HMAC] [encrypted data]

File format (Fernet):
  [8-byte magic "FERNET01"] [16-byte salt] [Fernet token bytes]

Limitations:
  - AES-CBC mode is not authenticated by default; we add HMAC separately
  - Fernet has a 2GB file size limit (entire file loaded into memory)
  - No folder encryption (process files individually)
  - Key file storage is plaintext  -- protect key files with OS permissions
  - PBKDF2 is adequate but Argon2 would be preferred for new systems
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import struct
import sys
import time
from dataclasses import dataclass, asdict
from typing import Optional, Tuple

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
AES_MAGIC = b"AES256v1"
FERNET_MAGIC = b"FERNET01"
PBKDF2_ITERATIONS = 100_000
AES_KEY_SIZE = 32  # 256 bits
AES_BLOCK_SIZE = 16  # 128 bits
SALT_SIZE = 16
IV_SIZE = 16
HMAC_SIZE = 32  # SHA-256 HMAC


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class EncryptionResult:
    mode: str
    algorithm: str
    input_file: str
    output_file: str
    file_size_bytes: int
    elapsed_ms: float
    success: bool
    message: str
    key_hex: Optional[str] = None  # only for genkey mode


# ---------------------------------------------------------------------------
# Pure-Python AES-256-CBC implementation
# ---------------------------------------------------------------------------
# Why: We implement AES from scratch to avoid mandatory external dependencies.
# In production, always use a vetted library (cryptography, PyCryptodome).
# This implementation is correct but NOT side-channel resistant.

# AES S-Box (substitution box)  -- the core non-linear component
# Why: The S-Box provides confusion (Claude Shannon's principle); each byte
# is substituted independently, breaking linear relationships.
SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]

INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i

# Round constants for key expansion
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]


def _xtime(a: int) -> int:
    """Multiply by x in GF(2^8)  -- the core of MixColumns."""
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else (a << 1) & 0xff


def _mix_single(a: int, b: int, c: int, d: int) -> Tuple[int, int, int, int]:
    """MixColumns for one column  -- provides diffusion."""
    t = a ^ b ^ c ^ d
    return (
        a ^ t ^ _xtime(a ^ b),
        b ^ t ^ _xtime(b ^ c),
        c ^ t ^ _xtime(c ^ d),
        d ^ t ^ _xtime(d ^ a),
    )


def _inv_mix_single(a: int, b: int, c: int, d: int) -> Tuple[int, int, int, int]:
    """Inverse MixColumns for decryption."""
    u = _xtime(_xtime(a ^ c))
    v = _xtime(_xtime(b ^ d))
    return _mix_single(a ^ u, b ^ v, c ^ u, d ^ v)


def _key_expansion(key: bytes) -> list:
    """
    Expand 256-bit key into 15 round keys (60 words).
    Why: AES uses different subkeys each round to prevent slide attacks.
    """
    nk = 8  # Number of 32-bit words in key (256/32)
    nr = 14  # Number of rounds for AES-256
    w = []

    # Copy key into first nk words
    for i in range(nk):
        w.append(list(key[4*i:4*i+4]))

    for i in range(nk, 4 * (nr + 1)):
        temp = list(w[i - 1])
        if i % nk == 0:
            # RotWord + SubWord + Rcon
            temp = [SBOX[temp[1]], SBOX[temp[2]], SBOX[temp[3]], SBOX[temp[0]]]
            temp[0] ^= RCON[i // nk - 1]
        elif i % nk == 4:
            temp = [SBOX[b] for b in temp]
        w.append([w[i - nk][j] ^ temp[j] for j in range(4)])

    # Convert to round keys (each is 16 bytes / 4x4 state)
    round_keys = []
    for r in range(nr + 1):
        rk = []
        for c in range(4):
            rk.extend(w[r * 4 + c])
        round_keys.append(rk)

    return round_keys


def _add_round_key(state: list, rk: list) -> list:
    return [s ^ k for s, k in zip(state, rk)]


def _sub_bytes(state: list) -> list:
    return [SBOX[b] for b in state]


def _inv_sub_bytes(state: list) -> list:
    return [INV_SBOX[b] for b in state]


def _shift_rows(state: list) -> list:
    # State is column-major: state[row + 4*col]
    s = list(state)
    # Row 1: shift left by 1
    s[1], s[5], s[9], s[13] = s[5], s[9], s[13], s[1]
    # Row 2: shift left by 2
    s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
    # Row 3: shift left by 3
    s[3], s[7], s[11], s[15] = s[15], s[3], s[7], s[11]
    return s


def _inv_shift_rows(state: list) -> list:
    s = list(state)
    # Row 1: shift right by 1
    s[1], s[5], s[9], s[13] = s[13], s[1], s[5], s[9]
    # Row 2: shift right by 2
    s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
    # Row 3: shift right by 3
    s[3], s[7], s[11], s[15] = s[7], s[11], s[15], s[3]
    return s


def _mix_columns(state: list) -> list:
    s = list(state)
    for c in range(4):
        i = c * 4
        s[i], s[i+1], s[i+2], s[i+3] = _mix_single(s[i], s[i+1], s[i+2], s[i+3])
    return s


def _inv_mix_columns(state: list) -> list:
    s = list(state)
    for c in range(4):
        i = c * 4
        s[i], s[i+1], s[i+2], s[i+3] = _inv_mix_single(s[i], s[i+1], s[i+2], s[i+3])
    return s


def aes256_encrypt_block(block: bytes, round_keys: list) -> bytes:
    """Encrypt a single 16-byte block with AES-256 (14 rounds)."""
    state = list(block)
    state = _add_round_key(state, round_keys[0])

    for r in range(1, 14):
        state = _sub_bytes(state)
        state = _shift_rows(state)
        state = _mix_columns(state)
        state = _add_round_key(state, round_keys[r])

    # Final round (no MixColumns)
    state = _sub_bytes(state)
    state = _shift_rows(state)
    state = _add_round_key(state, round_keys[14])

    return bytes(state)


def aes256_decrypt_block(block: bytes, round_keys: list) -> bytes:
    """Decrypt a single 16-byte block with AES-256."""
    state = list(block)
    state = _add_round_key(state, round_keys[14])

    for r in range(13, 0, -1):
        state = _inv_shift_rows(state)
        state = _inv_sub_bytes(state)
        state = _add_round_key(state, round_keys[r])
        state = _inv_mix_columns(state)

    state = _inv_shift_rows(state)
    state = _inv_sub_bytes(state)
    state = _add_round_key(state, round_keys[0])

    return bytes(state)


# ---------------------------------------------------------------------------
# AES-256-CBC mode + PKCS7 padding
# ---------------------------------------------------------------------------

def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    """PKCS7 padding: always adds 1-16 bytes so total is multiple of block_size."""
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data: bytes) -> bytes:
    """Remove PKCS7 padding, with validation."""
    if not data:
        raise ValueError("Empty data")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 16:
        raise ValueError("Invalid padding")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid padding bytes  -- wrong password or corrupted file")
    return data[:-pad_len]


def aes256_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    """
    AES-256-CBC encryption.
    Why CBC: Each ciphertext block depends on the previous one, so identical
    plaintext blocks produce different ciphertext (unlike ECB).
    """
    round_keys = _key_expansion(key)
    padded = pkcs7_pad(plaintext)
    ciphertext = bytearray()
    prev_block = iv

    for i in range(0, len(padded), AES_BLOCK_SIZE):
        block = padded[i:i + AES_BLOCK_SIZE]
        # XOR with previous ciphertext block (or IV for first block)
        xored = bytes(a ^ b for a, b in zip(block, prev_block))
        encrypted = aes256_encrypt_block(xored, round_keys)
        ciphertext.extend(encrypted)
        prev_block = encrypted

    return bytes(ciphertext)


def aes256_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """AES-256-CBC decryption with PKCS7 unpadding."""
    if len(ciphertext) % AES_BLOCK_SIZE != 0:
        raise ValueError("Ciphertext length not multiple of block size")

    round_keys = _key_expansion(key)
    plaintext = bytearray()
    prev_block = iv

    for i in range(0, len(ciphertext), AES_BLOCK_SIZE):
        block = ciphertext[i:i + AES_BLOCK_SIZE]
        decrypted = aes256_decrypt_block(block, round_keys)
        xored = bytes(a ^ b for a, b in zip(decrypted, prev_block))
        plaintext.extend(xored)
        prev_block = block

    return pkcs7_unpad(bytes(plaintext))


# ---------------------------------------------------------------------------
# Key derivation
# ---------------------------------------------------------------------------

def derive_key(password: str, salt: bytes, key_size: int = 32) -> bytes:
    """
    Derive encryption key from password using PBKDF2-HMAC-SHA256.
    Why PBKDF2: Slows down brute-force attacks on the password by requiring
    many hash iterations. 100,000 iterations is OWASP minimum recommendation.
    """
    return hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt,
        PBKDF2_ITERATIONS,
        dklen=key_size,
    )


def compute_hmac(key: bytes, data: bytes) -> bytes:
    """Compute HMAC-SHA256 for integrity verification."""
    return hmac.new(key, data, hashlib.sha256).digest()


# ---------------------------------------------------------------------------
# File encryption/decryption (AES-256)
# ---------------------------------------------------------------------------

def encrypt_file_aes256(input_path: str, output_path: str, password: str) -> EncryptionResult:
    """
    Encrypt file with AES-256-CBC + HMAC-SHA256 integrity.
    File format: [magic][salt][iv][hmac][ciphertext]
    """
    start = time.perf_counter()

    try:
        with open(input_path, "rb") as f:
            plaintext = f.read()

        file_size = len(plaintext)
        salt = os.urandom(SALT_SIZE)
        iv = os.urandom(IV_SIZE)
        key = derive_key(password, salt)

        # Encrypt
        ciphertext = aes256_cbc_encrypt(plaintext, key, iv)

        # HMAC for integrity (covers salt + iv + ciphertext)
        hmac_key = derive_key(password + "_hmac", salt)
        mac = compute_hmac(hmac_key, salt + iv + ciphertext)

        # Write encrypted file
        with open(output_path, "wb") as f:
            f.write(AES_MAGIC)
            f.write(salt)
            f.write(iv)
            f.write(mac)
            f.write(ciphertext)

        elapsed = (time.perf_counter() - start) * 1000
        return EncryptionResult(
            mode="encrypt", algorithm="aes256", input_file=input_path,
            output_file=output_path, file_size_bytes=file_size,
            elapsed_ms=round(elapsed, 2), success=True,
            message=f"Encrypted {file_size:,} bytes -> {output_path}",
        )

    except Exception as e:
        elapsed = (time.perf_counter() - start) * 1000
        return EncryptionResult(
            mode="encrypt", algorithm="aes256", input_file=input_path,
            output_file=output_path, file_size_bytes=0,
            elapsed_ms=round(elapsed, 2), success=False,
            message=f"Encryption failed: {e}",
        )


def decrypt_file_aes256(input_path: str, output_path: str, password: str) -> EncryptionResult:
    """Decrypt AES-256-CBC encrypted file with HMAC verification."""
    start = time.perf_counter()

    try:
        with open(input_path, "rb") as f:
            data = f.read()

        # Parse header
        header_size = len(AES_MAGIC) + SALT_SIZE + IV_SIZE + HMAC_SIZE
        if len(data) < header_size:
            raise ValueError("File too small  -- not a valid encrypted file")

        magic = data[:len(AES_MAGIC)]
        if magic != AES_MAGIC:
            raise ValueError(f"Invalid magic bytes  -- expected AES256v1 encrypted file")

        offset = len(AES_MAGIC)
        salt = data[offset:offset + SALT_SIZE]
        offset += SALT_SIZE
        iv = data[offset:offset + IV_SIZE]
        offset += IV_SIZE
        stored_mac = data[offset:offset + HMAC_SIZE]
        offset += HMAC_SIZE
        ciphertext = data[offset:]

        # Verify HMAC first (authenticate before decrypt)
        key = derive_key(password, salt)
        hmac_key = derive_key(password + "_hmac", salt)
        expected_mac = compute_hmac(hmac_key, salt + iv + ciphertext)

        if not hmac.compare_digest(stored_mac, expected_mac):
            raise ValueError("HMAC verification failed  -- wrong password or tampered file")

        # Decrypt
        plaintext = aes256_cbc_decrypt(ciphertext, key, iv)

        with open(output_path, "wb") as f:
            f.write(plaintext)

        elapsed = (time.perf_counter() - start) * 1000
        return EncryptionResult(
            mode="decrypt", algorithm="aes256", input_file=input_path,
            output_file=output_path, file_size_bytes=len(plaintext),
            elapsed_ms=round(elapsed, 2), success=True,
            message=f"Decrypted -> {output_path} ({len(plaintext):,} bytes)",
        )

    except Exception as e:
        elapsed = (time.perf_counter() - start) * 1000
        return EncryptionResult(
            mode="decrypt", algorithm="aes256", input_file=input_path,
            output_file=output_path, file_size_bytes=0,
            elapsed_ms=round(elapsed, 2), success=False,
            message=f"Decryption failed: {e}",
        )


# ---------------------------------------------------------------------------
# Fernet-like implementation (AES-128-CBC + HMAC-SHA256)
# ---------------------------------------------------------------------------
# Why "Fernet-like": We implement the Fernet spec without the `cryptography`
# library dependency. Fernet = Version || Timestamp || IV || Ciphertext || HMAC

def encrypt_file_fernet(input_path: str, output_path: str, password: str) -> EncryptionResult:
    """
    Encrypt file using Fernet-like authenticated encryption.
    Why Fernet: Provides authenticated encryption (confidentiality + integrity)
    in a single operation. Simpler API than raw AES + HMAC.
    """
    start = time.perf_counter()

    try:
        with open(input_path, "rb") as f:
            plaintext = f.read()

        file_size = len(plaintext)
        salt = os.urandom(SALT_SIZE)

        # Fernet uses 32 bytes: 16 for signing (HMAC), 16 for encryption (AES-128)
        key_material = derive_key(password, salt, key_size=32)
        signing_key = key_material[:16]
        encryption_key = key_material[16:]

        # Pad the encryption key to 32 bytes for AES-256
        # (Our impl is AES-256; we derive a 32-byte encryption key separately)
        enc_key_full = derive_key(password + "_enc", salt, key_size=32)

        iv = os.urandom(IV_SIZE)
        timestamp = struct.pack(">Q", int(time.time()))

        # Encrypt with AES-256-CBC
        ciphertext = aes256_cbc_encrypt(plaintext, enc_key_full, iv)

        # Build token: version(1) || timestamp(8) || iv(16) || ciphertext
        version = b'\x80'
        token_body = version + timestamp + iv + ciphertext

        # HMAC over entire token body
        mac = hmac.new(signing_key, token_body, hashlib.sha256).digest()

        # Write: magic || salt || token_body || hmac
        with open(output_path, "wb") as f:
            f.write(FERNET_MAGIC)
            f.write(salt)
            f.write(token_body)
            f.write(mac)

        elapsed = (time.perf_counter() - start) * 1000
        return EncryptionResult(
            mode="encrypt", algorithm="fernet", input_file=input_path,
            output_file=output_path, file_size_bytes=file_size,
            elapsed_ms=round(elapsed, 2), success=True,
            message=f"Encrypted (Fernet) {file_size:,} bytes -> {output_path}",
        )

    except Exception as e:
        elapsed = (time.perf_counter() - start) * 1000
        return EncryptionResult(
            mode="encrypt", algorithm="fernet", input_file=input_path,
            output_file=output_path, file_size_bytes=0,
            elapsed_ms=round(elapsed, 2), success=False,
            message=f"Encryption failed: {e}",
        )


def decrypt_file_fernet(input_path: str, output_path: str, password: str) -> EncryptionResult:
    """Decrypt Fernet-encrypted file."""
    start = time.perf_counter()

    try:
        with open(input_path, "rb") as f:
            data = f.read()

        magic = data[:len(FERNET_MAGIC)]
        if magic != FERNET_MAGIC:
            raise ValueError("Not a Fernet-encrypted file")

        offset = len(FERNET_MAGIC)
        salt = data[offset:offset + SALT_SIZE]
        offset += SALT_SIZE

        # Token body is everything except magic, salt, and trailing HMAC
        token_body = data[offset:-HMAC_SIZE]
        stored_mac = data[-HMAC_SIZE:]

        # Derive keys
        key_material = derive_key(password, salt, key_size=32)
        signing_key = key_material[:16]
        enc_key_full = derive_key(password + "_enc", salt, key_size=32)

        # Verify HMAC
        expected_mac = hmac.new(signing_key, token_body, hashlib.sha256).digest()
        if not hmac.compare_digest(stored_mac, expected_mac):
            raise ValueError("HMAC verification failed  -- wrong password or tampered file")

        # Parse token body
        version = token_body[0:1]
        timestamp = struct.unpack(">Q", token_body[1:9])[0]
        iv = token_body[9:25]
        ciphertext = token_body[25:]

        # Decrypt
        plaintext = aes256_cbc_decrypt(ciphertext, enc_key_full, iv)

        with open(output_path, "wb") as f:
            f.write(plaintext)

        elapsed = (time.perf_counter() - start) * 1000
        return EncryptionResult(
            mode="decrypt", algorithm="fernet", input_file=input_path,
            output_file=output_path, file_size_bytes=len(plaintext),
            elapsed_ms=round(elapsed, 2), success=True,
            message=f"Decrypted (Fernet) -> {output_path} ({len(plaintext):,} bytes)",
        )

    except Exception as e:
        elapsed = (time.perf_counter() - start) * 1000
        return EncryptionResult(
            mode="decrypt", algorithm="fernet", input_file=input_path,
            output_file=output_path, file_size_bytes=0,
            elapsed_ms=round(elapsed, 2), success=False,
            message=f"Decryption failed: {e}",
        )


# ---------------------------------------------------------------------------
# Key generation
# ---------------------------------------------------------------------------

def generate_key(algorithm: str) -> EncryptionResult:
    """Generate a random encryption key."""
    if algorithm == "aes256":
        key = os.urandom(32)
        key_hex = key.hex()
        msg = f"AES-256 key (hex): {key_hex}"
    else:  # fernet
        key = os.urandom(32)
        key_hex = key.hex()
        msg = f"Fernet key (hex): {key_hex}"

    return EncryptionResult(
        mode="genkey", algorithm=algorithm, input_file="",
        output_file="", file_size_bytes=0, elapsed_ms=0,
        success=True, message=msg, key_hex=key_hex,
    )


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_report(result: EncryptionResult) -> None:
    print("=== File Encryption & Decryption Tool ===\n")

    status = "OK SUCCESS" if result.success else "FAIL FAILED"
    print(f"  Status    : {status}")
    print(f"  Mode      : {result.mode.upper()}")
    print(f"  Algorithm : {result.algorithm.upper()}")

    if result.mode == "genkey":
        print(f"\n  Generated Key: {result.key_hex}")
        print(f"\n  [!] Store this key securely! Anyone with this key can decrypt your files.")
    else:
        print(f"  Input     : {result.input_file}")
        print(f"  Output    : {result.output_file}")
        print(f"  Size      : {result.file_size_bytes:,} bytes")
        print(f"  Time      : {result.elapsed_ms:.1f} ms")

    print(f"\n  {result.message}")

    print("\n  Security Notes:")
    print("    - AES-256 is approved for TOP SECRET by NSA (Suite B)")
    print("    - PBKDF2 with 100,000 iterations slows password brute-force")
    print("    - HMAC-SHA256 provides integrity  -- detects tampering")
    print("    - CBC mode requires unique IV per encryption (generated randomly)")
    print("    - For production: use the `cryptography` library (side-channel resistant)")
    print("    - Best practice: Argon2id for key derivation in new systems")
    print()
    print("  Limitations:")
    print("    - Pure-Python AES: correct but not side-channel resistant")
    print("    - Entire file loaded into memory (large files may cause issues)")
    print("    - No folder encryption  -- process files individually")
    print("    - Password strength directly affects security")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Encrypt/decrypt files using AES-256 or Fernet",
    )
    parser.add_argument("--mode", required=True,
                        choices=["encrypt", "decrypt", "genkey"],
                        help="Operation mode")
    parser.add_argument("--algorithm", default="aes256",
                        choices=["aes256", "fernet"],
                        help="Encryption algorithm (default: aes256)")
    parser.add_argument("--file", help="Input file path")
    parser.add_argument("--output", help="Output file path (default: input + .enc / - .enc)")
    parser.add_argument("--password", help="Encryption password")
    parser.add_argument("--output-json", help="Write JSON report to file")

    args = parser.parse_args()

    if args.mode == "genkey":
        result = generate_key(args.algorithm)
    else:
        if not args.file:
            parser.error("--file is required for encrypt/decrypt")
        if not args.password:
            parser.error("--password is required for encrypt/decrypt")

        # Determine output path
        if args.output:
            output_path = args.output
        elif args.mode == "encrypt":
            output_path = args.file + ".enc"
        else:
            if args.file.endswith(".enc"):
                output_path = args.file[:-4]
            else:
                output_path = args.file + ".dec"

        if args.algorithm == "aes256":
            if args.mode == "encrypt":
                result = encrypt_file_aes256(args.file, output_path, args.password)
            else:
                result = decrypt_file_aes256(args.file, output_path, args.password)
        else:  # fernet
            if args.mode == "encrypt":
                result = encrypt_file_fernet(args.file, output_path, args.password)
            else:
                result = decrypt_file_fernet(args.file, output_path, args.password)

    print_report(result)

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(asdict(result), f, indent=2)
        print(f"\n  JSON report written to {args.output_json}")


if __name__ == "__main__":
    main()
