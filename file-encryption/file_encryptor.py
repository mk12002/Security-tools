"""
File Encryption & Decryption Tool (v2: streaming authenticated encryption)
======================================================
Encrypts files of any size with a modern, misuse-resistant design and still
decrypts files produced by v1 of this tool.

Why this tool exists (security reasoning):
  "Encrypt a file with a password" hides many sharp edges: weak/fast KDFs,
  reusing one key for encryption and MAC, unauthenticated headers, loading
  whole files into memory, releasing plaintext before it is authenticated,
  and chunked formats that let an attacker drop, reorder or truncate chunks.
  v2 follows the approach of age / libsodium secretstream / Tink's
  streaming AEAD (the "STREAM" construction, Hoang-Reyhanitabar-Rogaway-Vizar 2015).

Design (format "STENC v2"):
  - KDF: scrypt (N=2^17, r=8, p=1 -- OWASP) from a password, or a 256-bit raw
    key file. HKDF-SHA256 then derives independent encryption and MAC keys.
  - Cipher: AES-256-GCM when the `cryptography` package is installed,
    otherwise pure-Python AES-256-CTR + HMAC-SHA256 (encrypt-then-MAC).
  - STREAM: 64 KiB chunks; nonce = 7-byte random prefix || 32-bit counter ||
    last-chunk flag. Reordering, duplication and truncation all fail auth.
  - The entire header is authenticated data on every chunk (v1 left the magic
    and format fields unauthenticated).
  - Decryption writes to a temp file and only renames it into place after the
    final chunk verifies; on any failure the partial output is deleted.

Usage:
  python file_encryptor.py --mode encrypt --file secret.pdf           (prompts for password)
  python file_encryptor.py --mode decrypt --file secret.pdf.enc
  python file_encryptor.py --mode genkey  --keyfile my.key             (256-bit random key, 0600)
  python file_encryptor.py --mode encrypt --file db.sqlite --keyfile my.key
  python file_encryptor.py --mode info    --file secret.pdf.enc
  FILE_ENC_PASSWORD=... python file_encryptor.py --mode encrypt --file x   (non-interactive)

Limitations:
  - The pure-Python AES fallback is slow (~0.2-0.5 MB/s) and NOT constant-time;
    install `cryptography` for speed and side-channel resistance.
  - Files encrypted with the GCM backend need `cryptography` to decrypt.
  - Password-based encryption is only as strong as the password; prefer
    `--keyfile` or a 5+ word passphrase.
  - No public-key recipients, no file-name encryption, no secure deletion of
    the original (SSDs make reliable overwrite impossible anyway -- use
    full-disk encryption for that threat).
  - For real-world use prefer audited tools: age, GnuPG, or 7-Zip AES-256.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
import time
from dataclasses import asdict, dataclass
from typing import BinaryIO, Iterator, Optional, Tuple

try:  # optional fast, constant-time backend
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore
except ImportError:  # pragma: no cover
    AESGCM = None

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
MAGIC_V2 = b"STENC\x00v2"
AES_MAGIC_V1 = b"AES256v1"
FERNET_MAGIC_V1 = b"FERNET01"
KDF_SCRYPT, KDF_RAWKEY = 1, 2
CIPHER_GCM, CIPHER_CTR_HMAC = 1, 2
CIPHER_NAMES = {CIPHER_GCM: "AES-256-GCM", CIPHER_CTR_HMAC: "AES-256-CTR+HMAC-SHA256"}
SCRYPT_LN, SCRYPT_R, SCRYPT_P = 17, 8, 1
CHUNK = 64 * 1024
HEADER_LEN = 8 + 1 + 3 + 16 + 1 + 7 + 4
V1_PBKDF2_ITERATIONS = 100_000
SALT_SIZE = 16
IV_SIZE = 16
AES_BLOCK_SIZE = 16
HMAC_SIZE = 32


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


def aes256_ctr_xor(data: bytes, round_keys: list, iv16: bytes) -> bytes:
    """AES-CTR: keystream = E(K, IV + i). The low 32 bits of the IV are the block counter."""
    prefix, start = iv16[:12], struct.unpack(">I", iv16[12:])[0]
    out = bytearray(len(data))
    for i in range(0, len(data), 16):
        ks = aes256_encrypt_block(prefix + struct.pack(">I", (start + i // 16) & 0xFFFFFFFF), round_keys)
        blk = data[i:i + 16]
        out[i:i + len(blk)] = bytes(a ^ b for a, b in zip(blk, ks))
    return bytes(out)


# ---------------------------------------------------------------------------
# Key derivation
# ---------------------------------------------------------------------------
def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869. Why: one master secret -> independent keys per purpose."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def derive_master(kdf: int, salt: bytes, ln: int, r: int, p: int,
                  password: Optional[str], keyfile_key: Optional[bytes]) -> bytes:
    if kdf == KDF_RAWKEY:
        if keyfile_key is None:
            raise ValueError("File was encrypted with a key file; pass --keyfile")
        return keyfile_key
    if password is None:
        raise ValueError("Password required")
    if ln > 22 or r > 32 or p > 16:
        # Why: a hostile header could otherwise demand gigabytes of RAM / hours of CPU.
        raise ValueError("Refusing absurd scrypt parameters in header")
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=1 << ln, r=r, p=p,
                          maxmem=(128 * r * (1 << ln)) + 64 * 1024 * 1024, dklen=32)


def subkeys(master: bytes, salt: bytes) -> Tuple[bytes, bytes]:
    return (hkdf_sha256(master, salt, b"stenc-v2 encryption"),
            hkdf_sha256(master, salt, b"stenc-v2 authentication"))


# ---------------------------------------------------------------------------
# STENC v2 format
# ---------------------------------------------------------------------------
def build_header(kdf: int, salt: bytes, cipher: int, prefix: bytes) -> bytes:
    return (MAGIC_V2 + bytes([kdf, SCRYPT_LN, SCRYPT_R, SCRYPT_P]) + salt + bytes([cipher])
            + prefix + struct.pack(">I", CHUNK))


def parse_header(h: bytes) -> dict:
    if len(h) != HEADER_LEN or h[:8] != MAGIC_V2:
        raise ValueError("Not a STENC v2 file")
    return {"kdf": h[8], "ln": h[9], "r": h[10], "p": h[11], "salt": h[12:28],
            "cipher": h[28], "prefix": h[29:36], "chunk": struct.unpack(">I", h[36:40])[0]}


class ChunkCipher:
    def __init__(self, cipher: int, enc_key: bytes, mac_key: bytes, header: bytes, prefix: bytes):
        self.cipher, self.header, self.prefix = cipher, header, prefix
        self.mac_key = mac_key
        if cipher == CIPHER_GCM:
            if AESGCM is None:
                raise ValueError("File uses AES-256-GCM; install `cryptography` to decrypt it")
            self.gcm = AESGCM(enc_key)
            self.tag_len = 16
        elif cipher == CIPHER_CTR_HMAC:
            self.rk = _key_expansion(enc_key)
            self.tag_len = 32
        else:
            raise ValueError(f"Unknown cipher id {cipher}")

    def nonce(self, idx: int, last: bool) -> bytes:
        if idx >= 2 ** 32:
            raise ValueError("File too large for one nonce prefix")
        return self.prefix + struct.pack(">I", idx) + (b"\x01" if last else b"\x00")

    def seal(self, idx: int, last: bool, pt: bytes) -> bytes:
        n = self.nonce(idx, last)
        if self.cipher == CIPHER_GCM:
            return self.gcm.encrypt(n, pt, self.header)
        ct = aes256_ctr_xor(pt, self.rk, n + b"\x00\x00\x00\x00")
        return ct + hmac.new(self.mac_key, self.header + n + ct, hashlib.sha256).digest()

    def open(self, idx: int, last: bool, blob: bytes) -> bytes:
        n = self.nonce(idx, last)
        if self.cipher == CIPHER_GCM:
            try:
                return self.gcm.decrypt(n, blob, self.header)
            except Exception:
                raise ValueError("Authentication failed (wrong key/password, or file modified/truncated)")
        ct, tag = blob[:-32], blob[-32:]
        if len(blob) < 32 or not hmac.compare_digest(
                tag, hmac.new(self.mac_key, self.header + n + ct, hashlib.sha256).digest()):
            raise ValueError("Authentication failed (wrong key/password, or file modified/truncated)")
        return aes256_ctr_xor(ct, self.rk, n + b"\x00\x00\x00\x00")


def _chunks_with_last(f: BinaryIO, size: int) -> Iterator[Tuple[bytes, bool]]:
    """Yield (chunk, is_last) using one-chunk lookahead. Always yields at least one chunk."""
    cur = f.read(size)
    while True:
        nxt = f.read(size)
        if not nxt:
            yield cur, True
            return
        yield cur, False
        cur = nxt


def encrypt_stream(src: BinaryIO, dst: BinaryIO, password: Optional[str], key: Optional[bytes],
                   cipher: int) -> int:
    salt, prefix = secrets.token_bytes(16), secrets.token_bytes(7)
    kdf = KDF_RAWKEY if key is not None else KDF_SCRYPT
    header = build_header(kdf, salt, cipher, prefix)
    enc_key, mac_key = subkeys(derive_master(kdf, salt, SCRYPT_LN, SCRYPT_R, SCRYPT_P, password, key), salt)
    cc = ChunkCipher(cipher, enc_key, mac_key, header, prefix)
    dst.write(header)
    total = 0
    for i, (chunk, last) in enumerate(_chunks_with_last(src, CHUNK)):
        dst.write(cc.seal(i, last, chunk))
        total += len(chunk)
    return total


def decrypt_stream(src: BinaryIO, dst: BinaryIO, password: Optional[str], key: Optional[bytes]) -> int:
    header = src.read(HEADER_LEN)
    h = parse_header(header)
    enc_key, mac_key = subkeys(derive_master(h["kdf"], h["salt"], h["ln"], h["r"], h["p"], password, key),
                               h["salt"])
    cc = ChunkCipher(h["cipher"], enc_key, mac_key, header, h["prefix"])
    total = 0
    for i, (blob, last) in enumerate(_chunks_with_last(src, h["chunk"] + cc.tag_len)):
        pt = cc.open(i, last, blob)
        dst.write(pt)
        total += len(pt)
    return total


# ---------------------------------------------------------------------------
# Legacy v1 decryption (read-only; v1 is no longer produced)
# ---------------------------------------------------------------------------
def _v1_key(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, V1_PBKDF2_ITERATIONS, 32)


def decrypt_v1(data: bytes, password: str) -> bytes:
    if data.startswith(AES_MAGIC_V1):
        o = len(AES_MAGIC_V1)
        salt, iv, mac, ct = data[o:o + 16], data[o + 16:o + 32], data[o + 32:o + 64], data[o + 64:]
        exp = hmac.new(_v1_key(password + "_hmac", salt), salt + iv + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, exp):
            raise ValueError("HMAC verification failed -- wrong password or tampered file")
        return aes256_cbc_decrypt(ct, _v1_key(password, salt), iv)
    if data.startswith(FERNET_MAGIC_V1):
        o = len(FERNET_MAGIC_V1)
        salt, body, mac = data[o:o + 16], data[o + 16:-32], data[-32:]
        if not hmac.compare_digest(mac, hmac.new(_v1_key(password, salt)[:16], body, hashlib.sha256).digest()):
            raise ValueError("HMAC verification failed -- wrong password or tampered file")
        return aes256_cbc_decrypt(body[25:], _v1_key(password + "_enc", salt), body[9:25])
    raise ValueError("Unknown file format")


# ---------------------------------------------------------------------------
# File-level operations
# ---------------------------------------------------------------------------
def _atomic_write(out_path: str, force: bool):
    if os.path.exists(out_path) and not force:
        raise FileExistsError(f"{out_path} exists (use --force)")
    tmp = out_path + f".part-{secrets.token_hex(4)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    return tmp, os.fdopen(fd, "wb")


def encrypt_file(inp: str, out: str, password: Optional[str], key: Optional[bytes],
                 cipher: int, force: bool) -> EncryptionResult:
    t0 = time.perf_counter()
    tmp, dst = _atomic_write(out, force)
    try:
        with open(inp, "rb") as src, dst:
            n = encrypt_stream(src, dst, password, key, cipher)
        os.replace(tmp, out)
        return EncryptionResult("encrypt", CIPHER_NAMES[cipher], inp, out, n,
                                round((time.perf_counter() - t0) * 1000, 1), True,
                                f"Encrypted {n:,} bytes -> {out}")
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def decrypt_file(inp: str, out: str, password: Optional[str], key: Optional[bytes],
                 force: bool) -> EncryptionResult:
    t0 = time.perf_counter()
    with open(inp, "rb") as f:
        magic = f.read(8)
    tmp, dst = _atomic_write(out, force)
    try:
        with open(inp, "rb") as src, dst:
            if magic == MAGIC_V2:
                n = decrypt_stream(src, dst, password, key)
                src.seek(28)
                algo = CIPHER_NAMES.get(src.read(1)[0], "?")
                msg = f"Decrypted {n:,} bytes -> {out}"
            elif magic in (AES_MAGIC_V1, FERNET_MAGIC_V1):
                if password is None:
                    raise ValueError("v1 files need the password")
                pt = decrypt_v1(src.read(), password)
                dst.write(pt)
                n, algo = len(pt), "v1 AES-256-CBC (legacy)"
                msg = (f"Decrypted legacy v1 file ({n:,} bytes) -> {out}. "
                       "Re-encrypt it with v2: v1 used only 100k PBKDF2 iterations.")
            else:
                raise ValueError("Not a file produced by this tool")
        os.replace(tmp, out)
        return EncryptionResult("decrypt", algo, inp, out, n,
                                round((time.perf_counter() - t0) * 1000, 1), True, msg)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)   # Why: never leave unauthenticated plaintext behind
        raise


def file_info(path: str) -> dict:
    with open(path, "rb") as f:
        head = f.read(HEADER_LEN)
    if head[:8] == MAGIC_V2:
        h = parse_header(head)
        return {"format": "STENC v2", "cipher": CIPHER_NAMES.get(h["cipher"], "?"),
                "kdf": "scrypt" if h["kdf"] == KDF_SCRYPT else "raw 256-bit key file",
                "scrypt": f"N=2^{h['ln']}, r={h['r']}, p={h['p']}" if h["kdf"] == KDF_SCRYPT else None,
                "chunk_size": h["chunk"], "size_on_disk": os.path.getsize(path)}
    if head[:8] in (AES_MAGIC_V1, FERNET_MAGIC_V1):
        return {"format": f"v1 ({head[:8].decode()})", "kdf": "PBKDF2-SHA256 100k (WEAK: re-encrypt)",
                "cipher": "AES-256-CBC + HMAC-SHA256", "size_on_disk": os.path.getsize(path)}
    return {"format": "unknown"}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _read_keyfile(path: str) -> bytes:
    raw = open(path, "rb").read().strip()
    try:
        key = bytes.fromhex(raw.decode())
    except ValueError:
        key = raw
    if len(key) != 32:
        raise ValueError("Key file must contain 32 bytes (64 hex chars); create one with --mode genkey")
    return key


def _get_password(args: argparse.Namespace, confirm: bool) -> str:
    if args.password:
        print("  [!] --password is visible in shell history and the process list; prefer the prompt",
              file=sys.stderr)
        return args.password
    if args.password_file:
        return open(args.password_file, encoding="utf-8").readline().rstrip("\r\n")
    if os.environ.get("FILE_ENC_PASSWORD"):
        return os.environ["FILE_ENC_PASSWORD"]
    pw = getpass.getpass("  Password: ")
    if confirm:
        if getpass.getpass("  Confirm : ") != pw:
            raise ValueError("Passwords do not match")
        if len(pw) < 12:
            print("  [!] Short password: offline guessing is the only thing standing between an "
                  "attacker and this file. Use 4+ random words.", file=sys.stderr)
    return pw


def main() -> None:
    ap = argparse.ArgumentParser(description="Streaming authenticated file encryption (STENC v2)")
    ap.add_argument("--mode", required=True, choices=["encrypt", "decrypt", "genkey", "info"])
    ap.add_argument("--file", help="Input file")
    ap.add_argument("--output", help="Output path (default: <file>.enc / strip .enc)")
    ap.add_argument("--keyfile", help="Use a 256-bit key file instead of a password (genkey writes it)")
    ap.add_argument("--password", help="Discouraged; use the prompt, --password-file or FILE_ENC_PASSWORD")
    ap.add_argument("--password-file", help="Read password from first line of this file")
    ap.add_argument("--cipher", choices=["auto", "gcm", "ctr-hmac"], default="auto",
                    help="auto = GCM if `cryptography` is installed, else CTR+HMAC")
    ap.add_argument("--algorithm", help=argparse.SUPPRESS)   # accepted for v1 CLI compatibility
    ap.add_argument("--force", action="store_true", help="Overwrite output")
    ap.add_argument("--output-json", help="Write JSON result")
    a = ap.parse_args()

    try:
        if a.mode == "genkey":
            path = a.keyfile or a.output
            if not path:
                ap.error("--keyfile PATH required for genkey (keys are never printed)")
            if os.path.exists(path) and not a.force:
                raise FileExistsError(f"{path} exists (use --force)")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(secrets.token_hex(32) + "\n")
            print(f"  256-bit key written to {path} (mode 0600). Back it up: lose it and the data is gone.")
            return
        if not a.file:
            ap.error("--file required")
        if a.mode == "info":
            for k, v in file_info(a.file).items():
                if v is not None:
                    print(f"  {k:<13}: {v}")
            return

        key = _read_keyfile(a.keyfile) if a.keyfile else None
        if a.mode == "encrypt":
            cipher = {"gcm": CIPHER_GCM, "ctr-hmac": CIPHER_CTR_HMAC}.get(
                a.cipher, CIPHER_GCM if AESGCM else CIPHER_CTR_HMAC)
            if cipher == CIPHER_GCM and AESGCM is None:
                ap.error("--cipher gcm needs `pip install cryptography`")
            if cipher == CIPHER_CTR_HMAC and os.path.getsize(a.file) > 20 * 1024 * 1024:
                print("  [!] Pure-Python AES is slow for large files; `pip install cryptography` for GCM",
                      file=sys.stderr)
            pw = None if key else _get_password(a, confirm=True)
            res = encrypt_file(a.file, a.output or a.file + ".enc", pw, key, cipher, a.force)
        else:
            with open(a.file, "rb") as f:
                head = f.read(HEADER_LEN)
            needs_pw = not (head[:8] == MAGIC_V2 and head[8] == KDF_RAWKEY)
            pw = _get_password(a, confirm=False) if needs_pw else None
            default_out = a.file[:-4] if a.file.endswith(".enc") else a.file + ".dec"
            res = decrypt_file(a.file, a.output or default_out, pw, key, a.force)
    except (ValueError, OSError) as exc:
        print(f"  FAILED: {exc}")
        sys.exit(1)

    print(f"  [OK] {res.message}")
    print(f"       {res.algorithm}, {res.elapsed_ms:.0f} ms")
    if a.output_json:
        with open(a.output_json, "w", encoding="utf-8") as f:
            json.dump(asdict(res), f, indent=2)


if __name__ == "__main__":
    main()
