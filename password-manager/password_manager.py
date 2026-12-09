"""
Encrypted Password Manager (v2)
======================================================
A local, single-file, authenticated-encrypted password vault with health
auditing, breach checking (k-anonymity), TOTP storage and v1 migration.

Why this tool exists (security reasoning):
  Credential stuffing and password reuse remain top initial-access vectors.
  A vault makes unique random passwords practical -- but only if the vault
  itself is built right. v1 of this tool had classic mistakes worth learning from:
    - the SAME key encrypted and MACed every field (key separation violated)
    - fields were not bound to their row, so an attacker with file access could
      swap the encrypted password of bank.com into a row they control
    - service names, counts and timestamps were stored in PLAINTEXT
    - PBKDF2 at 150k (OWASP 2023+: 600k) and the master password on the CLI
  v2 encrypts the whole vault as one blob (nothing leaks but its size), uses
  scrypt + HKDF key separation, authenticates the header as AAD, and writes
  atomically with 0600 permissions plus a one-generation backup.

Features:
  - Whole-vault AEAD: AES-256-GCM (if `cryptography` installed) or
    HMAC-SHA256-CTR + HMAC-SHA256 encrypt-then-MAC (stdlib)
  - scrypt (N=2^17, r=8, p=1) master-key derivation; change-master re-encrypts
  - Entries: service, url, username, password, notes, tags, TOTP secret,
    password history (last 5), timestamps
  - Passwords masked unless --show; generate with CSPRNG (chars or passphrase)
  - health: weak, short, reused, stale (>365 d), and --hibp breach check via
    the Pwned Passwords range API (only 5 hex chars of SHA-1 leave the machine)
  - totp: print current code for an entry's TOTP secret (RFC 6238)
  - import CSV from Bitwarden / Chrome / Firefox / 1Password / generic exports
  - export: encrypted copy (default) or plaintext CSV only with --plaintext
  - migrate: convert a v1 SQLite vault into v2

Usage:
  python password_manager.py --vault my.vault init
  python password_manager.py --vault my.vault add --service github.com --username me --generate
  python password_manager.py --vault my.vault get --service github --show
  python password_manager.py --vault my.vault list
  python password_manager.py --vault my.vault update --service github.com --generate
  python password_manager.py --vault my.vault health --hibp
  python password_manager.py --vault my.vault totp --service github.com
  python password_manager.py --vault my.vault import --file bitwarden.csv
  python password_manager.py --vault my.vault export --file backup.vault
  python password_manager.py --vault my.vault change-master
  python password_manager.py --vault new.vault migrate --from old_v1.db
  (master password: prompt, or PM_MASTER_PASSWORD env var for automation)

Limitations:
  - No clipboard integration / auto-type; --show prints to the terminal
  - Decrypted entries live in Python memory (strings can't be wiped)
  - No sync, sharing, or hardware-key unlock; single-user, single-process
    (concurrent writers: last one wins)
  - The stdlib cipher is a sound PRF-CTR + HMAC construction but is not a
    standardised AEAD; install `cryptography` to get AES-256-GCM
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import hmac
import json
import math
import os
import secrets
import shutil
import sqlite3
import string
import struct
import sys
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from getpass import getpass
from typing import Dict, List, Optional, Tuple

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore
except ImportError:  # pragma: no cover
    AESGCM = None

FORMAT = "secvault"
VERSION = 2
SCRYPT = {"ln": 17, "r": 8, "p": 1}
HISTORY = 5
STALE_DAYS = 365


# ---------------------------------------------------------------------------
# Crypto
# ---------------------------------------------------------------------------
def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s)


def hkdf(ikm: bytes, salt: bytes, info: bytes, n: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out, i = out + t, i + 1
    return out[:n]


def derive_master(password: str, kdf: dict) -> bytes:
    ln, r, p = int(kdf["ln"]), int(kdf["r"]), int(kdf["p"])
    if ln > 22 or r > 32 or p > 16:
        raise ValueError("Refusing unreasonable KDF parameters in vault header")
    return hashlib.scrypt(password.encode("utf-8"), salt=b64d(kdf["salt"]), n=1 << ln, r=r, p=p,
                          maxmem=128 * r * (1 << ln) + 64 * 1024 * 1024, dklen=32)


def _prf_ctr(key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(data), 32):
        ks = hmac.new(key, nonce + struct.pack(">Q", i // 32), hashlib.sha256).digest()
        out += bytes(a ^ b for a, b in zip(data[i:i + 32], ks))
    return bytes(out)


def _aad(header: dict) -> bytes:
    """Canonical header bytes. Why: authenticating the header stops downgrade
    attacks that edit KDF params or the cipher name."""
    return json.dumps({k: header[k] for k in ("format", "version", "kdf", "cipher", "nonce")},
                      sort_keys=True, separators=(",", ":")).encode()


def seal(master: bytes, header: dict, plaintext: bytes) -> dict:
    salt = b64d(header["kdf"]["salt"])
    header = dict(header)
    if header["cipher"] == "aes-256-gcm":
        nonce = secrets.token_bytes(12)
        header["nonce"] = b64e(nonce)
        ct = AESGCM(hkdf(master, salt, b"vault-enc")).encrypt(nonce, plaintext, _aad(header))
        header["ct"] = b64e(ct)
    else:
        nonce = secrets.token_bytes(16)
        header["nonce"] = b64e(nonce)
        ct = _prf_ctr(hkdf(master, salt, b"vault-enc"), nonce, plaintext)
        tag = hmac.new(hkdf(master, salt, b"vault-mac"), _aad(header) + ct, hashlib.sha256).digest()
        header["ct"], header["tag"] = b64e(ct), b64e(tag)
    return header


def unseal(master: bytes, header: dict) -> bytes:
    salt = b64d(header["kdf"]["salt"])
    ct = b64d(header["ct"])
    if header["cipher"] == "aes-256-gcm":
        if AESGCM is None:
            raise ValueError("Vault uses AES-256-GCM; install `cryptography` to open it")
        try:
            return AESGCM(hkdf(master, salt, b"vault-enc")).decrypt(b64d(header["nonce"]), ct, _aad(header))
        except Exception:
            raise ValueError("Wrong master password or vault has been modified")
    if header["cipher"] != "hmac-sha256-ctr":
        raise ValueError(f"Unknown cipher {header['cipher']}")
    tag = hmac.new(hkdf(master, salt, b"vault-mac"), _aad(header) + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, b64d(header.get("tag", ""))):
        raise ValueError("Wrong master password or vault has been modified")
    return _prf_ctr(hkdf(master, salt, b"vault-enc"), b64d(header["nonce"]), ct)


# ---------------------------------------------------------------------------
# Password generation & strength
# ---------------------------------------------------------------------------
WORDS = ("acid aged also area army away baby back ball band bank base bath bear beat bell belt best "
         "bird blow blue boat body bomb bond bone book boom boot born boss both bowl bulk burn bush "
         "busy cake call calm camp card care cart case cash cast cell chat chip city clay club coal "
         "coat code cold comb cook cool cope copy cord core corn cost crew crop dark data dawn deal "
         "dear debt deck deep deer desk dial diet dirt dish dock door dose down draw drop drum duck "
         "dust duty earn ease east echo edge else even ever exit face fact fair fall farm fast fate "
         "fear feed feel file film find fine fire firm fish flag flat flow folk food foot fork form "
         "fort four free frog fuel full fund gain game gate gear gift girl glad glow goal gold golf "
         "good gown grab gray grid grip grow gulf hair half hall hand hang hard harm hate have head "
         "heal heat held help herb hero hide high hill hint hire hold hole holy home hope horn host "
         "hour huge hunt idea inch iron item jazz join joke jump jury keen keep kick kind king kite "
         "knee knot lake lamp land lane last late lawn lead leaf lean left lens life lift lily lime "
         "line link lion list load loan lock loft logo long loop lord loud love luck lung mail main "
         "make mall many maple mark mask mass mate meal meat mild milk mill mind mine mint mode moon "
         "more moss most moth move much nail name navy near neck need nest news next nice nine node "
         "noon nose note oath oven over pace pack page pain pair palm park part pass past path peak "
         "pear pine pink pipe plan play plot plug poem pole pond pool pork port pose post pour pray "
         "pull pump pure push quiz race rail rain rank rare rate read real rear rely rent rest rice "
         "rich ride ring rise risk road rock role roll roof room root rope rose ruby rule rush safe "
         "sage sail salt sand save seal seat seed seek self sell send ship shoe shop shot show side "
         "sign silk sing site size skin slip slow snow soap sock soft soil song soup spin spot star "
         "stay stem step stir suit swan tail tale talk tank tape task team tent term test text tide "
         "tile time tiny tone tool tour town tray tree trip tube tune turn twin type unit vast verb "
         "view vine vote wage wait wake walk wall want warm wash wave weak wear week well west whip "
         "wide wild wind wine wing wire wise wish wolf wood wool word work yard yarn year yoga zero zone").split()


def generate_password(length: int = 20, passphrase_words: int = 0) -> str:
    if passphrase_words:
        return "-".join(secrets.choice(WORDS) for _ in range(passphrase_words))
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*-_=+?"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        # Why: many sites still demand each class; rejection sampling keeps it uniform.
        if (any(c.islower() for c in pw) and any(c.isupper() for c in pw)
                and any(c.isdigit() for c in pw) and any(c in "!@#$%^&*-_=+?" for c in pw)):
            return pw


COMMON = {"password", "123456", "123456789", "qwerty", "abc123", "password1", "111111", "iloveyou",
          "admin", "welcome", "letmein", "monkey", "dragon", "hunter2", "passw0rd", "p@ssw0rd",
          "changeme", "trustno1", "football", "baseball", "superman", "qwerty123", "1q2w3e4r"}


def strength(pw: str) -> Tuple[int, str]:
    """Rough bits estimate with pattern penalties (not zxcvbn-grade)."""
    if pw.lower() in COMMON:
        return 0, "BREACHED-COMMON"
    pool = sum(n for cond, n in ((any(c.islower() for c in pw), 26), (any(c.isupper() for c in pw), 26),
                                 (any(c.isdigit() for c in pw), 10), (any(not c.isalnum() for c in pw), 32)) if cond)
    bits = len(pw) * math.log2(max(pool, 2))
    if len(set(pw)) < len(pw) / 2:
        bits *= 0.6          # heavy repetition
    if pw[:1].isupper() and pw[1:].rstrip("0123456789!").isalpha():
        bits *= 0.5          # "Word123!" pattern
    bits = int(bits)
    return bits, "VERY STRONG" if bits >= 100 else "STRONG" if bits >= 70 else "MODERATE" if bits >= 45 else "WEAK"


def hibp_count(pw: str, timeout: float = 10) -> int:
    """Pwned Passwords range API (k-anonymity): only the first 5 hex chars of
    SHA-1(pw) are sent. Add-Padding hides the true response size."""
    h = hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()
    req = urllib.request.Request(f"https://api.pwnedpasswords.com/range/{h[:5]}",
                                 headers={"Add-Padding": "true", "User-Agent": "security-tools-pm"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        for line in r.read().decode().splitlines():
            suf, _, cnt = line.partition(":")
            if suf == h[5:]:
                return int(cnt)
    return 0


def totp_now(secret_b32: str, period: int = 30, digits: int = 6) -> Tuple[str, int]:
    key = base64.b32decode(secret_b32.replace(" ", "").upper() + "=" * (-len(secret_b32.replace(" ", "")) % 8))
    ctr = int(time.time()) // period
    mac = hmac.new(key, struct.pack(">Q", ctr), hashlib.sha1).digest()
    off = mac[-1] & 0xF
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 10 ** digits
    return str(code).zfill(digits), period - int(time.time()) % period


# ---------------------------------------------------------------------------
# Vault
# ---------------------------------------------------------------------------
def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Vault:
    def __init__(self, path: str):
        self.path = path
        self.master: Optional[bytes] = None
        self.header: Dict = {}
        self.data: Dict = {"entries": []}

    # -- persistence ----------------------------------------------------------
    def create(self, password: str, cipher: Optional[str] = None) -> None:
        if os.path.exists(self.path):
            raise FileExistsError(f"{self.path} already exists")
        self._new_header(password, cipher)
        self.data = {"entries": [], "created": _now()}
        self.save()

    def _new_header(self, password: str, cipher: Optional[str] = None) -> None:
        kdf = dict(SCRYPT, name="scrypt", salt=b64e(secrets.token_bytes(16)))
        self.header = {"format": FORMAT, "version": VERSION, "kdf": kdf,
                       "cipher": cipher or ("aes-256-gcm" if AESGCM else "hmac-sha256-ctr")}
        self.master = derive_master(password, kdf)

    def open(self, password: str) -> None:
        with open(self.path, encoding="utf-8") as f:
            try:
                self.header = json.load(f)
            except json.JSONDecodeError:
                raise ValueError("Not a v2 vault (for a v1 SQLite vault use the `migrate` action)")
        if self.header.get("format") != FORMAT:
            raise ValueError("Not a v2 vault (for a v1 SQLite vault use the `migrate` action)")
        self.master = derive_master(password, self.header["kdf"])
        self.data = json.loads(unseal(self.master, self.header).decode("utf-8"))

    def save(self, path: Optional[str] = None) -> None:
        path = path or self.path
        blob = seal(self.master, self.header, json.dumps(self.data, separators=(",", ":")).encode())
        tmp = f"{path}.tmp-{secrets.token_hex(4)}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(blob, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        if os.path.exists(path) and path == self.path:
            shutil.copy2(path, path + ".bak")       # one-generation backup
        os.replace(tmp, path)                        # Why: atomic -- a crash never leaves half a vault

    # -- entries ----------------------------------------------------------------
    @property
    def entries(self) -> List[Dict]:
        return self.data["entries"]

    def find(self, query: str) -> List[Dict]:
        q = query.lower()
        exact = [e for e in self.entries if e["service"].lower() == q]
        return exact or [e for e in self.entries
                         if q in e["service"].lower() or q in e.get("url", "").lower()
                         or q in e.get("username", "").lower() or q in ",".join(e.get("tags", [])).lower()]

    def add(self, service: str, username: str, password: str, **extra) -> Dict:
        e = {"id": str(uuid.uuid4()), "service": service, "username": username, "password": password,
             "url": extra.get("url") or "", "notes": extra.get("notes") or "",
             "tags": extra.get("tags") or [], "totp": extra.get("totp") or "",
             "history": [], "created": _now(), "updated": _now()}
        self.entries.append(e)
        return e

    def update_password(self, e: Dict, new: str) -> None:
        e["history"] = ([{"password": e["password"], "until": _now()}] + e.get("history", []))[:HISTORY]
        e["password"], e["updated"] = new, _now()


# ---------------------------------------------------------------------------
# v1 migration
# ---------------------------------------------------------------------------
def read_v1(path: str, password: str) -> List[Dict]:
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    meta = dict(conn.execute("SELECT key, value FROM vault_meta").fetchall())
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(meta["salt"]), 150_000, 32)

    def dec(s: Optional[str]) -> str:
        if not s:
            return ""
        raw = base64.b64decode(s)
        iv, ct, mac = raw[:16], raw[16:-16], raw[-16:]
        if not hmac.compare_digest(mac, hmac.new(key, iv + ct, hashlib.sha256).digest()[:16]):
            raise ValueError("Wrong master password for v1 vault")
        out = bytearray()
        for i in range(0, len(ct), 32):
            ks = hmac.new(key, iv + i.to_bytes(4, "big"), hashlib.sha256).digest()
            out += bytes(a ^ b for a, b in zip(ct[i:i + 32], ks))
        return out.decode()

    if dec(meta["verify"]) != "VAULT_VERIFIED":
        raise ValueError("Wrong master password for v1 vault")
    rows = conn.execute("SELECT service, username_enc, password_enc, notes_enc, created_at, updated_at "
                        "FROM credentials").fetchall()
    conn.close()
    return [{"service": s, "username": dec(u), "password": dec(p), "notes": dec(n), "created": c, "updated": up}
            for s, u, p, n, c, up in rows]


# ---------------------------------------------------------------------------
# CSV import (common exporter column names)
# ---------------------------------------------------------------------------
COLMAP = {"service": ("name", "title", "service", "account", "login_uri", "url"),
          "url": ("url", "login_uri", "website", "origin_url"),
          "username": ("username", "login_username", "user", "email", "login"),
          "password": ("password", "login_password", "pass"),
          "notes": ("notes", "note", "extra", "comments"),
          "totp": ("totp", "login_totp", "otpauth", "one-time password")}


def import_csv(v: Vault, path: str) -> int:
    n = 0
    with open(path, encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            low = {k.lower().strip(): (val or "").strip() for k, val in row.items() if k}
            get = {field: next((low[c] for c in cands if low.get(c)), "") for field, cands in COLMAP.items()}
            if not get["password"] and not get["username"]:
                continue
            tot = get["totp"]
            if tot.startswith("otpauth://") and "secret=" in tot:
                tot = tot.split("secret=")[1].split("&")[0]
            v.add(get["service"] or get["url"] or "(unnamed)", get["username"], get["password"],
                  url=get["url"], notes=get["notes"], totp=tot)
            n += 1
    return n


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def ask_master(args: argparse.Namespace, confirm: bool = False, prompt: str = "Master password") -> str:
    if getattr(args, "master_password", None):
        print("  [!] --master-password is visible in shell history/process list", file=sys.stderr)
        return args.master_password
    if os.environ.get("PM_MASTER_PASSWORD") and not confirm:
        return os.environ["PM_MASTER_PASSWORD"]
    pw = getpass(f"  {prompt}: ")
    if confirm:
        if len(pw) < 12:
            raise ValueError("Master password must be at least 12 characters (a 4+ word passphrase is ideal)")
        if getpass("  Confirm: ") != pw:
            raise ValueError("Passwords do not match")
    return pw


def mask(pw: str) -> str:
    return "*" * 8 + f" ({len(pw)} chars)"


def show_entry(e: Dict, reveal: bool) -> None:
    print(f"  [{e['service']}]  {e.get('url', '')}")
    print(f"    username : {e['username']}")
    print(f"    password : {e['password'] if reveal else mask(e['password'])}")
    if e.get("totp"):
        code, left = totp_now(e["totp"])
        print(f"    totp     : {code} ({left}s)")
    if e.get("notes"):
        print(f"    notes    : {e['notes']}")
    if e.get("tags"):
        print(f"    tags     : {', '.join(e['tags'])}")
    print(f"    updated  : {e['updated']}  history: {len(e.get('history', []))} previous")


def health(v: Vault, check_hibp: bool) -> List[Dict]:
    issues: List[Dict] = []
    by_pw: Dict[str, List[str]] = {}
    now = datetime.now(timezone.utc)
    for e in v.entries:
        pw = e["password"]
        by_pw.setdefault(hashlib.sha256(pw.encode()).hexdigest(), []).append(e["service"])
        bits, label = strength(pw)
        if label in ("WEAK", "BREACHED-COMMON"):
            issues.append({"service": e["service"], "severity": "HIGH", "issue": f"Weak password ({label}, ~{bits} bits)"})
        elif label == "MODERATE":
            issues.append({"service": e["service"], "severity": "MEDIUM", "issue": f"Moderate password (~{bits} bits)"})
        if len(pw) < 12:
            issues.append({"service": e["service"], "severity": "MEDIUM", "issue": f"Short password ({len(pw)} chars)"})
        try:
            age = (now - datetime.fromisoformat(e["updated"]).astimezone(timezone.utc)).days
            if age > STALE_DAYS:
                issues.append({"service": e["service"], "severity": "LOW", "issue": f"Not changed in {age} days"})
        except ValueError:
            pass
        if not e.get("totp"):
            issues.append({"service": e["service"], "severity": "INFO", "issue": "No TOTP stored (enable MFA/passkeys if the site supports it)"})
        if check_hibp and pw:
            try:
                c = hibp_count(pw)
                if c:
                    issues.append({"service": e["service"], "severity": "CRITICAL",
                                   "issue": f"Password appears {c:,} times in breach corpora (Pwned Passwords)"})
            except OSError as exc:
                issues.append({"service": e["service"], "severity": "INFO", "issue": f"HIBP check failed: {exc}"})
    for svcs in by_pw.values():
        if len(svcs) > 1:
            issues.append({"service": ", ".join(svcs), "severity": "CRITICAL",
                           "issue": f"Same password reused on {len(svcs)} entries (one breach exposes all)"})
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    return sorted(issues, key=lambda i: order[i["severity"]])


def main() -> None:
    ap = argparse.ArgumentParser(description="Encrypted single-file password vault (v2)")
    ap.add_argument("--vault", required=True, help="Vault file path")
    ap.add_argument("--master-password", help=argparse.SUPPRESS)   # discouraged; kept for scripting
    sub = ap.add_subparsers(dest="action", required=True)
    sub.add_parser("init").add_argument("--cipher", choices=["aes-256-gcm", "hmac-sha256-ctr"])
    for name in ("add", "update"):
        p = sub.add_parser(name)
        p.add_argument("--service", required=True)
        p.add_argument("--username", default="")
        p.add_argument("--url", default="")
        p.add_argument("--notes")
        p.add_argument("--tags", help="comma-separated")
        p.add_argument("--totp", help="Base32 TOTP secret or otpauth:// URI")
        p.add_argument("--generate", action="store_true")
        p.add_argument("--length", type=int, default=20)
        p.add_argument("--words", type=int, default=0, help="Generate an N-word passphrase instead")
    p = sub.add_parser("get"); p.add_argument("--service", required=True); p.add_argument("--show", action="store_true")
    sub.add_parser("list")
    p = sub.add_parser("search"); p.add_argument("--query", required=True)
    p = sub.add_parser("delete"); p.add_argument("--service", required=True); p.add_argument("--yes", action="store_true")
    p = sub.add_parser("totp"); p.add_argument("--service", required=True)
    p = sub.add_parser("health"); p.add_argument("--hibp", action="store_true", help="Check Pwned Passwords (k-anonymity)")
    p.add_argument("--output-json")
    p = sub.add_parser("generate"); p.add_argument("--length", type=int, default=20); p.add_argument("--words", type=int, default=0)
    p = sub.add_parser("import"); p.add_argument("--file", required=True)
    p = sub.add_parser("export"); p.add_argument("--file", required=True)
    p.add_argument("--plaintext", action="store_true", help="Write a PLAINTEXT CSV (dangerous)")
    sub.add_parser("change-master")
    p = sub.add_parser("migrate"); p.add_argument("--from", dest="src", required=True, help="v1 SQLite vault")
    a = ap.parse_args()

    try:
        if a.action == "generate":
            pw = generate_password(a.length, a.words)
            print(f"  {pw}\n  strength: {strength(pw)[1]} (~{strength(pw)[0]} bits)")
            return
        v = Vault(a.vault)
        if a.action == "init":
            v.create(ask_master(a, confirm=True), a.cipher)
            print(f"  Vault created: {a.vault} ({v.header['cipher']}, scrypt N=2^{SCRYPT['ln']})")
            return
        if a.action == "migrate":
            old_pw = ask_master(a, prompt="v1 master password")
            rows = read_v1(a.src, old_pw)
            v.create(old_pw if os.environ.get("PM_MASTER_PASSWORD") or a.master_password
                     else ask_master(a, confirm=True, prompt="New master password"))
            for r in rows:
                e = v.add(r["service"], r["username"], r["password"], notes=r["notes"])
                e["created"], e["updated"] = r["created"], r["updated"]
            v.save()
            print(f"  Migrated {len(rows)} entries from {a.src} -> {a.vault}")
            print(f"  Securely dispose of the v1 file: it stores service names in plaintext.")
            return

        v.open(ask_master(a))
        dirty = False
        if a.action in ("add", "update"):
            if a.generate:
                pw = generate_password(a.length, a.words)
            else:
                pw = getpass("  Password for entry (blank = generate): ") or generate_password(a.length, a.words)
            totp = a.totp or ""
            if totp.startswith("otpauth://"):
                totp = totp.split("secret=")[1].split("&")[0]
            if a.action == "add":
                if v.find(a.service) and any(e["service"].lower() == a.service.lower() and e["username"] == a.username
                                             for e in v.entries):
                    raise ValueError("Entry with that service+username exists; use update")
                v.add(a.service, a.username, pw, url=a.url, notes=a.notes,
                      tags=[t.strip() for t in (a.tags or "").split(",") if t.strip()], totp=totp)
                print(f"  Added {a.service} (strength {strength(pw)[1]})")
            else:
                hits = [e for e in v.entries if e["service"].lower() == a.service.lower()]
                if len(hits) != 1:
                    raise ValueError(f"{len(hits)} entries match exactly; specify the exact service name")
                v.update_password(hits[0], pw)
                if a.notes is not None:
                    hits[0]["notes"] = a.notes
                if totp:
                    hits[0]["totp"] = totp
                print(f"  Updated {a.service}; previous password kept in history")
            dirty = True
        elif a.action == "get":
            hits = v.find(a.service)
            if not hits:
                print("  No match")
            for e in hits:
                show_entry(e, a.show)
        elif a.action in ("list", "search"):
            items = v.entries if a.action == "list" else v.find(a.query)
            print(f"  {len(items)} entr{'y' if len(items) == 1 else 'ies'}")
            for e in sorted(items, key=lambda x: x["service"].lower()):
                print(f"    {e['service']:<30} {e['username']:<28} {'TOTP' if e.get('totp') else '':<5} {e['updated'][:10]}")
        elif a.action == "delete":
            hits = [e for e in v.entries if e["service"].lower() == a.service.lower()]
            if not hits:
                raise ValueError("No exact match")
            if not a.yes and input(f"  Delete {len(hits)} entr(y/ies) for {a.service}? [y/N] ").lower() != "y":
                return
            v.data["entries"] = [e for e in v.entries if e not in hits]
            dirty = True
            print(f"  Deleted {len(hits)}")
        elif a.action == "totp":
            for e in v.find(a.service):
                if e.get("totp"):
                    code, left = totp_now(e["totp"])
                    print(f"  {e['service']}: {code}  ({left}s left)")
        elif a.action == "health":
            issues = health(v, a.hibp)
            print(f"  Vault health: {len(v.entries)} entries, {len([i for i in issues if i['severity'] != 'INFO'])} issue(s)")
            for i in issues:
                print(f"    [{i['severity']}] {i['service']}: {i['issue']}")
            if a.output_json:
                with open(a.output_json, "w", encoding="utf-8") as f:
                    json.dump(issues, f, indent=2)      # contains no passwords
        elif a.action == "import":
            n = import_csv(v, a.file)
            dirty = True
            print(f"  Imported {n} entries. Delete the CSV now -- it is plaintext.")
        elif a.action == "export":
            if a.plaintext:
                fd = os.open(a.file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", newline="", encoding="utf-8") as f:
                    w = csv.DictWriter(f, fieldnames=["name", "url", "username", "password", "notes", "totp"])
                    w.writeheader()
                    for e in v.entries:
                        w.writerow({"name": e["service"], "url": e.get("url", ""), "username": e["username"],
                                    "password": e["password"], "notes": e.get("notes", ""), "totp": e.get("totp", "")})
                print(f"  [!] PLAINTEXT export written to {a.file} -- delete it after use")
            else:
                v.save(a.file)
                print(f"  Encrypted copy written to {a.file} (same master password)")
        elif a.action == "change-master":
            new = ask_master(argparse.Namespace(master_password=None), confirm=True, prompt="New master password")
            v._new_header(new, v.header["cipher"])
            dirty = True
            print("  Master password changed; vault re-encrypted with a fresh salt")
        if dirty:
            v.save()
    except (ValueError, OSError, KeyError) as exc:
        print(f"  Error: {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()
