"""
Login System with MFA -- Reference Implementation (v2)
======================================================
A small but *correct* password + TOTP login system: registration, login,
MFA enrolment with confirmation, recovery codes, sessions and lockout.

Why this tool exists (security reasoning):
  Most real auth bugs are not in the crypto, they are in the glue: OTP
  attempts that don't count toward lockout (6 digits = 1M guesses), TOTP
  codes that can be replayed within their 30-90 s window, login responses
  that leak which usernames exist (message *or* timing), MFA switched on
  before the user proved they saved the secret, plaintext session tokens
  in the DB, and Flask's debug=True (remote code execution via the Werkzeug
  console). v1 of this demo had every one of those; v2 shows the fixes.

Features:
  - Self-describing password hashes: scrypt (N=2^17,r=8,p=1, OWASP) by default,
    PBKDF2-SHA256 600k, Argon2id if `argon2-cffi` is installed; transparent
    rehash-on-login when parameters are outdated (v1 hashes are migrated)
  - Optional server-side pepper (AUTH_PEPPER env var, HMAC before hashing)
  - NIST SP 800-63B-4 password policy: length (15+ single-factor), blocklist,
    context words; NO composition rules; Unicode NFKC normalisation
  - Username-enumeration resistance: identical message + dummy hash for unknown users
  - TOTP (RFC 6238) with +-1 step drift, REPLAY PROTECTION (last used step stored)
  - MFA enrolment is two-step (setup -> confirm with a valid code), then 10
    single-use recovery codes are issued (stored hashed)
  - Lockout counts BOTH password and OTP failures
  - TOTP secrets encrypted at rest (HMAC-CTR + HMAC tag, key from AUTH_ENC_KEY
    or a 0600 key file next to the DB)
  - Sessions: only SHA-256(token) is stored; absolute + idle timeout; logout revokes
  - Auth event log (for SIEM-style review)
  - Optional Flask API bound to 127.0.0.1 with debug OFF and secure cookies

Usage:
  python login_mfa_demo.py --mode demo
  python login_mfa_demo.py --mode register  --username alice          (password via prompt)
  python login_mfa_demo.py --mode setup-mfa --username alice
  python login_mfa_demo.py --mode confirm-mfa --username alice --otp 123456
  python login_mfa_demo.py --mode login --username alice --otp 123456
  python login_mfa_demo.py --mode login --username alice --recovery-code abcd-efgh-ijkl
  python login_mfa_demo.py --mode whoami --token <session-token>
  python login_mfa_demo.py --mode logout --token <session-token>
  python login_mfa_demo.py --mode events
  python login_mfa_demo.py --mode web --port 5000        (requires Flask)

Limitations:
  - SQLite, single process; lockout is per-account only (no per-IP/global
    throttling -- combine with a rate limiter / WAF in real systems)
  - Account lockout itself enables a DoS on known usernames; production systems
    prefer progressive delays + risk signals
  - The at-rest encryption is a teaching construction; use a KMS/HSM-held key
    and a vetted AEAD (AES-GCM / ChaCha20-Poly1305) in production
  - TOTP is phishable (real-time relay); passkeys/WebAuthn are phishing-resistant
    and are what NIST 800-63B-4 and CISA recommend for high-value accounts
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import struct
import sys
import time
import unicodedata
from dataclasses import asdict, dataclass, field
from getpass import getpass
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote

# ---------------------------------------------------------------------------
# Parameters
# ---------------------------------------------------------------------------
SCRYPT_LN, SCRYPT_R, SCRYPT_P = 17, 8, 1          # OWASP Password Storage Cheat Sheet
PBKDF2_ITERS = 600_000                              # OWASP for PBKDF2-HMAC-SHA256
MIN_LEN_SINGLE_FACTOR = 15                          # NIST SP 800-63B-4 s3.1.1.2
MIN_LEN_WITH_MFA = 8
MAX_LEN = 128
LOCKOUT_THRESHOLD = 5
LOCKOUT_SECONDS = 300
TOTP_DIGITS, TOTP_PERIOD, TOTP_WINDOW = 6, 30, 1
SESSION_ABSOLUTE = 8 * 3600
SESSION_IDLE = 30 * 60
RECOVERY_CODES = 10

COMMON_PASSWORDS = {
    "password", "123456", "123456789", "12345678", "qwerty", "abc123", "password1",
    "111111", "iloveyou", "admin", "welcome", "letmein", "monkey", "dragon",
    "football", "baseball", "sunshine", "princess", "trustno1", "passw0rd",
    "qwertyuiop", "1q2w3e4r", "zaq12wsx", "superman", "master", "hello123",
    "password123", "changeme", "p@ssw0rd", "qwerty123", "welcome1", "admin123",
    "correcthorsebatterystaple", "passwordpassword", "123456789012345",
}


# ---------------------------------------------------------------------------
# Password hashing (self-describing, upgradeable)
# ---------------------------------------------------------------------------
def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode().rstrip("=")


def _unb64(s: str) -> bytes:
    return base64.b64decode(s + "=" * (-len(s) % 4))


def _prepare(password: str) -> bytes:
    """NFKC-normalise (NIST 800-63B-4) and apply optional pepper."""
    pw = unicodedata.normalize("NFKC", password).encode("utf-8")
    pepper = os.environ.get("AUTH_PEPPER")
    if pepper:
        # Why: a pepper kept outside the DB means a DB-only leak can't be cracked offline.
        pw = hmac.new(pepper.encode(), pw, hashlib.sha256).digest()
    return pw


try:  # optional
    from argon2 import PasswordHasher as _Argon2  # type: ignore
    from argon2.exceptions import VerifyMismatchError as _A2Mismatch  # type: ignore
    _argon2 = _Argon2()   # library defaults follow RFC 9106 recommendations
except ImportError:      # pragma: no cover
    _argon2 = None


def hash_password(password: str, algo: str = "scrypt") -> str:
    pw = _prepare(password)
    if algo == "argon2id" and _argon2:
        return _argon2.hash(pw)
    salt = secrets.token_bytes(16)
    if algo == "pbkdf2":
        dk = hashlib.pbkdf2_hmac("sha256", pw, salt, PBKDF2_ITERS)
        return f"$pbkdf2-sha256${PBKDF2_ITERS}${_b64(salt)}${_b64(dk)}"
    dk = hashlib.scrypt(pw, salt=salt, n=1 << SCRYPT_LN, r=SCRYPT_R, p=SCRYPT_P,
                        maxmem=256 * 1024 * 1024, dklen=32)
    return f"$scrypt$ln={SCRYPT_LN},r={SCRYPT_R},p={SCRYPT_P}${_b64(salt)}${_b64(dk)}"


def verify_password(password: str, stored: str) -> Tuple[bool, bool]:
    """Return (ok, needs_rehash)."""
    pw = _prepare(password)
    try:
        if stored.startswith("$argon2"):
            if not _argon2:
                return False, False
            try:
                _argon2.verify(stored, pw)
                return True, _argon2.check_needs_rehash(stored)
            except _A2Mismatch:
                return False, False
        _, scheme, params, salt_s, dk_s = stored.split("$")
        salt, dk = _unb64(salt_s), _unb64(dk_s)
        if scheme == "scrypt":
            p = dict(kv.split("=") for kv in params.split(","))
            calc = hashlib.scrypt(pw, salt=salt, n=1 << int(p["ln"]), r=int(p["r"]), p=int(p["p"]),
                                  maxmem=256 * 1024 * 1024, dklen=len(dk))
            weak = int(p["ln"]) < SCRYPT_LN
        elif scheme == "pbkdf2-sha256":
            calc = hashlib.pbkdf2_hmac("sha256", pw, salt, int(params), len(dk))
            weak = int(params) < PBKDF2_ITERS
        elif scheme == "pbkdf2-sha256-legacy-hex":   # v1 rows (hex salt, no NFKC/pepper)
            raw = password.encode("utf-8")
            calc = hashlib.pbkdf2_hmac("sha256", raw, bytes.fromhex(salt_s), int(params), 32)
            dk, weak = bytes.fromhex(dk_s), True
        else:
            return False, False
        return hmac.compare_digest(calc, dk), weak
    except (ValueError, KeyError):
        return False, False


# Why: verifying a dummy hash for unknown usernames makes response time the
# same as for real users, so timing can't be used to enumerate accounts.
_DUMMY_HASH = None


def _dummy_verify(password: str) -> None:
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password("dummy-password-for-timing")
    verify_password(password, _DUMMY_HASH)


# ---------------------------------------------------------------------------
# Password policy (NIST SP 800-63B-4)
# ---------------------------------------------------------------------------
def check_password_policy(password: str, username: str = "", mfa: bool = False) -> List[str]:
    """Return list of violations (empty == acceptable). No composition rules:
    800-63B-4 says verifiers SHALL NOT impose them -- they push users to
    predictable patterns like 'Password1!' without adding real entropy."""
    pw = unicodedata.normalize("NFKC", password)
    errs = []
    minimum = MIN_LEN_WITH_MFA if mfa else MIN_LEN_SINGLE_FACTOR
    if len(pw) < minimum:
        errs.append(f"Too short: {len(pw)} < {minimum} characters"
                    + ("" if mfa else " (8 allowed only when MFA is enabled)"))
    if len(pw) > MAX_LEN:
        errs.append(f"Too long (max {MAX_LEN})")
    low = pw.lower()
    if low in COMMON_PASSWORDS or low.rstrip("0123456789!") in COMMON_PASSWORDS:
        errs.append("Appears in a list of commonly used / breached passwords")
    if username and len(username) >= 3 and username.lower() in low:
        errs.append("Contains the username (context-specific word)")
    if len(set(pw)) <= 2 and len(pw) > 3:
        errs.append("Repetitive characters")
    if low in ("abcdefghijklmnopqrstuvwxyz"[:len(low)], "0123456789012345678901"[:len(low)]):
        errs.append("Sequential characters")
    return errs


# ---------------------------------------------------------------------------
# TOTP (RFC 6238 / RFC 4226)
# ---------------------------------------------------------------------------
def hotp(key: bytes, counter: int, digits: int = TOTP_DIGITS) -> str:
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def _b32key(secret_b32: str) -> bytes:
    return base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)


def current_step(now: Optional[float] = None) -> int:
    return int(now if now is not None else time.time()) // TOTP_PERIOD


def get_totp(secret_b32: str, step: Optional[int] = None) -> str:
    return hotp(_b32key(secret_b32), current_step() if step is None else step)


def match_totp(secret_b32: str, otp: str, last_step: int = -1) -> Optional[int]:
    """Return the matched time step, or None. Steps <= last_step are rejected
    (replay protection, RFC 6238 s5.2). Every candidate is compared to keep timing flat."""
    if not (otp.isdigit() and len(otp) == TOTP_DIGITS):
        return None
    now, found = current_step(), None
    for s in range(now - TOTP_WINDOW, now + TOTP_WINDOW + 1):
        if hmac.compare_digest(get_totp(secret_b32, s), otp) and s > last_step:
            found = s
    return found


def totp_uri(secret: str, username: str, issuer: str = "SecurityTools") -> str:
    return (f"otpauth://totp/{quote(issuer)}:{quote(username)}?secret={secret}"
            f"&issuer={quote(issuer)}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD}")


# ---------------------------------------------------------------------------
# At-rest encryption for TOTP secrets (teaching construction, see Limitations)
# ---------------------------------------------------------------------------
class SecretBox:
    def __init__(self, key: bytes):
        self.enc_key = hmac.new(key, b"enc", hashlib.sha256).digest()
        self.mac_key = hmac.new(key, b"mac", hashlib.sha256).digest()   # Why: never reuse a key for two jobs

    def _stream(self, nonce: bytes, n: int) -> bytes:
        out = b""
        ctr = 0
        while len(out) < n:
            out += hmac.new(self.enc_key, nonce + struct.pack(">Q", ctr), hashlib.sha256).digest()
            ctr += 1
        return out[:n]

    def seal(self, plaintext: str, aad: str) -> str:
        nonce = secrets.token_bytes(16)
        pt = plaintext.encode()
        ct = bytes(a ^ b for a, b in zip(pt, self._stream(nonce, len(pt))))
        tag = hmac.new(self.mac_key, aad.encode() + b"\x00" + nonce + ct, hashlib.sha256).digest()
        return "v1:" + _b64(nonce + ct + tag)

    def open(self, token: str, aad: str) -> str:
        raw = _unb64(token.split(":", 1)[1])
        nonce, ct, tag = raw[:16], raw[16:-32], raw[-32:]
        exp = hmac.new(self.mac_key, aad.encode() + b"\x00" + nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, exp):
            raise ValueError("TOTP secret failed integrity check (tampered or wrong key)")
        return bytes(a ^ b for a, b in zip(ct, self._stream(nonce, len(ct)))).decode()


def load_key(db_path: str) -> bytes:
    env = os.environ.get("AUTH_ENC_KEY")
    if env:
        return hashlib.sha256(env.encode()).digest()
    if db_path == ":memory:":
        return secrets.token_bytes(32)
    kp = db_path + ".key"
    if not os.path.exists(kp):
        fd = os.open(kp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(secrets.token_bytes(32))
    with open(kp, "rb") as f:
        return f.read()


def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Auth service
# ---------------------------------------------------------------------------
@dataclass
class AuthResult:
    success: bool
    action: str
    message: str
    username: str = ""
    session_token: Optional[str] = None
    mfa_secret: Optional[str] = None
    mfa_uri: Optional[str] = None
    recovery_codes: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


GENERIC_FAIL = "Invalid username or password"


class AuthService:
    def __init__(self, db_path: str = ":memory:", hash_algo: str = "scrypt"):
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.box = SecretBox(load_key(db_path))
        self.algo = hash_algo
        self._schema()
        _dummy_verify("warm-up")   # build the dummy hash now so the first unknown-user login isn't slower

    # -- schema / migration ---------------------------------------------------
    def _schema(self) -> None:
        c = self.db
        cols = [r[1] for r in c.execute("PRAGMA table_info(users)")]
        legacy = "salt" in cols
        if legacy:
            c.execute("ALTER TABLE users RENAME TO users_v1")
            c.execute("DROP TABLE IF EXISTS sessions")
        c.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
                mfa_secret_enc TEXT, mfa_pending_enc TEXT, mfa_enabled INTEGER DEFAULT 0,
                totp_last_step INTEGER DEFAULT -1, failed_attempts INTEGER DEFAULT 0,
                locked_until REAL DEFAULT 0, created_at REAL NOT NULL, last_login REAL);
            CREATE TABLE IF NOT EXISTS recovery_codes (
                username TEXT NOT NULL, code_hash TEXT NOT NULL, used_at REAL);
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY, username TEXT NOT NULL,
                created_at REAL NOT NULL, last_seen REAL NOT NULL, revoked INTEGER DEFAULT 0);
            CREATE TABLE IF NOT EXISTS events (
                ts REAL NOT NULL, username TEXT, event TEXT NOT NULL, detail TEXT);
        """)
        if legacy:
            # v1 stored hex PBKDF2 + plaintext TOTP secret; wrap the hash so it is
            # verified once and upgraded, and encrypt the secret.
            for u, h, salt, sec, en, created in c.execute(
                    "SELECT username,password_hash,salt,mfa_secret,mfa_enabled,created_at FROM users_v1").fetchall():
                wrapped = f"$pbkdf2-sha256-legacy-hex$150000${salt}${h}"
                enc = self.box.seal(sec, "totp:" + u) if sec else None
                c.execute("INSERT OR IGNORE INTO users(username,password_hash,mfa_secret_enc,mfa_enabled,created_at)"
                          " VALUES(?,?,?,?,?)", (u, wrapped, enc, en, time.time()))
            c.execute("DROP TABLE users_v1")
        c.commit()

    def _event(self, user: str, event: str, detail: str = "") -> None:
        self.db.execute("INSERT INTO events VALUES (?,?,?,?)", (time.time(), user, event, detail))
        self.db.commit()

    def _row(self, username: str) -> Optional[sqlite3.Row]:
        self.db.row_factory = sqlite3.Row
        return self.db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

    def _fail(self, username: str, reason: str) -> Optional[str]:
        """Record a failure (password OR otp). Returns lock message if now locked."""
        row = self._row(username)
        n = row["failed_attempts"] + 1
        lock = time.time() + LOCKOUT_SECONDS if n >= LOCKOUT_THRESHOLD else 0
        self.db.execute("UPDATE users SET failed_attempts=?, locked_until=? WHERE username=?",
                        (n, lock, username))
        self.db.commit()
        self._event(username, "login_fail", reason)
        if lock:
            self._event(username, "account_locked", f"{n} consecutive failures")
        return None

    # -- operations ------------------------------------------------------------
    def register(self, username: str, password: str) -> AuthResult:
        username = unicodedata.normalize("NFKC", username).strip().lower()
        errs = check_password_policy(password, username)
        if errs:
            return AuthResult(False, "register", "Password rejected: " + "; ".join(errs), username)
        if self._row(username):
            # Why generic: registration is another enumeration oracle. Real systems
            # send "if this address is new, check your email" instead.
            return AuthResult(False, "register", "Registration could not be completed", username)
        self.db.execute("INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)",
                        (username, hash_password(password, self.algo), time.time()))
        self.db.commit()
        self._event(username, "register")
        return AuthResult(True, "register", "Registration successful", username)

    def _check_password(self, username: str, password: str) -> Tuple[Optional[sqlite3.Row], Optional[str]]:
        row = self._row(username)
        if not row:
            _dummy_verify(password)
            return None, GENERIC_FAIL
        if row["locked_until"] and time.time() < row["locked_until"]:
            _dummy_verify(password)
            self._event(username, "login_blocked", "locked")
            return None, "Account temporarily locked. Try again later."
        ok, rehash = verify_password(password, row["password_hash"])
        if not ok:
            self._fail(username, "password")
            return None, GENERIC_FAIL
        if rehash:
            self.db.execute("UPDATE users SET password_hash=? WHERE username=?",
                            (hash_password(password, self.algo), username))
            self.db.commit()
            self._event(username, "password_rehashed", f"upgraded to {self.algo}")
        return row, None

    def setup_mfa(self, username: str, password: str) -> AuthResult:
        username = username.strip().lower()
        row, err = self._check_password(username, password)
        if not row:
            return AuthResult(False, "setup-mfa", err or GENERIC_FAIL, username)
        secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
        self.db.execute("UPDATE users SET mfa_pending_enc=? WHERE username=?",
                        (self.box.seal(secret, "totp:" + username), username))
        self.db.commit()
        self._event(username, "mfa_setup_started")
        return AuthResult(True, "setup-mfa",
                          "Scan the URI / enter the secret in your authenticator, then run confirm-mfa with a code",
                          username, mfa_secret=secret, mfa_uri=totp_uri(secret, username))

    def confirm_mfa(self, username: str, otp: str) -> AuthResult:
        """Why two-step: enabling MFA before the user proves possession of the
        secret locks people out when the QR scan silently failed."""
        username = username.strip().lower()
        row = self._row(username)
        if not row or not row["mfa_pending_enc"]:
            return AuthResult(False, "confirm-mfa", "No pending MFA enrolment", username)
        secret = self.box.open(row["mfa_pending_enc"], "totp:" + username)
        step = match_totp(secret, otp)
        if step is None:
            return AuthResult(False, "confirm-mfa", "Code did not match; check device clock and retry", username)
        codes = ["-".join(secrets.token_hex(2) for _ in range(3)) for _ in range(RECOVERY_CODES)]
        self.db.execute("DELETE FROM recovery_codes WHERE username=?", (username,))
        self.db.executemany("INSERT INTO recovery_codes(username,code_hash) VALUES(?,?)",
                            [(username, _sha256(c)) for c in codes])
        self.db.execute("UPDATE users SET mfa_secret_enc=?, mfa_pending_enc=NULL, mfa_enabled=1, "
                        "totp_last_step=? WHERE username=?", (row["mfa_pending_enc"], step, username))
        self.db.execute("UPDATE sessions SET revoked=1 WHERE username=?", (username,))  # security change -> re-auth
        self.db.commit()
        self._event(username, "mfa_enabled")
        return AuthResult(True, "confirm-mfa", "MFA enabled. Store these recovery codes offline; each works once.",
                          username, recovery_codes=codes)

    def login(self, username: str, password: str, otp: Optional[str] = None,
              recovery_code: Optional[str] = None) -> AuthResult:
        username = unicodedata.normalize("NFKC", username).strip().lower()
        row, err = self._check_password(username, password)
        if not row:
            return AuthResult(False, "login", err or GENERIC_FAIL, username)
        warnings = []
        if row["mfa_enabled"]:
            if recovery_code:
                h = _sha256(recovery_code.strip().lower())
                hit = self.db.execute("SELECT rowid FROM recovery_codes WHERE username=? AND code_hash=? "
                                      "AND used_at IS NULL", (username, h)).fetchone()
                if not hit:
                    self._fail(username, "recovery_code")
                    return AuthResult(False, "login", "Invalid second factor", username)
                self.db.execute("UPDATE recovery_codes SET used_at=? WHERE rowid=?", (time.time(), hit[0]))
                left = self.db.execute("SELECT COUNT(*) FROM recovery_codes WHERE username=? AND used_at IS NULL",
                                       (username,)).fetchone()[0]
                warnings.append(f"Recovery code used; {left} remaining. Re-enrol MFA if your device is lost.")
                self._event(username, "recovery_code_used", f"{left} left")
            else:
                if not otp:
                    return AuthResult(False, "login", "Second factor required (--otp or --recovery-code)", username)
                secret = self.box.open(row["mfa_secret_enc"], "totp:" + username)
                step = match_totp(secret, otp, row["totp_last_step"])
                if step is None:
                    # Why: counts toward lockout. v1 didn't, so 1M codes could be tried
                    # once the password was known.
                    replay = match_totp(secret, otp) is not None
                    self._fail(username, "otp_replay" if replay else "otp")
                    return AuthResult(False, "login", "Invalid second factor", username)
                self.db.execute("UPDATE users SET totp_last_step=? WHERE username=?", (step, username))
        else:
            warnings.append("MFA is not enabled on this account")
        token = secrets.token_urlsafe(32)
        now = time.time()
        self.db.execute("UPDATE users SET failed_attempts=0, locked_until=0, last_login=? WHERE username=?",
                        (now, username))
        self.db.execute("INSERT INTO sessions(token_hash,username,created_at,last_seen) VALUES(?,?,?,?)",
                        (_sha256(token), username, now, now))
        self.db.commit()
        self._event(username, "login_success", "mfa" if row["mfa_enabled"] else "password-only")
        return AuthResult(True, "login", "Login successful" + (" (MFA verified)" if row["mfa_enabled"] else ""),
                          username, session_token=token, warnings=warnings)

    def validate_session(self, token: str) -> Optional[str]:
        h = _sha256(token)
        r = self.db.execute("SELECT username, created_at, last_seen, revoked FROM sessions WHERE token_hash=?",
                            (h,)).fetchone()
        now = time.time()
        if not r or r[3] or now - r[1] > SESSION_ABSOLUTE or now - r[2] > SESSION_IDLE:
            return None
        self.db.execute("UPDATE sessions SET last_seen=? WHERE token_hash=?", (now, h))
        self.db.commit()
        return r[0]

    def logout(self, token: str) -> bool:
        cur = self.db.execute("UPDATE sessions SET revoked=1 WHERE token_hash=? AND revoked=0", (_sha256(token),))
        self.db.commit()
        return cur.rowcount == 1

    def events(self, limit: int = 50) -> List[Tuple]:
        return self.db.execute("SELECT ts, username, event, detail FROM events ORDER BY ts DESC LIMIT ?",
                               (limit,)).fetchall()


# ---------------------------------------------------------------------------
# Demo
# ---------------------------------------------------------------------------
def run_demo(algo: str) -> None:
    print("=== Login + MFA reference demo ===\n")
    s = AuthService(":memory:", algo)
    pw = "correct-tapir-lantern-87"

    def show(n: str, r: AuthResult) -> None:
        print(f"  {n:<46} -> {'OK ' if r.success else 'NO '} {r.message}")
        for w in r.warnings:
            print(f"  {'':<46}    note: {w}")

    show("1. Register with 'Password1!' (composition-rule style)", s.register("alice", "Password1!"))
    show("2. Register with 25-char passphrase", s.register("alice", pw))
    t0 = time.perf_counter(); r1 = s.login("alice", "wrong-password"); t1 = time.perf_counter()
    r2 = s.login("mallory", "wrong-password"); t2 = time.perf_counter()
    show("3a. Wrong password (real user)", r1)
    show("3b. Unknown user", r2)
    print(f"  {'':<46}    timing: {1000*(t1-t0):.0f} ms vs {1000*(t2-t1):.0f} ms (dummy hash keeps these close)")
    setup = s.setup_mfa("alice", pw)
    show("4. Start MFA enrolment", setup)
    show("5. Confirm with a wrong code", s.confirm_mfa("alice", "000000"))
    conf = s.confirm_mfa("alice", get_totp(setup.mfa_secret))
    show("6. Confirm with the real code", conf)
    print(f"  {'':<46}    recovery codes: {', '.join(conf.recovery_codes[:3])}, ...")
    show("7. Login, password only", s.login("alice", pw))
    # The confirm step consumed the current step; use the next one to simulate a fresh code.
    nxt = get_totp(setup.mfa_secret, current_step() + 1)
    ok = s.login("alice", pw, nxt)
    show("8. Login with fresh TOTP", ok)
    show("9. REPLAY the same TOTP", s.login("alice", pw, nxt))
    show("10. Login with a recovery code", s.login("alice", pw, recovery_code=conf.recovery_codes[0]))
    show("11. Reuse that recovery code", s.login("alice", pw, recovery_code=conf.recovery_codes[0]))
    print(f"  12. Session check                              -> {s.validate_session(ok.session_token)}")
    s.logout(ok.session_token)
    print(f"  13. Session after logout                       -> {s.validate_session(ok.session_token)}")
    print("  14. OTP brute force (correct password, guessed codes):")
    for i in range(LOCKOUT_THRESHOLD):
        r = s.login("alice", pw, f"{secrets.randbelow(10**6):06d}")
        print(f"        guess {i + 1}: {r.message}")
    r = s.login("alice", pw, get_totp(setup.mfa_secret))
    print(f"        then even the right code: {r.message}  (lockout counts OTP failures)")
    print("\n  Auth event log (latest first):")
    for ts, u, ev, d in s.events(8):
        print(f"    {time.strftime('%H:%M:%S', time.localtime(ts))}  {u:<8} {ev:<20} {d}")
    print("\n  Takeaways: phishing-resistant passkeys (WebAuthn) beat TOTP; TOTP beats SMS;")
    print("  any MFA beats none. Rate-limit by IP as well as by account.")


# ---------------------------------------------------------------------------
# Web (optional Flask)
# ---------------------------------------------------------------------------
def run_web(svc: AuthService, port: int) -> None:
    try:
        from flask import Flask, jsonify, request  # type: ignore
    except ImportError:
        print("  Flask not installed (pip install flask). Use --mode demo instead.")
        return
    app = Flask(__name__)

    def body() -> Dict[str, str]:
        return request.get_json(silent=True) or {}

    def public(r: AuthResult) -> Dict:
        d = asdict(r)
        d.pop("session_token", None)
        return d

    @app.post("/register")
    def _reg():
        b = body()
        return jsonify(public(svc.register(b.get("username", ""), b.get("password", ""))))

    @app.post("/login")
    def _login():
        b = body()
        r = svc.login(b.get("username", ""), b.get("password", ""), b.get("otp"), b.get("recovery_code"))
        resp = jsonify(public(r))
        resp.headers["Cache-Control"] = "no-store"
        if r.session_token:
            # Why: __Host- prefix + HttpOnly + Secure + SameSite keeps the token out of JS and other sites
            resp.set_cookie("__Host-session", r.session_token, httponly=True, secure=True,
                            samesite="Lax", path="/")
        return resp, (200 if r.success else 401)

    @app.post("/mfa/setup")
    def _setup():
        b = body()
        return jsonify(asdict(svc.setup_mfa(b.get("username", ""), b.get("password", ""))))

    @app.post("/mfa/confirm")
    def _confirm():
        b = body()
        return jsonify(asdict(svc.confirm_mfa(b.get("username", ""), b.get("otp", ""))))

    @app.get("/me")
    def _me():
        u = svc.validate_session(request.cookies.get("__Host-session", ""))
        return (jsonify({"user": u}), 200) if u else (jsonify({"error": "unauthenticated"}), 401)

    @app.post("/logout")
    def _logout():
        svc.logout(request.cookies.get("__Host-session", ""))
        resp = jsonify({"ok": True})
        resp.delete_cookie("__Host-session", path="/", secure=True)
        return resp

    print(f"  Serving on http://127.0.0.1:{port} (debug OFF; Secure cookies need HTTPS via a reverse proxy)")
    # Why debug=False: the Werkzeug debugger gives anyone who can reach it a Python shell.
    app.run(host="127.0.0.1", port=port, debug=False)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main() -> None:
    ap = argparse.ArgumentParser(description="Password + TOTP MFA reference implementation")
    ap.add_argument("--mode", required=True, choices=[
        "demo", "register", "setup-mfa", "confirm-mfa", "login", "whoami", "logout",
        "verify-otp", "check-password", "events", "web"])
    ap.add_argument("--username")
    ap.add_argument("--password", help="Discouraged (visible in process list); prompted if omitted")
    ap.add_argument("--otp")
    ap.add_argument("--recovery-code")
    ap.add_argument("--token", help="Session token (whoami/logout)")
    ap.add_argument("--secret", help="Base32 TOTP secret (verify-otp)")
    ap.add_argument("--db", default="auth_demo.db")
    ap.add_argument("--hash", default="scrypt", choices=["scrypt", "pbkdf2", "argon2id"])
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--output-json")
    a = ap.parse_args()

    if a.hash == "argon2id" and not _argon2:
        print("  argon2-cffi not installed; falling back to scrypt")
        a.hash = "scrypt"
    if a.mode == "demo":
        run_demo(a.hash)
        return
    if a.mode == "verify-otp":
        if not a.secret:
            ap.error("--secret required")
        print(f"  Current OTP : {get_totp(a.secret)}  (valid {TOTP_PERIOD - int(time.time()) % TOTP_PERIOD}s)")
        if a.otp:
            print(f"  {a.otp} -> {'valid' if match_totp(a.secret, a.otp) is not None else 'invalid'}")
        return
    if a.mode == "check-password":
        pw = a.password or getpass("  Password to check: ")
        errs = check_password_policy(pw, a.username or "")
        print("  Acceptable under NIST SP 800-63B-4" if not errs else "\n".join("  - " + e for e in errs))
        sys.exit(1 if errs else 0)

    svc = AuthService(a.db, a.hash)
    if a.mode == "web":
        run_web(svc, a.port)
        return
    if a.mode == "events":
        for ts, u, ev, d in svc.events(100):
            print(f"  {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ts))}  {u or '-':<12} {ev:<20} {d}")
        return
    if a.mode in ("whoami", "logout"):
        if not a.token:
            ap.error("--token required")
        if a.mode == "whoami":
            u = svc.validate_session(a.token)
            print(f"  Session valid for: {u}" if u else "  Session invalid/expired/revoked")
        else:
            print("  Session revoked" if svc.logout(a.token) else "  No such active session")
        return
    if not a.username:
        ap.error("--username required")
    if a.mode == "confirm-mfa":
        r = svc.confirm_mfa(a.username, a.otp or input("  Code from authenticator: "))
    else:
        pw = a.password or getpass("  Password: ")
        if a.mode == "register":
            r = svc.register(a.username, pw)
        elif a.mode == "setup-mfa":
            r = svc.setup_mfa(a.username, pw)
        else:
            r = svc.login(a.username, pw, a.otp, a.recovery_code)

    print(f"\n  [{'OK' if r.success else 'FAILED'}] {r.action}: {r.message}")
    if r.session_token:
        print(f"  Session token : {r.session_token}")
    if r.mfa_secret:
        print(f"  TOTP secret   : {r.mfa_secret}\n  otpauth URI   : {r.mfa_uri}")
    for c in r.recovery_codes:
        print(f"  recovery code : {c}")
    for w in r.warnings:
        print(f"  note          : {w}")
    if a.output_json:
        d = asdict(r)
        d["session_token"] = "<redacted>" if d["session_token"] else None
        with open(a.output_json, "w", encoding="utf-8") as f:
            json.dump(d, f, indent=2)
    sys.exit(0 if r.success else 1)


if __name__ == "__main__":
    main()
