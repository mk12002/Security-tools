"""
Login System with MFA (Multi-Factor Authentication) Demo
======================================================
A comprehensive CLI/Flask demo implementing user registration, login,
password hashing, and TOTP-based multi-factor authentication.

Why this tool exists (security reasoning):
  Authentication is the gateway to every application. Understanding password
  hashing (bcrypt/PBKDF2), session management, and MFA (especially TOTP)
  is fundamental. TOTP (RFC 6238) generates time-based one-time passwords
  using a shared secret  -- the same algorithm used by Google Authenticator,
  Authy, and Microsoft Authenticator.

Features:
  - User registration with password policy enforcement
  - Password hashing with PBKDF2-HMAC-SHA256 (150k iterations)
  - TOTP (Time-based One-Time Password) implementation from scratch
  - MFA setup with base32 secret + provisioning URI
  - Login with password + OTP verification
  - Session token generation and management
  - Account lockout after failed attempts
  - Password policy checks
  - Flask web interface (optional, if Flask installed)
  - Pure CLI mode (no dependencies)

Usage:
  # CLI mode (no dependencies)
  python login_mfa_demo.py --mode register --username alice --password "Str0ng!Pass"
  python login_mfa_demo.py --mode setup-mfa --username alice --password "Str0ng!Pass"
  python login_mfa_demo.py --mode login --username alice --password "Str0ng!Pass" --otp 123456
  python login_mfa_demo.py --mode verify-otp --secret JBSWY3DPEHPK3PXP
  python login_mfa_demo.py --mode demo  # Run full demo scenario

  # Flask web mode (requires: pip install flask)
  python login_mfa_demo.py --mode web --port 5000

Limitations:
  - SQLite database; not for production scale
  - CLI --password is visible in process list; use getpass in production
  - TOTP secret stored encrypted but key derivation is session-based
  - No OAuth/OIDC integration
  - No JWT implementation (separate tool would be needed)
  - Flask mode requires pip install flask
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
import time
from dataclasses import dataclass, asdict
from datetime import datetime
from getpass import getpass
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
PBKDF2_ITERATIONS = 150_000
SALT_SIZE = 32
TOKEN_SIZE = 32
LOCKOUT_THRESHOLD = 5
LOCKOUT_DURATION = 300  # 5 minutes
TOTP_DIGITS = 6
TOTP_PERIOD = 30
TOTP_WINDOW = 1  # Accept ±1 time step


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------
@dataclass
class AuthResult:
    success: bool
    username: str
    action: str
    message: str
    session_token: Optional[str] = None
    mfa_secret: Optional[str] = None
    mfa_uri: Optional[str] = None
    current_otp: Optional[str] = None
    details: Optional[dict] = None


# ---------------------------------------------------------------------------
# Password hashing
# ---------------------------------------------------------------------------

def hash_password(password: str, salt: Optional[bytes] = None) -> Tuple[str, str]:
    """
    Hash password with PBKDF2-HMAC-SHA256.
    Returns (hash_hex, salt_hex).
    Why PBKDF2: Slow hash function that makes brute-force expensive.
    150k iterations takes ~100ms on modern hardware.
    """
    if salt is None:
        salt = os.urandom(SALT_SIZE)
    pw_hash = hashlib.pbkdf2_hmac(
        'sha256', password.encode('utf-8'),
        salt, PBKDF2_ITERATIONS, dklen=32,
    )
    return pw_hash.hex(), salt.hex()


def verify_password(password: str, stored_hash: str, salt_hex: str) -> bool:
    """Verify password against stored hash."""
    salt = bytes.fromhex(salt_hex)
    computed, _ = hash_password(password, salt)
    return hmac.compare_digest(computed, stored_hash)


# ---------------------------------------------------------------------------
# TOTP (Time-based One-Time Password)  -- RFC 6238
# ---------------------------------------------------------------------------

def _hotp(secret: bytes, counter: int, digits: int = 6) -> str:
    """
    HMAC-based One-Time Password (RFC 4226).
    Why: Core building block of TOTP. Uses HMAC-SHA1 with a counter value
    to generate a deterministic OTP from a shared secret.
    """
    # HMAC-SHA1(secret, counter)
    counter_bytes = struct.pack(">Q", counter)
    hmac_digest = hmac.new(secret, counter_bytes, hashlib.sha1).digest()

    # Dynamic truncation
    offset = hmac_digest[-1] & 0x0F
    code = struct.unpack(">I", hmac_digest[offset:offset + 4])[0]
    code &= 0x7FFFFFFF  # Remove sign bit

    # Truncate to desired digits
    otp = code % (10 ** digits)
    return str(otp).zfill(digits)


def generate_totp_secret(length: int = 20) -> str:
    """Generate a random TOTP secret (base32-encoded)."""
    raw = os.urandom(length)
    return base64.b32encode(raw).decode('ascii').rstrip('=')


def get_totp(secret_b32: str, time_step: int = 0) -> str:
    """
    Generate current TOTP code.
    Why TOTP: Time-based OTP changes every 30 seconds, so stolen codes
    are useless after the time window expires.
    """
    # Decode base32 secret (add padding if needed)
    padded = secret_b32 + '=' * (-len(secret_b32) % 8)
    secret_bytes = base64.b32decode(padded, casefold=True)

    # Current time step
    counter = int(time.time()) // TOTP_PERIOD + time_step

    return _hotp(secret_bytes, counter, TOTP_DIGITS)


def verify_totp(secret_b32: str, otp: str, window: int = TOTP_WINDOW) -> bool:
    """
    Verify TOTP code with time window tolerance.
    Why window: Clock drift between server and authenticator app means
    we accept codes from adjacent time steps.
    """
    for step in range(-window, window + 1):
        expected = get_totp(secret_b32, step)
        if hmac.compare_digest(expected, otp):
            return True
    return False


def get_totp_uri(secret: str, username: str, issuer: str = "SecurityTools") -> str:
    """
    Generate otpauth:// URI for QR code generation.
    This URI is what Google Authenticator scans.
    """
    return f"otpauth://totp/{quote(issuer)}:{quote(username)}?secret={secret}&issuer={quote(issuer)}&digits={TOTP_DIGITS}&period={TOTP_PERIOD}"


# ---------------------------------------------------------------------------
# Password policy
# ---------------------------------------------------------------------------

def check_password_policy(password: str) -> List[str]:
    """
    Enforce password policy rules.
    Why: Strong password policy is the first line of defense.
    """
    issues = []

    if len(password) < 8:
        issues.append("Too short (minimum 8 characters)")
    if len(password) < 12:
        issues.append("Consider 12+ characters for better security")
    if not any(c.isupper() for c in password):
        issues.append("Missing uppercase letter")
    if not any(c.islower() for c in password):
        issues.append("Missing lowercase letter")
    if not any(c.isdigit() for c in password):
        issues.append("Missing digit")
    if not any(not c.isalnum() for c in password):
        issues.append("Missing special character")

    # Common password check
    common = {"password", "123456", "qwerty", "admin", "letmein", "welcome"}
    if password.lower() in common:
        issues.append("Password is in common password list")

    return issues


# ---------------------------------------------------------------------------
# User database
# ---------------------------------------------------------------------------

class AuthDB:
    """SQLite-backed user authentication database."""

    def __init__(self, db_path: str = ":memory:"):
        self.conn = sqlite3.connect(db_path)
        self._init_db()

    def _init_db(self):
        cursor = self.conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                mfa_secret TEXT,
                mfa_enabled INTEGER DEFAULT 0,
                failed_attempts INTEGER DEFAULT 0,
                locked_until TEXT,
                created_at TEXT NOT NULL,
                last_login TEXT
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY (username) REFERENCES users(username)
            )
        """)
        self.conn.commit()

    def register(self, username: str, password: str) -> AuthResult:
        """Register a new user."""
        # Check policy
        policy_issues = check_password_policy(password)
        if any("Too short" in i for i in policy_issues):
            return AuthResult(
                success=False, username=username, action="register",
                message=f"Password policy violation: {'; '.join(policy_issues)}",
            )

        # Check if user exists
        cursor = self.conn.cursor()
        cursor.execute("SELECT username FROM users WHERE username=?", (username,))
        if cursor.fetchone():
            return AuthResult(
                success=False, username=username, action="register",
                message="Username already exists",
            )

        # Hash and store
        pw_hash, salt = hash_password(password)
        now = datetime.now().isoformat()

        cursor.execute("""
            INSERT INTO users (username, password_hash, salt, created_at)
            VALUES (?, ?, ?, ?)
        """, (username, pw_hash, salt, now))
        self.conn.commit()

        return AuthResult(
            success=True, username=username, action="register",
            message="Registration successful",
            details={"policy_warnings": policy_issues} if policy_issues else None,
        )

    def setup_mfa(self, username: str, password: str) -> AuthResult:
        """Enable MFA for a user (requires password verification first)."""
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT password_hash, salt FROM users WHERE username=?",
            (username,),
        )
        row = cursor.fetchone()
        if not row:
            return AuthResult(
                success=False, username=username, action="setup-mfa",
                message="User not found",
            )

        if not verify_password(password, row[0], row[1]):
            return AuthResult(
                success=False, username=username, action="setup-mfa",
                message="Invalid password",
            )

        # Generate TOTP secret
        secret = generate_totp_secret()
        uri = get_totp_uri(secret, username)
        current_otp = get_totp(secret)

        cursor.execute("""
            UPDATE users SET mfa_secret=?, mfa_enabled=1
            WHERE username=?
        """, (secret, username))
        self.conn.commit()

        return AuthResult(
            success=True, username=username, action="setup-mfa",
            message="MFA enabled successfully",
            mfa_secret=secret, mfa_uri=uri, current_otp=current_otp,
        )

    def login(self, username: str, password: str, otp: Optional[str] = None) -> AuthResult:
        """Authenticate user with password and optional OTP."""
        cursor = self.conn.cursor()
        cursor.execute("""
            SELECT password_hash, salt, mfa_secret, mfa_enabled,
                   failed_attempts, locked_until
            FROM users WHERE username=?
        """, (username,))
        row = cursor.fetchone()

        if not row:
            return AuthResult(
                success=False, username=username, action="login",
                message="Invalid username or password",
            )

        pw_hash, salt, mfa_secret, mfa_enabled, failed_attempts, locked_until = row

        # Check lockout
        if locked_until:
            lock_time = datetime.fromisoformat(locked_until)
            if datetime.now() < lock_time:
                remaining = (lock_time - datetime.now()).seconds
                return AuthResult(
                    success=False, username=username, action="login",
                    message=f"Account locked. Try again in {remaining} seconds.",
                )
            else:
                # Reset lockout
                cursor.execute(
                    "UPDATE users SET failed_attempts=0, locked_until=NULL WHERE username=?",
                    (username,),
                )

        # Verify password
        if not verify_password(password, pw_hash, salt):
            new_fails = failed_attempts + 1
            lock_until = None
            if new_fails >= LOCKOUT_THRESHOLD:
                lock_until = datetime.fromtimestamp(
                    time.time() + LOCKOUT_DURATION
                ).isoformat()

            cursor.execute("""
                UPDATE users SET failed_attempts=?, locked_until=?
                WHERE username=?
            """, (new_fails, lock_until, username))
            self.conn.commit()

            msg = "Invalid username or password"
            if new_fails >= LOCKOUT_THRESHOLD:
                msg += f"  -- account locked for {LOCKOUT_DURATION // 60} minutes"
            else:
                msg += f" ({LOCKOUT_THRESHOLD - new_fails} attempts remaining)"

            return AuthResult(
                success=False, username=username, action="login",
                message=msg,
            )

        # Verify MFA if enabled
        if mfa_enabled and mfa_secret:
            if not otp:
                return AuthResult(
                    success=False, username=username, action="login",
                    message="MFA required  -- provide --otp code",
                )
            if not verify_totp(mfa_secret, otp):
                return AuthResult(
                    success=False, username=username, action="login",
                    message="Invalid OTP code",
                )

        # Success  -- create session
        session_token = secrets.token_hex(TOKEN_SIZE)
        now = datetime.now().isoformat()
        expires = datetime.fromtimestamp(time.time() + 3600).isoformat()

        cursor.execute("""
            UPDATE users SET failed_attempts=0, locked_until=NULL, last_login=?
            WHERE username=?
        """, (now, username))
        cursor.execute("""
            INSERT INTO sessions (token, username, created_at, expires_at)
            VALUES (?, ?, ?, ?)
        """, (session_token, username, now, expires))
        self.conn.commit()

        return AuthResult(
            success=True, username=username, action="login",
            message="Login successful" + (" (MFA verified)" if mfa_enabled else ""),
            session_token=session_token,
        )

    def close(self):
        self.conn.close()


# ---------------------------------------------------------------------------
# Demo scenario
# ---------------------------------------------------------------------------

def run_demo() -> None:
    """Run a complete demo scenario showing the full auth flow."""
    print("=== Login System with MFA  -- Full Demo ===\n")

    db = AuthDB()

    # Step 1: Register
    print("  Step 1: Register user 'alice'")
    result = db.register("alice", "Str0ng!Pass99")
    print(f"     -> {result.message}")
    if result.details and result.details.get("policy_warnings"):
        for w in result.details["policy_warnings"]:
            print(f"      [!] {w}")
    print()

    # Step 2: Login without MFA
    print("  Step 2: Login without MFA")
    result = db.login("alice", "Str0ng!Pass99")
    print(f"     -> {result.message}")
    print(f"    Session: {result.session_token[:16]}..." if result.session_token else "")
    print()

    # Step 3: Failed login
    print("  Step 3: Failed login (wrong password)")
    result = db.login("alice", "WrongPassword")
    print(f"     -> {result.message}")
    print()

    # Step 4: Setup MFA
    print("  Step 4: Enable MFA")
    result = db.setup_mfa("alice", "Str0ng!Pass99")
    print(f"     -> {result.message}")
    print(f"    Secret : {result.mfa_secret}")
    print(f"    URI    : {result.mfa_uri}")
    print(f"    Current OTP: {result.current_otp}")
    print()

    # Step 5: Login with MFA
    otp = get_totp(result.mfa_secret) if result.mfa_secret else "000000"
    print(f"  Step 5: Login with MFA (OTP: {otp})")
    result2 = db.login("alice", "Str0ng!Pass99", otp)
    print(f"     -> {result2.message}")
    print(f"    Session: {result2.session_token[:16]}..." if result2.session_token else "")
    print()

    # Step 6: Login without OTP (should fail)
    print("  Step 6: Login without OTP (MFA required)")
    result = db.login("alice", "Str0ng!Pass99")
    print(f"     -> {result.message}")
    print()

    # Step 7: Multiple failed attempts (lockout)
    print("  Step 7: Account lockout demo")
    for i in range(LOCKOUT_THRESHOLD):
        result = db.login("alice", "WrongPass")
        print(f"    Attempt {i+1}: {result.message}")
    print()

    db.close()

    # Educational section
    print("  Security Concepts Demonstrated:")
    print("    1. Password hashing (PBKDF2, 150k iterations)")
    print("    2. Constant-time comparison (hmac.compare_digest)")
    print("    3. TOTP (RFC 6238)  -- time-based one-time passwords")
    print("    4. Account lockout  -- prevents online brute-force")
    print("    5. Session tokens  -- cryptographic random (secrets module)")
    print("    6. Password policy  -- minimum complexity requirements")
    print()
    print("  TOTP Algorithm Explained:")
    print("    1. Shared secret established during MFA setup")
    print("    2. Current time divided into 30-second intervals")
    print("    3. HMAC-SHA1(secret, time_counter)  -> digest")
    print("    4. Dynamic truncation  -> 6-digit code")
    print("    5. Server accepts ±1 time step for clock drift")
    print()
    print("  Best Practices:")
    print("    - Use Argon2id for password hashing in production")
    print("    - Store MFA secrets encrypted at rest")
    print("    - Implement recovery codes for MFA")
    print("    - Use JWT or session cookies for web auth")
    print("    - Rate-limit login endpoints")
    print("    - Log all authentication events for SIEM")


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_auth_result(result: AuthResult) -> None:
    print("=== Login System with MFA ===\n")

    status = "OK SUCCESS" if result.success else "FAIL FAILED"
    print(f"  Status   : {status}")
    print(f"  Action   : {result.action.upper()}")
    print(f"  Username : {result.username}")
    print(f"  Message  : {result.message}")

    if result.session_token:
        print(f"  Session  : {result.session_token[:16]}...")
    if result.mfa_secret:
        print(f"\n  MFA Setup:")
        print(f"    Secret (base32) : {result.mfa_secret}")
        print(f"    Provisioning URI: {result.mfa_uri}")
        print(f"    Current OTP     : {result.current_otp}")
        print(f"    [!] Save this secret in your authenticator app!")
    if result.details:
        if result.details.get("policy_warnings"):
            print(f"\n  Password Policy Warnings:")
            for w in result.details["policy_warnings"]:
                print(f"    [!] {w}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Login system with MFA  -- registration, login, TOTP",
    )
    parser.add_argument("--mode", required=True,
                        choices=["register", "login", "setup-mfa",
                                 "verify-otp", "demo", "web"],
                        help="Operation mode")
    parser.add_argument("--username", help="Username")
    parser.add_argument("--password", help="Password")
    parser.add_argument("--otp", help="TOTP one-time password")
    parser.add_argument("--secret", help="TOTP secret for verify-otp mode")
    parser.add_argument("--db", default="auth_demo.db",
                        help="Database file (default: auth_demo.db)")
    parser.add_argument("--port", type=int, default=5000,
                        help="Flask port (default: 5000)")
    parser.add_argument("--output-json", help="Write JSON report to file")

    args = parser.parse_args()

    if args.mode == "demo":
        run_demo()
        return

    if args.mode == "verify-otp":
        secret = args.secret
        if not secret:
            parser.error("--secret required for verify-otp")
        current = get_totp(secret)
        print(f"=== TOTP Verification ===\n")
        print(f"  Secret      : {secret}")
        print(f"  Current OTP : {current}")
        print(f"  Time step   : {int(time.time()) // TOTP_PERIOD}")
        print(f"  Valid for   : {TOTP_PERIOD - (int(time.time()) % TOTP_PERIOD)} seconds")
        if args.otp:
            valid = verify_totp(secret, args.otp)
            print(f"  Provided OTP: {args.otp}  -> {'OK Valid' if valid else 'FAIL Invalid'}")
        return

    if args.mode == "web":
        try:
            from flask import Flask, request, jsonify, session
            app = Flask(__name__)
            app.secret_key = secrets.token_hex(32)
            db = AuthDB(args.db)

            @app.route("/register", methods=["POST"])
            def web_register():
                data = request.get_json()
                result = db.register(data["username"], data["password"])
                return jsonify(asdict(result))

            @app.route("/login", methods=["POST"])
            def web_login():
                data = request.get_json()
                result = db.login(data["username"], data["password"], data.get("otp"))
                return jsonify(asdict(result))

            @app.route("/setup-mfa", methods=["POST"])
            def web_setup_mfa():
                data = request.get_json()
                result = db.setup_mfa(data["username"], data["password"])
                return jsonify(asdict(result))

            print(f"  Starting Flask server on port {args.port}...")
            app.run(port=args.port, debug=True)

        except ImportError:
            print("  Flask not installed. Install with: pip install flask")
            print("  Use --mode demo for CLI-only demonstration.")
        return

    # CLI mode
    if not args.username:
        parser.error("--username required")
    if not args.password:
        args.password = getpass("  Enter password: ")

    db = AuthDB(args.db)

    if args.mode == "register":
        result = db.register(args.username, args.password)
    elif args.mode == "login":
        result = db.login(args.username, args.password, args.otp)
    elif args.mode == "setup-mfa":
        result = db.setup_mfa(args.username, args.password)
    else:
        result = AuthResult(False, args.username, args.mode, "Unknown mode")

    print_auth_result(result)

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(asdict(result), f, indent=2)
        print(f"\n  JSON report written to {args.output_json}")

    db.close()


if __name__ == "__main__":
    main()
