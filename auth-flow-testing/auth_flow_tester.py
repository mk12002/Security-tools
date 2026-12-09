"""
Auth Flow Tester (v2)
=====================================
Drives a real login -> use -> logout flow against a web app or API and checks
the session-management controls that OWASP ASVS V3 (Session Management) and
the OWASP Authentication Cheat Sheet require.

Detects:
  1. Session fixation           pre-login session ID survives authentication
  2. Missing server-side logout old cookies / bearer tokens still work after logout
                                (tested by REPLAYING them from a fresh client  --
                                 v1 only checked whether the browser jar was cleared)
  3. Username enumeration       unknown-user vs wrong-password responses differ
                                (status, body similarity, or response time)
  4. Weak cookie attributes     Secure / HttpOnly / SameSite / __Host- on session cookies
  5. Low session-ID entropy     estimated from observed value + length
  6. Token reuse                identical token issued across two logins
  7. Bad credentials accepted   wrong password produces a "logged in" response
  8. Caching of auth responses  missing Cache-Control: no-store on login response
  9. Session ID in URL          token/session id leaked into the redirect URL

v2 fixes a critical bug: v1 called opener.open(..., context=ctx), which raises
TypeError; the broad except swallowed it, so EVERY request returned status 0
and the tool silently tested nothing.

Usage:
  python auth_flow_tester.py --login-url https://app/login --username alice \
      --logout-url https://app/logout --protected-url https://app/account
  python auth_flow_tester.py --login-url https://api/v1/login --json-body \
      --username alice --protected-url https://api/v1/me --output-json report.json
  # password is read from AUTH_TEST_PASSWORD or prompted; --password also works

Only run against applications you own or are authorised to test.

Limitations:
  - JavaScript-driven logins (SPA + OAuth redirects) need a browser harness.
  - CSRF token extraction handles hidden <input> fields and meta tags only.
  - Timing-based enumeration needs a quiet network; results are indicative.
"""

from __future__ import annotations

import argparse
import difflib
import getpass
import html
import json
import math
import os
import re
import ssl
import statistics
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from dataclasses import asdict, dataclass, field
from http.cookiejar import CookieJar
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class Response:
    status: int
    body: str
    url: str
    headers: Dict[str, str]
    set_cookies: List[str]
    elapsed_ms: float


@dataclass
class StepResult:
    name: str
    status: int
    cookies: Dict[str, str]
    tokens: List[str]
    notes: List[str]


@dataclass
class Finding:
    severity: str       # HIGH / MED / LOW / INFO
    issue: str
    evidence: str
    remediation: str
    reference: str = ""


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------

class SetCookieRecorder(urllib.request.BaseHandler):
    """Records raw Set-Cookie headers on every hop (incl. redirects).

    Why: CookieJar discards HttpOnly/SameSite, so we keep the raw header to
    audit attributes exactly as the server sent them.
    """
    handler_order = 1000

    def __init__(self) -> None:
        self.raw: List[str] = []

    def http_response(self, request, response):  # noqa: D401 - urllib hook
        self.raw.extend(response.headers.get_all("Set-Cookie") or [])
        return response

    https_response = http_response


class Client:
    """A cookie-aware HTTP client = one 'browser'."""

    def __init__(self, insecure: bool, headers: Dict[str, str], timeout: int = 15):
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self.jar = CookieJar()
        self.recorder = SetCookieRecorder()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx),
            urllib.request.HTTPCookieProcessor(self.jar),
            self.recorder,
        )
        self.headers = headers
        self.timeout = timeout

    def cookies(self) -> Dict[str, str]:
        return {c.name: c.value for c in self.jar}

    def request(self, method: str, url: str, data: Optional[bytes] = None,
                headers: Optional[Dict[str, str]] = None) -> Response:
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("User-Agent", "AuthFlowTester/2.0")
        for k, v in {**self.headers, **(headers or {})}.items():
            req.add_header(k, v)
        before = len(self.recorder.raw)
        start = time.perf_counter()
        try:
            resp = self.opener.open(req, timeout=self.timeout)
            status, final = resp.getcode(), resp.geturl()
            body = resp.read(1_000_000).decode("utf-8", errors="ignore")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as e:
            status, final = e.code, url
            body = e.read(1_000_000).decode("utf-8", errors="ignore") if e.fp else ""
            hdrs = {k.lower(): v for k, v in e.headers.items()}
            self.recorder.raw.extend(e.headers.get_all("Set-Cookie") or [])
        except (urllib.error.URLError, OSError) as e:
            raise ConnectionError(f"{method} {url} failed: {e}") from e
        elapsed = (time.perf_counter() - start) * 1000
        return Response(status, body, final, hdrs, self.recorder.raw[before:], elapsed)


# ---------------------------------------------------------------------------
# Extraction helpers
# ---------------------------------------------------------------------------

JWT_RE = re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]*")
TOKEN_KEYS = {"token", "access_token", "id_token", "auth_token", "jwt", "session_token", "refresh_token"}
SESSION_NAME_HINTS = ("sess", "sid", "auth", "token", "jwt", "login", "remember")
CSRF_INPUT_RE = re.compile(
    r"<input[^>]+name=[\"']([^\"']*(?:csrf|xsrf|_token|authenticity_token|__requestverificationtoken)[^\"']*)[\"'][^>]*>",
    re.I)
VALUE_RE = re.compile(r"value=[\"']([^\"']*)[\"']", re.I)
CSRF_META_RE = re.compile(r"<meta[^>]+name=[\"']csrf-token[\"'][^>]+content=[\"']([^\"']+)", re.I)


def extract_tokens(body: str) -> List[str]:
    tokens = JWT_RE.findall(body)
    try:
        obj = json.loads(body)
        stack = [obj]
        while stack:
            cur = stack.pop()
            if isinstance(cur, dict):
                for k, v in cur.items():
                    if k.lower() in TOKEN_KEYS and isinstance(v, str) and len(v) >= 16:
                        tokens.append(v)
                    elif isinstance(v, (dict, list)):
                        stack.append(v)
            elif isinstance(cur, list):
                stack.extend(cur)
    except (ValueError, TypeError):
        pass
    return list(dict.fromkeys(tokens))


def extract_csrf(body: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for m in CSRF_INPUT_RE.finditer(body):
        v = VALUE_RE.search(m.group(0))
        if v:
            out[m.group(1)] = html.unescape(v.group(1))
    return out


def csrf_header(body: str) -> Dict[str, str]:
    m = CSRF_META_RE.search(body)
    return {"X-CSRF-Token": m.group(1)} if m else {}


def parse_set_cookie(raw: str) -> Dict[str, object]:
    parts = [p.strip() for p in raw.split(";")]
    name, _, value = parts[0].partition("=")
    attrs: Dict[str, object] = {"name": name.strip(), "value": value.strip(),
                                "secure": False, "httponly": False, "samesite": "",
                                "domain": "", "path": "", "max_age": None, "raw": raw}
    for a in parts[1:]:
        k, _, v = a.partition("=")
        k = k.strip().lower()
        if k == "secure":
            attrs["secure"] = True
        elif k == "httponly":
            attrs["httponly"] = True
        elif k in ("samesite", "domain", "path"):
            attrs[k] = v.strip()
        elif k == "max-age":
            try:
                attrs["max_age"] = int(v)
            except ValueError:
                pass
    return attrs


def shannon_bits(value: str) -> float:
    """Upper-bound entropy estimate: observed per-char entropy * length.

    Why not pool size: a hex session id has 16 symbols even if it looks
    'lowercase+digits'. Per-character Shannon entropy of the observed string
    is a better (still optimistic) estimate for a single sample.
    """
    if not value:
        return 0.0
    counts = Counter(value)
    per_char = -sum(c / len(value) * math.log2(c / len(value)) for c in counts.values())
    alphabet = 16 if re.fullmatch(r"[0-9a-fA-F]+", value) else 64 if re.fullmatch(r"[\w\-+/=.%]+", value) else 95
    return len(value) * min(per_char, math.log2(alphabet))


def similarity(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    # Normalise volatile content (numbers, tokens) so CSRF nonces don't dominate
    norm = lambda s: re.sub(r"[0-9a-f]{8,}|\d+", "#", s[:20000])  # noqa: E731
    return difflib.SequenceMatcher(None, norm(a), norm(b)).quick_ratio()


# ---------------------------------------------------------------------------
# Flow
# ---------------------------------------------------------------------------


class AuthFlowTester:
    def __init__(self, args: argparse.Namespace, password: str, headers: Dict[str, str]):
        self.a = args
        self.password = password
        self.headers = headers
        self.steps: List[StepResult] = []
        self.findings: List[Finding] = []

    # -- helpers ----------------------------------------------------------
    def client(self) -> Client:
        return Client(self.a.insecure, self.headers)

    def login(self, c: Client, username: str, password: str) -> Response:
        page = c.request("GET", self.a.login_url) if not self.a.json_body else None
        fields = {self.a.field_user: username, self.a.field_pass: password}
        extra_headers: Dict[str, str] = {}
        if page is not None:
            fields.update(extract_csrf(page.body))
            extra_headers.update(csrf_header(page.body))
        if self.a.json_body:
            data = json.dumps(fields).encode()
            extra_headers["Content-Type"] = "application/json"
        else:
            data = urllib.parse.urlencode(fields).encode()
            extra_headers["Content-Type"] = "application/x-www-form-urlencoded"
        return c.request("POST", self.a.login_url, data=data, headers=extra_headers)

    def add(self, sev: str, issue: str, evidence: str, fix: str, ref: str = "") -> None:
        self.findings.append(Finding(sev, issue, evidence, fix, ref))

    @staticmethod
    def session_cookie_names(before: Dict[str, str], after: Dict[str, str], raw: List[str]) -> List[str]:
        """Session cookies = name looks session-like OR cookie set/changed at login."""
        names = {n for n in after if any(h in n.lower() for h in SESSION_NAME_HINTS)}
        names |= {n for n, v in after.items() if before.get(n) != v}
        names |= {parse_set_cookie(r)["name"] for r in raw}
        return sorted(n for n in names if n)

    # -- main flow --------------------------------------------------------
    def run(self) -> None:
        c = self.client()

        # 1. Pre-login
        pre = c.request("GET", self.a.login_url)
        cookies_pre = c.cookies()
        self.steps.append(StepResult("Pre-login GET", pre.status, cookies_pre, [], []))

        # 2. Valid login
        ok = self.login(c, self.a.username, self.password)
        cookies_post = c.cookies()
        tokens = extract_tokens(ok.body)
        login_set_cookies = ok.set_cookies
        notes = [f"final URL: {ok.url}", f"{ok.elapsed_ms:.0f} ms"]
        self.steps.append(StepResult("Login (valid)", ok.status, cookies_post, tokens, notes))
        sess_names = self.session_cookie_names(cookies_pre, cookies_post, login_set_cookies)
        authenticated = bool(tokens) or any(cookies_post.get(n) != cookies_pre.get(n) for n in sess_names)
        if not authenticated and ok.status >= 400:
            self.add("INFO", "Login did not appear to succeed",
                     f"HTTP {ok.status}; no new session cookie or token",
                     "Check --field-user/--field-pass/--json-body and credentials")

        # 3. Wrong password & unknown user (fresh clients)
        bad = self.login(self.client(), self.a.username, "Wr0ng-" + os.urandom(6).hex())
        ghost_user = "nouser_" + os.urandom(5).hex()
        ghost = self.login(self.client(), ghost_user, "Wr0ng-" + os.urandom(6).hex())
        self.steps.append(StepResult("Login (wrong password)", bad.status, {}, extract_tokens(bad.body), []))
        self.steps.append(StepResult("Login (unknown user)", ghost.status, {}, [], []))

        # 3a. bad credentials accepted?
        if (extract_tokens(bad.body) or (bad.status == ok.status and bad.url == ok.url
                                          and similarity(bad.body, ok.body) > 0.97 and bad.url != self.a.login_url)):
            self.add("HIGH", "Wrong password produced a login-like response",
                     f"wrong-password: HTTP {bad.status} -> {bad.url}; valid: HTTP {ok.status} -> {ok.url}",
                     "Verify the credential check; return a distinct failure and no session",
                     "ASVS V2.1")

        # 3b. username enumeration
        self.enumeration_checks(bad, ghost, ghost_user)

        # 4. Session fixation
        for name in sess_names:
            if name in cookies_pre and cookies_pre[name] == cookies_post.get(name):
                self.add("HIGH", "Session fixation",
                         f"'{name}' unchanged across authentication ({cookies_pre[name][:16]}...)",
                         "Issue a NEW session identifier on login (e.g. session.regenerate())",
                         "ASVS V3.2.1 / CWE-384")

        # 5. Cookie attributes + entropy
        self.cookie_checks(login_set_cookies + pre.set_cookies, sess_names, self.a.login_url)

        # 6. Caching / URL leakage
        cc = ok.headers.get("cache-control", "").lower()
        if "no-store" not in cc:
            self.add("LOW", "Authentication response cacheable",
                     f"Cache-Control: {cc or '(absent)'}", "Send Cache-Control: no-store on auth responses",
                     "ASVS V8.1.1")
        parsed_q = urllib.parse.parse_qs(urllib.parse.urlsplit(ok.url).query)
        leaked = [k for k in parsed_q if any(h in k.lower() for h in ("token", "sess", "sid", "jwt", "code"))]
        if leaked:
            self.add("MED", "Session/token in URL", f"Query parameters: {', '.join(leaked)}",
                     "Never put session identifiers in URLs (Referer/log leakage)", "CWE-598")

        # 7. Token rotation
        c2 = self.client()
        ok2 = self.login(c2, self.a.username, self.password)
        tokens2 = extract_tokens(ok2.body)
        reused = set(tokens) & set(tokens2)
        if reused:
            self.add("MED", "Same token issued on repeated logins",
                     f"{next(iter(reused))[:30]}...", "Mint a fresh token per authentication")
        for name in sess_names:
            if cookies_post.get(name) and cookies_post.get(name) == c2.cookies().get(name):
                self.add("HIGH", "Same session ID issued to two independent logins",
                         f"'{name}' identical across clients", "Generate session IDs with a CSPRNG per login")

        # 8. Protected access + logout invalidation by replay
        if self.a.protected_url:
            self.logout_checks(c, cookies_post, tokens, sess_names)

    # -- detectors --------------------------------------------------------
    def enumeration_checks(self, bad: Response, ghost: Response, ghost_user: str) -> None:
        if bad.status != ghost.status:
            self.add("MED", "Username enumeration via status code",
                     f"existing user -> {bad.status}; unknown user -> {ghost.status}",
                     "Return an identical generic failure for both cases", "ASVS V2.2.x / CWE-204")
            return
        sim = similarity(bad.body.replace(self.a.username, "U"), ghost.body.replace(ghost_user, "U"))
        if sim < 0.95:
            self.add("MED", "Username enumeration via response body",
                     f"wrong-password vs unknown-user bodies are {sim:.0%} similar",
                     "Use one generic message, e.g. 'Invalid username or password'", "CWE-204")
        if self.a.timing_samples > 0:
            known, unknown = [], []
            for _ in range(self.a.timing_samples):
                known.append(self.login(self.client(), self.a.username, "x" + os.urandom(4).hex()).elapsed_ms)
                unknown.append(self.login(self.client(), "nouser_" + os.urandom(5).hex(),
                                          "x" + os.urandom(4).hex()).elapsed_ms)
            mk, mu = statistics.median(known), statistics.median(unknown)
            if mk - mu > max(50, 0.5 * mu):
                self.add("MED", "Username enumeration via timing",
                         f"median existing-user {mk:.0f} ms vs unknown-user {mu:.0f} ms "
                         f"({self.a.timing_samples} samples each)",
                         "Run the password hash even for unknown users (dummy hash) so timing is constant",
                         "CWE-208")

    def cookie_checks(self, raw_cookies: List[str], sess_names: List[str], url: str) -> None:
        https = url.lower().startswith("https://")
        seen = set()
        for raw in raw_cookies:
            ck = parse_set_cookie(raw)
            name = str(ck["name"])
            if name not in sess_names or name in seen or not ck["value"]:
                continue
            seen.add(name)
            missing = [a for a, ok in (("Secure", ck["secure"]), ("HttpOnly", ck["httponly"])) if not ok]
            if missing:
                self.add("MED" if https else "HIGH", f"Session cookie '{name}' missing {', '.join(missing)}",
                         raw[:120], "Set Secure; HttpOnly on all session cookies", "ASVS V3.4.1-3.4.2")
            ss = str(ck["samesite"]).lower()
            if ss in ("", "none"):
                self.add("LOW", f"Session cookie '{name}' SameSite={ss or 'unset'}", raw[:120],
                         "Use SameSite=Lax (or Strict) and keep CSRF tokens for state changes", "ASVS V3.4.3")
            if not name.startswith("__Host-"):
                self.add("INFO", f"Consider __Host- prefix for '{name}'",
                         "Prefix guarantees Secure, Path=/ and no Domain (blocks subdomain cookie tossing)",
                         "Rename to __Host-" + name, "ASVS V3.4.4")
            bits = shannon_bits(str(ck["value"]))
            if bits < 64 and not JWT_RE.fullmatch(str(ck["value"])):
                self.add("MED", f"Low estimated entropy for '{name}'",
                         f"~{bits:.0f} bits from a {len(str(ck['value']))}-char value",
                         "Use >= 128-bit CSPRNG session identifiers", "ASVS V3.2.2")

    def logout_checks(self, c: Client, cookies: Dict[str, str], tokens: List[str], sess_names: List[str]) -> None:
        before = c.request("GET", self.a.protected_url)
        authed_body = before.body
        self.steps.append(StepResult("Protected (logged in)", before.status, c.cookies(), [], []))
        if before.status >= 400 and not tokens:
            self.add("INFO", "Protected URL not reachable even when logged in",
                     f"HTTP {before.status}", "Check --protected-url")
            return
        if not self.a.logout_url:
            return
        out = c.request("POST" if self.a.logout_post else "GET", self.a.logout_url)
        self.steps.append(StepResult("Logout", out.status, c.cookies(), [], []))

        # Replay the PRE-logout credentials from a brand-new client
        replay = self.client()
        cookie_hdr = "; ".join(f"{k}={v}" for k, v in cookies.items())
        hdrs = {"Cookie": cookie_hdr} if cookie_hdr else {}
        if tokens:
            hdrs["Authorization"] = f"Bearer {tokens[0]}"
        r = replay.request("GET", self.a.protected_url, headers=hdrs)
        still_valid = r.status < 300 and similarity(r.body, authed_body) > 0.9
        self.steps.append(StepResult("Replay old session after logout", r.status, {}, [],
                                     ["still authenticated" if still_valid else "rejected"]))
        if still_valid:
            what = "bearer token" if tokens and not cookie_hdr else "session cookie(s)"
            self.add("HIGH", "Logout does not invalidate the session server-side",
                     f"Replayed pre-logout {what} -> HTTP {r.status} with authenticated content",
                     "Destroy the server-side session on logout; for JWTs keep a denylist/short TTL "
                     "and revoke refresh tokens", "ASVS V3.3.1 / CWE-613")


# ---------------------------------------------------------------------------
# Reporting / CLI
# ---------------------------------------------------------------------------

ORDER = {"HIGH": 0, "MED": 1, "LOW": 2, "INFO": 3}


def print_report(t: AuthFlowTester) -> None:
    print("=== Auth Flow Tester ===\n")
    for i, s in enumerate(t.steps, 1):
        print(f"Step {i}: {s.name} -> HTTP {s.status}")
        for k, v in s.cookies.items():
            print(f"    cookie {k}={v[:24]}{'...' if len(v) > 24 else ''}")
        for tok in s.tokens[:2]:
            print(f"    token  {tok[:40]}...")
        for n in s.notes:
            print(f"    note   {n}")
    print()
    if not t.findings:
        print("No findings. Session handling looks sound for the tested flow.")
    for f in sorted(t.findings, key=lambda x: ORDER.get(x.severity, 9)):
        print(f"[{f.severity}] {f.issue}")
        print(f"    Evidence   : {f.evidence}")
        print(f"    Remediation: {f.remediation}" + (f"  ({f.reference})" if f.reference else ""))


def main() -> None:
    p = argparse.ArgumentParser(description="Test login/session/logout security controls")
    p.add_argument("--login-url", required=True)
    p.add_argument("--username", required=True)
    p.add_argument("--password", help="Prefer AUTH_TEST_PASSWORD env var or the prompt (keeps it out of shell history)")
    p.add_argument("--logout-url")
    p.add_argument("--logout-post", action="store_true", help="Use POST for logout (CSRF-safe apps)")
    p.add_argument("--protected-url", help="Authenticated resource used for access/replay checks")
    p.add_argument("--field-user", default="username")
    p.add_argument("--field-pass", default="password")
    p.add_argument("--json-body", action="store_true", help="Send credentials as JSON")
    p.add_argument("--timing-samples", type=int, default=0,
                   help="Login attempts per case for timing-based enumeration (e.g. 5); 0 = off")
    p.add_argument("--extra-header", action="append", default=[], help="'Name: Value' (repeatable)")
    p.add_argument("--insecure", action="store_true", help="Skip TLS verification")
    p.add_argument("--output-json")
    args = p.parse_args()

    password = args.password or os.environ.get("AUTH_TEST_PASSWORD") or getpass.getpass("Password: ")
    headers = {}
    for h in args.extra_header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()

    tester = AuthFlowTester(args, password, headers)
    try:
        tester.run()
    except ConnectionError as e:
        print(f"[ERROR] {e}")
        raise SystemExit(2)
    print_report(tester)

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as fh:
            json.dump({"login_url": args.login_url,
                       "steps": [asdict(s) for s in tester.steps],
                       "findings": [asdict(f) for f in tester.findings]}, fh, indent=2)
        print(f"\nJSON report written to {args.output_json}")
    raise SystemExit(1 if any(f.severity == "HIGH" for f in tester.findings) else 0)


if __name__ == "__main__":
    main()
