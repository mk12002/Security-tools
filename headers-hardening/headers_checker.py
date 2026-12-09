"""
Security Headers Hardening Checker (v2)
======================================================
Grades a site's HTTP security headers using current (2025-2026) browser
behaviour, with a real Content-Security-Policy evaluator.

Why this tool exists (security reasoning):
  Headers are the cheapest defence layer, but checklists age badly. v1
  penalised sites for omitting X-XSS-Protection (removed from every modern
  browser; enabling it can *introduce* XS-leaks), demanded COEP (only needed for
  cross-origin isolation, and it breaks third-party embeds), required
  X-Frame-Options even when CSP frame-ancestors already covers clickjacking, and
  passed any CSP that lacked the literal words 'unsafe-inline'. Real CSP
  quality depends on fallbacks (script-src -> default-src), nonces/hashes,
  'strict-dynamic', object-src/base-uri, and allow-listed hosts that serve
  JSONP/AngularJS gadgets (the bypasses Google's CSP Evaluator looks for).

Features:
  - CSP evaluator: missing script restriction, unsafe-inline without nonce/hash,
    unsafe-eval, wildcards and scheme-only sources, known bypassable CDNs,
    object-src/base-uri gaps, report-only vs enforced, Trusted Types, strict-dynamic
  - Clickjacking: X-Frame-Options OR CSP frame-ancestors
  - HSTS: max-age, includeSubDomains, preload eligibility (ignored on plain HTTP)
  - X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, CORP
  - Deprecated headers flagged (Expect-CT, Public-Key-Pins, Feature-Policy,
    X-XSS-Protection enabled); information-leak headers (Server versions, X-Powered-By)
  - Grade A+..F, JSON output, --fail-on for CI

Usage:
  python headers_checker.py --url https://example.com
  python headers_checker.py --url https://app.example --cookie "sess=..." --output-json r.json
  python headers_checker.py --url https://example.com --fail-on MED

Limitations:
  - One URL, one response: headers can differ by path, status code, content type
    and login state -- check your app's important pages separately.
  - CSP via <meta> tags is not parsed; nonce correctness (fresh per response)
    is not verified.
  - Not a substitute for testing the CSP in a browser (report-uri/report-to data).
"""

from __future__ import annotations

import argparse
import json
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Tuple

SEV_ORDER = {"HIGH": 0, "MED": 1, "LOW": 2, "INFO": 3, "PASS": 4}

# Hosts known to serve JSONP endpoints or script gadgets (AngularJS etc.) that
# bypass host allow-list CSPs (Weichselbaum et al., "CSP Is Dead, Long Live CSP!", 2016).
BYPASSABLE_HOSTS = ["ajax.googleapis.com", "*.googleapis.com", "www.google.com", "*.google.com",
                    "cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "*.gstatic.com",
                    "raw.githubusercontent.com", "*.cloudfront.net", "*.amazonaws.com",
                    "accounts.google.com", "*.yandex.ru", "code.jquery.com", "*.firebaseapp.com"]


@dataclass
class Finding:
    severity: str
    header: str
    title: str
    detail: str
    fix: str


# ---------------------------------------------------------------------------
# Fetch
# ---------------------------------------------------------------------------
def fetch(url: str, insecure: bool, cookie: str, timeout: float = 15) -> Tuple[int, Dict[str, List[str]], str]:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (HeadersChecker/3.0)",
                                               "Accept": "text/html,*/*;q=0.8"})
    if cookie:
        req.add_header("Cookie", cookie)
    try:
        resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
    except urllib.error.HTTPError as e:
        resp = e
    hdrs: Dict[str, List[str]] = {}
    for k in set(k.lower() for k in resp.headers.keys()):
        hdrs[k] = resp.headers.get_all(k) or []
    return resp.status if hasattr(resp, "status") else resp.code, hdrs, resp.geturl()


# ---------------------------------------------------------------------------
# CSP evaluator
# ---------------------------------------------------------------------------
def parse_csp(value: str) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for part in value.split(";"):
        toks = part.strip().split()
        if toks and toks[0].lower() not in out:      # first occurrence wins (CSP spec)
            out[toks[0].lower()] = [t for t in toks[1:]]
    return out


def evaluate_csp(value: str, report_only: bool = False) -> Tuple[List[Finding], int]:
    """Return findings and a 0-30 score."""
    f: List[Finding] = []
    d = parse_csp(value)
    score = 30

    def add(sev: str, title: str, detail: str, fix: str, penalty: int) -> None:
        nonlocal score
        f.append(Finding(sev, "Content-Security-Policy", title, detail, fix))
        score -= penalty

    script = d.get("script-src-elem") or d.get("script-src") or d.get("default-src")
    src_name = "script-src" if "script-src" in d else "default-src"
    if script is None:
        add("HIGH", "No script restriction", "Neither script-src nor default-src is set",
            "Add script-src 'nonce-{random}' 'strict-dynamic'; object-src 'none'; base-uri 'none'", 25)
    else:
        low = [s.lower() for s in script]
        has_nonce_hash = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in low)
        strict_dyn = "'strict-dynamic'" in low
        if "'unsafe-inline'" in low and not has_nonce_hash:
            add("HIGH", "'unsafe-inline' scripts allowed",
                f"{src_name} allows inline <script> and event handlers -> CSP gives no XSS protection",
                "Use nonces or hashes (unsafe-inline is then ignored by modern browsers)", 20)
        if "'unsafe-eval'" in low:
            add("MED", "'unsafe-eval' allowed", "eval()/new Function() permitted",
                "Refactor away from eval; use 'wasm-unsafe-eval' if only WebAssembly needs it", 5)
        if not strict_dyn:
            wild = [s for s in low if s in ("*", "http:", "https:", "data:", "blob:") or s.startswith("*")]
            if wild:
                add("HIGH", "Wildcard / scheme-only script source", f"{src_name} contains {', '.join(wild)}",
                    "Remove wildcards; any site (or data: URL) can supply script", 15)
            gadgets = [s for s in low for h in BYPASSABLE_HOSTS
                       if s.rstrip("/").split("://")[-1] == h or (h.startswith("*.") and s.endswith(h[1:]))]
            if gadgets:
                add("MED", "Allow-listed host with known CSP bypasses", ", ".join(sorted(set(gadgets))),
                    "Host allow-lists are bypassable via JSONP/AngularJS gadgets; prefer nonce + 'strict-dynamic'", 5)
        if strict_dyn and not has_nonce_hash:
            add("MED", "'strict-dynamic' without nonce/hash", "No script can be trusted to start the chain",
                "Pair 'strict-dynamic' with a per-response nonce or hashes", 5)
    obj = d.get("object-src", d.get("default-src"))
    if obj is None or [o.lower() for o in obj] != ["'none'"]:
        add("MED", "object-src not 'none'", "Plugins (<object>/<embed>) can load script-capable content",
            "Add object-src 'none'", 3)
    if "base-uri" not in d:
        add("LOW", "base-uri missing", "Injected <base href> can redirect relative script URLs (defeats nonces)",
            "Add base-uri 'none' (or 'self')", 2)
    if "require-trusted-types-for" in d:
        f.append(Finding("INFO", "Content-Security-Policy", "Trusted Types enforced",
                         "Strong DOM-XSS defence", ""))
    if report_only:
        f.append(Finding("MED", "Content-Security-Policy-Report-Only", "CSP is report-only",
                         "Violations are reported but NOT blocked", "Promote to Content-Security-Policy once clean"))
        score = min(score, 8)
    return f, max(score, 0)


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------
def analyse(url: str, h: Dict[str, List[str]]) -> Tuple[List[Finding], int]:
    f: List[Finding] = []
    score = 0
    https = urllib.parse.urlsplit(url).scheme == "https"
    one = lambda n: ", ".join(h.get(n, []))   # noqa: E731

    # CSP (30)
    csp_values = h.get("content-security-policy", [])
    csp_joined = "; ".join(csp_values)
    if csp_values:
        cf, cs = evaluate_csp(csp_values[0] if len(csp_values) == 1 else csp_joined)
        f += cf
        score += cs
        if not cf or all(x.severity in ("INFO", "LOW") for x in cf):
            f.append(Finding("PASS", "Content-Security-Policy", "Strong CSP", csp_joined[:100], ""))
    elif h.get("content-security-policy-report-only"):
        cf, cs = evaluate_csp(h["content-security-policy-report-only"][0], report_only=True)
        f += cf
        score += cs
    else:
        f.append(Finding("HIGH", "Content-Security-Policy", "Missing",
                         "No CSP: any injected script runs with full privileges",
                         "Start with: script-src 'nonce-{random}' 'strict-dynamic'; object-src 'none'; "
                         "base-uri 'none'; frame-ancestors 'self' (roll out in Report-Only first)"))

    # Clickjacking (15): XFO or frame-ancestors
    fa = parse_csp(csp_joined).get("frame-ancestors")
    xfo = one("x-frame-options").upper()
    if fa is not None:
        if "*" in fa or "https:" in fa:
            f.append(Finding("MED", "frame-ancestors", "Framing allowed from any site", " ".join(fa),
                             "Use 'none' or 'self' (plus specific partners)"))
            score += 5
        else:
            score += 15
            f.append(Finding("PASS", "frame-ancestors", "Clickjacking protected (CSP)", " ".join(fa), ""))
    elif xfo in ("DENY", "SAMEORIGIN"):
        score += 15
        f.append(Finding("PASS", "X-Frame-Options", "Clickjacking protected", xfo, ""))
    else:
        f.append(Finding("MED" if not xfo else "MED", "X-Frame-Options / frame-ancestors",
                         "No clickjacking protection" if not xfo else f"Invalid value '{xfo}' (ALLOW-FROM is obsolete)",
                         "Page can be framed by any site", "Add CSP frame-ancestors 'self' (and/or X-Frame-Options: DENY)"))

    # HSTS (20)
    hsts = one("strict-transport-security")
    if not https:
        f.append(Finding("HIGH", "Strict-Transport-Security", "Site not served over HTTPS",
                         "HSTS cannot apply; traffic is interceptable", "Serve over HTTPS and redirect HTTP"))
    elif not hsts:
        f.append(Finding("HIGH", "Strict-Transport-Security", "Missing",
                         "First visit and any http:// link can be SSL-stripped",
                         "max-age=31536000; includeSubDomains; preload"))
    else:
        m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
        age = int(m.group(1)) if m else 0
        sub = "includesubdomains" in hsts.lower()
        pts = 20
        if age < 15552000:
            f.append(Finding("MED", "Strict-Transport-Security", f"max-age too short ({age}s)",
                             "Protection lapses quickly", "Use >= 31536000 (1 year)"))
            pts -= 10
        if not sub:
            f.append(Finding("LOW", "Strict-Transport-Security", "includeSubDomains missing",
                             "Subdomains (and cookie-tossing via them) unprotected", "Add includeSubDomains"))
            pts -= 5
        if age >= 31536000 and sub and "preload" in hsts.lower():
            f.append(Finding("PASS", "Strict-Transport-Security", "Preload-eligible", hsts,
                             "Submit at hstspreload.org if not listed"))
        score += max(pts, 0)

    # X-Content-Type-Options (10)
    xcto = one("x-content-type-options").lower()
    if xcto == "nosniff":
        score += 10
    else:
        f.append(Finding("LOW" if not xcto else "MED", "X-Content-Type-Options",
                         "Missing" if not xcto else f"Invalid value '{xcto}'",
                         "Browsers may MIME-sniff uploads into executable types", "X-Content-Type-Options: nosniff"))

    # Referrer-Policy (8) -- browsers default to strict-origin-when-cross-origin since 2021
    rp = one("referrer-policy").lower().split(",")[-1].strip()
    if rp in ("unsafe-url", "no-referrer-when-downgrade"):
        f.append(Finding("MED", "Referrer-Policy", f"Leaky policy '{rp}'",
                         "Full URLs (incl. tokens in query strings) sent to third parties",
                         "strict-origin-when-cross-origin or no-referrer"))
    else:
        score += 8
        if not rp:
            f.append(Finding("INFO", "Referrer-Policy", "Not set (browser default strict-origin-when-cross-origin applies)",
                             "", "Set explicitly for older browsers"))

    # Permissions-Policy (7)
    if one("permissions-policy"):
        score += 7
    else:
        f.append(Finding("LOW", "Permissions-Policy", "Missing",
                         "Injected/third-party frames may request camera, mic, geolocation, etc.",
                         "Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()"))

    # COOP (5), CORP (5): useful hardening, LOW when missing. COEP: informational only.
    if one("cross-origin-opener-policy"):
        score += 5
    else:
        f.append(Finding("LOW", "Cross-Origin-Opener-Policy", "Missing",
                         "Cross-window attacks (tabnabbing, XS-Leaks via window references)",
                         "Cross-Origin-Opener-Policy: same-origin (or same-origin-allow-popups for OAuth popups)"))
    if one("cross-origin-resource-policy"):
        score += 5
    else:
        f.append(Finding("INFO", "Cross-Origin-Resource-Policy", "Not set",
                         "Other sites can embed your resources (Spectre-style leaks)", "same-site or same-origin"))
    if not one("cross-origin-embedder-policy"):
        f.append(Finding("INFO", "Cross-Origin-Embedder-Policy", "Not set",
                         "Only needed for cross-origin isolation (SharedArrayBuffer, precise timers)", ""))

    # Deprecated / harmful
    xxss = one("x-xss-protection")
    if xxss and not xxss.strip().startswith("0"):
        f.append(Finding("LOW", "X-XSS-Protection", f"Enabled ('{xxss}')",
                         "The XSS Auditor was removed from browsers; where present it enabled XS-Leaks",
                         "Remove the header or set it to 0; rely on CSP"))
    for dep, why in (("expect-ct", "Expect-CT is obsolete (CT is enforced by default)"),
                     ("public-key-pins", "HPKP was removed from browsers; risk of self-DoS"),
                     ("feature-policy", "Replaced by Permissions-Policy")):
        if one(dep):
            f.append(Finding("INFO", dep, "Deprecated header", why, "Remove it"))

    # Information leakage
    server = one("server")
    if re.search(r"\d", server):
        f.append(Finding("LOW", "Server", "Version disclosed", server, "Hide version (e.g. server_tokens off)"))
    for leak in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        if one(leak):
            f.append(Finding("LOW", leak, "Technology disclosed", one(leak), "Remove the header"))

    # Cookies (quick view; see cookie-security tool for depth)
    for c in h.get("set-cookie", []):
        attrs = [a.strip().split("=")[0].lower() for a in c.split(";")[1:]]
        name = c.split("=", 1)[0]
        miss = [a for a in ("secure", "httponly", "samesite") if a not in attrs]
        if miss and https:
            f.append(Finding("MED" if "secure" in miss else "LOW", "Set-Cookie",
                             f"Cookie '{name}' missing {', '.join(miss)}", c[:80], "Set Secure; HttpOnly; SameSite=Lax"))
    return f, min(score, 100)


def grade(score: int, findings: List[Finding]) -> str:
    highs = sum(1 for x in findings if x.severity == "HIGH")
    g = "A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 55 \
        else "D" if score >= 40 else "F"
    if highs and g in ("A+", "A", "B"):
        g = "C"          # a HIGH finding caps the grade
    return g


def main() -> None:
    ap = argparse.ArgumentParser(description="Security headers checker with CSP evaluation")
    ap.add_argument("--url", required=True)
    ap.add_argument("--cookie", default="")
    ap.add_argument("--insecure", action="store_true")
    ap.add_argument("--fail-on", choices=["HIGH", "MED", "LOW"], help="Exit 1 if a finding at/above this level")
    ap.add_argument("--output-json")
    a = ap.parse_args()
    try:
        status, hdrs, final = fetch(a.url, a.insecure, a.cookie)
    except (urllib.error.URLError, OSError) as exc:
        print(f"  Could not fetch {a.url}: {exc}")
        sys.exit(2)
    findings, score = analyse(final, hdrs)
    g = grade(score, findings)
    findings.sort(key=lambda x: SEV_ORDER[x.severity])
    print("=== Security Headers Hardening Checker v2 ===")
    print(f"  URL   : {a.url}" + (f"  ->  {final}" if final != a.url else ""))
    print(f"  Status: {status}")
    print(f"  Grade : {g}  ({score}/100)\n")
    for x in findings:
        print(f"  [{x.severity:<4}] {x.header}: {x.title}")
        if x.detail:
            print(f"         {x.detail}")
        if x.fix and x.severity != "PASS":
            print(f"         fix: {x.fix}")
    if a.output_json:
        with open(a.output_json, "w", encoding="utf-8") as fh:
            json.dump({"url": a.url, "final_url": final, "status": status, "grade": g, "score": score,
                       "findings": [asdict(x) for x in findings],
                       "headers": {k: v for k, v in hdrs.items()}}, fh, indent=2)
    if a.fail_on:
        lim = SEV_ORDER[a.fail_on]
        sys.exit(1 if any(SEV_ORDER[x.severity] <= lim for x in findings) else 0)


if __name__ == "__main__":
    main()
