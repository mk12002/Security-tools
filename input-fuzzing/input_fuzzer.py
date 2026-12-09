"""
Input Fuzzer for Web Applications (v2)
========================================
Low-noise, evidence-based injection testing for XSS, SQL injection, SSTI,
path traversal, OS command injection and NoSQL operator injection.

Why this tool exists (security reasoning):
  Injection is still in the OWASP Top 10 (A03:2021 / A05:2025). The hard part
  of fuzzing is not sending payloads, it is NOT crying wolf. v1 reported SSTI
  whenever a page contained "49" and command injection whenever the word
  "vulnerable" was echoed back -- i.e. on every search page. It also shipped
  destructive (DROP TABLE) and data-extracting (UNION ... password) payloads.
  v2 rules:
    - Every signal must be ABSENT from the baseline response.
    - Evaluation markers use a product that cannot appear by accident
      (1337*7331 = 9801547) and is never present in the payload text itself.
    - XSS uses a unique random canary and checks WHICH special characters come
      back unencoded and in WHAT context (HTML body, attribute, script, JSON).
    - Time-based findings are re-tested (delay vs. control, twice) before reporting.
    - Payloads are read-only probes: no DROP/DELETE/UPDATE, no data extraction.

Features:
  - GET query, POST form, POST JSON (--json), custom headers/cookies, base params
  - Categories: xss, sqli (error, boolean-differential, time), ssti, path, cmdi, nosql
  - DBMS error fingerprints (MySQL, PostgreSQL, MSSQL, Oracle, SQLite) diffed vs. baseline
  - WAF/blocking detection; --delay and --max-requests for polite testing
  - JSON report; exit code 1 if any HIGH finding

Usage:
  python input_fuzzer.py --url "https://app.test/search" --param q
  python input_fuzzer.py --url https://app.test/item --param id --types sqli --base "id=1"
  python input_fuzzer.py --url https://app.test/api/find --method POST --json --param name --types nosql,sqli
  python input_fuzzer.py --url https://app.test/view --param file --types path -H "Cookie: s=..."
  python input_fuzzer.py --url https://app.test/search --param q --payload-file extra.txt --output-json r.json

Limitations:
  - Black-box heuristics: absence of a finding is not proof of safety
    (blind/second-order/stored issues, DOM XSS and auth-gated sinks are missed).
  - Boolean/time tests can be skewed by caching, load balancers and jitter.
  - No crawling: you choose the endpoint and parameters.
  - Use only against systems you are authorised to test.
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import secrets
import statistics
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Tuple

MARK = "9801547"                       # 1337 * 7331
EXPR_PAYLOADS = {
    "ssti": ["{{1337*7331}}", "${1337*7331}", "<%= 1337*7331 %>", "#{1337*7331}", "*{1337*7331}",
             "{{=1337*7331}}", "{1337*7331}", "${{1337*7331}}", "@(1337*7331)"],
    "cmdi": [";echo $((1337*7331))", "|echo $((1337*7331))", "$(echo $((1337*7331)))", "`echo $((1337*7331))`",
             "\necho $((1337*7331))", "& set /a 1337*7331", "| set /a 1337*7331", "&& expr 1337 \\* 7331"],
}
SQL_ERRORS = {
    "MySQL/MariaDB": [r"You have an error in your SQL syntax", r"mysql_fetch", r"MySqlException",
                      r"Warning: mysqli?_", r"check the manual that corresponds to your (MySQL|MariaDB)"],
    "PostgreSQL": [r"PG::SyntaxError", r"PSQLException", r"syntax error at or near", r"unterminated quoted string",
                   r"pg_query\(\)"],
    "MSSQL": [r"Unclosed quotation mark after the character string", r"Microsoft OLE DB Provider for SQL Server",
              r"SqlException", r"Incorrect syntax near"],
    "Oracle": [r"ORA-0\d{4}", r"quoted string not properly terminated", r"oracle\.jdbc"],
    "SQLite": [r"SQLITE_ERROR", r"sqlite3\.OperationalError", r"unrecognized token:", r"near \".*\": syntax error"],
    "Generic": [r"SQLSTATE\[", r"ODBC.*Driver", r"JDBC.*Exception", r"Hibernate.*Exception"],
}
SQL_ERROR_PROBES = ["'", "\"", "')", "\\", "'||'", "1'\""]
SQL_BOOL = [("' AND '1'='1", "' AND '1'='2"), ("\" AND \"1\"=\"1", "\" AND \"1\"=\"2"),
            (" AND 1=1", " AND 1=2"), ("' OR '1'='1' -- -", "' AND '1'='2' -- -")]
SQL_TIME = [("' AND SLEEP({d})-- -", "MySQL"), ("' AND 1=(SELECT 1 FROM pg_sleep({d}))-- -", "PostgreSQL"),
            ("'; WAITFOR DELAY '0:0:{d}'-- -", "MSSQL"), (" AND SLEEP({d})", "MySQL (numeric)"),
            ("1;SELECT pg_sleep({d})", "PostgreSQL (stacked)")]
CMD_TIME = [(";sleep {d}", "unix"), ("|sleep {d}", "unix"), ("$(sleep {d})", "unix"), ("& ping -n {n} 127.0.0.1 &", "windows")]
PATH_PAYLOADS = ["../../../../../../../../etc/passwd", "....//....//....//....//....//etc/passwd",
                 "..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd", "%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd",
                 "/etc/passwd", "file:///etc/passwd", "..\\..\\..\\..\\..\\..\\windows\\win.ini",
                 "C:\\Windows\\win.ini", "../../../../../../etc/passwd%00.png"]
PATH_SIGS = [(r"root:[x*]?:0:0:", "/etc/passwd"), (r"\[fonts\]|; for 16-bit app support", "win.ini"),
             (r"\[boot loader\]", "boot.ini")]
XSS_TEMPLATES = ["{c}<>\"'`", "<{c}>", "\"><{c}>", "'><{c}>", "</script><{c}>", "javascript:{c}"]
NOSQL_FORM = ["[$ne]", "[$gt]", "[$regex]"]
WAF_SIGS = [r"cloudflare", r"access denied", r"request rejected", r"mod_security|modsecurity", r"incapsula",
            r"akamai", r"blocked by", r"web application firewall", r"aws ?waf", r"sucuri"]


@dataclass
class Finding:
    severity: str
    category: str
    param: str
    payload: str
    title: str
    evidence: str


@dataclass
class Resp:
    status: int
    body: str
    ms: float
    ctype: str


class Target:
    def __init__(self, a: argparse.Namespace):
        self.url, self.method, self.json_mode = a.url, a.method.upper(), a.json
        self.timeout, self.delay, self.max = a.timeout, a.delay, a.max_requests
        self.count = 0
        self.headers = {"User-Agent": a.user_agent}
        for h in a.header or []:
            k, _, v = h.partition(":")
            self.headers[k.strip()] = v.strip()
        self.base: Dict[str, object] = {}
        if a.base:
            if a.json:
                self.base = json.loads(a.base)
            else:
                self.base = dict(urllib.parse.parse_qsl(a.base, keep_blank_values=True))
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(a.url).query, keep_blank_values=True))
        if self.method == "GET":
            self.base = {**q, **self.base}
            self.url = urllib.parse.urlunsplit(urllib.parse.urlsplit(a.url)._replace(query=""))

    def send(self, param: str, value: object, raw_key: Optional[str] = None) -> Resp:
        if self.max and self.count >= self.max:
            raise RuntimeError("--max-requests reached")
        self.count += 1
        if self.delay:
            time.sleep(self.delay)
        params = dict(self.base)
        if raw_key:
            params.pop(param, None)
            params[raw_key] = value
        else:
            params[param] = value
        url, data, hdr = self.url, None, dict(self.headers)
        if self.method == "GET":
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        elif self.json_mode:
            data, hdr["Content-Type"] = json.dumps(params).encode(), "application/json"
        else:
            data = urllib.parse.urlencode(params, doseq=True).encode()
            hdr["Content-Type"] = "application/x-www-form-urlencoded"
        req = urllib.request.Request(url, data=data, headers=hdr, method=self.method)
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                body, status, ct = r.read(2_000_000), r.status, r.headers.get("Content-Type", "")
        except urllib.error.HTTPError as e:
            body, status, ct = e.read(2_000_000), e.code, e.headers.get("Content-Type", "")
        except (urllib.error.URLError, TimeoutError, OSError):
            return Resp(0, "", (time.perf_counter() - t0) * 1000, "")
        return Resp(status, body.decode("utf-8", "replace"), (time.perf_counter() - t0) * 1000, ct)


def similarity(a: str, b: str) -> float:
    if a == b:
        return 1.0
    return difflib.SequenceMatcher(None, a[:20000], b[:20000], autojunk=False).quick_ratio()


def waf_blocked(r: Resp, base: Resp) -> bool:
    return (r.status in (403, 406, 429, 501) and base.status not in (403, 406, 429, 501)) or \
        any(re.search(p, r.body, re.I) and not re.search(p, base.body, re.I) for p in WAF_SIGS)


def sql_error(body: str, baseline: str) -> Optional[Tuple[str, str]]:
    for dbms, pats in SQL_ERRORS.items():
        for p in pats:
            m = re.search(p, body, re.I)
            if m and not re.search(p, baseline, re.I):
                return dbms, m.group(0)
    return None


def xss_context(body: str, canary: str, prefix: str = "") -> List[Tuple[str, str]]:
    """Return (context, following-chars) for each reflection of the canary.
    Context is judged from the text BEFORE our payload (its own '<' must not count)."""
    out = []
    for m in re.finditer(re.escape(canary), body):
        start = m.start()
        if prefix and body[start - len(prefix):start] == prefix:
            start -= len(prefix)
        before = body[:start]
        after = body[m.end():m.end() + 6]
        if before.rfind("<script") > before.rfind("</script"):
            ctx = "script"
        elif before.rfind("<") > before.rfind(">"):
            ctx = "attribute"
        else:
            ctx = "html"
        out.append((ctx, after))
    return out


class Fuzzer:
    def __init__(self, t: Target, types: List[str], time_delay: int, extra: List[str]):
        self.t, self.types, self.d, self.extra = t, types, time_delay, extra
        self.findings: List[Finding] = []
        self.blocked = 0

    def add(self, sev: str, cat: str, param: str, payload: str, title: str, ev: str) -> None:
        self.findings.append(Finding(sev, cat, param, payload, title, ev[:200]))

    def baseline(self, param: str) -> Tuple[Resp, float]:
        val = str(self.t.base.get(param, "fuzz"))
        rs = [self.t.send(param, val) for _ in range(3)]
        return rs[0], statistics.median(r.ms for r in rs)

    def run(self, param: str) -> None:
        base, base_ms = self.baseline(param)
        if base.status == 0:
            print(f"  [!] Baseline request failed for {param}; skipping")
            return
        stable = similarity(base.body, self.t.send(param, str(self.t.base.get(param, "fuzz"))).body)
        print(f"  Param '{param}': baseline HTTP {base.status}, {len(base.body)} bytes, "
              f"{base_ms:.0f} ms median, self-similarity {stable:.2f}")
        orig = str(self.t.base.get(param, "1"))
        for cat in self.types:
            getattr(self, "t_" + cat)(param, orig, base, base_ms, stable)
        for p in self.extra:
            r = self.t.send(param, orig + p)
            e = sql_error(r.body, base.body)
            if e:
                self.add("MEDIUM", "custom", param, p, f"{e[0]} error after custom payload", e[1])
            if MARK in r.body and MARK not in base.body and MARK not in p:
                self.add("HIGH", "custom", param, p, "Expression evaluated (marker 9801547 present)", "")

    # -- categories -----------------------------------------------------------
    def t_xss(self, param, orig, base, _ms, _st):
        for tpl in XSS_TEMPLATES:
            c = "fz" + secrets.token_hex(4)
            p = tpl.format(c=c)
            r = self.t.send(param, p)
            if waf_blocked(r, base):
                self.blocked += 1
                continue
            if c not in r.body:
                continue
            json_ct = "json" in r.ctype.lower()
            for ctx, after in xss_context(r.body, c, tpl.split("{c}")[0]):
                raw_tag = f"<{c}>" in r.body
                if json_ct:
                    self.add("INFO", "xss", param, p, "Reflected in JSON response (not directly exploitable "
                             "unless rendered as HTML)", f"Content-Type {r.ctype}")
                    break
                if raw_tag:
                    self.add("HIGH", "xss", param, p, f"Unencoded HTML tag injection ({ctx} context)",
                             f"<{c}> reflected verbatim, Content-Type {r.ctype or '?'}")
                    return
                if ctx == "attribute" and any(q in after for q in "\"'"):
                    self.add("HIGH", "xss", param, p, "Attribute breakout: quote reflected unencoded", f"...{c}{after}")
                    return
                if ctx == "script" and any(q in after for q in "\"'`"):
                    self.add("HIGH", "xss", param, p, "JavaScript string breakout in <script>", f"...{c}{after}")
                    return
                if tpl.startswith("javascript:") and re.search(r"(href|src|action)\s*=\s*[\"']?javascript:" + c, r.body, re.I):
                    self.add("HIGH", "xss", param, p, "javascript: URL injected into link/src attribute", "")
                    return
            else:
                continue
        # Plain reflection without dangerous chars is informational only
        c = "fz" + secrets.token_hex(4)
        if c in self.t.send(param, c).body:
            if not any(f.category == "xss" and f.param == param for f in self.findings):
                self.add("INFO", "xss", param, c, "Input reflected, but special characters were encoded", "")

    def t_sqli(self, param, orig, base, base_ms, stable):
        for p in SQL_ERROR_PROBES:
            r = self.t.send(param, orig + p)
            if waf_blocked(r, base):
                self.blocked += 1
                continue
            e = sql_error(r.body, base.body)
            if e:
                self.add("HIGH", "sqli", param, orig + p, f"{e[0]} error message triggered (error-based SQLi likely)", e[1])
                break
        # Boolean differential: TRUE ~ baseline, FALSE differs, and twice consistent
        if stable > 0.98:
            for t_p, f_p in SQL_BOOL:
                rt, rf = self.t.send(param, orig + t_p), self.t.send(param, orig + f_p)
                if rt.status == 0 or rf.status == 0:
                    continue
                st, sf = similarity(base.body, rt.body), similarity(base.body, rf.body)
                if st > 0.97 and sf < 0.9 and rt.status == base.status:
                    rt2, rf2 = self.t.send(param, orig + t_p), self.t.send(param, orig + f_p)
                    if similarity(base.body, rt2.body) > 0.97 and similarity(base.body, rf2.body) < 0.9:
                        self.add("HIGH", "sqli", param, f"{t_p} / {f_p}", "Boolean-based SQLi: true/false conditions "
                                 "change the response", f"similarity true={st:.2f} false={sf:.2f}")
                        break
        self._timing(param, orig, base_ms, SQL_TIME, "sqli", "Time-based SQLi")

    def _timing(self, param, orig, base_ms, payloads, cat, label):
        if not self.d:
            return
        for tpl, flavour in payloads:
            p = orig + tpl.format(d=self.d, n=self.d + 1)
            r1 = self.t.send(param, p)
            if r1.ms < base_ms + self.d * 900:
                continue
            ctrl = self.t.send(param, orig + tpl.format(d=0, n=1))
            r2 = self.t.send(param, p)
            if r2.ms >= base_ms + self.d * 900 and ctrl.ms < base_ms + self.d * 500:
                self.add("HIGH", cat, param, p, f"{label} ({flavour}): delay reproduced",
                         f"{r1.ms:.0f}/{r2.ms:.0f} ms with delay vs {ctrl.ms:.0f} ms control, baseline {base_ms:.0f} ms")
                return

    def _expr(self, param, orig, base, cat, title):
        if MARK in base.body:
            print(f"  [!] Baseline already contains {MARK}; skipping {cat} marker tests")
            return
        for p in EXPR_PAYLOADS[cat]:
            for val in (p, orig + p):
                r = self.t.send(param, val)
                if waf_blocked(r, base):
                    self.blocked += 1
                    continue
                if MARK in r.body:
                    self.add("HIGH", cat, param, val, title, f"'{MARK}' (=1337*7331) appeared in response")
                    return

    def t_ssti(self, param, orig, base, _ms, _st):
        self._expr(param, orig, base, "ssti", "Server-side template injection: expression evaluated")

    def t_cmdi(self, param, orig, base, base_ms, _st):
        self._expr(param, orig, base, "cmdi", "OS command injection: shell arithmetic evaluated")
        if not any(f.category == "cmdi" and f.param == param for f in self.findings):
            self._timing(param, orig, base_ms, CMD_TIME, "cmdi", "Blind OS command injection")

    def t_path(self, param, orig, base, _ms, _st):
        for p in PATH_PAYLOADS:
            r = self.t.send(param, p)
            for sig, name in PATH_SIGS:
                if re.search(sig, r.body) and not re.search(sig, base.body):
                    self.add("HIGH", "path", param, p, f"Path traversal / file read: {name} contents returned",
                             re.search(sig, r.body).group(0))
                    return

    def t_nosql(self, param, orig, base, _ms, stable):
        rnd = self.t.send(param, "zz" + secrets.token_hex(6))
        tests = []
        if self.t.json_mode:
            tests = [({"$ne": "zz" + secrets.token_hex(4)}, None), ({"$gt": ""}, None), ({"$regex": ".*"}, None)]
        else:
            tests = [("zz", f"{param}{op}") for op in NOSQL_FORM]
        for val, raw in tests:
            r = self.t.send(param, val, raw_key=raw)
            if r.status == 0 or r.status >= 500:
                continue
            # Operator accepted AND behaves like "match anything", unlike a random literal
            if similarity(r.body, rnd.body) < 0.85 and (r.status != rnd.status or len(r.body) > len(rnd.body) * 1.2):
                self.add("MEDIUM", "nosql", param, json.dumps(val) if raw is None else f"{raw}={val}",
                         "NoSQL operator changed the result vs. a random value (possible operator injection)",
                         f"status {rnd.status}->{r.status}, {len(rnd.body)}->{len(r.body)} bytes")
                return


def main() -> None:
    ap = argparse.ArgumentParser(description="Evidence-based web input fuzzer")
    ap.add_argument("--url", required=True)
    ap.add_argument("--method", default="GET", choices=["GET", "POST", "PUT", "PATCH"])
    ap.add_argument("--param", action="append", dest="params", required=True, help="Parameter to fuzz (repeatable)")
    ap.add_argument("--types", default="xss,sqli,ssti,path,cmdi",
                    help="Comma list of xss,sqli,ssti,path,cmdi,nosql or 'all'")
    ap.add_argument("--payload-type", help=argparse.SUPPRESS)        # v1 compatibility
    ap.add_argument("--json", action="store_true", help="Send POST/PUT body as JSON")
    ap.add_argument("--base", help="Base values: 'a=1&b=2' or JSON with --json")
    ap.add_argument("-H", "--header", action="append", help="Extra header 'Name: value' (repeatable)")
    ap.add_argument("--payload-file", help="Extra payloads, one per line (appended to the original value)")
    ap.add_argument("--time-delay", type=int, default=4, help="Seconds for time-based tests (0 disables)")
    ap.add_argument("--delay", type=float, default=0.0, help="Pause between requests (s)")
    ap.add_argument("--max-requests", type=int, default=0)
    ap.add_argument("--timeout", type=float, default=15)
    ap.add_argument("--user-agent", default="InputFuzzer/2.0 (authorized-testing)")
    ap.add_argument("--output-json")
    a = ap.parse_args()

    types_s = a.payload_type if a.payload_type else a.types
    all_types = ["xss", "sqli", "ssti", "path", "cmdi", "nosql"]
    types = all_types if types_s == "all" else [t.strip() for t in types_s.split(",") if t.strip()]
    bad = [t for t in types if t not in all_types]
    if bad:
        ap.error(f"Unknown type(s): {bad}")
    if a.method == "GET" and a.json:
        ap.error("--json requires a body method (POST/PUT/PATCH)")
    if a.timeout <= a.time_delay:
        a.timeout = a.time_delay + 10
    extra = []
    if a.payload_file:
        with open(a.payload_file, encoding="utf-8") as f:
            extra = [ln.rstrip("\n") for ln in f if ln.strip() and not ln.startswith("#")]

    t = Target(a)
    fz = Fuzzer(t, types, a.time_delay, extra)
    print(f"=== Input Fuzzer v2 === {a.method} {t.url}  types={','.join(types)}")
    try:
        for p in a.params:
            fz.run(p)
    except RuntimeError as exc:
        print(f"  [!] {exc}")
    except KeyboardInterrupt:
        print("  interrupted")

    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    fz.findings.sort(key=lambda f: order[f.severity])
    print(f"\n  {t.count} requests, {fz.blocked} blocked by WAF/filter, {len(fz.findings)} finding(s)\n")
    for f in fz.findings:
        print(f"  [{f.severity}] {f.category.upper()} in '{f.param}': {f.title}")
        print(f"      payload : {f.payload!r}")
        if f.evidence:
            print(f"      evidence: {f.evidence}")
    if fz.blocked and not fz.findings:
        print("  Note: blocking was observed; a WAF can hide vulnerable code -- test origin directly if authorised.")
    if a.output_json:
        with open(a.output_json, "w", encoding="utf-8") as fh:
            json.dump({"url": a.url, "method": a.method, "requests": t.count, "blocked": fz.blocked,
                       "findings": [asdict(f) for f in fz.findings]}, fh, indent=2)
    sys.exit(1 if any(f.severity == "HIGH" for f in fz.findings) else 0)


if __name__ == "__main__":
    main()
