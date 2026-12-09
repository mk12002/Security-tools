"""
Simple IDS (Intrusion Detection System) 
=============================================================
A practical, interview-ready IDS that scans web/server logs for:
  1. Rule-based signatures (brute force, scanning, payload attacks, bot UAs)
  2. Anomaly-based outliers (statistical z-score or IsolationForest)

Architecture mirrors real SOC tooling:
  parse_events() -> rule_engine() -> anomaly_engine() -> alert_generator() -> report

Interview talking points:
  - Signature-based IDS: low false positives for known patterns, blind to novel attacks.
  - Anomaly-based IDS: catches zero-days but higher false positives.
  - SOC triage: analysts need severity, evidence, affected IP, and remediation context.
  - False positives: tuning thresholds per environment is critical.

Usage:
  python simple_ids.py --logfile access.log
  python simple_ids.py --logfile access.log --ruleset rules.json --output-json report.json
  python simple_ids.py --generate-sample sample.log   # generate test log

Sample ruleset (rules.json):
  {
    "failures_threshold": 5,
    "failures_window_seconds": 300,
    "scan_paths_threshold": 15,
    "unusual_endpoints": ["/admin", "/.git", "/.env", "/wp-admin"],
    "anomaly_engine": true
  }

Limitations:
  - Log format parsing is heuristic; custom formats may need regex tuning.
  - Time-window detection requires parseable timestamps.
  - Anomaly detection needs >=50 events to be meaningful.
  - This is passive alerting; it does not block or respond.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import re
import urllib.parse
from collections import defaultdict
from dataclasses import dataclass, asdict, field
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Set


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class Event:
    """Single parsed log event."""
    ip: str
    method: str
    path: str
    status: int
    timestamp: Optional[datetime]
    user_agent: str
    size: int
    raw: str


@dataclass
class Alert:
    """IDS alert for SOC triage."""
    severity: str           # HIGH / MED / LOW
    category: str           # human-readable attack category
    ip: str
    evidence: str
    count: int
    mitre_tactic: str       # MITRE ATT&CK mapping for interview context


# ---------------------------------------------------------------------------
# Parsing  -- supports CLF, JSON, and key=value logs
# ---------------------------------------------------------------------------
# Why three parsers: real environments mix formats (nginx CLF, app JSON logs, WAF kv).

CLF_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+'
    r'\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<path>\S+)\s+\S+"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\d+|-)'
    r'(?:\s+"[^"]*"\s+"(?P<ua>[^"]*)")?'
)

CLF_TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"

KV_RE = re.compile(r'(\w+)=(?:"([^"]*)"|(\S+))')


def _utc_naive(ts: Optional[datetime]) -> Optional[datetime]:
    """Why: CLF timestamps carry an offset, many JSON logs don't. Comparing
    aware and naive datetimes raises, so everything becomes naive UTC."""
    if ts is not None and ts.tzinfo is not None:
        ts = ts.astimezone(timezone.utc).replace(tzinfo=None)
    return ts


def _parse_clf(line: str) -> Optional[Event]:
    m = CLF_RE.match(line)
    if not m:
        return None
    ts = None
    try:
        ts = datetime.strptime(m.group("time"), CLF_TIME_FMT)
    except Exception:
        pass
    size_str = m.group("size")
    return Event(
        ip=m.group("ip"),
        method=m.group("method"),
        path=m.group("path"),
        status=int(m.group("status")),
        timestamp=_utc_naive(ts),
        user_agent=m.group("ua") or "",
        size=int(size_str) if size_str and size_str != "-" else 0,
        raw=line,
    )


def _parse_json(line: str) -> Optional[Event]:
    if not (line.startswith("{") and line.endswith("}")):
        return None
    try:
        obj = json.loads(line)
    except Exception:
        return None
    ts = None
    for key in ("timestamp", "time", "@timestamp", "ts"):
        if key in obj:
            try:
                ts = datetime.fromisoformat(str(obj[key]).replace("Z", "+00:00"))
            except Exception:
                pass
            break
    return Event(
        ip=str(obj.get("ip", obj.get("remote_addr", "unknown"))),
        method=str(obj.get("method", obj.get("request_method", "GET"))),
        path=str(obj.get("path", obj.get("uri", "/"))),
        status=int(obj.get("status", obj.get("response_code", 0))),
        timestamp=_utc_naive(ts),
        user_agent=str(obj.get("user_agent", obj.get("http_user_agent", ""))),
        size=int(obj.get("size", obj.get("body_bytes_sent", 0))),
        raw=line,
    )


def _parse_kv(line: str) -> Optional[Event]:
    pairs = {k: (v1 or v2) for k, v1, v2 in KV_RE.findall(line)}
    if "ip" not in pairs and "src" not in pairs:
        return None
    return Event(
        ip=pairs.get("ip", pairs.get("src", "unknown")),
        method=pairs.get("method", "GET"),
        path=pairs.get("path", pairs.get("uri", "/")),
        status=int(pairs.get("status", pairs.get("code", "0"))),
        timestamp=None,
        user_agent=pairs.get("ua", pairs.get("user_agent", "")),
        size=int(pairs.get("size", pairs.get("bytes", "0"))),
        raw=line,
    )


def parse_line(line: str) -> Optional[Event]:
    line = line.strip()
    if not line:
        return None
    return _parse_clf(line) or _parse_json(line) or _parse_kv(line)


def load_events(logfile: str) -> List[Event]:
    events: List[Event] = []
    with open(logfile, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            ev = parse_line(line)
            if ev:
                events.append(ev)
    return events


# ---------------------------------------------------------------------------
# Rule engine (signature-based)
# ---------------------------------------------------------------------------
# Why signature rules: deterministic, low false-positive, explainable in SOC.

# Attack payload signatures, applied to the URL-decoded request target.
# Why decode first: real attacks arrive percent-encoded (and often double-
# encoded); matching the raw CLF path misses "%27%20OR%201%3D1".
# Why each pattern is anchored to attack *syntax* rather than single
# characters: the previous version flagged every "&" (all query strings) as
# command injection and every apostrophe (O'Brien) as SQLi.
SIGNATURES = [
    # (name, regex, severity, MITRE technique)
    ("Log4Shell/JNDI", re.compile(r"\$\{\s*(?:jndi|\$\{[^}]*\}|lower:|upper:|env:|sys:)", re.I),
     "HIGH", "T1190"),
    ("SQLi", re.compile(
        r"(?:'|\")\s*(?:or|and)\s+[\w'\"]+\s*(?:=|like)|\bunion\b[\s/*+]+(?:all\s+)?select\b"
        r"|\b(?:sleep|pg_sleep|benchmark)\s*\(|\bwaitfor\s+delay\b|information_schema"
        r"|'\s*(?:--|#|/\*)|;\s*(?:drop|insert|update|delete|exec)\b|\bxp_cmdshell\b", re.I),
     "HIGH", "T1190"),
    ("XSS", re.compile(
        r"<\s*(?:script|svg|img|iframe|body|details|math)\b[^>]*(?:>|\bon\w+\s*=)"
        r"|javascript\s*:|\bon(?:error|load|focus|mouseover|toggle|begin)\s*=", re.I),
     "HIGH", "T1189"),
    ("SSTI", re.compile(r"\{\{.*(?:__class__|config|self|request|\d+\s*\*\s*\d+).*\}\}"
                        r"|\$\{\s*\d+\s*\*\s*\d+\s*\}|<%=.*%>|#\{.*\}", re.I),
     "HIGH", "T1190"),
    ("PathTraversal", re.compile(r"(?:\.\.[/\\]){1,}|/etc/(?:passwd|shadow)|\bwin\.ini\b"
                                 r"|/proc/self/|\bboot\.ini\b", re.I),
     "HIGH", "T1083"),
    ("CmdInj", re.compile(
        r"(?:[;|`]|\$\(|&&|\|\|)\s*(?:id|whoami|uname|cat|ls|wget|curl|nc|bash|sh|powershell"
        r"|cmd(?:\.exe)?|ping|nslookup|sleep)\b", re.I),
     "HIGH", "T1059"),
    ("SSRF", re.compile(r"(?:https?|gopher|dict|file)(?::|%3a)//(?:169\.254\.169\.254|metadata\."
                        r"google\.internal|100\.100\.100\.200|127\.0\.0\.1|localhost|\[::1?\])", re.I),
     "HIGH", "T1190"),
    ("XXE", re.compile(r"<!(?:DOCTYPE|ENTITY)[^>]*(?:SYSTEM|PUBLIC)", re.I), "HIGH", "T1190"),
    ("PrototypePollution", re.compile(r"(?:__proto__|constructor\[prototype\]|constructor\.prototype)",
                                      re.I), "MED", "T1190"),
    ("ExploitPath", re.compile(
        r"/cgi-bin/.*(?:\.\.|%2e)|/vendor/phpunit/.*eval-stdin|/actuator/(?:env|heapdump|gateway)"
        r"|/\+CSCOE\+/|/remote/fgt_lang|/mgmt/tm/util/bash|/owa/auth/.*\.aspx\?.*autodiscover"
        r"|/api/v1/totp/user-backup-code|/ui/vropspluginui|/wls-wsat/", re.I),
     "HIGH", "T1190"),
]

# Benign path prefixes that should never trigger payload rules (static assets).
BENIGN_EXT = re.compile(r"\.(?:css|js|png|jpe?g|gif|svg|ico|woff2?|map)$", re.I)

# Known scanner/bot user agents
BOT_UA_PATTERNS = re.compile(
    r"(nikto|sqlmap|nmap|dirbuster|gobuster|feroxbuster|ffuf|wpscan|nuclei|masscan|zgrab"
    r"|httpx|katana|acunetix|nessus|openvas|interactsh|curl/|python-requests|go-http-client"
    r"|libwww-perl)",
    re.I,
)


def _decode(path: str, rounds: int = 2) -> str:
    """Percent-decode up to `rounds` times (double-encoding evasion)."""
    for _ in range(rounds):
        new = urllib.parse.unquote_plus(path)
        if new == path:
            break
        path = new
    return path


def _compile_custom(rules: Dict) -> list:
    """Load user signatures from the ruleset:
    "custom_signatures": [{"name": "...", "pattern": "regex", "severity": "HIGH",
                           "mitre": "T1190", "field": "path|user_agent"}]
    """
    out = []
    for r in rules.get("custom_signatures", []):
        try:
            out.append((r["name"], re.compile(r["pattern"], re.I), r.get("severity", "MED"),
                        r.get("mitre", ""), r.get("field", "path")))
        except (KeyError, re.error) as exc:
            print(f"[!] Skipping invalid custom signature {r!r}: {exc}")
    return out


def rule_engine(events: List[Event], rules: Dict) -> List[Alert]:
    """
    Signature-based detection.
    Why rules are structured per-IP: SOC analysts triage by source, not by event.
    """
    alerts: List[Alert] = []

    failures_threshold = int(rules.get("failures_threshold", 5))
    window = timedelta(seconds=int(rules.get("failures_window_seconds", 300)))
    failure_statuses = set(rules.get("failure_statuses", [401, 403, 429]))
    scan_paths_threshold = int(rules.get("scan_paths_threshold", 15))
    unusual_endpoints = set(rules.get("unusual_endpoints", [
        "/admin", "/.git", "/.git/config", "/.env", "/wp-admin", "/wp-login.php",
        "/phpmyadmin", "/actuator", "/actuator/env", "/server-status", "/.aws/credentials",
        "/.DS_Store", "/config.json", "/.svn/entries", "/debug/pprof", "/graphql",
    ]))
    custom = _compile_custom(rules)

    failure_times: Dict[str, List[datetime]] = defaultdict(list)
    failures_untimed: Dict[str, int] = defaultdict(int)
    paths_by_ip: Dict[str, Set[str]] = defaultdict(set)
    total_by_ip: Dict[str, int] = defaultdict(int)
    unusual_by_ip: Dict[str, Set[str]] = defaultdict(set)
    payload_by_ip: Dict[str, List[tuple]] = defaultdict(list)
    bot_ips: Dict[str, str] = {}

    for ev in events:
        total_by_ip[ev.ip] += 1
        decoded = _decode(ev.path)
        paths_by_ip[ev.ip].add(decoded.split("?", 1)[0])

        if ev.status in failure_statuses:
            if ev.timestamp:
                failure_times[ev.ip].append(ev.timestamp)
            else:
                failures_untimed[ev.ip] += 1

        if decoded.split("?", 1)[0].rstrip("/") in unusual_endpoints or \
                decoded.split("?", 1)[0] in unusual_endpoints:
            unusual_by_ip[ev.ip].add(decoded.split("?", 1)[0])

        # Payload rules. Header-borne attacks (Log4Shell in User-Agent) are
        # common, so the UA is scanned for the injection-class signatures too.
        if not (BENIGN_EXT.search(decoded.split("?", 1)[0]) and "?" not in decoded):
            for name, rx, sev, mitre in SIGNATURES:
                if rx.search(decoded):
                    payload_by_ip[ev.ip].append((name, sev, mitre, ev.status, decoded[:100]))
                    break
        if ev.user_agent:
            ua = _decode(ev.user_agent)
            for name, rx, sev, mitre in SIGNATURES[:3]:
                if rx.search(ua):
                    payload_by_ip[ev.ip].append((name + " (UA)", sev, mitre, ev.status, ua[:100]))
                    break
            if BOT_UA_PATTERNS.search(ev.user_agent):
                bot_ips[ev.ip] = ev.user_agent[:60]
        for name, rx, sev, mitre, fld in custom:
            target = ev.user_agent if fld == "user_agent" else decoded
            if rx.search(target or ""):
                payload_by_ip[ev.ip].append((name, sev, mitre, ev.status, target[:100]))

    # 1. Brute force within a sliding time window (two-pointer, O(n) per IP).
    # Why a window: 5 failures spread over a month is a forgetful user, 5 in a
    # minute is an attack.
    for ip in set(failure_times) | set(failures_untimed):
        times = sorted(failure_times.get(ip, []))
        best, lo = 0, 0
        for hi in range(len(times)):
            while times[hi] - times[lo] > window:
                lo += 1
            best = max(best, hi - lo + 1)
        best = max(best, failures_untimed.get(ip, 0))
        if best >= failures_threshold:
            alerts.append(Alert(
                severity="HIGH" if best >= failures_threshold * 3 else "MED",
                category="Brute-force / credential stuffing",
                ip=ip,
                evidence=f"{best} auth failures within {int(window.total_seconds())}s "
                         f"(statuses {sorted(failure_statuses)})",
                count=best,
                mitre_tactic="TA0006 Credential Access / T1110",
            ))

    # 2. Scanning behavior
    for ip, paths in paths_by_ip.items():
        if len(paths) >= scan_paths_threshold:
            alerts.append(Alert(
                severity="MED",
                category="Scanning / enumeration",
                ip=ip,
                evidence=f"{len(paths)} unique paths probed, {total_by_ip[ip]} total requests",
                count=len(paths),
                mitre_tactic="TA0043 Reconnaissance / T1595.003",
            ))

    # 3. Unusual endpoint access (deduplicated per IP)
    for ip, endpoints in unusual_by_ip.items():
        alerts.append(Alert(
            severity="MED",
            category="Sensitive endpoint probing",
            ip=ip,
            evidence=f"Accessed: {', '.join(sorted(endpoints))}",
            count=len(endpoints),
            mitre_tactic="TA0007 Discovery / T1595.003",
        ))

    # 4. Attack payloads. Why the status split: a payload answered with 2xx
    # (and not a WAF block) is the one an analyst must look at first - it may
    # have reached the application.
    for ip, hits in payload_by_ip.items():
        kinds = sorted({h[0] for h in hits})
        mitres = sorted({h[2] for h in hits if h[2]})
        reached = [h for h in hits if 200 <= h[3] < 300]
        samples = list(dict.fromkeys(f"{h[0]}: {h[4]}" for h in hits))[:5]
        sev = "HIGH" if any(h[1] == "HIGH" for h in hits) else "MED"
        cat = "Attack payload detected"
        if reached:
            cat += f" ({len(reached)} answered 2xx - verify impact)"
        alerts.append(Alert(
            severity=sev,
            category=cat,
            ip=ip,
            evidence=f"{len(hits)} malicious requests [{', '.join(kinds)}]; samples: "
                     + "; ".join(samples),
            count=len(hits),
            mitre_tactic="TA0001 Initial Access / " + ",".join(mitres),
        ))

    # 5. Known scanner/bot UA
    for ip, ua in bot_ips.items():
        alerts.append(Alert(
            severity="LOW",
            category="Known scanner user-agent",
            ip=ip,
            evidence=f"UA: {ua}",
            count=total_by_ip.get(ip, 1),
            mitre_tactic="TA0043 Reconnaissance / T1595",
        ))

    return alerts


# ---------------------------------------------------------------------------
# Anomaly engine (statistical / optional ML)
# ---------------------------------------------------------------------------

def anomaly_engine(events: List[Event], enabled: bool = True) -> List[Alert]:
    """
    Anomaly-based IDS using z-score or IsolationForest.
    Why: catches attacks that don't match known signatures (zero-days, custom tools).
    Tradeoff: higher false-positive rate; requires analyst judgement.
    """
    if not enabled or len(events) < 50:
        return []

    # Aggregate per-IP features
    stats: Dict[str, Dict] = {}
    for ev in events:
        s = stats.setdefault(ev.ip, {"total": 0, "errors": 0, "paths": set(), "methods": set()})
        s["total"] += 1
        if 400 <= ev.status < 600:
            s["errors"] += 1
        s["paths"].add(ev.path)
        s["methods"].add(ev.method)

    ips = list(stats.keys())
    if len(ips) < 5:
        return []

    # Feature matrix: [total_requests, unique_paths, error_rate, method_count]
    X = []
    for ip in ips:
        total = stats[ip]["total"]
        X.append([
            total,
            len(stats[ip]["paths"]),
            stats[ip]["errors"] / max(1, total),
            len(stats[ip]["methods"]),
        ])

    # Try IsolationForest first
    try:
        from sklearn.ensemble import IsolationForest  # type: ignore
        model = IsolationForest(contamination=0.05, random_state=42)
        preds = model.fit_predict(X)
        alerts: List[Alert] = []
        for ip, pred, feats in zip(ips, preds, X):
            if pred == -1:
                alerts.append(Alert(
                    severity="MED",
                    category="Anomalous traffic (ML)",
                    ip=ip,
                    evidence=(
                        f"IsolationForest outlier: requests={int(feats[0])}, "
                        f"paths={int(feats[1])}, err_rate={feats[2]:.2f}"
                    ),
                    count=int(feats[0]),
                    mitre_tactic="TA0007 Discovery",
                ))
        return alerts
    except ImportError:
        pass

    # Fallback: z-score
    def z_scores(values: List[float]) -> List[float]:
        n = len(values)
        mean = sum(values) / n
        var = sum((v - mean) ** 2 for v in values) / max(1, n - 1)
        std = math.sqrt(var) if var > 0 else 1.0
        return [(v - mean) / std for v in values]

    z_totals = z_scores([x[0] for x in X])
    z_paths = z_scores([x[1] for x in X])

    alerts = []
    for i, ip in enumerate(ips):
        if z_totals[i] > 2.5 or z_paths[i] > 2.5:
            alerts.append(Alert(
                severity="MED",
                category="Anomalous traffic (z-score)",
                ip=ip,
                evidence=f"z_requests={z_totals[i]:.1f}, z_paths={z_paths[i]:.1f}",
                count=int(X[i][0]),
                mitre_tactic="TA0007 Discovery",
            ))
    return alerts


# ---------------------------------------------------------------------------
# Alert generator  -- merge, deduplicate, prioritize
# ---------------------------------------------------------------------------

def alert_generator(rule_alerts: List[Alert], anomaly_alerts: List[Alert]) -> List[Alert]:
    """
    Consolidate alerts, removing duplicates and sorting by severity.
    Why: SOC analysts need a concise, prioritized list  -- not raw noise.
    """
    all_alerts = rule_alerts + anomaly_alerts

    # Deduplicate by (category, ip)
    seen: set = set()
    unique: List[Alert] = []
    for a in all_alerts:
        key = (a.category, a.ip)
        if key not in seen:
            seen.add(key)
            unique.append(a)

    severity_rank = {"HIGH": 3, "MED": 2, "LOW": 1}
    return sorted(unique, key=lambda a: severity_rank.get(a.severity, 0), reverse=True)


# ---------------------------------------------------------------------------
# Sample log generator (for testing without a real log file)
# ---------------------------------------------------------------------------

def generate_sample_log(path: str, num_events: int = 500) -> None:
    """
    Produce a realistic mixed-traffic log for IDS testing.
    Why: enables immediate testing without hunting for sample data.
    """
    normal_ips = [f"10.0.1.{i}" for i in range(1, 20)]
    attacker_ip = "203.0.113.42"
    scanner_ip = "198.51.100.99"

    normal_paths = ["/", "/index.html", "/about", "/api/v1/users", "/static/style.css",
                    "/api/v1/products", "/contact", "/blog/post-1"]
    sensitive_paths = ["/admin", "/.git/config", "/.env", "/wp-login.php", "/actuator/health"]
    sqli_paths = ["/search?q=' OR 1=1--", "/login?user=admin'--", "/api?id=1 UNION SELECT * FROM users"]
    xss_paths = ["/comment?body=<script>alert(1)</script>", "/search?q=<img onerror=alert(1)>"]

    base_time = datetime(2026, 4, 30, 8, 0, 0)
    lines: List[str] = []

    for i in range(num_events):
        ts = base_time + timedelta(seconds=i * 2)
        ts_str = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")

        # 80% normal, 10% brute-force, 5% scanner, 5% payload attacks
        r = random.random()
        if r < 0.80:
            ip = random.choice(normal_ips)
            path = random.choice(normal_paths)
            status = random.choice([200, 200, 200, 304, 301])
            ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
        elif r < 0.90:
            ip = attacker_ip
            path = "/login"
            status = random.choice([401, 401, 401, 403])
            ua = "python-requests/2.28.0"
        elif r < 0.95:
            ip = scanner_ip
            path = random.choice(sensitive_paths + [f"/probe-{random.randint(1,100)}"])
            status = random.choice([404, 403, 200])
            ua = "Nikto/2.1.6"
        else:
            ip = attacker_ip
            path = random.choice(sqli_paths + xss_paths)
            status = random.choice([200, 500, 403])
            ua = "sqlmap/1.7"

        size = random.randint(200, 15000)
        line = f'{ip} - - [{ts_str}] "GET {path} HTTP/1.1" {status} {size} "-" "{ua}"'
        lines.append(line)

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"Generated {num_events} sample log events -> {path}")


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_report(events: List[Event], alerts: List[Alert]) -> None:
    print("=== Simple IDS ===")
    print(f"Events parsed  : {len(events)}")
    print(f"Unique IPs     : {len(set(e.ip for e in events))}")
    print(f"Alerts generated: {len(alerts)}")
    print()

    # Summary by severity
    sev_counts = defaultdict(int)
    for a in alerts:
        sev_counts[a.severity] += 1
    print(f"  HIGH: {sev_counts.get('HIGH', 0)}  MED: {sev_counts.get('MED', 0)}  LOW: {sev_counts.get('LOW', 0)}")
    print()

    for a in alerts:
        print(f"[{a.severity}] {a.category}")
        print(f"  IP       : {a.ip}")
        print(f"  Evidence : {a.evidence}")
        print(f"  MITRE    : {a.mitre_tactic}")
        print()

    # --- Educational footer ---
    print("=" * 50)
    print("IDS Concepts (interview-ready):")
    print()
    print("  Signature-based IDS:")
    print("    - Matches traffic against known-bad patterns (like antivirus signatures)")
    print("    - Low false positives; blind to novel/zero-day attacks")
    print("    - Examples: Snort rules, Suricata, this tool's rule_engine()")
    print()
    print("  Anomaly-based IDS:")
    print("    - Builds a baseline of 'normal' and alerts on deviations")
    print("    - Catches unknown attacks; higher false-positive rate")
    print("    - Examples: ML models, statistical thresholds, this tool's anomaly_engine()")
    print()
    print("  False positives & SOC triage:")
    print("    - Every alert must include evidence for analyst to verify")
    print("    - Tuning thresholds per environment reduces alert fatigue")
    print("    - MITRE ATT&CK mapping helps analysts understand attacker intent")
    print()
    print("  Limitations of this tool:")
    print("    - Passive only (no blocking/response)")
    print("    - Time-window analysis requires parseable timestamps")
    print("    - Real IDS (Snort/Suricata) inspects packets, not just logs")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Simple IDS  -- signature + anomaly detection on log files",
    )
    parser.add_argument("--logfile", help="Path to log file to analyze")
    parser.add_argument("--ruleset", help="JSON ruleset file (optional)")
    parser.add_argument("--output-json", help="Write JSON report to file")
    parser.add_argument("--generate-sample", metavar="PATH",
                        help="Generate a sample log file for testing")

    args = parser.parse_args()

    if args.generate_sample:
        generate_sample_log(args.generate_sample)
        return

    if not args.logfile:
        parser.error("--logfile is required (or use --generate-sample)")

    # Load ruleset
    rules: Dict = {}
    if args.ruleset:
        with open(args.ruleset, "r", encoding="utf-8") as f:
            rules = json.load(f)

    events = load_events(args.logfile)
    if not events:
        print("No events parsed from log file.")
        return

    rule_alerts = rule_engine(events, rules)
    anomaly_alerts = anomaly_engine(events, enabled=rules.get("anomaly_engine", True))
    alerts = alert_generator(rule_alerts, anomaly_alerts)

    print_report(events, alerts)

    if args.output_json:
        report = {
            "events_parsed": len(events),
            "unique_ips": len(set(e.ip for e in events)),
            "alerts": [asdict(a) for a in alerts],
        }
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"\nJSON report written to {args.output_json}")


if __name__ == "__main__":
    main()
