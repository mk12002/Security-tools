"""
Secrets Scanner
===============
Finds hard-coded credentials in source trees, staged changes and git
history: cloud keys, AI-provider keys, SaaS tokens, private keys,
connection strings and high-entropy generic secrets.

Why this tool exists (security reasoning):
  Leaked credentials are the most common initial-access vector in cloud
  breaches. Public reports in 2024-2025 counted tens of millions of new
  secrets pushed to public GitHub each year, and AI-provider keys
  (OpenAI, Anthropic, Hugging Face) became one of the fastest-growing
  categories because they are pasted straight into notebooks and demos. A key
  deleted in a later commit is still in history, so scanning only the
  working tree is not enough.

How detection works:
  1. Provider rules: precise regexes for well-known token formats (prefixes
     like AKIA, ghp_, sk-ant-api03-, glpat-, xoxb-). These have very low
     false-positive rates because the formats are structured.
  2. Generic rules: "password = '...'" style assignments, gated by Shannon
     entropy and a placeholder filter so "changeme" / "${VAR}" / "<token>"
     don't fire.
  3. Context: inline allow markers ("secrets-scanner:allow", "gitleaks:allow")
     and a baseline file let teams accept known false positives without
     disabling the rule.

Usage:
  python secrets_scanner.py --path .                       # working tree
  python secrets_scanner.py --path . --git-history          # every commit
  python secrets_scanner.py --path . --staged               # pre-commit hook
  python secrets_scanner.py --path . --sarif out.sarif      # GitHub code scanning
  python secrets_scanner.py --path . --baseline .secrets-baseline.json --update-baseline
  python secrets_scanner.py --path . --baseline .secrets-baseline.json   # only new ones

Exit code: 1 when unsuppressed findings at or above --fail-on exist (CI gate).

Limitations:
  - Regex detection: novel or custom token formats only hit generic rules.
  - No live verification of secrets (by design: detection over exploitation;
    calling a provider with a found key is itself credential use).
  - Encoded/encrypted secrets (base64 blobs, sops files) are not decoded.
  - --git-history shells out to git and can be slow on very large repos.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
from dataclasses import dataclass, asdict, field
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


@dataclass
class Rule:
    id: str
    description: str
    regex: "re.Pattern[str]"
    severity: str = "HIGH"          # CRITICAL / HIGH / MEDIUM / LOW
    group: int = 0                  # capture group holding the secret
    min_entropy: float = 0.0        # Shannon bits/char gate (0 = off)
    keywords: Tuple[str, ...] = ()  # cheap pre-filter (lower-case substrings)


def _r(p: str, flags: int = 0) -> "re.Pattern[str]":
    return re.compile(p, flags)


RULES: List[Rule] = [
    # --- Cloud ---
    Rule("aws-access-key-id", "AWS access key ID",
         _r(r"\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b"), "HIGH", 1,
         keywords=("akia", "asia", "abia", "acca")),
    Rule("aws-secret-access-key", "AWS secret access key",
         _r(r"(?i)aws.{0,20}?(?:secret|sk).{0,20}?['\"=:\s]([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])"),
         "CRITICAL", 1, 4.0, ("aws",)),
    Rule("gcp-service-account", "GCP service-account private key (JSON)",
         _r(r"\"type\"\s*:\s*\"service_account\"[\s\S]{0,400}?\"private_key_id\"\s*:\s*\"([a-f0-9]{40})\""),
         "CRITICAL", 1, keywords=("service_account",)),
    Rule("google-api-key", "Google API key",
         _r(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), "HIGH", 1, keywords=("aiza",)),
    Rule("azure-storage-key", "Azure storage account key / connection string",
         _r(r"(?i)AccountKey=([A-Za-z0-9+/]{86}==)"), "CRITICAL", 1, keywords=("accountkey",)),
    Rule("azure-sas-token", "Azure SAS token signature",
         _r(r"(?i)[?&]sig=([A-Za-z0-9%/+]{40,}={0,2})(?:&|$|\s|['\"])"), "HIGH", 1,
         keywords=("sig=",)),
    Rule("azure-ad-client-secret", "Azure AD / Entra client secret",
         _r(r"\b([a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.\-]{31,34})\b"), "HIGH", 1,
         keywords=("q~",)),
    Rule("digitalocean-token", "DigitalOcean token",
         _r(r"\b(do[opr]_v1_[a-f0-9]{64})\b"), "HIGH", 1, keywords=("_v1_",)),
    # --- AI providers ---
    Rule("anthropic-api-key", "Anthropic API key",
         _r(r"\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,120})"), "CRITICAL", 1,
         keywords=("sk-ant-",)),
    Rule("openai-api-key", "OpenAI API key",
         _r(r"\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,200}"
            r"|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})"), "CRITICAL", 1,
         keywords=("sk-",)),
    Rule("huggingface-token", "Hugging Face access token",
         _r(r"\b(hf_[A-Za-z]{34})\b"), "HIGH", 1, keywords=("hf_",)),
    Rule("google-gemini-key", "Google AI Studio / Gemini key", _r(r"\b(AIza[0-9A-Za-z_\-]{35})\b"),
         "HIGH", 1, keywords=("gemini", "generativelanguage")),
    Rule("replicate-token", "Replicate API token", _r(r"\b(r8_[A-Za-z0-9]{37})\b"), "HIGH", 1,
         keywords=("r8_",)),
    Rule("groq-api-key", "Groq API key", _r(r"\b(gsk_[A-Za-z0-9]{52})\b"), "HIGH", 1,
         keywords=("gsk_",)),
    # --- Source control / CI / registries ---
    Rule("github-token", "GitHub token",
         _r(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255})\b"), "CRITICAL", 1,
         keywords=("ghp_", "gho_", "ghu_", "ghs_", "ghr_")),
    Rule("github-fine-grained-pat", "GitHub fine-grained PAT",
         _r(r"\b(github_pat_[A-Za-z0-9_]{82})\b"), "CRITICAL", 1, keywords=("github_pat_",)),
    Rule("gitlab-token", "GitLab token",
         _r(r"\b(gl(?:pat|dt|ptt|rt|cbt|oas)-[A-Za-z0-9_\-]{20,})\b"), "CRITICAL", 1,
         keywords=("glpat-", "gldt-", "glptt-", "glrt-", "glcbt-", "gloas-")),
    Rule("npm-token", "npm access token", _r(r"\b(npm_[A-Za-z0-9]{36})\b"), "HIGH", 1,
         keywords=("npm_",)),
    Rule("pypi-token", "PyPI upload token", _r(r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})"),
         "HIGH", 1, keywords=("pypi-",)),
    Rule("docker-hub-pat", "Docker Hub PAT", _r(r"\b(dckr_pat_[A-Za-z0-9_\-]{27})\b"), "HIGH", 1,
         keywords=("dckr_pat_",)),
    # --- SaaS ---
    Rule("slack-token", "Slack token",
         _r(r"\b(xox[baprse]-[0-9A-Za-z\-]{10,250})"), "HIGH", 1, keywords=("xox",)),
    Rule("slack-webhook", "Slack incoming webhook",
         _r(r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})"),
         "MEDIUM", 1, keywords=("hooks.slack.com",)),
    Rule("discord-webhook", "Discord webhook",
         _r(r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w\-]{60,})"),
         "MEDIUM", 1, keywords=("discord",)),
    Rule("stripe-secret-key", "Stripe live secret/restricted key",
         _r(r"\b((?:sk|rk)_live_[0-9A-Za-z]{24,99})\b"), "CRITICAL", 1, keywords=("_live_",)),
    Rule("twilio-api-key", "Twilio API key SID", _r(r"\b(SK[0-9a-fA-F]{32})\b"), "MEDIUM", 1,
         keywords=("twilio",)),
    Rule("sendgrid-api-key", "SendGrid API key",
         _r(r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b"), "HIGH", 1, keywords=("sg.",)),
    Rule("mailgun-api-key", "Mailgun API key", _r(r"\b(key-[0-9a-f]{32})\b"), "MEDIUM", 1,
         keywords=("key-",)),
    Rule("shopify-token", "Shopify access token",
         _r(r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b"), "HIGH", 1, keywords=("shp",)),
    Rule("telegram-bot-token", "Telegram bot token",
         _r(r"\b(\d{8,10}:AA[0-9A-Za-z_\-]{33})\b"), "MEDIUM", 1, keywords=(":aa",)),
    Rule("hashicorp-vault-token", "HashiCorp Vault token",
         _r(r"\b(hv[sbr]\.[A-Za-z0-9_\-]{24,})\b"), "HIGH", 1, keywords=("hvs.", "hvb.", "hvr.")),
    Rule("doppler-token", "Doppler token", _r(r"\b(dp\.(?:pt|st|sa|ct|scim)\.[A-Za-z0-9]{40,44})\b"),
         "HIGH", 1, keywords=("dp.",)),
    Rule("databricks-token", "Databricks token", _r(r"\b(dapi[a-f0-9]{32}(?:-\d)?)\b"), "HIGH", 1,
         keywords=("dapi",)),
    Rule("atlassian-token", "Atlassian API token", _r(r"\b(ATATT3[A-Za-z0-9_\-=]{180,})"), "HIGH", 1,
         keywords=("atatt3",)),
    Rule("new-relic-key", "New Relic user key", _r(r"\b(NRAK-[A-Z0-9]{27})\b"), "MEDIUM", 1,
         keywords=("nrak-",)),
    # --- Keys and credentials in generic shapes ---
    Rule("private-key", "Private key block",
         # Why require a base64 body: code that *builds* PEM (f"-----BEGIN {kind}...")
         # contains the header but no key material.
         _r(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----)"
            r"(?:\n|\s)+[A-Za-z0-9+/=]{20,}"),
         "CRITICAL", 1, keywords=("private key",)),
    Rule("connection-string", "Credentials in connection URI",
         _r(r"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql"
            r"|sqlserver|ftp|smtp)://[^\s:@/'\"]{1,64}:([^\s@/'\"]{3,128})@[^\s'\"]+)"),
         "HIGH", 2, keywords=("://",)),
    Rule("jwt", "JSON Web Token",
         _r(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"),
         "MEDIUM", 1, keywords=("eyj",)),
    Rule("basic-auth-url", "Basic-auth credentials in URL",
         _r(r"\bhttps?://[^\s:@/'\"]{1,64}:([^\s@/'\"]{3,128})@[\w.\-]+"), "MEDIUM", 1,
         keywords=("http",)),
    Rule("generic-secret", "Generic secret assignment",
         _r(r"(?i)\b[\w.\-]{0,30}(?:password|passwd|pwd|secret|api[_\-]?key|apikey|token"
            r"|auth[_\-]?key|access[_\-]?key|client[_\-]?secret|private[_\-]?key)"
            r"[\w.\-]{0,20}\s*(?:=|:|:=|=>|\?\?=)\s*['\"`]([^'\"`\s]{8,200})['\"`]"),
         "MEDIUM", 1, 3.5, ("pass", "pwd", "secret", "key", "token")),
]

# Values that look like secrets but are placeholders. Why: the generic rule
# is noisy without this; tutorials and config templates are full of these.
PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:x{4,}|\*{3,}|\.{3,}|<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\}|%\([^)]+\)s|%s"
    r"|\$[A-Z_][A-Z0-9_]*|process\.env\..*|os\.environ.*|env\(.*|"
    r".*(?:example|sample|dummy|placeholder|changeme|change_me|your[_\-]?|redacted|"
    r"insert|replace|fake|test1234|password123|secret123|foobar|lorem).*)$")
ALLOW_MARKERS = ("secrets-scanner:allow", "gitleaks:allow", "nosec", "pragma: allowlist secret")

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", "dist", "build",
             ".mypy_cache", ".pytest_cache", ".idea", ".next", "target", "vendor", ".terraform"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".tgz", ".7z",
            ".exe", ".dll", ".so", ".dylib", ".class", ".jar", ".woff", ".woff2", ".ttf",
            ".mp3", ".mp4", ".mov", ".pyc", ".lock", ".min.js", ".map", ".svg", ".webp"}
MAX_FILE_BYTES = 2 * 1024 * 1024
SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    rule_id: str
    description: str
    severity: str
    file: str
    line: int
    secret_redacted: str
    entropy: float
    fingerprint: str
    commit: str = ""
    author: str = ""
    context: str = ""
    suppressed: bool = False


def redact(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return secret[:4] + "*" * min(len(secret) - 8, 20) + secret[-4:]


def fingerprint(rule_id: str, path: str, secret: str) -> str:
    # Why hash instead of storing the secret: the baseline is committed to
    # the repo, so it must never contain the credential itself.
    return hashlib.sha256(f"{rule_id}:{path}:{secret}".encode()).hexdigest()[:32]


def scan_text(text: str, path: str, line_offset: int = 0, commit: str = "",
              author: str = "") -> List[Finding]:
    findings: List[Finding] = []
    lower = text.lower()
    lines = text.splitlines()
    seen = set()
    for rule in RULES:
        if rule.keywords and not any(k in lower for k in rule.keywords):
            continue
        for m in rule.regex.finditer(text):
            secret = m.group(rule.group) if rule.group else m.group(0)
            if not secret:
                continue
            if rule.id not in ("private-key", "gcp-service-account") and PLACEHOLDER_RE.match(secret):
                continue
            ent = shannon_entropy(secret)
            if rule.min_entropy and ent < rule.min_entropy:
                continue
            line_no = text.count("\n", 0, m.start()) + 1
            line_text = lines[line_no - 1] if line_no - 1 < len(lines) else ""
            if any(mark in line_text for mark in ALLOW_MARKERS):
                continue
            key = (secret, line_no)
            if key in seen:  # e.g. google-api-key and gemini both match
                continue
            seen.add(key)
            findings.append(Finding(
                rule_id=rule.id, description=rule.description, severity=rule.severity,
                file=path, line=line_no + line_offset, secret_redacted=redact(secret),
                entropy=round(ent, 2), fingerprint=fingerprint(rule.id, path, secret),
                commit=commit, author=author,
                context=line_text.strip().replace(secret, redact(secret))[:160],
            ))
    return findings


def _is_binary(chunk: bytes) -> bool:
    return b"\0" in chunk[:8192]


def iter_files(root: str, exclude: List[str]) -> Iterator[str]:
    if os.path.isfile(root):
        yield root
        return
    ex = [re.compile(e) for e in exclude]
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace("\\", "/")
            low = fn.lower()
            if any(low.endswith(e) for e in SKIP_EXT):
                continue
            if any(r.search(rel) for r in ex):
                continue
            yield full


def scan_tree(root: str, exclude: List[str]) -> Tuple[List[Finding], int]:
    findings: List[Finding] = []
    count = 0
    for path in iter_files(root, exclude):
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                continue
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            continue
        if _is_binary(data):
            continue
        count += 1
        rel = os.path.relpath(path, root if os.path.isdir(root) else os.path.dirname(root) or ".")
        findings.extend(scan_text(data.decode("utf-8", "replace"), rel.replace("\\", "/")))
    return findings, count


# ---------------------------------------------------------------------------
# Git modes
# ---------------------------------------------------------------------------


def _git(args: List[str], cwd: str) -> str:
    res = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True,
                         encoding="utf-8", errors="replace")
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or "git failed")
    return res.stdout


def scan_diff_output(diff: str, commit: str = "", author: str = "") -> List[Finding]:
    """Scan only *added* lines of a unified diff, tracking file and line."""
    findings: List[Finding] = []
    current_file = ""
    new_line = 0
    buf: List[Tuple[int, str]] = []

    def flush() -> None:
        if current_file and buf:
            # Join consecutive added lines so multi-line secrets (PEM, JSON
            # service accounts) still match; map back via line_offset.
            start = buf[0][0]
            text = "\n".join(t for _, t in buf)
            findings.extend(scan_text(text, current_file, start - 1, commit, author))
        buf.clear()

    for raw in diff.splitlines():
        if raw.startswith("+++ "):
            flush()
            current_file = raw[6:] if raw.startswith("+++ b/") else ""
        elif raw.startswith("@@"):
            flush()
            m = re.search(r"\+(\d+)", raw)
            new_line = int(m.group(1)) if m else 0
        elif raw.startswith("+") and not raw.startswith("+++"):
            if buf and buf[-1][0] != new_line - 1:
                flush()
            buf.append((new_line, raw[1:]))
            new_line += 1
        elif raw.startswith("-"):
            continue
        else:
            flush()
            new_line += 1
    flush()
    return findings


def scan_git_history(repo: str, max_commits: int) -> List[Finding]:
    """Walk every commit on every ref. Why --all: secrets often live on
    abandoned feature branches that nobody thinks of as 'the code'."""
    out = _git(["log", "--all", "-p", "--no-color", "--no-ext-diff", "-U0",
                f"--max-count={max_commits}", "--format=%x00COMMIT %H %ae"], repo)
    findings: List[Finding] = []
    for chunk in out.split("\x00COMMIT ")[1:]:
        header, _, diff = chunk.partition("\n")
        parts = header.split(" ", 1)
        commit = parts[0]
        author = parts[1] if len(parts) > 1 else ""
        findings.extend(scan_diff_output(diff, commit[:12], author))
    # The same secret in N commits is one incident, keep earliest-listed.
    uniq: Dict[str, Finding] = {}
    for f in findings:
        uniq.setdefault(f.fingerprint, f)
    return list(uniq.values())


def scan_staged(repo: str) -> List[Finding]:
    return scan_diff_output(_git(["diff", "--cached", "--no-color", "-U0"], repo))


# ---------------------------------------------------------------------------
# Baseline + output
# ---------------------------------------------------------------------------


def load_baseline(path: str) -> set:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return {e["fingerprint"] for e in data.get("findings", [])}
    except (OSError, ValueError, KeyError):
        return set()


def write_baseline(path: str, findings: List[Finding]) -> None:
    data = {"tool": "secrets-scanner", "version": 1,
            "findings": [{"fingerprint": f.fingerprint, "rule_id": f.rule_id, "file": f.file,
                          "line": f.line} for f in findings]}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)


def to_sarif(findings: List[Finding]) -> dict:
    """SARIF 2.1.0 so results show up in GitHub/GitLab code-scanning UIs."""
    level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    used = sorted({f.rule_id for f in findings})
    rules = [{"id": r.id, "name": r.id, "shortDescription": {"text": r.description},
              "defaultConfiguration": {"level": level[r.severity]}}
             for r in RULES if r.id in used]
    results = []
    for f in findings:
        results.append({
            "ruleId": f.rule_id, "level": level.get(f.severity, "warning"),
            "message": {"text": f"{f.description}: {f.secret_redacted}"
                                + (f" (commit {f.commit})" if f.commit else "")},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.file},
                "region": {"startLine": max(1, f.line)}}}],
            "partialFingerprints": {"secretFingerprint/v1": f.fingerprint},
        })
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "secrets-scanner", "rules": rules}},
                      "results": results}]}


def main() -> int:
    ap = argparse.ArgumentParser(description="Scan files and git history for leaked secrets")
    ap.add_argument("--path", default=".", help="File or directory (repo root for git modes)")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--git-history", action="store_true", help="Scan all commits on all refs")
    mode.add_argument("--staged", action="store_true", help="Scan staged changes (pre-commit)")
    ap.add_argument("--max-commits", type=int, default=10000)
    ap.add_argument("--exclude", action="append", default=[],
                    help="Regex on relative path to skip (repeatable)")
    ap.add_argument("--baseline", help="Baseline JSON of accepted findings")
    ap.add_argument("--update-baseline", action="store_true",
                    help="Write all current findings to --baseline and exit 0")
    ap.add_argument("--fail-on", default="MEDIUM", choices=list(SEV_RANK),
                    help="Lowest severity that makes the exit code 1 (default MEDIUM)")
    ap.add_argument("--output-json")
    ap.add_argument("--sarif", help="Write SARIF 2.1.0 to this file")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    try:
        if args.git_history:
            findings = scan_git_history(args.path, args.max_commits)
            scope = "git history (all refs)"
        elif args.staged:
            findings = scan_staged(args.path)
            scope = "staged changes"
        else:
            findings, nfiles = scan_tree(args.path, args.exclude)
            scope = f"{nfiles} files"
    except (RuntimeError, FileNotFoundError) as exc:
        print(f"[!] {exc}")
        return 2

    if args.baseline and args.update_baseline:
        write_baseline(args.baseline, findings)
        print(f"Baseline written: {len(findings)} findings -> {args.baseline}")
        return 0
    accepted = load_baseline(args.baseline) if args.baseline else set()
    for f in findings:
        f.suppressed = f.fingerprint in accepted
    active = [f for f in findings if not f.suppressed]
    active.sort(key=lambda f: (-SEV_RANK[f.severity], f.file, f.line))

    if not args.quiet:
        print("=== Secrets Scanner ===")
        print(f"  Scope      : {scope}")
        print(f"  Findings   : {len(active)} active, {len(findings) - len(active)} baselined\n")
        for f in active:
            where = f"{f.file}:{f.line}" + (f" @ {f.commit}" if f.commit else "")
            print(f"  [{f.severity}] {f.description} ({f.rule_id})")
            print(f"      {where}")
            print(f"      {f.context}")
        if active:
            print("\n  Remediation: revoke/rotate first (assume it is compromised), then remove")
            print("  from code and history (git filter-repo), and load secrets from a vault or")
            print("  environment at runtime. Deleting the line alone does not un-leak a key.")

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as fh:
            json.dump({"scope": scope, "findings": [asdict(f) for f in findings]}, fh, indent=2)
    if args.sarif:
        with open(args.sarif, "w", encoding="utf-8") as fh:
            json.dump(to_sarif(active), fh, indent=2)

    threshold = SEV_RANK[args.fail_on]
    return 1 if any(SEV_RANK[f.severity] >= threshold for f in active) else 0


if __name__ == "__main__":
    sys.exit(main())
