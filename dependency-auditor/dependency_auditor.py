"""
Dependency Auditor (SCA)
========================
Software-composition analysis from lockfiles: finds known-vulnerable and
known-malicious package versions using the OSV.dev database, ranks them by
real-world exploitation (CISA KEV + FIRST EPSS), flags likely typosquats
and risky manifest hygiene, and emits a CycloneDX SBOM.

Why this tool exists (security reasoning):
  Most code in a modern app is third-party. Supply-chain attacks moved from
  theory to routine: malicious npm/PyPI uploads number in the tens of
  thousands per year, maintainer-account takeovers (the 2025 npm "debug/chalk"
  and Shai-Hulud worm incidents) shipped malware inside trusted packages, and
  the xz-utils backdoor showed how deep the trust chain goes. Knowing exactly
  which versions you ship (SBOM) and which are bad is now a baseline
  requirement (US EO 14028, EU Cyber Resilience Act).

Supported inputs (auto-detected by filename, recursively):
  Python : requirements*.txt (== pins), poetry.lock, Pipfile.lock, uv.lock
  npm    : package-lock.json (v1-v3), yarn.lock (v1), pnpm-lock.yaml
  Go     : go.mod
  Rust   : Cargo.lock
  Ruby   : Gemfile.lock
  PHP    : composer.lock

Usage:
  python dependency_auditor.py --path .                     # audit (online, OSV)
  python dependency_auditor.py --path . --enrich            # + KEV + EPSS
  python dependency_auditor.py --path . --offline           # hygiene/typosquat only
  python dependency_auditor.py --path . --sbom sbom.cdx.json
  python dependency_auditor.py --path . --fail-on HIGH --output-json report.json

Privacy note: package names and versions are sent to api.osv.dev (and CVE IDs
to cisa.gov / api.first.org with --enrich). No source code leaves the machine.

Limitations:
  - Lockfile-based: a manifest without a lockfile gives only pinned names.
  - Reachability is not analysed: a vulnerable function you never call is
    still reported (triage with the advisory's affected-symbol details).
  - Typosquat detection compares against a small embedded popular-package
    list; it is a hint, not a verdict.
  - yarn berry (v2+) and pnpm parsing are regex-based best effort.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Tuple

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
UA = {"User-Agent": "dependency-auditor/2.0", "Content-Type": "application/json"}

SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}

# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class Package:
    name: str
    version: str
    ecosystem: str          # OSV ecosystem name: PyPI, npm, Go, crates.io, RubyGems, Packagist
    source: str             # lockfile path
    direct: Optional[bool] = None
    install_script: bool = False

    @property
    def purl(self) -> str:
        t = {"PyPI": "pypi", "npm": "npm", "Go": "golang", "crates.io": "cargo",
             "RubyGems": "gem", "Packagist": "composer"}[self.ecosystem]
        name = self.name
        if t == "npm" and name.startswith("@"):
            name = "%40" + name[1:]
        if t == "pypi":
            name = re.sub(r"[-_.]+", "-", name).lower()
        return f"pkg:{t}/{name}@{self.version}"


@dataclass
class Vuln:
    id: str
    aliases: List[str]
    summary: str
    severity: str
    cvss_score: Optional[float]
    fixed_in: List[str]
    malicious: bool = False
    kev: bool = False
    epss: Optional[float] = None
    url: str = ""


@dataclass
class Issue:
    package: str
    version: str
    ecosystem: str
    source: str
    kind: str               # vulnerability / malicious / typosquat / hygiene
    severity: str
    title: str
    detail: str
    fixed_in: List[str] = field(default_factory=list)
    ids: List[str] = field(default_factory=list)
    kev: bool = False
    epss: Optional[float] = None


# ---------------------------------------------------------------------------
# Lockfile parsers
# ---------------------------------------------------------------------------


def _read(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def parse_requirements(path: str) -> Tuple[List[Package], List[Issue]]:
    pkgs, issues = [], []
    for raw in _read(path).splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            if line.startswith(("--extra-index-url", "--index-url", "-i ")):
                issues.append(Issue("-", "-", "PyPI", path, "hygiene", "MEDIUM",
                                    "Custom package index",
                                    f"'{line[:80]}': with --extra-index-url pip picks the "
                                    "highest version across indexes (dependency confusion). "
                                    "Use a single proxied index or hash-pinning."))
            continue
        m = re.match(r"^([A-Za-z0-9_.\-\[\],]+?)\s*==\s*([A-Za-z0-9_.+!\-]+)", line)
        if m:
            name = re.sub(r"\[.*\]", "", m.group(1))
            pkgs.append(Package(name, m.group(2), "PyPI", path, True))
        else:
            name = re.split(r"[<>=!~;\s\[]", line, 1)[0]
            if name:
                issues.append(Issue(name, "*", "PyPI", path, "hygiene", "LOW",
                                    "Unpinned dependency",
                                    f"'{line[:60]}' is not pinned with ==; builds are not "
                                    "reproducible and a malicious new release installs "
                                    "automatically. Use a lockfile (uv/pip-tools/poetry)."))
    return pkgs, issues


def parse_poetry_or_uv(path: str) -> List[Package]:
    if tomllib is None:
        return []
    data = tomllib.loads(_read(path))
    return [Package(p["name"], str(p["version"]), "PyPI", path)
            for p in data.get("package", []) if p.get("name") and p.get("version")]


def parse_pipfile_lock(path: str) -> List[Package]:
    data = json.loads(_read(path))
    out = []
    for section in ("default", "develop"):
        for name, meta in (data.get(section) or {}).items():
            v = str(meta.get("version", "")).lstrip("=")
            if v:
                out.append(Package(name, v, "PyPI", path))
    return out


def parse_package_lock(path: str) -> List[Package]:
    data = json.loads(_read(path))
    out = []
    root_deps = set((data.get("packages", {}).get("", {}) or {}).get("dependencies", {}) or {})
    root_deps |= set((data.get("packages", {}).get("", {}) or {}).get("devDependencies", {}) or {})
    if "packages" in data:  # lockfileVersion 2/3
        for key, meta in data["packages"].items():
            if not key or "version" not in meta or meta.get("link"):
                continue
            name = meta.get("name") or key.split("node_modules/")[-1]
            out.append(Package(name, meta["version"], "npm", path,
                               direct=name in root_deps if root_deps else None,
                               install_script=bool(meta.get("hasInstallScript"))))
    else:  # v1

        def walk(deps: dict) -> None:
            for name, meta in (deps or {}).items():
                if "version" in meta:
                    out.append(Package(name, meta["version"], "npm", path))
                walk(meta.get("dependencies"))
        walk(data.get("dependencies"))
    return out


def parse_yarn_lock(path: str) -> List[Package]:
    out, current = [], []
    for line in _read(path).splitlines():
        if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
            specs = [s.strip().strip('"') for s in line.rstrip(":").split(",")]
            current = []
            for spec in specs:
                at = spec.rfind("@")
                if at > 0:
                    current.append(spec[:at])
        m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)
        if m and current:
            out.append(Package(current[0], m.group(1), "npm", path))
            current = []
    return out


def parse_pnpm_lock(path: str) -> List[Package]:
    out = set()
    for m in re.finditer(r"^\s{2}/?'?(@?[^@\s'/][^@\s']*(?:/[^@\s']+)?)@(\d[^:(\s']*)",
                         _read(path), re.M):
        out.add((m.group(1), m.group(2)))
    return [Package(n, v, "npm", path) for n, v in sorted(out)]


def parse_go_mod(path: str) -> List[Package]:
    out = []
    in_block = False
    for line in _read(path).splitlines():
        s = line.strip()
        if s.startswith("require ("):
            in_block = True
            continue
        if in_block and s == ")":
            in_block = False
            continue
        m = re.match(r"^(?:require\s+)?([\w.\-/]+\.[\w.\-/]+)\s+(v[\w.\-+]+)", s)
        if (in_block or s.startswith("require ")) and m:
            out.append(Package(m.group(1), m.group(2), "Go", path,
                               direct="// indirect" not in s))
    return out


def parse_cargo_lock(path: str) -> List[Package]:
    if tomllib is None:
        return []
    data = tomllib.loads(_read(path))
    return [Package(p["name"], p["version"], "crates.io", path)
            for p in data.get("package", []) if "source" in p]


def parse_gemfile_lock(path: str) -> List[Package]:
    out = []
    in_specs = False
    for line in _read(path).splitlines():
        if line.strip() == "specs:":
            in_specs = True
            continue
        if in_specs and not line.startswith("    "):
            in_specs = False
        m = re.match(r"^    ([A-Za-z0-9_.\-]+) \(([^)]+)\)$", line)
        if in_specs and m:
            out.append(Package(m.group(1), m.group(2).split("-")[0], "RubyGems", path))
    return out


def parse_composer_lock(path: str) -> List[Package]:
    data = json.loads(_read(path))
    return [Package(p["name"], p["version"].lstrip("v"), "Packagist", path)
            for key in ("packages", "packages-dev") for p in data.get(key, [])]


PARSERS = {
    "poetry.lock": parse_poetry_or_uv, "uv.lock": parse_poetry_or_uv,
    "Pipfile.lock": parse_pipfile_lock, "package-lock.json": parse_package_lock,
    "npm-shrinkwrap.json": parse_package_lock, "yarn.lock": parse_yarn_lock,
    "pnpm-lock.yaml": parse_pnpm_lock, "go.mod": parse_go_mod, "Cargo.lock": parse_cargo_lock,
    "Gemfile.lock": parse_gemfile_lock, "composer.lock": parse_composer_lock,
}
SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__", "vendor", "target", "dist"}


def discover(root: str) -> Tuple[List[Package], List[Issue], List[str]]:
    pkgs: List[Package] = []
    issues: List[Issue] = []
    files: List[str] = []
    paths = [root] if os.path.isfile(root) else []
    if not paths:
        for dp, dns, fns in os.walk(root):
            dns[:] = [d for d in dns if d not in SKIP_DIRS]
            paths += [os.path.join(dp, f) for f in fns]
    for p in paths:
        fn = os.path.basename(p)
        try:
            if fn in PARSERS:
                pkgs += PARSERS[fn](p)
                files.append(p)
            elif re.match(r"requirements.*\.txt$", fn):
                got, iss = parse_requirements(p)
                pkgs += got
                issues += iss
                files.append(p)
        except (ValueError, KeyError, OSError) as exc:
            print(f"  [!] Could not parse {p}: {exc}")
    # dedupe same name@version within an ecosystem (keep first source)
    seen = {}
    for p in pkgs:
        seen.setdefault((p.ecosystem, p.name.lower(), p.version), p)
    return list(seen.values()), issues, files


# ---------------------------------------------------------------------------
# OSV + enrichment
# ---------------------------------------------------------------------------


def _http_json(url: str, body: Optional[dict] = None, timeout: float = 30) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=UA, method="POST" if data else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def _cvss3_base(vector: str) -> Optional[float]:
    """Compute a CVSS v3.x base score from its vector (FIRST spec formulas)."""
    import math
    try:
        m = dict(part.split(":") for part in vector.split("/")[1:])
        av = {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]]
        ac = {"L": .77, "H": .44}[m["AC"]]
        changed = m["S"] == "C"
        pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
        ui = {"N": .85, "R": .62}[m["UI"]]
        c, i, a = ({"H": .56, "L": .22, "N": 0}[m[k]] for k in ("C", "I", "A"))
    except (KeyError, ValueError):
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    expl = 8.22 * av * ac * pr * ui
    raw = min(1.08 * (impact + expl), 10) if changed else min(impact + expl, 10)
    return math.ceil(raw * 10 - 1e-9) / 10


def _sev_from_score(score: Optional[float]) -> str:
    if score is None:
        return "UNKNOWN"
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 \
        else "LOW" if score > 0 else "UNKNOWN"


def osv_lookup(pkgs: List[Package]) -> Dict[int, List[str]]:
    """Batch-query OSV; returns {package_index: [vuln ids]}."""
    result: Dict[int, List[str]] = {}
    for start in range(0, len(pkgs), 500):  # OSV batch limit is 1000
        chunk = pkgs[start:start + 500]
        body = {"queries": [{"package": {"name": p.name, "ecosystem": p.ecosystem},
                             "version": p.version} for p in chunk]}
        data = _http_json(OSV_BATCH, body)
        for i, res in enumerate(data.get("results", [])):
            ids = [v["id"] for v in res.get("vulns", [])]
            if ids:
                result[start + i] = ids
    return result


def osv_details(vid: str, pkg: Package, cache: Dict[str, dict]) -> Vuln:
    if vid not in cache:
        cache[vid] = _http_json(OSV_VULN + vid)
    d = cache[vid]
    aliases = d.get("aliases", []) or []
    score = None
    for s in d.get("severity", []) or []:
        if s.get("type") in ("CVSS_V3", "CVSS_V4") and s.get("score", "").startswith("CVSS:3"):
            score = _cvss3_base(s["score"])
    label = (d.get("database_specific") or {}).get("severity", "")
    label = {"MODERATE": "MEDIUM"}.get(str(label).upper(), str(label).upper())
    severity = label if label in SEV_RANK else _sev_from_score(score)
    fixed = []
    for aff in d.get("affected", []) or []:
        if (aff.get("package") or {}).get("name", "").lower() != pkg.name.lower():
            continue
        for rng in aff.get("ranges", []) or []:
            for ev in rng.get("events", []):
                if "fixed" in ev:
                    fixed.append(ev["fixed"])
    malicious = vid.startswith("MAL-")
    if malicious:
        severity = "CRITICAL"
    return Vuln(vid, aliases, (d.get("summary") or d.get("details", "")[:120]).strip(),
                severity, score, sorted(set(fixed)), malicious,
                url=f"https://osv.dev/vulnerability/{vid}")


def enrich(vulns: List[Vuln]) -> None:
    """Add CISA KEV membership and EPSS probability to CVE-aliased vulns.

    Why: CVSS says how bad a bug *could* be; KEV says it *is* being
    exploited, EPSS estimates the chance it will be in the next 30 days.
    Prioritising by these cuts patch queues by an order of magnitude.
    """
    cves = sorted({a for v in vulns for a in [v.id] + v.aliases if a.startswith("CVE-")})
    if not cves:
        return
    try:
        kev = {x["cveID"] for x in _http_json(KEV_URL).get("vulnerabilities", [])}
    except (urllib.error.URLError, OSError, ValueError):
        kev = set()
    epss: Dict[str, float] = {}
    for i in range(0, len(cves), 100):
        try:
            data = _http_json(EPSS_URL + ",".join(cves[i:i + 100]))
            for row in data.get("data", []):
                epss[row["cve"]] = float(row["epss"])
        except (urllib.error.URLError, OSError, ValueError):
            break
    for v in vulns:
        ids = [v.id] + v.aliases
        v.kev = any(c in kev for c in ids)
        scores = [epss[c] for c in ids if c in epss]
        v.epss = max(scores) if scores else None


# ---------------------------------------------------------------------------
# Typosquatting
# ---------------------------------------------------------------------------

POPULAR = {
    "PyPI": ["requests", "urllib3", "numpy", "pandas", "boto3", "botocore", "setuptools",
             "django", "flask", "fastapi", "pydantic", "cryptography", "pyyaml", "jinja2",
             "sqlalchemy", "pillow", "scipy", "matplotlib", "pytest", "selenium", "beautifulsoup4",
             "openai", "anthropic", "langchain", "transformers", "torch", "tensorflow", "colorama",
             "python-dateutil", "certifi", "idna", "charset-normalizer", "six", "psycopg2",
             "paramiko", "pycryptodome", "httpx", "aiohttp", "click", "rich", "uvicorn",
             "scikit-learn", "opencv-python", "pymongo", "redis", "celery", "gunicorn"],
    "npm": ["react", "react-dom", "lodash", "express", "axios", "chalk", "debug", "commander",
            "moment", "vue", "angular", "typescript", "webpack", "eslint", "prettier", "jquery",
            "next", "dotenv", "uuid", "request", "body-parser", "cors", "jsonwebtoken",
            "mongoose", "socket.io", "underscore", "async", "yargs", "colors", "node-fetch",
            "electron", "puppeteer", "openai", "@anthropic-ai/sdk", "ethers", "web3",
            "bcrypt", "nodemailer", "cross-env", "rimraf", "glob", "semver", "minimist"],
}


def _dl(a: str, b: str) -> int:
    """Damerau-Levenshtein (optimal string alignment) distance."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def typosquat_issues(pkgs: List[Package]) -> List[Issue]:
    issues = []
    for p in pkgs:
        pop = POPULAR.get(p.ecosystem)
        if not pop:
            continue
        name = p.name.lower()
        norm = re.sub(r"[-_.]+", "-", name) if p.ecosystem == "PyPI" else name
        if norm in pop:
            continue
        for target in pop:
            if len(target) < 4:
                continue
            dist = _dl(norm, target)
            squashed = norm.replace("-", "") == target.replace("-", "")
            combo = norm in (target + "-js", target + "js", "py" + target, target + "-py",
                             "python-" + target, target + "2", target + "-dev")
            if dist == 1 or squashed or combo:
                issues.append(Issue(p.name, p.version, p.ecosystem, p.source, "typosquat",
                                    "HIGH", f"Name resembles popular package '{target}'",
                                    "Possible typosquat/combosquat. Confirm this is the intended "
                                    "package (publisher, repo link, download count) before use."))
                break
    return issues


# ---------------------------------------------------------------------------
# SBOM
# ---------------------------------------------------------------------------


def cyclonedx(pkgs: List[Package], vulns: Dict[str, Tuple[Package, Vuln]]) -> dict:
    """CycloneDX 1.6 JSON SBOM (+ embedded vulnerabilities / VEX-ready)."""
    comps = [{"type": "library", "bom-ref": p.purl, "name": p.name, "version": p.version,
              "purl": p.purl} for p in pkgs]
    vlist = []
    for key, (p, v) in vulns.items():
        vlist.append({"id": v.id, "source": {"name": "OSV", "url": v.url},
                      "ratings": [{"severity": v.severity.lower(),
                                   **({"score": v.cvss_score, "method": "CVSSv31"}
                                      if v.cvss_score is not None else {})}],
                      "description": v.summary,
                      "affects": [{"ref": p.purl}]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                         "tools": {"components": [{"type": "application",
                                                   "name": "dependency-auditor"}]}},
            "components": comps, "vulnerabilities": vlist}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit lockfiles for vulnerable/malicious packages")
    ap.add_argument("--path", default=".", help="Project directory or a single lockfile")
    ap.add_argument("--offline", action="store_true", help="Skip OSV; hygiene + typosquat only")
    ap.add_argument("--enrich", action="store_true", help="Add CISA KEV + EPSS prioritisation")
    ap.add_argument("--sbom", help="Write CycloneDX 1.6 JSON SBOM to this file")
    ap.add_argument("--output-json")
    ap.add_argument("--fail-on", default="HIGH", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"])
    args = ap.parse_args()

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # advisory text is often non-ASCII
    pkgs, issues, files = discover(args.path)
    print("=== Dependency Auditor ===")
    print(f"  Lockfiles : {len(files)}  " + ", ".join(os.path.relpath(f, args.path)
                                                      if os.path.isdir(args.path) else f
                                                      for f in files[:6]))
    by_eco: Dict[str, int] = {}
    for p in pkgs:
        by_eco[p.ecosystem] = by_eco.get(p.ecosystem, 0) + 1
    print(f"  Packages  : {len(pkgs)}  {by_eco}")
    if not pkgs and not issues:
        print("  Nothing to audit.")
        return 0

    issues += typosquat_issues(pkgs)
    scripts = [p for p in pkgs if p.install_script]
    if scripts:
        issues.append(Issue(", ".join(p.name for p in scripts[:8]), "-", "npm",
                            scripts[0].source, "hygiene", "LOW",
                            f"{len(scripts)} packages run install scripts",
                            "Install scripts execute on `npm install` (the vector used by the "
                            "2025 Shai-Hulud worm). Consider `npm ci --ignore-scripts` plus an "
                            "allowlist."))

    vuln_map: Dict[str, Tuple[Package, Vuln]] = {}
    if not args.offline and pkgs:
        try:
            hits = osv_lookup(pkgs)
            cache: Dict[str, dict] = {}
            for idx, ids in hits.items():
                for vid in ids:
                    vuln_map[f"{idx}:{vid}"] = (pkgs[idx], osv_details(vid, pkgs[idx], cache))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            print(f"  [!] OSV query failed ({exc}); continuing offline")
        # Why merge aliases: the same bug is often published as GHSA-*,
        # PYSEC-*/GO-* and CVE-*; listing each would triple the queue.
        # Keep the record with the most information (severity known, has fix).
        merged: Dict[str, Tuple[Package, Vuln]] = {}
        alias_owner: Dict[Tuple[str, str], str] = {}
        def richness(v: Vuln) -> tuple:
            return (SEV_RANK.get(v.severity, 0) > 0, v.cvss_score is not None,
                    bool(v.fixed_in), v.id.startswith("GHSA"))
        for key, (p, v) in vuln_map.items():
            names = [v.id] + v.aliases
            owner = next((alias_owner[(p.name, n)] for n in names if (p.name, n) in alias_owner),
                         None)
            if owner is None:
                merged[key] = (p, v)
                owner = key
            else:
                cur = merged[owner][1]
                best, other = (v, cur) if richness(v) > richness(cur) else (cur, v)
                best.aliases = sorted(set(best.aliases + [other.id] + other.aliases) - {best.id})
                best.fixed_in = sorted(set(best.fixed_in + other.fixed_in))
                merged[owner] = (p, best)
            for n in names:
                alias_owner[(p.name, n)] = owner
        vuln_map = merged
        if args.enrich and vuln_map:
            enrich([v for _, v in vuln_map.values()])
        for p, v in vuln_map.values():
            sev = v.severity
            if v.kev and SEV_RANK.get(sev, 0) < SEV_RANK["HIGH"]:
                sev = "HIGH"  # actively exploited beats a modest CVSS
            issues.append(Issue(p.name, p.version, p.ecosystem, p.source,
                                "malicious" if v.malicious else "vulnerability", sev,
                                f"{v.id}: {v.summary[:90]}",
                                ("KNOWN MALICIOUS PACKAGE - remove, rotate any secrets on "
                                 "machines that installed it" if v.malicious else
                                 (f"CVSS {v.cvss_score} " if v.cvss_score is not None else "")
                                 + v.url),
                                v.fixed_in, [v.id] + v.aliases, v.kev, v.epss))

    def prio(i: Issue) -> tuple:
        return (-int(i.kind == "malicious"), -int(i.kev), -SEV_RANK.get(i.severity, 0),
                -(i.epss or 0), i.package)
    issues.sort(key=prio)

    counts: Dict[str, int] = {}
    for i in issues:
        counts[i.severity] = counts.get(i.severity, 0) + 1
    print(f"  Issues    : {len(issues)} {counts}\n")
    for i in issues:
        tags = (" [KEV]" if i.kev else "") + (f" [EPSS {i.epss:.1%}]" if i.epss is not None else "")
        print(f"  [{i.severity}] {i.package}@{i.version} ({i.ecosystem}) - {i.title}{tags}")
        if i.fixed_in:
            print(f"      fix: upgrade to {' / '.join(i.fixed_in[:3])}")
        print(f"      {i.detail[:160]}")

    if args.sbom:
        with open(args.sbom, "w", encoding="utf-8") as fh:
            json.dump(cyclonedx(pkgs, vuln_map), fh, indent=2)
        print(f"\n  SBOM written: {args.sbom}")
    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as fh:
            json.dump({"lockfiles": files, "packages": [asdict(p) for p in pkgs],
                       "issues": [asdict(i) for i in issues]}, fh, indent=2)
    return 1 if any(SEV_RANK.get(i.severity, 0) >= SEV_RANK[args.fail_on] for i in issues) else 0


if __name__ == "__main__":
    sys.exit(main())
