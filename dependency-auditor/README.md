# Dependency Auditor (SCA + SBOM)

> `dependency-auditor/dependency_auditor.py` - NEW in v2

## Problem
Most code in a modern application is third-party. Malicious npm/PyPI uploads, maintainer-account takeovers (the 2025 npm `debug`/`chalk` hijack and the Shai-Hulud worm) and the xz-utils backdoor made software supply chain the defining AppSec problem of the decade. Regulators now expect an SBOM (US EO 14028, EU Cyber Resilience Act).

## Threat model
An attacker ships code into your build through a vulnerable, typosquatted or outright malicious dependency, or through install scripts that run on `npm install`.

## What it does
- Lockfile parsing: `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `package-lock.json` (v1-v3), `yarn.lock`, `pnpm-lock.yaml`, `go.mod`, `Cargo.lock`, `Gemfile.lock`, `composer.lock`
- Vulnerability and **malicious-package** (OpenSSF `MAL-*`) lookup through the OSV.dev batch API
- GHSA / PYSEC / GO / CVE aliases merged so one bug is one finding; fixed versions reported
- `--enrich`: CISA KEV (actively exploited) and FIRST EPSS (exploit probability) prioritisation; KEV entries are raised to at least HIGH
- CVSS v3.x base score computed from the vector when no severity label exists
- Offline checks: typosquat/combosquat detection (Damerau-Levenshtein against popular packages), unpinned requirements, `--extra-index-url` dependency confusion, npm install scripts
- CycloneDX 1.6 JSON SBOM with package URLs and embedded vulnerabilities

## Usage
```bash
python dependency_auditor.py --path .
python dependency_auditor.py --path . --enrich --fail-on HIGH
python dependency_auditor.py --path . --sbom sbom.cdx.json --output-json deps.json
python dependency_auditor.py --path . --offline            # no network
```

## How detection works
- Packages are deduplicated per ecosystem/name/version and sent to `api.osv.dev/v1/querybatch` in chunks of 500.
- Each vulnerability is fetched once (cached) for severity, aliases and fixed ranges.
- Issues are sorted malicious > KEV > severity > EPSS so the top of the list is what to patch first.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: `0` clean, `1` any issue at or above `--fail-on` (default HIGH).

## Limitations
- Package names and versions are sent to OSV (and CVE IDs to CISA/FIRST with `--enrich`); no source code leaves the machine.
- No reachability analysis: a vulnerable function you never call is still reported.
- Typosquat list is small and embedded; a hit is a prompt to verify, not a verdict.
- yarn berry and pnpm parsing are best-effort regexes.

## References
- [OSV API](https://google.github.io/osv.dev/api/)
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [FIRST EPSS](https://www.first.org/epss/)
- [CycloneDX 1.6](https://cyclonedx.org/specification/overview/)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
