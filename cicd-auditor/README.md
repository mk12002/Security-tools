# GitHub Actions Security Auditor

> `cicd-auditor/gha_auditor.py` - NEW in v2

## Problem
CI pipelines hold production credentials and run code from pull requests. The tj-actions/changed-files compromise (CVE-2025-30066, March 2025) dumped secrets from ~23k repositories; only workflows pinned to a commit SHA were safe. pull_request_target "pwn requests" and cache poisoning drove the Ultralytics (2024) and Shai-Hulud (2025) incidents.

## Threat model
A fork PR or a compromised third-party action runs attacker code with your `GITHUB_TOKEN`, cloud OIDC roles and publishing secrets.

## What it does
- `GHA-PWN-REQUEST`: privileged trigger (pull_request_target / workflow_run / issue_comment) checking out or building PR code
- `GHA-INJECTION` / `GHA-ENV-INJECTION`: attacker-controlled `${{ github.event.* }}` in `run:` / github-script, or written to `GITHUB_ENV/OUTPUT/PATH`
- `GHA-UNPINNED`, `GHA-KNOWN-BAD`: actions/reusable workflows not pinned to a 40-char SHA; known-compromised actions
- `GHA-PERMS-MISSING`, `GHA-PERMS-WRITE-ALL`: token scope
- `GHA-SELF-HOSTED`: self-hosted runners reachable from PRs
- `GHA-PERSIST-CREDS`, `GHA-CACHE-PRT`, `GHA-SECRET-ECHO`, `GHA-SECRETS-INHERIT`, `GHA-UNSECURE-CMDS`, `GHA-CURL-BASH`

## Usage
```bash
python gha_auditor.py --path .                    # finds .github/workflows
python gha_auditor.py --path .github/workflows/release.yml
python gha_auditor.py --path . --fail-on MEDIUM --sarif gha.sarif
```

## How detection works
- Workflows are parsed with PyYAML (handling YAML 1.1 turning `on:` into `True`).
- Untrusted expressions follow the GitHub Security Lab list (issue/PR titles and bodies, comments, head_ref, commit messages, ...).
- Injection inside a privileged trigger is CRITICAL; elsewhere HIGH.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: `0` clean, `1` findings at or above `--fail-on` (default HIGH), `2` PyYAML missing.

## Limitations
- Static only: remote composite actions and reusable workflows are not fetched.
- Taint through env vars/step outputs is only partially tracked.
- Org settings (default token permissions, fork approval, environment protection) are not visible.
- Requires PyYAML.

## References
- [GitHub: Security hardening for Actions](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions)
- [GitHub Security Lab: preventing pwn requests](https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/)
- [CVE-2025-30066](https://nvd.nist.gov/vuln/detail/CVE-2025-30066)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
