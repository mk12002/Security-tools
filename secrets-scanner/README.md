# Secrets Scanner

> `secrets-scanner/secrets_scanner.py` - NEW in v2

## Problem
Leaked credentials are the most common initial-access vector in cloud breaches. Keys pasted into code, notebooks and CI configs end up in git history, where deleting the line does not remove them. AI-provider keys (OpenAI, Anthropic, Hugging Face) are now one of the fastest-growing leaked categories.

## Threat model
Anyone with read access to the repo (or a fork, a leaked laptop, a public mirror) harvests keys from files *or history*. Attackers run the same regexes continuously against public GitHub; exposed keys are typically abused within minutes.

## What it does
- ~40 provider rules: AWS, GCP service accounts, Azure storage/SAS/Entra secrets, GitHub/GitLab/npm/PyPI/Docker Hub tokens, Slack/Discord webhooks, Stripe, SendGrid, Twilio, Shopify, Vault, Doppler, Databricks, Atlassian, **Anthropic, OpenAI, Hugging Face, Groq, Replicate, Gemini**
- Generic `password/secret/token = "..."` rule gated by Shannon entropy and a placeholder filter (`changeme`, `${VAR}`, `<token>`, `your_key_here` ...)
- Private keys only when real key material follows the PEM header (code that *builds* PEM strings is not flagged)
- Three scopes: working tree, `--staged` (pre-commit hook) and `--git-history` (every commit on every ref, deduplicated)
- Secrets are redacted in all output; baseline stores only SHA-256 fingerprints, so it is safe to commit
- Inline allow markers: `secrets-scanner:allow`, `gitleaks:allow`, `pragma: allowlist secret`
- SARIF 2.1.0 output for GitHub/GitLab code scanning; JSON output; CI exit codes

## Usage
```bash
python secrets_scanner.py --path .                          # working tree
python secrets_scanner.py --path . --git-history            # all commits, all refs
python secrets_scanner.py --path . --staged                 # pre-commit hook
python secrets_scanner.py --path . --sarif secrets.sarif
python secrets_scanner.py --path . --baseline .secrets-baseline.json --update-baseline
python secrets_scanner.py --path . --baseline .secrets-baseline.json --fail-on HIGH
```

## How detection works
- Each rule has cheap lowercase keywords; files without them skip the regex entirely.
- Matches are checked against the placeholder filter, entropy floor and allow markers, then fingerprinted as `sha256(rule:path:secret)`.
- History mode parses `git log --all -p -U0` and scans only *added* lines, joining consecutive lines so multi-line keys still match, and maps results back to file:line@commit.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: `0` clean, `1` unsuppressed findings at or above `--fail-on` (default MEDIUM), `2` git error.

## Limitations
- Regex detection: custom/novel token formats only hit the generic rule.
- No live validation of found keys (by design: calling a provider with a leaked key is credential use). Treat every hit as compromised and rotate.
- Base64/encrypted blobs (sops, sealed secrets) are not decoded.

## References
- [GitHub secret scanning patterns](https://docs.github.com/en/code-security/secret-scanning/introduction/supported-secret-scanning-patterns)
- [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
