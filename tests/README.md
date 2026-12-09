# Tests

```bash
pip install pytest pyyaml
python -m pytest tests -q
```

| File | What it covers |
|------|----------------|
| `conftest.py` | `load_tool()` imports a tool by path (registering it in `sys.modules` first, which `@dataclass` needs); `run_cli()` runs a tool's CLI; the `vuln_app` fixture starts the test app on a random localhost port |
| `test_offline.py` | Unit tests, no network: RSA keygen + PSS, file encryption round-trip and tamper detection, Caesar chi-squared, password entropy maths, JWT weak secrets, CSP scoring, phishing scoring, CVE version ranges, log formats + block sorting, IDS signatures/false positives, dir-bruteforce windows and distributed scans, secrets rules + git history, dependency parsing/CVSS/typosquats/SBOM, IaC (Docker/Terraform/Kubernetes/IAM), GitHub Actions checks, email helpers, LLM oracles |
| `test_integration.py` | End-to-end CLI runs against `vuln_app`: auth-flow fixation/logout, fuzzer XSS/SQLi/SSTI with a no-false-positive control, SSRF to simulated metadata, open redirect, LLM canary leak |
| `vuln_app.py` | Deliberately vulnerable HTTP app, **binds to 127.0.0.1 only**. Run it standalone with `python tests/vuln_app.py 8099` to practise with the active tools |

Test fixtures that look like secrets are generated at runtime from a seeded RNG, so no credential-shaped strings are committed (the CI self-scan checks this).

`vuln_app.py` endpoints: `/login` (enumeration, fixation, weak session IDs), `/account`, `/logout` (doesn't revoke), `/search` (reflected XSS), `/safe-search` (control), `/item` (SQL errors), `/ssti`, `/echo`, `/fetch` (SSRF with simulated cloud metadata), `/api/profiles/<id>` (BOLA, mass assignment), `/api/login`, `/cors`, `/.git/HEAD`, `/redirect` (open redirect), `/upload`, `/chat` (naive LLM with planted canary `sb-7781`).
