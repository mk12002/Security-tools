# Log Analyzer + Anomaly Detection

> `log-analysis/log_analyzer.py` - Updated in v2

## Problem
Credential attacks now hit SSH, Windows/AD and cloud consoles; analysts need one view with MITRE tagging and actionable blocks.

## Threat model
Brute force (T1110.001), password spraying (T1110.003), credential stuffing (T1110.004), valid-account abuse (T1078).

## What it does
- SSH logs with classic **and RFC 3339 timestamps**, `sshd-session`, password/publickey/keyboard-interactive, "Invalid user" lines
- **Windows Security 4624/4625** JSON and **AWS CloudTrail ConsoleLogin** (with MFA flag)
- Key=value and generic formats
- Brute force, spraying, stuffing, behavioural anomalies, optional IsolationForest
- MITRE ATT&CK IDs in text and JSON output
- Block recommendations sorted by real confidence rank with iptables/**ip6tables**/**nft**/ufw rules

## Usage
```bash
python log_analyzer.py --logfile /var/log/auth.log --recommend-blocks
python log_analyzer.py --logfile events.jsonl --output-json findings.json --enable-ml
python log_analyzer.py --generate-sample sample.log
```

## How detection works
- All formats normalise to one `AuthEvent` (timestamp UTC, user, IP, result, source, method).

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: Report tool.

## What changed in v2
- Fixed recommendation sort (was alphabetical: HIGH, LOW, MEDIUM).
- New formats, MITRE tags, IPv6/nftables rules, no deprecated utcnow().

## Limitations
- Year-less syslog timestamps assume the current year (rolled back if in the future).
- Recommendations are advisory: logs are attacker-influenced input.

## References
- [MITRE T1110](https://attack.mitre.org/techniques/T1110/)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
