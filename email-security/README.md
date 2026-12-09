# Email Security Posture Checker

> `email-security/email_security_checker.py` - NEW in v2

## Problem
Business email compromise is one of the costliest cybercrime categories, and much of it starts with a spoofed sender. Since February 2024 Gmail and Yahoo require SPF, DKIM and DMARC from bulk senders. The records are public DNS, so this audit is passive.

## Threat model
An attacker sends mail as your domain (CEO fraud, invoice fraud, phishing) or downgrades inbound SMTP TLS to read mail in transit.

## What it does
- **SPF**: presence, duplicates, `all` qualifier (+all = CRITICAL), recursive DNS-lookup count (>10 = PermError), void lookups, deprecated `ptr`, non-sending domains
- **DMARC**: policy, organisational-domain fallback, `sp`, `pct`, alignment, reporting addresses
- **DKIM**: ~50 common selectors plus `--selector`, CNAME delegation, RSA key size from the DER (<1024 HIGH, 1024 MEDIUM), Ed25519, revoked keys, testing mode, **wildcard `*._domainkey` detection**
- **MTA-STS**: TXT + HTTPS policy fetch, mode, MX coverage, max_age; **TLS-RPT**; **BIMI** (needs DMARC enforcement and VMC)
- **DNSSEC** via the resolver's AD flag; **MX** incl. null MX (RFC 7505); `--smtp` live STARTTLS and certificate check
- Spoofing-resistance grade A-F

## Usage
```bash
python email_security_checker.py --domain example.com
python email_security_checker.py --domain example.com --selector s2024 --smtp
python email_security_checker.py --domain example.com --output-json mail.json
```

## How detection works
- A built-in DNS client (UDP, TCP fallback for large TXT sets) concatenates multi-string TXT records as RFC 7208 requires and sets the AD bit to read DNSSEC validation.
- The grade is driven by spoofability: DMARC reject with no MEDIUM+ issues is A; p=none is D; no DMARC or any CRITICAL is F.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: `0` grade A-C, `1` grade D/F.

## Limitations
- DKIM selectors cannot be enumerated; "not found" may be a false negative. Take `s=` from a real message's DKIM-Signature.
- `--smtp` needs outbound TCP/25, often blocked by ISPs and clouds.
- Shows published policy, not receiver behaviour (use DMARC aggregate reports for that).

## References
- [RFC 7208 SPF](https://www.rfc-editor.org/rfc/rfc7208)
- [RFC 7489 DMARC](https://www.rfc-editor.org/rfc/rfc7489)
- [RFC 8461 MTA-STS](https://www.rfc-editor.org/rfc/rfc8461)
- [RFC 8460 TLS-RPT](https://www.rfc-editor.org/rfc/rfc8460)
- [Google bulk sender guidelines](https://support.google.com/a/answer/81126)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
