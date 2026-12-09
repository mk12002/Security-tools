# Phishing URL Detector

> `phishing-detector/phishing_detector.py` - Updated in v2

## Problem
Phishing remains the top initial-access vector; URL lexical signals catch a large share before a user clicks.

## Threat model
Look-alike domains, brand impersonation on free hosting, dangerous schemes, newly registered domains.

## What it does
- Dangerous schemes (`javascript:`, `data:`) checked before normalisation
- IDN homoglyphs, **mixed-script** detection, punycode decoding
- Registered-domain extraction with multi-label suffixes; token-based brand matching
- Abused hosting platforms, file-like TLDs (`.zip`, `.mov`)
- `--online`: RDAP domain age
- Severity floors so a single decisive signal can't be averaged away

## Usage
```bash
python phishing_detector.py --url "http://paypal.com.secure-login.example.zip/verify"
python phishing_detector.py --urls urls.txt --online --output-json p.json
```

## How detection works
- Additive scoring with floors for decisive signals (e.g. brand on a non-brand registered domain).

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: Report tool.

## What changed in v2
- Homoglyph table fixed (digits removed), mixed-script and IDNA handling, RDAP, more TLDs/brands.

## Limitations
- Lexical only: no page content or screenshot analysis.
- RDAP coverage varies by TLD.

## References
- [RDAP (RFC 9083)](https://www.rfc-editor.org/rfc/rfc9083)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
