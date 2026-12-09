# File Upload Vulnerability Tester

> `file-upload-testing/upload_tester.py` - Updated in v2

## Problem
Unrestricted file upload leads to web shells, stored XSS, path traversal and malware hosting.

## Threat model
Attacker bypasses extension/MIME checks to upload executable or active content that the server later serves or runs.

## What it does
- 30 vectors: double extensions, case tricks, null byte, `.phar/.php5/.pht`, GIF polyglot, trailing dot/space, NTFS `::$DATA`, IIS semicolon, `.aspx`, `web.config`, `.shtml`, HTML/SVG XSS, path traversal names, EICAR, RTLO filename
- **Benign marker payloads**: PHP/JSP/ASPX that only compute `1337*7331`; execution is proven if `9801547` appears
- Stored-URL extraction from responses and `--retrieve-base` retrieval to check whether content is served/executed
- Random multipart boundaries, `--delay`, CRITICAL counting, exit code

## Usage
```bash
python upload_tester.py --url https://app/upload --field file --cookie "sid=..."
python upload_tester.py --url https://app/upload --retrieve-base https://app/uploads/
python upload_tester.py --generate-sample
```

## How detection works
- Acceptance alone is LOW/MEDIUM; retrieval showing the marker computed (or HTML served inline) is CRITICAL.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: `1` on HIGH/CRITICAL findings.

## What changed in v2
- Added marker-based execution proof, retrieval, 18 new vectors, safe filename printing.

## Limitations
- Only test systems you are authorised to test; uploaded markers may need manual cleanup.
- Async/virus-scanned pipelines may hide results.

## References
- [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
