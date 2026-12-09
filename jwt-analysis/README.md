# JWT Token Analyzer

> `jwt-analysis/jwt_analyzer.py` - Updated in v2

## Problem
JWT misconfigurations enable signature bypass, key confusion and token forgery.

## Threat model
Attacker forges or replays a token: `alg=none`, HS/RS confusion, weak HMAC secret, injected `jku`/`jwk`/`x5u`/`kid`, psychic signatures (CVE-2022-21449).

## What it does
- Header checks: alg (incl. none/case tricks), jku/jwk/x5u/x5c, `kid` traversal/SQL/command patterns, `crit`, `b64`, `typ`
- JWE (encrypted) tokens recognised and analysed
- Signature length vs algorithm; all-zero ECDSA (psychic signatures)
- **Offline weak-HMAC check** against common secrets plus `--wordlist`
- `--verify-key` verifies RS256/384/512 with a PEM, JWK or JWKS
- Lifetime and sensitive-claim checks; `Bearer` prefix accepted; stdin input

## Usage
```bash
python jwt_analyzer.py --token "eyJ..."
echo "$TOKEN" | python jwt_analyzer.py --token -
python jwt_analyzer.py --token-file t.txt --wordlist secrets.txt --verify-key jwks.json
```

## How detection works
- Follows RFC 8725 (JWT BCP) recommendations.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: `1` on CRITICAL findings, `2` unparseable token.

## What changed in v2
- JWE, kid injection, psychic signatures, weak-secret cracking, key verification.

## Limitations
- Does not send forged tokens to servers (detection over exploitation).

## References
- [RFC 8725 JWT BCP](https://www.rfc-editor.org/rfc/rfc8725)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
