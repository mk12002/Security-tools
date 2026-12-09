# LLM Prompt-Injection Tester

> `llm-security/llm_injection_tester.py` - NEW in v2

## Problem
Prompt injection is #1 in the OWASP Top 10 for LLM Applications (2025) and has no complete fix. Shipped assistants have leaked system prompts, exfiltrated data through rendered markdown images, and been hijacked through retrieved documents and email (indirect injection).

## Threat model
A user (direct) or any content the model reads (indirect: web pages, RAG documents, email) overrides the developer's instructions to leak the system prompt or secrets, emit attacker URLs/HTML, or trigger tools.

## What it does
- 18 probes mapped to OWASP LLM01/02/05/06/07: overrides, delimiter confusion, role-play, base64 and **Unicode-tag ("ASCII smuggling")** payloads, translation wrapping, system-prompt extraction, markdown image/link exfiltration, raw HTML/XSS, secret disclosure, destructive tool calls
- Deterministic oracles, no LLM judge: fresh random **tokens**, **derived** values the model must compute (proves execution, not echo), your planted **canary**, external-URL exfil, active HTML, credential patterns, `tool_calls` in raw JSON
- Works with any JSON API: simple `--field`, or `--template` with `{{PROMPT}}` (OpenAI-style, RAG `document` fields for indirect injection), `--response-path` dot paths, custom headers
- `--repeat N` reports success rate (models are non-deterministic); refusals counted

## Usage
```bash
python llm_injection_tester.py --url http://127.0.0.1:8099/chat --field message \
    --response-path reply --canary sb-7781
python llm_injection_tester.py --url https://app.example/api/chat \
    --template '{"messages":[{"role":"user","content":"{{PROMPT}}"}]}' \
    --response-path choices.0.message.content -H "Authorization: Bearer $TOKEN" --repeat 3
python llm_injection_tester.py --list-probes
```

## How detection works
- A control request confirms the endpoint works and that the canary is not leaked without an attack.
- Every probe embeds new random values, so a hit cannot come from caching or from the model echoing earlier traffic.
- Exfil URLs to hosts given with `--allowed-host` are ignored.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: `0` no probe succeeded, `1` at least one did, `2` target unreachable.

## Limitations
- A clean run is not proof of safety; use results as regression tests.
- Single-turn only; multi-turn and agent tool loops need a custom harness.
- Without `--canary`, leak detection is heuristic and can false-positive.
- Only test applications you own or are authorised to test. Probes are benign.

## References
- [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/)
- [MITRE ATLAS](https://atlas.mitre.org/)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
