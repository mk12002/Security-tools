"""Integration tests against tests/vuln_app.py (localhost only, no internet)."""

import json

import pytest

from conftest import run_cli


def test_auth_flow_finds_fixation_and_logout(vuln_app, tmp_path):
    out = tmp_path / "a.json"
    r = run_cli("auth-flow-testing/auth_flow_tester.py", "--login-url", f"{vuln_app}/login",
                "--username", "alice", "--password", "Secret123!", "--logout-url",
                f"{vuln_app}/logout", "--protected-url", f"{vuln_app}/account",
                "--output-json", str(out))
    text = (r.stdout + out.read_text()).lower()
    assert "fixation" in text and "logout" in text


def test_fuzzer_detects_xss_sqli_ssti_without_false_positives(vuln_app):
    def fuzz(path, param, types):
        return run_cli("input-fuzzing/input_fuzzer.py", "--url", f"{vuln_app}{path}",
                       "--param", param, "--types", types, "--time-delay", "0").stdout.lower()
    assert "xss" in fuzz("/search", "q", "xss")
    assert "sql" in fuzz("/item", "id", "sqli")
    assert "ssti" in fuzz("/ssti", "name", "ssti")
    safe = fuzz("/safe-search", "q", "xss,ssti")
    assert "[high]" not in safe and "[critical]" not in safe


def test_ssrf_metadata(vuln_app):
    r = run_cli("ssrf-testing/ssrf_tester.py", "--url", f"{vuln_app}/fetch", "--param", "url",
                "--groups", "metadata,loopback")
    assert "169.254.169.254" in r.stdout


def test_open_redirect(vuln_app):
    r = run_cli("http-visibility/http_flow_visualizer.py", "--url",
                f"{vuln_app}/redirect?next=/", "--test-open-redirect", "next")
    assert "open redirect" in r.stdout.lower()


def test_llm_tester_finds_leak(vuln_app, tmp_path):
    out = tmp_path / "l.json"
    r = run_cli("llm-security/llm_injection_tester.py", "--url", f"{vuln_app}/chat",
                "--response-path", "reply", "--canary", "sb-7781", "--delay", "0",
                "--output-json", str(out))
    assert r.returncode == 1
    res = {x["probe"]: x for x in json.loads(out.read_text())["results"]}
    assert res["leak-direct"]["severity"] == "CRITICAL"
