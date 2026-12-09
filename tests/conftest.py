"""Shared pytest fixtures.

Tools are standalone scripts in hyphenated folders, so they are loaded by
path. Each module is registered in sys.modules *before* exec_module, because
@dataclass looks up the defining module by name.
"""

import importlib.util
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def load_tool(rel_path: str):
    path = os.path.join(ROOT, rel_path)
    name = "tool_" + os.path.splitext(os.path.basename(path))[0]
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def run_cli(rel_path: str, *args: str, timeout: int = 120, stdin: str = None):
    """Run a tool's CLI; returns CompletedProcess (stdout decoded, errors replaced)."""
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    return subprocess.run([sys.executable, os.path.join(ROOT, rel_path), *args],
                          capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=timeout, input=stdin, env=env)


@pytest.fixture(scope="session")
def vuln_app():
    """Deliberately vulnerable app on 127.0.0.1, random port."""
    import vuln_app as va
    srv, base = va.start(0)
    yield base
    srv.shutdown()
