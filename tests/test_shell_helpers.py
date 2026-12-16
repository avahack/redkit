"""Tests for pure target/secret helpers in lib/common.sh."""
import os
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMMON = os.path.join(ROOT, "lib", "common.sh")


def call(func, arg, env=None):
    """Source common.sh, run `func arg`, return its stdout (stderr discarded)."""
    script = f'source "{COMMON}" >/dev/null 2>&1; {func} "$1"'
    r = subprocess.run(["bash", "-c", script, "_", arg],
                       capture_output=True, text=True,
                       env={**os.environ, **(env or {})})
    return r.stdout.strip()


def test_host_of_strips_scheme_path_port():
    assert call("host_of", "https://example.com/a/b?c=1") == "example.com"
    assert call("host_of", "http://example.com:8080") == "example.com"
    assert call("host_of", "example.com") == "example.com"
    assert call("host_of", "sub.example.com:443/x") == "sub.example.com"


def test_url_of_defaults_to_https():
    assert call("url_of", "example.com") == "https://example.com"
    assert call("url_of", "http://example.com") == "http://example.com"
    assert call("url_of", "https://example.com") == "https://example.com"


def test_resolve_secret_literal():
    assert call("resolve_secret", "plaintext-token") == "plaintext-token"


def test_resolve_secret_from_env():
    assert call("resolve_secret", "env:MY_TOKEN", env={"MY_TOKEN": "s3cr3t"}) == "s3cr3t"


def test_resolve_secret_from_file(tmp_path):
    f = tmp_path / "tok"
    f.write_text("file-token", encoding="utf-8")
    assert call("resolve_secret", f"@{f}") == "file-token"
