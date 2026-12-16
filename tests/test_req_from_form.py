"""Tests for lib/req_from_form.py offline form synthesis."""
import os
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "lib", "req_from_form.py")

LOGIN_HTML = """
<html><body>
  <form action="/account/login" method="POST">
    <input type="hidden" name="csrf_token" value="abc123REAL">
    <input type="text" name="username">
    <input type="password" name="password">
    <button type="submit">Go</button>
  </form>
</body></html>
"""

MULTI_HTML = """
<html><body>
  <form action="/search" method="GET"><input name="q"></form>
  <form action="/verify-otp" method="POST">
    <input type="hidden" name="flow" value="KEEPME">
    <input name="otp_code">
  </form>
</body></html>
"""


def synth(tmp_path, html, extra=None):
    hf = tmp_path / "page.html"
    hf.write_text(html)
    out = tmp_path / "req.txt"
    cmd = ["python3", "-I", TOOL, "https://site.example.com/x",
           f"--html={hf}", f"--out={out}"] + (extra or [])
    r = subprocess.run(cmd, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return out.read_text()


def test_login_form_becomes_post_request(tmp_path):
    raw = synth(tmp_path, LOGIN_HTML)
    assert raw.splitlines()[0] == "POST https://site.example.com/account/login HTTP/1.1"
    assert "Host: site.example.com" in raw
    assert "Content-Type: application/x-www-form-urlencoded" in raw


def test_hidden_csrf_value_is_preserved(tmp_path):
    raw = synth(tmp_path, LOGIN_HTML)
    body = raw.split("\n\n", 1)[1]
    assert "csrf_token=abc123REAL" in body
    assert "password=" in body


def test_match_selects_the_right_form(tmp_path):
    raw = synth(tmp_path, MULTI_HTML, extra=["--match=otp"])
    assert raw.splitlines()[0] == "POST https://site.example.com/verify-otp HTTP/1.1"
    body = raw.split("\n\n", 1)[1]
    assert "flow=KEEPME" in body
    assert "otp_code=" in body


def test_no_form_errors_cleanly(tmp_path):
    hf = tmp_path / "p.html"
    hf.write_text("<html><body>no forms here</body></html>")
    out = tmp_path / "r.txt"
    r = subprocess.run(["python3", "-I", TOOL, "https://x.example.com",
                        f"--html={hf}", f"--out={out}"], capture_output=True, text=True)
    assert r.returncode == 1
    assert "no usable" in r.stderr.lower()
