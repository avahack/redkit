"""Tests for findings -> OWASP/CWE mapping."""
import owasp_map as om


def test_tag_is_authoritative():
    assert om.classify("something happened", "a03-sqli") == ("A03", "CWE-89", "SQL Injection")
    assert om.classify("x", "a10-ssrf")[0] == "A10"
    assert om.classify("x", "a01-cors") == ("A01", "CWE-942", "Permissive CORS")


def test_unknown_tag_falls_back_to_prose():
    assert om.classify("reflected XSS candidate", "not-a-real-tag")[0] == "A03"
    assert om.classify("nothing classifiable here", "not-a-real-tag") == (None, None, None)


def test_tag_rescues_prose_gap():
    assert om.classify("mixed content: HTTPS page loads http:// resources", None) == (None, None, None)
    assert om.classify("mixed content: HTTPS page loads http:// resources", "a02-cleartext")[0] == "A02"


def test_every_tag_points_at_a_real_category():
    for tag, (owasp, cwe, name) in om.TAGS.items():
        assert owasp in om.OWASP, f"{tag} -> unknown OWASP id {owasp}"
        assert cwe.startswith("CWE-")
        assert name


REGRESSION = {
    "CONFIRMED reflected XSS: param 'q' reflects markup unencoded": "A03",
    "possible SQL injection on param id": "A03",
    "CONFIRMED path traversal / LFI: param 'file' returns /etc/passwd": "A01",
    "cookie 'sid' missing HttpOnly": "A02",
    "missing security header: content-security-policy": "A05",
    "CONFIRMED SSRF: param 'url' fetched cloud metadata": "A10",
    "CORS reflects arbitrary Origin": "A01",
    "legacy TLS/SSL protocol enabled": "A02",
    "exposed source map: app.js.map": "A08",
    "open redirect: parameter 'next'": "A01",
}


def test_prose_regression_table():
    for msg, expected in REGRESSION.items():
        assert om.classify(msg)[0] == expected, f"{msg!r} should map to {expected}"
