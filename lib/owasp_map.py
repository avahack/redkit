#!/usr/bin/env python3
"""Map .findings entries to OWASP Top 10 (2021) and CWE Top 25 coverage."""

import re
import sys

OWASP = {
    "A01": (
        "Broken Access Control",
        "IDOR/BOLA, 403/401 bypass, directory listing, CORS, dangerous HTTP methods, path traversal, host-header, open redirect",
        False,
    ),
    "A02": (
        "Cryptographic Failures",
        "weak TLS/ciphers, missing HSTS, cookies without Secure, cleartext credential transport, JWT alg:none / weak secret",
        False,
    ),
    "A03": (
        "Injection",
        "XSS, SQLi, NoSQLi, LDAP/XPath, SSTI, OS command injection, CRLF/header injection",
        False,
    ),
    "A04": (
        "Insecure Design",
        "mass assignment, missing rate-limiting; mostly architectural",
        True,
    ),
    "A05": (
        "Security Misconfiguration",
        "missing security headers, verbose errors, exposed admin/actuator/config, default pages, CORS misconfig, open services",
        False,
    ),
    "A06": (
        "Vulnerable & Outdated Components",
        "fingerprinted library versions cross-checked against Exploit-DB/Metasploit/Nuclei/NVD",
        False,
    ),
    "A07": (
        "Identification & Authentication Failures",
        "weak/guessable credentials, JWT weaknesses, missing token expiry, login surface analysis",
        False,
    ),
    "A08": (
        "Software & Data Integrity Failures",
        "missing Subresource Integrity, exposed source maps, insecure deserialization markers, mass assignment",
        False,
    ),
    "A09": (
        "Security Logging & Monitoring Failures",
        "not observable from outside; confirm log coverage and alerting manually",
        True,
    ),
    "A10": (
        "Server-Side Request Forgery (SSRF)",
        "SSRF confirmation against cloud-metadata / internal addresses",
        False,
    ),
}

TAGS = {
    "a01-idor":          ("A01", "CWE-639", "Authorization Bypass (IDOR)"),
    "a01-403bypass":     ("A01", "CWE-285", "Improper Authorization"),
    "a01-dirlist":       ("A01", "CWE-548", "Directory Listing Exposure"),
    "a01-open-redirect": ("A01", "CWE-601", "Open Redirect"),
    "a01-host-header":   ("A01", "CWE-644", "Host-Header Injection"),
    "a01-cors":          ("A01", "CWE-942", "Permissive CORS"),
    "a01-method":        ("A01", "CWE-650", "Unrestricted HTTP Method"),
    "a01-traversal":     ("A01", "CWE-22",  "Path Traversal"),
    "a01-csrf":          ("A01", "CWE-352", "Cross-Site Request Forgery"),
    "a02-weak-tls":      ("A02", "CWE-327", "Broken/Risky Crypto"),
    "a02-cleartext":     ("A02", "CWE-319", "Cleartext Transmission"),
    "a02-cookie-flag":   ("A02", "CWE-1004", "Sensitive Cookie Without Flag"),
    "a02-secret":        ("A02", "CWE-798", "Hard-coded/Exposed Credentials"),
    "a03-xss":           ("A03", "CWE-79",  "Cross-site Scripting"),
    "a03-sqli":          ("A03", "CWE-89",  "SQL Injection"),
    "a03-nosqli":        ("A03", "CWE-943", "NoSQL/Data-Query Injection"),
    "a03-cmdi":          ("A03", "CWE-78",  "OS Command Injection"),
    "a03-ssti":          ("A03", "CWE-1336", "Template Injection"),
    "a03-ldap":          ("A03", "CWE-90",  "LDAP Injection"),
    "a03-xpath":         ("A03", "CWE-643", "XPath Injection"),
    "a03-crlf":          ("A03", "CWE-93",  "CRLF Injection"),
    "a03-xxe":           ("A03", "CWE-611", "XML External Entity"),
    "a05-misconfig":     ("A05", "CWE-16",  "Misconfiguration"),
    "a05-header":        ("A05", "CWE-1021", "Missing Hardening Header"),
    "a05-exposed":       ("A05", "CWE-16",  "Exposed Service/Config"),
    "a05-upload":        ("A05", "CWE-434", "Unrestricted File Upload"),
    "a05-takeover":      ("A05", "CWE-350", "Subdomain Takeover (Dangling DNS)"),
    "a04-business":      ("A04", "CWE-840", "Business Logic Flaw"),
    "a06-component":     ("A06", "CWE-1035", "Vulnerable Components"),
    "a07-cred":          ("A07", "CWE-307", "Improper Restriction of Auth Attempts"),
    "a07-jwt":           ("A07", "CWE-347", "Improper Signature Verification"),
    "a07-session":       ("A07", "CWE-613", "Insufficient Session Expiration"),
    "a08-sri":           ("A08", "CWE-353", "Missing Integrity Check"),
    "a08-sourcemap":     ("A08", "CWE-540", "Source Code Exposure"),
    "a08-mass-assign":   ("A08", "CWE-915", "Mass Assignment"),
    "a08-deserial":      ("A08", "CWE-502", "Insecure Deserialization"),
    "a10-ssrf":          ("A10", "CWE-918", "Server-Side Request Forgery"),
}

RULES = [
    (r"nosql", "A03", "CWE-943", "NoSQL/Data-Query Injection"),
    (r"sql injection|sqli|sql error|sql syntax", "A03", "CWE-89", "SQL Injection"),
    (r"command injection|executed 'id'|os command", "A03", "CWE-78", "OS Command Injection"),
    (r"template injection|ssti", "A03", "CWE-1336", "Template Injection"),
    (r"ldap", "A03", "CWE-90", "LDAP Injection"),
    (r"xpath", "A03", "CWE-643", "XPath Injection"),
    (r"crlf|header injection|response-header", "A03", "CWE-93", "CRLF Injection"),
    (r"xss|cross-site scripting|reflected input|dom-xss|dom sink", "A03", "CWE-79", "Cross-site Scripting"),
    (r"xxe|external entity", "A03", "CWE-611", "XML External Entity"),
    (r"path traversal|/etc/passwd|lfi|directory traversal|local file", "A01", "CWE-22", "Path Traversal"),
    (r"idor|bola|object-access|without auth|broken authentication", "A01", "CWE-639", "Authorization Bypass (IDOR)"),
    (r"403 bypass|401 bypass|access-control bypass|function-level", "A01", "CWE-285", "Improper Authorization"),
    (r"directory listing", "A01", "CWE-548", "Directory Listing Exposure"),
    (r"open redirect", "A01", "CWE-601", "Open Redirect"),
    (r"host header|host-header", "A01", "CWE-644", "Host-Header Injection"),
    (r"cors", "A01", "CWE-942", "Permissive CORS"),
    (r"\bput\b|\bdelete\b|write access|dangerous method", "A01", "CWE-650", "Unrestricted HTTP Method"),
    (r"csrf|cross-site request", "A01", "CWE-352", "Cross-Site Request Forgery"),
    (r"ssrf|cloud metadata|metadata", "A10", "CWE-918", "Server-Side Request Forgery"),
    (r"weak secret|alg:none|alg none|forge .*token|jwt", "A07", "CWE-347", "Improper Signature Verification"),
    (r"weak/guessable credential|valid .*credential|default cred|weak password|credential stuffing|no rate-limit|rate.?limit|lockout|user.?enumeration|mfa", "A07", "CWE-307", "Improper Restriction of Auth Attempts"),
    (r"no exp claim|never expire|session fixation", "A07", "CWE-613", "Insufficient Session Expiration"),
    (r"legacy tls|weak cipher|sslv|tlsv1\.0|tlsv1\.1", "A02", "CWE-327", "Broken/Risky Crypto"),
    (r"missing security header: strict-transport|hsts|cleartext|non-https|over http|missing secure", "A02", "CWE-319", "Cleartext Transmission"),
    (r"samesite|missing httponly", "A02", "CWE-1004", "Sensitive Cookie Without Flag"),
    (r"secret|api key|token|password|credential|private key", "A02", "CWE-798", "Hard-coded/Exposed Credentials"),
    (r"subresource integrity|\bsri\b", "A08", "CWE-353", "Missing Integrity Check"),
    (r"source map", "A08", "CWE-540", "Source Code Exposure"),
    (r"deserial", "A08", "CWE-502", "Insecure Deserialization"),
    (r"mass assignment", "A08", "CWE-915", "Mass Assignment"),
    (r"corroborated by|possible vuln|exploit-db|known-cve|cve-|outdated|fingerprinted js|nuclei", "A06", "CWE-1035", "Vulnerable Components"),
    (r"subdomain takeover|dangling cname|takeover candidate", "A05", "CWE-350", "Subdomain Takeover (Dangling DNS)"),
    (r"verbose error|stack trace|debug|actuator|server-status|phpinfo|exposed .*config|reachable: /|misconfig", "A05", "CWE-16", "Misconfiguration"),
    (r"missing security header|csp|x-frame|clickjack|content-type-options|referrer-policy|permissions-policy", "A05", "CWE-1021", "Missing Hardening Header"),
    (r"open: |/tcp|smb|snmp|ftp anonymous|redis|mongodb|elasticsearch|telnet", "A05", "CWE-16", "Exposed Service/Config"),
    (r"mass-registration|price|quantity|negative|business.?logic|replay", "A04", "CWE-840", "Business Logic"),
]

CWE_TOP25 = {
    "CWE-79", "CWE-89", "CWE-78", "CWE-22", "CWE-352", "CWE-434", "CWE-862", "CWE-918",
    "CWE-611", "CWE-798", "CWE-287", "CWE-863", "CWE-502", "CWE-77", "CWE-119", "CWE-20",
    "CWE-125", "CWE-416", "CWE-476", "CWE-190", "CWE-306", "CWE-94",
}


def classify(msg, tag=None):
    # Explicit tags take precedence so rewording a finding never changes its OWASP/CWE bucket.
    if tag and tag in TAGS:
        return TAGS[tag]
    low = msg.lower()
    for rx, owasp, cwe, name in RULES:
        if re.search(rx, low):
            return owasp, cwe, name
    return None, None, None


def main(argv):
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except OSError:
            pass
    if len(argv) != 1:
        print("usage: owasp_map.py <.findings file>", file=sys.stderr)
        return 2

    buckets = {k: [] for k in OWASP}
    cwe_hits = {}
    try:
        with open(argv[0], encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        lines = []

    for ln in lines:
        cols = ln.split("\t")
        sev = cols[0]
        msg = cols[1] if len(cols) > 1 else ""
        tag = cols[2] if len(cols) > 2 else None
        if not msg or sev == "GOOD":
            continue
        owasp, cwe, name = classify(msg, tag)
        if owasp:
            buckets[owasp].append((sev, msg, cwe, name))
            cwe_hits.setdefault(cwe, (name, 0))
            cwe_hits[cwe] = (name, cwe_hits[cwe][1] + 1)

    out = ["# OWASP Top 10 (2021) coverage", ""]
    covered = sum(1 for k in OWASP if buckets[k])
    out.append(f"Automated checks produced findings in **{covered}/10** categories. Categories with no finding are not necessarily safe.")
    out.append("")

    for k in sorted(OWASP):
        title, cover, manual = OWASP[k]
        found = buckets[k]
        mark = "🔴" if found else ("🟡" if manual else "🟢")
        out.append(f"## {mark} {k} - {title} ({len(found)} finding(s))")
        out.append(f"_Automated coverage: {cover}._")
        if found:
            for sev, msg, cwe, name in found:
                out.append(f"- **[{sev}]** {msg}  _({cwe} {name})_")
        elif manual:
            out.append("- No automated finding. **This category is largely manual**; verify with the team/code.")
        else:
            out.append("- No automated finding on the tested surface. Re-check manually if this attack surface exists.")
        out.append("")

    out.append("# CWE / SANS Top 25 classes observed")
    out.append("")
    in25 = {c: v for c, v in cwe_hits.items() if c in CWE_TOP25}
    if in25:
        out.append(f"Findings mapped to **{len(in25)}** CWE Top-25 weakness class(es):")
        for c, (name, n) in sorted(in25.items(), key=lambda x: -x[1][1]):
            out.append(f"- **{c}** {name}: {n} finding(s)")
    else:
        out.append("No findings mapped to a CWE Top-25 class on the tested surface.")
    other = {c: v for c, v in cwe_hits.items() if c not in CWE_TOP25}
    if other:
        out.append("")
        out.append("Other CWE classes seen: " + ", ".join(f"{c} ({v[1]})" for c, v in sorted(other.items())))
    out.append("")
    out.append("> Automated detection can confirm many of these, but access-control logic, insecure design, logging/monitoring, and business-logic flaws still need manual review.")
    print("\n".join(out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
