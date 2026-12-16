#!/usr/bin/env python3
"""Static form analysis on saved HTML; emits SEV<TAB>message lines and a text report."""

import sys
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

CSRF_HINTS = (
    "csrf", "authenticity_token", "__requestverification",
    "nonce", "xsrf", "_token", "requesttoken", "anti-forgery", "antiforgery",
)
SENSITIVE_HIDDEN = (
    "role", "admin", "is_admin", "isadmin", "price", "amount",
    "cost", "qty", "quantity", "balance", "user_id", "userid",
    "account", "privilege", "level", "is_verified", "verified",
    "debug", "redirect", "returnurl", "return_url", "next", "url",
)


class FormParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self._cur = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._cur = {"attrs": a, "fields": []}
            self.forms.append(self._cur)
        elif tag in ("input", "select", "textarea", "button") and self._cur is not None:
            a["_tag"] = tag
            self._cur["fields"].append(a)

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None


def classify(form):
    names = " ".join(
        (
            f.get("name", "")
            + " "
            + f.get("id", "")
            + " "
            + f.get("placeholder", "")
            + " "
            + f.get("value", "")
        )
        for f in form["fields"]
    ).lower()
    ctx = (
        names
        + " "
        + form["attrs"].get("action", "")
        + " "
        + form["attrs"].get("id", "")
        + " "
        + form["attrs"].get("class", "")
        + " "
        + form["attrs"].get("name", "")
    ).lower()
    types = [f.get("type", "text").lower() for f in form["fields"] if f.get("_tag") == "input"]
    has_pw = "password" in types
    has_file = "file" in types
    pw_count = types.count("password")

    if has_file:
        return "file-upload"
    if any(k in ctx for k in ("signup", "sign-up", "register", "registration", "create account", "join")) or (has_pw and pw_count >= 2):
        return "signup"
    if any(k in ctx for k in ("forgot", "reset", "recover")) and not has_pw:
        return "password-reset"
    if has_pw:
        return "login"
    if "search" in types or any(k in ctx for k in ("search", "query", " q ", "find")):
        return "search"
    if any(k in ctx for k in ("contact", "feedback", "message", "comment", "subscribe", "newsletter")):
        return "contact"
    return "generic"


def main(argv):
    if len(argv) != 3:
        print("usage: form_analyze.py <index.html> <page-url> <report-out.txt>", file=sys.stderr)
        return 2
    html_path, page_url, report_path = argv
    try:
        with open(html_path, encoding="utf-8", errors="replace") as fh:
            html = fh.read()
    except OSError as exc:
        print(f"INFO\tform analysis skipped ({exc})")
        return 0

    parser = FormParser()
    try:
        parser.feed(html)
    except Exception:
        pass
    forms = parser.forms
    page_https = urlsplit(page_url).scheme == "https"

    findings = []
    report = []

    def add(sev, msg):
        findings.append((sev, msg))

    if not forms:
        with open(report_path, "w", encoding="utf-8") as fh:
            fh.write("No forms found on the fetched page.\n")
        print("INFO\tno forms on the landing page (forms may be rendered by JS; check inner pages)")
        return 0

    kinds = {}
    for idx, form in enumerate(forms, 1):
        kind = classify(form)
        kinds[kind] = kinds.get(kind, 0) + 1
        attrs = form["attrs"]
        method = (attrs.get("method") or "GET").upper()
        action_raw = attrs.get("action", "") or page_url
        action = urljoin(page_url, action_raw)
        action_https = urlsplit(action).scheme == "https"
        field_names = [f.get("name", "") for f in form["fields"] if f.get("name")]
        has_pw = any(f.get("type", "").lower() == "password" for f in form["fields"] if f.get("_tag") == "input")
        has_csrf = any(
            any(h in (f.get("name", "") + f.get("id", "")).lower() for h in CSRF_HINTS)
            for f in form["fields"]
        )
        state_changing = method == "POST" or kind in ("login", "signup", "password-reset", "contact")

        report.append(f"[form #{idx}] type={kind} method={method} action={action}")
        report.append(f"  fields: {', '.join(field_names) or '(none named)'}")

        if has_pw and method == "GET":
            add("HIGH", f"form #{idx} ({kind}) submits a password via GET (credentials exposed in URL/logs/Referer)")
            report.append("  FIX: use method=POST; never put passwords in the query string.")
        if has_pw and (not action_https) and ("://" in action_raw or page_https):
            add("HIGH", f"form #{idx} ({kind}) posts credentials to a non-HTTPS action ({action})")
            report.append("  FIX: point the action at an https:// URL; serve the whole flow over TLS + HSTS.")
        if kind in ("login", "signup") and not page_https:
            add("MED", f"{kind} form served over HTTP; login/registration should be TLS-only")
            report.append("  FIX: redirect to HTTPS and set Secure + HttpOnly + SameSite on the session cookie.")

        if state_changing and not has_csrf and kind != "search":
            add("MED", f"form #{idx} ({kind}) has no anti-CSRF token field")
            report.append(
                "  FIX: add a per-session/per-request CSRF token and set SameSite=Lax/Strict on cookies. "
                "CONFIRM: replay the request from another origin without the token."
            )

        for f in form["fields"]:
            if f.get("type", "").lower() == "password":
                ac = f.get("autocomplete", "").lower()
                if ac not in ("off", "new-password", "current-password"):
                    add("LOW", f"password field '{f.get('name', '?')}' (form #{idx}) without autocomplete=off/new-password")
                    report.append("  FIX: set autocomplete=new-password (signup) / current-password (login).")
                    break

        if kind == "file-upload":
            accept = next((f.get("accept", "") for f in form["fields"] if f.get("type", "").lower() == "file"), "")
            add("MED", f"file-upload form #{idx} (accept='{accept or 'any'}'): test unrestricted upload / type bypass")
            report.append(
                "  FIX: validate type/extension/magic bytes server-side, store outside webroot, randomise names, "
                "cap size. CONFIRM: upload a .php/.svg/.html and a double-extension / wrong Content-Type."
            )

        for f in form["fields"]:
            if f.get("type", "").lower() == "hidden" and f.get("_tag") == "input":
                nm = f.get("name", "").lower()
                if any(k in nm for k in SENSITIVE_HIDDEN):
                    add("MED", f"hidden field '{f.get('name')}'={f.get('value', '')!r} (form #{idx}): parameter-tampering candidate")
                    report.append(
                        f"  FIX: never trust hidden '{f.get('name')}' on the server. "
                        "CONFIRM: change it and resubmit; try adding role/isAdmin fields."
                    )

        if kind == "login":
            add("INFO", f"login form #{idx}: test credential stuffing, rate-limit, lockout, user enumeration, MFA")
            report.append(
                "  SUGGEST: throttle + lockout on failures, identical error for bad user vs bad password, "
                "MFA, and don't leak account existence."
            )
        elif kind == "signup":
            add("INFO", f"signup form #{idx}: test user enumeration, weak password policy, unverified activation, mass signup")
            report.append("  SUGGEST: verify email before activation, enforce password policy, rate-limit + CAPTCHA.")
        elif kind == "password-reset":
            add("INFO", f"password-reset form #{idx}: test user enumeration, host-header poisoning, token entropy/expiry")
            report.append("  SUGGEST: generic response, single-use short-lived token, ignore Host header when building links.")
        elif kind == "search":
            add("INFO", f"search form #{idx}: test query parameter(s) for reflected XSS and SQL injection")
        elif kind == "contact":
            add("INFO", f"contact/feedback form #{idx}: test stored XSS, SSTI, and mail header injection")

    all_params = sorted({f.get("name", "") for form in forms for f in form["fields"] if f.get("name")})
    if all_params:
        suffix = " ..." if len(all_params) > 20 else ""
        add("INFO", f"{len(all_params)} form parameter(s) to fuzz: {', '.join(all_params[:20])}{suffix}")
    report.insert(0, "Form & parameter analysis: " + ", ".join(f"{v}x {k}" for k, v in kinds.items()))
    report.insert(1, "")

    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(report) + "\n")

    rank = {"CRIT": 0, "HIGH": 1, "MED": 2, "LOW": 3, "INFO": 4}
    for sev, msg in sorted(findings, key=lambda x: rank.get(x[0], 9)):
        print(f"{sev}\t{msg}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
