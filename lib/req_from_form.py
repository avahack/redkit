#!/usr/bin/env python3
"""Synthesize a replayable raw HTTP request file from a page's HTML <form>."""

import ssl
import sys
import urllib.request
from html.parser import HTMLParser
from urllib.parse import urlencode, urljoin, urlsplit

UA = "Mozilla/5.0 (X11; Linux x86_64) pentest-toolkit/1.0"
SAMPLES = {
    "email": "tester@example.com",
    "user": "tester",
    "username": "tester",
    "login": "tester",
    "pass": "Passw0rd!23",
    "password": "Passw0rd!23",
    "otp": "123456",
    "code": "123456",
    "token": "123456",
    "phone": "15555550123",
    "amount": "1",
    "qty": "1",
    "quantity": "1",
    "price": "1",
}


def sample_for(name, itype):
    n = (name or "").lower()
    for key, val in SAMPLES.items():
        if key in n:
            return val
    if itype == "email":
        return SAMPLES["email"]
    if itype == "number":
        return "1"
    if itype == "password":
        return SAMPLES["password"]
    return "test"


class FormParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self._cur = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._cur = {
                "action": a.get("action", ""),
                "method": a.get("method", "get").upper(),
                "fields": [],
            }
        elif tag in ("input", "select", "textarea") and self._cur is not None:
            name = a.get("name")
            if name:
                self._cur["fields"].append((name, a.get("value", ""), a.get("type", "text").lower()))

    def handle_endtag(self, tag):
        if tag == "form" and self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None


def fetch(url, cookie=None):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    if cookie:
        req.add_header("Cookie", cookie)
    ctx = ssl._create_unverified_context()
    with urllib.request.urlopen(req, timeout=20, context=ctx) as resp:
        html = resp.read(2_000_000).decode("utf-8", "replace")
        setck = resp.headers.get_all("Set-Cookie") or []
    jar = "; ".join(c.split(";", 1)[0] for c in setck)
    return html, jar


def score(form, match):
    blob = (
        form["action"]
        + " "
        + " ".join(n for n, _, _ in form["fields"])
        + " "
        + " ".join(t for _, _, t in form["fields"])
    ).lower()
    pts = 0
    if match and match.lower() in blob:
        pts += 100
    if "password" in blob:
        pts += 20
    if any(k in blob for k in ("otp", "mfa", "2fa", "code", "token", "verify")):
        pts += 15
    if any(k in blob for k in ("checkout", "payment", "price", "amount", "coupon", "qty")):
        pts += 15
    if form["method"] == "POST":
        pts += 10
    pts += min(len(form["fields"]), 10)
    return pts


def build(url, form, cookie):
    action = urljoin(url, form["action"] or url)
    host = urlsplit(action).hostname or urlsplit(url).hostname
    method = form["method"] if form["method"] in ("POST", "PUT", "PATCH") else "POST"
    data = {}
    for name, value, itype in form["fields"]:
        if itype in ("submit", "button", "image", "reset"):
            continue
        # Preserve existing hidden/CSRF token values; fill blanks with sample data.
        data[name] = value if value != "" else sample_for(name, itype)
    body = urlencode(data)
    headers = [
        f"Host: {host}",
        "Content-Type: application/x-www-form-urlencoded",
        f"User-Agent: {UA}",
        "Accept: */*",
    ]
    if cookie:
        headers.append(f"Cookie: {cookie}")
    return f"{method} {action} HTTP/1.1\n" + "\n".join(headers) + "\n\n" + body


def main(argv):
    args = [a for a in argv if not a.startswith("--")]
    opts = {a.split("=")[0]: (a.split("=", 1)[1] if "=" in a else True) for a in argv if a.startswith("--")}
    if not args:
        print("usage: req_from_form.py <url> [--match hint] [--out file] [--cookie k=v] [--html saved.html]", file=sys.stderr)
        return 2
    url = args[0]
    match = opts.get("--match") if isinstance(opts.get("--match"), str) else ""
    cookie = opts.get("--cookie") if isinstance(opts.get("--cookie"), str) else ""
    html_file = opts.get("--html") if isinstance(opts.get("--html"), str) else ""

    if html_file:
        try:
            with open(html_file, encoding="utf-8", errors="replace") as fh:
                html = fh.read()
        except OSError as exc:
            print(f"__ERR__ cannot read {html_file}: {exc}", file=sys.stderr)
            return 1
        jar = ""
    else:
        try:
            html, jar = fetch(url, cookie or None)
        except Exception as exc:
            print(f"__ERR__ fetch failed: {exc}", file=sys.stderr)
            return 1

    cookie = cookie or jar
    parser = FormParser()
    parser.feed(html)
    forms = [f for f in parser.forms if f["fields"]]
    if not forms:
        print("__ERR__ no usable <form> with named fields found on the page", file=sys.stderr)
        return 1

    best = max(forms, key=lambda f: score(f, match))
    raw = build(url, best, cookie)
    out = opts.get("--out")
    if isinstance(out, str):
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(raw)
        names = ",".join(n for n, _, _ in best["fields"]) or "(none)"
        print(f"wrote {out}  ({best['method']} {best['action'] or url}  fields: {names})", file=sys.stderr)
    else:
        sys.stdout.write(raw)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
