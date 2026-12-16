"""Web console HTTP handler, JSON API, and SSE scan stream."""
import hmac
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit

from auth import verify_pw
from config import APP_HTML
from proxy import do_repeat
from scans import disk_runs, read_findings, safe_outdir


class App:
    def __init__(self, sessions, runs, history, scope, proxy_port, ca=None, intercept=None):
        self.sessions = sessions
        self.runs = runs
        self.history = history
        self.scope = scope
        self.proxy_port = proxy_port
        self.ca = ca
        self.intercept = intercept


def make_app_handler(app):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "pentest-ui"

        def log_message(self, *a):
            pass

        def _cookie_token(self):
            raw = self.headers.get("Cookie", "")
            for part in raw.split(";"):
                if part.strip().startswith("ptsid="):
                    return part.strip()[6:]
            return None

        def _session(self):
            tok = self._cookie_token()
            return (tok, app.sessions.get(tok)) if tok else (None, None)

        def _json(self, obj, code=200, extra=None):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extra or {}):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self):
            length = int(self.headers.get("Content-Length", 0) or 0)
            if length > 2_000_000:
                return {}
            try:
                return json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                return {}

        def _require(self):
            tok, sess = self._session()
            if not sess:
                self._json({"error": "auth required"}, 401)
                return None
            return tok, sess

        def _csrf_ok(self, sess):
            return hmac.compare_digest(self.headers.get("X-CSRF", ""), sess["csrf"])

        def do_GET(self):
            path = urlsplit(self.path).path
            if path in ("/", "/index.html"):
                return self._serve_app()
            if path == "/api/me":
                tok, sess = self._session()
                return self._json({"auth": bool(sess), "csrf": sess["csrf"] if sess else None,
                                   "proxy_port": app.proxy_port, "scope": app.scope or None,
                                   "mitm": app.ca is not None})
            if path == "/api/runs":
                if not self._require():
                    return
                return self._json({"live": [{"id": r.id, "module": r.module, "target": r.target,
                                             "status": r.status} for r in app.runs.list()],
                                   "disk": disk_runs()})
            m = re.match(r"/api/run/([0-9a-f]+)/stream$", path)
            if m:
                return self._stream(m.group(1))
            m = re.match(r"/api/run/([0-9a-f]+)/findings$", path)
            if m:
                if not self._require():
                    return
                run = app.runs.get(m.group(1))
                fnd = read_findings(run.outdir) if (run and run.outdir) else []
                return self._json({"status": run.status if run else "gone", "findings": fnd,
                                   "outdir": (os.path.basename(run.outdir) if run and run.outdir else None)})
            if path == "/api/disk-findings":
                if not self._require():
                    return
                name = parse_qs(urlsplit(self.path).query).get("run", [""])[0]
                d = safe_outdir(name)
                if not d:
                    return self._json({"error": "no such run"}, 404)
                summ = ""
                sp = os.path.join(d, "SUMMARY.md")
                if os.path.isfile(sp):
                    with open(sp, encoding="utf-8", errors="replace") as fh:
                        summ = fh.read(400_000)
                return self._json({"findings": read_findings(d), "summary": summ})
            if path == "/api/proxy/ca.crt":
                if not self._require():
                    return
                if not app.ca or not os.path.isfile(app.ca.ca_crt):
                    return self._json({"error": "TLS interception is off (start with --mitm)"}, 404)
                with open(app.ca.ca_crt, "rb") as fh:
                    pem = fh.read()
                self.send_response(200)
                self.send_header("Content-Type", "application/x-x509-ca-cert")
                self.send_header("Content-Disposition", 'attachment; filename="pentest-ui-ca.crt"')
                self.send_header("Content-Length", str(len(pem)))
                self.end_headers()
                self.wfile.write(pem)
                return
            if path == "/api/proxy/history":
                if not self._require():
                    return
                return self._json({"items": app.history.list()})
            if path == "/api/proxy/intercept":
                if not self._require():
                    return
                return self._json({"enabled": app.intercept.enabled, "pending": app.intercept.list()})
            m = re.match(r"/api/proxy/(\d+)$", path)
            if m:
                if not self._require():
                    return
                e = app.history.get(int(m.group(1)))
                return self._json(e or {"error": "gone"}, 200 if e else 404)
            return self._json({"error": "not found"}, 404)

        def do_POST(self):
            path = urlsplit(self.path).path
            if path == "/api/login":
                data = self._read_json()
                if verify_pw(data.get("password", "")):
                    tok = app.sessions.create()
                    sess = app.sessions.get(tok)
                    cookie = f"ptsid={tok}; HttpOnly; SameSite=Strict; Path=/"
                    return self._json({"ok": True, "csrf": sess["csrf"]}, 200,
                                      extra=[("Set-Cookie", cookie)])
                time.sleep(0.5)
                return self._json({"error": "invalid password"}, 403)

            req = self._require()
            if not req:
                return
            tok, sess = req
            if not self._csrf_ok(sess):
                return self._json({"error": "bad csrf token"}, 403)

            if path == "/api/logout":
                app.sessions.drop(tok)
                return self._json({"ok": True})
            if path == "/api/scan":
                data = self._read_json()
                globals_ = []
                if data.get("online"):
                    globals_.append("--online")
                if data.get("stealth"):
                    globals_.append("--stealth")
                if data.get("ai"):
                    globals_.append("--ai")
                try:
                    rid = app.runs.launch(data.get("module", ""), (data.get("target", "") or "").strip(),
                                          data.get("flags", []) or [], data.get("valued", {}) or {}, globals_)
                except ValueError as exc:
                    return self._json({"error": str(exc)}, 400)
                return self._json({"id": rid})
            m = re.match(r"/api/scan/([0-9a-f]+)/stop$", path)
            if m:
                return self._json({"stopped": app.runs.stop(m.group(1))})
            if path == "/api/repeat":
                data = self._read_json()
                return self._json(do_repeat(data.get("method", "GET"), data.get("url", ""),
                                            data.get("headers", ""), data.get("body", ""), app.scope))
            if path == "/api/proxy/intercept/toggle":
                data = self._read_json()
                app.intercept.enabled = bool(data.get("on"))
                return self._json({"enabled": app.intercept.enabled})
            m = re.match(r"/api/proxy/intercept/(\d+)$", path)
            if m:
                data = self._read_json()
                decision = {"action": data.get("action", "forward")}
                for k in ("method", "url", "headers", "body"):
                    if data.get(k) is not None:
                        decision[k] = data[k]
                return self._json({"ok": app.intercept.decide(int(m.group(1)), decision)})
            return self._json({"error": "not found"}, 404)

        def _serve_app(self):
            try:
                with open(APP_HTML, "rb") as fh:
                    body = fh.read()
            except OSError:
                body = b"<h1>app.html missing</h1>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(body)

        def _stream(self, rid):
            tok, sess = self._session()
            if not sess:
                return self._json({"error": "auth required"}, 401)
            run = app.runs.get(rid)
            if not run:
                return self._json({"error": "no such run"}, 404)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            idx = 0
            try:
                while True:
                    with run.cond:
                        while idx >= len(run.lines) and run.status == "running":
                            run.cond.wait(timeout=15)
                        new = run.lines[idx:]
                        idx = len(run.lines)
                        done = run.status != "running"
                    for ln in new:
                        payload = json.dumps({"line": ln})
                        self.wfile.write(f"data: {payload}\n\n".encode())
                    self.wfile.flush()
                    if done and idx >= len(run.lines):
                        self.wfile.write(f"event: end\ndata: {json.dumps({'status': run.status})}\n\n".encode())
                        self.wfile.flush()
                        break
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass

    return Handler
