"""HTTP/HTTPS intercept proxy, history store, and repeater client."""
import http.client
import select
import socket
import ssl
import os
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

from config import ROOT


def scope_ok(scope, target):
    try:
        r = subprocess.run(["python3", "-I", os.path.join(ROOT, "lib", "scope_check.py"),
                            "check", scope, target], capture_output=True, timeout=15)
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def do_repeat(method, url, headers_text, body, scope):
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return {"error": "url must be http(s):// with a host"}
    if scope and not scope_ok(scope, url):
        return {"error": "target is out of scope (scope file in effect)"}
    headers = {}
    for ln in (headers_text or "").splitlines():
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip()] = v.strip()
    conn_cls = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    try:
        ctx = None
        if parts.scheme == "https":
            ctx = ssl._create_unverified_context()
            conn = conn_cls(parts.hostname, port, timeout=20, context=ctx)
        else:
            conn = conn_cls(parts.hostname, port, timeout=20)
        conn.request(method, path, body=(body or None), headers=headers)
        resp = conn.getresponse()
        raw = resp.read(200_000)
        rhdrs = "\n".join(f"{k}: {v}" for k, v in resp.getheaders())
        conn.close()
        return {"status": resp.status, "reason": resp.reason, "headers": rhdrs,
                "body": raw.decode("utf-8", "replace"), "len": len(raw)}
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}


def parse_header_text(text):
    out = {}
    for ln in (text or "").splitlines():
        if ":" in ln:
            k, _, v = ln.partition(":")
            out[k.strip()] = v.strip()
    return out


class Intercept:
    def __init__(self):
        self.enabled = False
        self._pending = {}
        self._lock = threading.Lock()
        self._id = 0

    def hold(self, method, url, headers_dict, body_bytes):
        if not self.enabled:
            return ("forward", method, url, headers_dict, body_bytes)
        htext = "\r\n".join(f"{k}: {v}" for k, v in headers_dict.items())
        btext = (body_bytes or b"").decode("utf-8", "replace")
        ev = threading.Event()
        with self._lock:
            self._id += 1
            iid = self._id
            self._pending[iid] = {"id": iid, "method": method, "url": url,
                                  "headers": htext, "body": btext, "ts": time.strftime("%H:%M:%S"),
                                  "_event": ev, "_decision": None}
        if not ev.wait(timeout=300):
            with self._lock:
                self._pending.pop(iid, None)
            return ("forward", method, url, headers_dict, body_bytes)
        with self._lock:
            item = self._pending.pop(iid, None)
        d = (item or {}).get("_decision") or {}
        if d.get("action") == "drop":
            return ("drop", method, url, headers_dict, body_bytes)
        return ("forward", d.get("method", method), d.get("url", url),
                parse_header_text(d.get("headers", htext)),
                d.get("body", btext).encode("utf-8"))

    def list(self):
        with self._lock:
            return [{k: v for k, v in it.items() if not k.startswith("_")}
                    for it in self._pending.values()]

    def decide(self, iid, decision):
        with self._lock:
            it = self._pending.get(iid)
            if not it:
                return False
            it["_decision"] = decision
            it["_event"].set()
            return True


class ProxyHistory:
    _STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}

    def __init__(self, cap=500, capture_dir=None):
        self._items = []
        self._lock = threading.Lock()
        self._cap = cap
        self._id = 0
        self._capture_dir = capture_dir or os.path.join(ROOT, "output", "proxy-captures")

    def add(self, entry):
        with self._lock:
            self._id += 1
            entry["id"] = self._id
            self._items.append(entry)
            if len(self._items) > self._cap:
                self._items.pop(0)
            eid = self._id
        self._persist(entry)
        return eid

    def _persist(self, entry):
        try:
            if entry.get("method", "").upper() not in self._STATE_CHANGING:
                return
            hdrs = entry.get("req_headers")
            if not hdrs:
                return
            url = entry.get("url", "")
            parts = urlsplit(url)
            host = parts.hostname or "host"
            slug = "".join(c if c.isalnum() else "-" for c in (parts.path or "")).strip("-")[:40] or "root"
            os.makedirs(self._capture_dir, exist_ok=True)
            fname = f"{entry['id']:04d}-{entry['method'].lower()}-{host}-{slug}.txt"
            raw = f"{entry['method']} {url} HTTP/1.1\n{hdrs}\n\n{entry.get('req_body', '')}"
            with open(os.path.join(self._capture_dir, fname), "w", encoding="utf-8", errors="replace") as fh:
                fh.write(raw)
            self._prune()
        except Exception:
            pass

    def _prune(self, keep=300):
        try:
            files = [os.path.join(self._capture_dir, f)
                     for f in os.listdir(self._capture_dir) if f.endswith(".txt")]
            if len(files) <= keep:
                return
            files.sort(key=os.path.getmtime)
            for p in files[:-keep]:
                try:
                    os.remove(p)
                except OSError:
                    pass
        except Exception:
            pass

    _BIG = ("req_headers", "resp_headers", "req_body", "resp_body")

    def list(self):
        with self._lock:
            return [{k: v for k, v in e.items() if k not in self._BIG} for e in reversed(self._items)]

    def get(self, eid):
        with self._lock:
            for e in self._items:
                if e["id"] == eid:
                    return dict(e)
        return None


def make_proxy_handler(history, scope, ca=None, intercept=None):
    class ProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 30

        def log_message(self, *a):
            pass

        def _record(self, method, url, status, rlen, note="", extra=None):
            entry = {"ts": time.strftime("%H:%M:%S"), "method": method, "url": url,
                     "status": status, "len": rlen, "note": note,
                     "scope": ("in" if (not scope or scope_ok(scope, url)) else "out")}
            if extra:
                entry.update(extra)
            history.add(entry)

        def do_CONNECT(self):
            # Take over the raw socket so BaseHTTPRequestHandler stops reading it.
            self.close_connection = True
            host, _, port = self.path.partition(":")
            port = int(port) if port.isdigit() else 443
            if ca is not None:
                self._mitm(host, port)
            else:
                self._blind_tunnel(host, port)

        def _mitm(self, host, port):
            try:
                ctx = ca.context(host)
            except (subprocess.CalledProcessError, ssl.SSLError, OSError) as exc:
                self._record("CONNECT", f"https://{host}:{port}", 502, 0, f"cert mint failed: {exc}")
                self.send_error(502)
                return
            self.send_response(200, "Connection Established")
            self.end_headers()
            self.wfile.flush()
            try:
                tls = ctx.wrap_socket(self.connection, server_side=True)
            except (ssl.SSLError, OSError):
                return
            try:
                self._serve_decrypted(tls, host, port)
            finally:
                try:
                    tls.close()
                except OSError:
                    pass

        def _serve_decrypted(self, tls, host, port):
            tls.settimeout(30)
            reader = tls.makefile("rb")
            upstream = None
            try:
                while True:
                    line = reader.readline()
                    if not line:
                        break
                    try:
                        method, target, _ = line.decode("latin1").split()
                    except ValueError:
                        break
                    headers, order = {}, []
                    while True:
                        h = reader.readline()
                        if h in (b"\r\n", b"\n", b""):
                            break
                        k, _, v = h.decode("latin1").rstrip("\r\n").partition(":")
                        headers[k.strip()] = v.strip()
                        order.append(k.strip())
                    clen = int(headers.get("Content-Length", "0") or 0)
                    body = reader.read(clen) if clen else b""
                    if headers.get("Transfer-Encoding", "").lower() == "chunked":
                        break
                    url = f"https://{host}:{port}{target}" if target.startswith("/") else target
                    keep = headers.get("Connection", "").lower() != "close"
                    if intercept is not None and intercept.enabled:
                        act, method, url, headers, body = intercept.hold(method, url, headers, body)
                        if act == "drop":
                            tls.sendall(b"HTTP/1.1 403 Dropped\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            self._record(method, url, 0, 0, "dropped at intercept")
                            break
                        pu = urlsplit(url)
                        target = (pu.path or "/") + (("?" + pu.query) if pu.query else "")
                        order = list(headers.keys())
                    try:
                        if upstream is None:
                            upstream = http.client.HTTPSConnection(
                                host, port, timeout=25, context=ssl._create_unverified_context())
                        hop = {"proxy-connection", "connection", "keep-alive", "te",
                               "trailer", "transfer-encoding", "upgrade"}
                        fwd = {k: headers[k] for k in order if k.lower() not in hop}
                        upstream.request(method, target, body=(body or None), headers=fwd)
                        resp = upstream.getresponse()
                        data = resp.read()
                    except Exception as exc:
                        tls.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        self._record(method, url, 502, 0, f"upstream error: {exc}")
                        break
                    out = [f"HTTP/1.1 {resp.status} {resp.reason}".encode()]
                    for k, v in resp.getheaders():
                        if k.lower() not in ("transfer-encoding", "content-length", "connection"):
                            out.append(f"{k}: {v}".encode())
                    out.append(f"Content-Length: {len(data)}".encode())
                    out.append(b"Connection: keep-alive" if keep else b"Connection: close")
                    tls.sendall(b"\r\n".join(out) + b"\r\n\r\n" + data)
                    cap = 16_000
                    self._record(method, url, resp.status, len(data),
                                 "TLS decoded · " + resp.getheader("Content-Type", "")[:40],
                                 extra={"req_headers": "\n".join(f"{k}: {headers[k]}" for k in order),
                                        "req_body": body[:cap].decode("utf-8", "replace"),
                                        "resp_headers": "\n".join(f"{k}: {v}" for k, v in resp.getheaders())[:4000],
                                        "resp_body": data[:cap].decode("utf-8", "replace")})
                    if not keep:
                        break
            except (ssl.SSLError, OSError):
                pass
            finally:
                if upstream is not None:
                    try:
                        upstream.close()
                    except OSError:
                        pass

        def _blind_tunnel(self, host, port):
            try:
                upstream = socket.create_connection((host, port), timeout=15)
            except (OSError, ValueError):
                self.send_error(502)
                return
            self.send_response(200, "Connection Established")
            self.end_headers()
            self._record("CONNECT", f"https://{host}:{port}", 200, 0, "TLS tunnel (not decoded)")
            self._tunnel(self.connection, upstream)

        def _tunnel(self, a, b):
            socks = [a, b]
            try:
                while True:
                    r, _, x = select.select(socks, [], socks, 30)
                    if x or not r:
                        break
                    for s in r:
                        data = s.recv(65536)
                        if not data:
                            return
                        (b if s is a else a).sendall(data)
            except OSError:
                pass
            finally:
                for s in (a, b):
                    try:
                        s.close()
                    except OSError:
                        pass

        def _proxy(self, method):
            url = self.path
            parts = urlsplit(url)
            if parts.scheme != "http" or not parts.hostname:
                self.send_error(400, "absolute http:// URI required (use CONNECT for https)")
                return
            length = int(self.headers.get("Content-Length", 0) or 0)
            body = self.rfile.read(length) if length else b""
            hop = {"proxy-connection", "connection", "keep-alive", "te", "trailer",
                   "transfer-encoding", "upgrade"}
            headers = {k: v for k, v in self.headers.items()}
            if intercept is not None and intercept.enabled:
                act, method, url, headers, body = intercept.hold(method, url, headers, body)
                if act == "drop":
                    self.send_error(403, "dropped at intercept")
                    self._record(method, url, 0, 0, "dropped at intercept")
                    return
                parts = urlsplit(url)
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            fwd = {k: v for k, v in headers.items() if k.lower() not in hop}
            try:
                up = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=25)
                up.request(method, path, body=body, headers=fwd)
                resp = up.getresponse()
                data = resp.read()
                up.close()
            except Exception as exc:
                self.send_error(502, f"upstream error: {exc}")
                self._record(method, url, 502, 0, str(exc))
                return
            self.send_response(resp.status, resp.reason)
            for k, v in resp.getheaders():
                if k.lower() not in hop | {"content-length"}:
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            try:
                self.wfile.write(data)
            except OSError:
                pass
            cap = 16_000
            self._record(method, url, resp.status, len(data),
                         resp.getheader("Content-Type", "")[:40],
                         extra={"req_headers": "\n".join(f"{k}: {v}" for k, v in headers.items())[:4000],
                                "req_body": (body or b"")[:cap].decode("utf-8", "replace"),
                                "resp_headers": "\n".join(f"{k}: {v}" for k, v in resp.getheaders())[:4000],
                                "resp_body": data[:cap].decode("utf-8", "replace")})

        def do_GET(self):
            self._proxy("GET")

        def do_POST(self):
            self._proxy("POST")

        def do_PUT(self):
            self._proxy("PUT")

        def do_DELETE(self):
            self._proxy("DELETE")

        def do_HEAD(self):
            self._proxy("HEAD")

    return ProxyHandler
