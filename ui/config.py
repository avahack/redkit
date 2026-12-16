"""Shared constants and HTTP server base for the web console."""
import os
import re
import sys
from http.server import ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PENTEST = os.path.join(ROOT, "pentest.sh")
STATE_DIR = os.path.join(os.path.expanduser("~"), ".pentest-ui")
AUTH_FILE = os.path.join(STATE_DIR, "auth.json")
CA_DIR = os.path.join(STATE_DIR, "ca")
APP_HTML = os.path.join(os.path.dirname(os.path.abspath(__file__)), "app.html")

ANSI = re.compile(r"\x1b\[[0-9;]*m")
OUTDIR_RE = re.compile(r"(\S*/output/[A-Za-z0-9._-]+-\d{8}-\d{6})")
SESSION_TTL = 3600

# module -> (target flag, allowed boolean flags, allowed valued flags {flag: field})
MODULES = {
    "web":      ("-t", ["--light", "--full", "--nikto", "--screenshot", "--waf-bypass"], {"--cookie": "cookie"}),
    "net":      ("-t", ["--light", "--discover", "--full", "--udp", "--vuln", "--enum"], {}),
    "api":      ("-t", [], {"--spec": "spec", "--token": "token"}),
    "llm":      ("-t", [], {"--template": "template"}),
    "attack":   ("-t", ["--light", "--deep"], {"-p": "params", "--only": "only"}),
    "access":   ("-t", ["--crawl"], {"--cookie": "cookie", "--cookie2": "cookie2", "--urls": "urls", "--run": "run", "--logout": "logout"}),
    "biz":      ("-r", ["--https", "--http"], {"--only": "only", "--host": "host"}),
    "audit":    ("-t", ["--api", "--light", "--deep"], {"--token": "token"}),
    "recon":    ("-d", ["--light", "--nuclei", "--screens"], {}),
    "takeover": ("-d", [], {}),
    "nuclei":   ("-u", [], {"-s": "severity"}),
    "apk":      ("-t", [], {}),
    "ios":      ("-t", [], {}),
    "exploit":  ("-t", ["--i-am-authorized", "--light", "--deep"], {"--lhost": "lhost", "--lport": "lport", "--run": "run"}),
    "ctf":      ("-t", ["--i-am-authorized"], {"--lhost": "lhost", "--lport": "lport"}),
    "privesc":  ("",   ["--i-am-authorized", "--no-auto"], {"--ssh": "ssh"}),
    "ad":       ("-d", ["--i-am-authorized", "--all", "--auto"],
                 {"--dc-ip": "dcip", "-u": "aduser", "-p": "adpass", "-H": "adhash", "--phase": "phase"}),
}


class QuietHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        # Client disconnects mid-stream (SSE, proxied download) are normal.
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError)):
            return
        super().handle_error(request, client_address)
