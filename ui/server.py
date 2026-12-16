#!/usr/bin/env python3
"""Entry point for the local web console and intercept proxy."""

import os
import sys

# `python3 -I` omits this script's directory from sys.path.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import argparse
import getpass
import secrets
import subprocess
import threading

from auth import Sessions, set_password
from config import AUTH_FILE, QuietHTTPServer
from mitm import CertAuthority
from proxy import Intercept, ProxyHistory, make_proxy_handler
from scans import Runs
from webapp import App, make_app_handler


def main(argv):
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except (AttributeError, OSError):
        pass
    ap = argparse.ArgumentParser(prog="pentest.sh ui")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8777)
    ap.add_argument("--proxy-port", type=int, default=8778)
    ap.add_argument("--scope", default=os.environ.get("PENTEST_SCOPE", ""))
    ap.add_argument("--set-password", action="store_true", help="set/replace the login password and exit")
    ap.add_argument("--no-proxy", action="store_true", help="don't start the intercept proxy")
    ap.add_argument("--mitm", action="store_true",
                    help="decrypt HTTPS in the proxy (needs openssl; trust the CA from the Proxy tab)")
    args = ap.parse_args(argv)

    if args.set_password:
        p1 = getpass.getpass("New UI password: ")
        if len(p1) < 8:
            print("[x] use at least 8 characters", file=sys.stderr)
            return 1
        if p1 != getpass.getpass("Confirm: "):
            print("[x] passwords didn't match", file=sys.stderr)
            return 1
        set_password(p1)
        print(f"[+] password saved -> {AUTH_FILE}")
        return 0

    if not os.path.isfile(AUTH_FILE):
        pw = secrets.token_urlsafe(12)
        set_password(pw)
        print("=" * 60)
        print("  First run: generated login password (change with")
        print("  ./pentest.sh ui --set-password):")
        print(f"\n      {pw}\n")
        print("=" * 60)

    scope = os.path.abspath(args.scope) if args.scope else ""
    if scope and not os.path.isfile(scope):
        print(f"[x] scope file not found: {scope}", file=sys.stderr)
        return 1

    sessions, runs, history, intercept = Sessions(), Runs(scope), ProxyHistory(), Intercept()

    ca = None
    if args.mitm and not args.no_proxy:
        if not CertAuthority.available():
            print("[!] --mitm needs the openssl CLI (sudo apt install openssl); falling back to plain tunnel",
                  file=sys.stderr)
        else:
            ca = CertAuthority()
            try:
                ca.ensure()
            except subprocess.CalledProcessError as exc:
                print(f"[!] could not set up the CA ({exc}); falling back to plain tunnel", file=sys.stderr)
                ca = None

    if not args.no_proxy:
        try:
            proxy_srv = QuietHTTPServer((args.host, args.proxy_port), make_proxy_handler(history, scope, ca, intercept))
            threading.Thread(target=proxy_srv.serve_forever, daemon=True).start()
            mode = ("HTTPS decrypted (trust CA from Proxy tab -> Download CA)" if ca
                    else "HTTPS tunneled, not decoded (add --mitm to decrypt)")
            print(f"[+] intercept proxy : http://{args.host}:{args.proxy_port}  ({mode})")
        except OSError as exc:
            print(f"[!] proxy not started ({exc})", file=sys.stderr)

    app = App(sessions, runs, history, scope, args.proxy_port, ca, intercept)
    srv = QuietHTTPServer((args.host, args.port), make_app_handler(app))
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("[!] WARNING: bound to a non-loopback address; scan-launch and proxy control are exposed on the network.")
    print(f"[+] pentest UI      : http://{args.host}:{args.port}")
    if scope:
        print(f"[+] scope enforced  : {scope}")
    print("[*] Ctrl-C to stop.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] bye")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
