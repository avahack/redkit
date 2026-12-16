#!/usr/bin/env python3
"""Subdomain-takeover checker using lib/data/takeover_fingerprints.json."""

import json
import os
import ssl
import subprocess
import sys
import urllib.error
import urllib.request

TAG = "a05-takeover"
UA = "Mozilla/5.0 (X11; Linux x86_64) pentest-toolkit/1.0"
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "takeover_fingerprints.json")


def load_db(path=DB_PATH):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return []


def match(cname, db):
    c = (cname or "").lower()
    hits = []
    for entry in db:
        for cn in entry.get("cname") or []:
            if cn and cn.lower() in c:
                hits.append(entry)
                break
    return hits


def fingerprint_in_body(body, db):
    if not body:
        return None
    low = body.lower()
    edge = None
    for entry in db:
        fp = (entry.get("fingerprint") or "").strip()
        if not fp or fp.upper() == "NXDOMAIN":
            continue
        if fp.lower() in low:
            if entry.get("vulnerable"):
                return (entry, "HIGH")
            if entry.get("status") == "Edge case" and edge is None:
                edge = (entry, "MED")
    return edge


def dig_cname(host):
    try:
        r = subprocess.run(["dig", "+short", "CNAME", host], capture_output=True, text=True, timeout=10)
        for line in r.stdout.splitlines():
            line = line.strip().rstrip(".")
            if line:
                return line
    except Exception:
        pass
    return ""


def is_nxdomain(name):
    try:
        r = subprocess.run(["dig", name], capture_output=True, text=True, timeout=10)
        return "status: NXDOMAIN" in r.stdout
    except Exception:
        return False


def fetch_body(host):
    url = "http://" + host
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=10, context=ssl._create_unverified_context()) as resp:
            return resp.read(300_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        # Unclaimed service pages often respond 404 while still carrying the fingerprint body.
        try:
            return err.read(300_000).decode("utf-8", "replace")
        except Exception:
            return ""
    except Exception:
        return ""


def out(sev, msg):
    print(f"{sev}\t{TAG}\t{msg}")


def check(host, cfile=None, db=None):
    db = db if db is not None else load_db()
    cname = dig_cname(host)
    if not cname:
        return 1

    def record(line):
        if cfile:
            try:
                with open(cfile, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
            except OSError:
                pass

    if is_nxdomain(cname):
        vuln = [e for e in match(cname, db) if e.get("vulnerable")]
        svc = (vuln or [{}])[0].get("service", "") or "unknown service"
        record(f"{host} -> {cname} (NXDOMAIN / {svc})")
        out("HIGH", f"subdomain takeover candidate: {host} -> {cname} returns NXDOMAIN (dangling CNAME, {svc})")
        return 0

    hit = fingerprint_in_body(fetch_body(host), db)
    if hit:
        entry, sev = hit
        svc = entry.get("service", "service")
        if sev == "HIGH":
            record(f"{host} -> {cname} ({svc})")
            out("HIGH", f"subdomain takeover candidate: {host} -> {cname} ({svc}) matched unclaimed-service fingerprint")
        else:
            record(f"{host} -> {cname} ({svc}, edge case)")
            out("MED", f"possible subdomain takeover (edge case): {host} -> {cname} ({svc}); verify manually")
        return 0

    risky = [e for e in match(cname, db) if e.get("vulnerable") or e.get("status") == "Edge case"]
    if risky:
        svc = risky[0].get("service", "service")
        out("LOW", f"dangling CNAME: {host} -> {cname} ({svc}); verify backing resource is claimed")
    return 1


def main(argv):
    if len(argv) >= 2 and argv[0] == "match":
        db = load_db()
        for entry in match(argv[1], db):
            print("\t".join([
                entry.get("service", ""),
                "1" if entry.get("vulnerable") else "0",
                entry.get("status", ""),
                "1" if entry.get("nxdomain") else "0",
                entry.get("fingerprint") or "",
            ]))
        return 0
    if len(argv) >= 2 and argv[0] == "check":
        cfile = argv[2] if len(argv) > 2 and argv[2] else None
        return check(argv[1], cfile)
    print("usage: takeover_fp.py check <host> [candidates_file] | match <cname>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
