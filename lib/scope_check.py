#!/usr/bin/env python3
"""Fail-closed scope validator and target list filter."""

import ipaddress
import re
import socket
import sys
from urllib.parse import urlsplit

HOST_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$")


def as_net(text):
    try:
        return ipaddress.ip_network(text.strip("[]"), strict=False)
    except ValueError:
        return None


def parse_target(raw):
    raw = raw.strip()
    if not raw or re.search(r"[\s\\]", raw):
        raise ValueError("unparseable target")
    net = as_net(raw)
    if net:
        return net, None
    try:
        parts = urlsplit(raw if "://" in raw else "//" + raw)
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise ValueError("unparseable target")
    if not host:
        raise ValueError("no host in target")
    # Refuse ambiguous host/N inputs without a scheme (nmap netblock vs URL path).
    if "://" not in raw and re.fullmatch(r"/\d{1,3}", parts.path or ""):
        raise ValueError("CIDR suffix on a hostname")
    net = as_net(host)
    if net:
        return net, port
    host = host.rstrip(".").lower()
    if not HOST_RE.match(host):
        raise ValueError("invalid hostname")
    return host, port


def load_rules(path):
    rules = {"allow": ([], []), "deny": ([], [])}
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            kind = "deny" if line.startswith("!") else "allow"
            line = line.lstrip("!").strip()
            wildcard = line.startswith("*.")
            body = line[2:] if wildcard else line
            try:
                value, port = parse_target(body)
                if wildcard and not isinstance(value, str):
                    raise ValueError("wildcard on an IP")
            except ValueError as exc:
                raise ValueError(f"{path}:{n}: bad rule '{line}' ({exc})")
            if isinstance(value, str):
                rules[kind][0].append(("*." + value if wildcard else value, port))
            else:
                rules[kind][1].append((value, port))
    return rules


def port_allowed(rule_port, tgt_port):
    return rule_port is None or tgt_port is None or tgt_port == rule_port


def port_denied(rule_port, tgt_port):
    # Port-specific exclusions only match when the target explicitly names that port.
    return rule_port is None or tgt_port == rule_port


def _host_eq(host, pattern):
    return host.endswith(pattern[1:]) if pattern.startswith("*.") else host == pattern


def resolve(host):
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return []
    return [ipaddress.ip_network(i[4][0].split("%")[0]) for i in infos]


def verdict(raw, rules):
    """Return None if in scope, otherwise a rejection reason."""
    allow_hosts, allow_nets = rules["allow"]
    deny_hosts, deny_nets = rules["deny"]
    try:
        target, tport = parse_target(raw)
    except ValueError as exc:
        return str(exc)

    if not isinstance(target, str):
        if any(target.version == n.version and target.overlaps(n) and port_denied(rp, tport) for n, rp in deny_nets):
            return "overlaps an exclusion"
        if any(target.version == n.version and target.subnet_of(n) and port_allowed(rp, tport) for n, rp in allow_nets):
            return None
        return "no matching allow rule"

    if any(_host_eq(target, p) and port_denied(rp, tport) for p, rp in deny_hosts):
        return "matches an exclusion"
    named = any(_host_eq(target, p) and port_allowed(rp, tport) for p, rp in allow_hosts)
    if named and not deny_nets:
        return None
    addrs = resolve(target) if (deny_nets or allow_nets) else []
    if any(a.version == n.version and a.overlaps(n) and port_denied(rp, tport) for a in addrs for n, rp in deny_nets):
        return "resolves to an excluded address"
    if named:
        return None
    if addrs and all(any(a.version == n.version and a.subnet_of(n) and port_allowed(rp, tport) for n, rp in allow_nets) for a in addrs):
        return None
    return "no matching allow rule"


def main(argv):
    if len(argv) < 2 or argv[0] not in ("check", "filter") or (argv[0] == "filter" and len(argv) != 3):
        print("usage: scope_check.py (check|filter) <scope-file> <args...>", file=sys.stderr)
        return 2
    mode, scope_file = argv[0], argv[1]
    try:
        rules = load_rules(scope_file)
    except (OSError, ValueError) as exc:
        print(f"scope file error: {exc}", file=sys.stderr)
        return 2

    if mode == "check":
        bad = [(t, verdict(t, rules)) for t in argv[2:]]
        bad = [(t, why) for t, why in bad if why]
        for target, why in bad:
            print(f"{target}: {why}", file=sys.stderr)
        return 1 if bad else 0

    try:
        with open(argv[2], encoding="utf-8", errors="replace") as fh:
            lines = [ln.strip() for ln in fh if ln.strip()]
    except OSError as exc:
        print(f"cannot read list: {exc}", file=sys.stderr)
        return 2
    for line in lines:
        why = verdict(line, rules)
        if why:
            print(f"{line}: {why}", file=sys.stderr)
        else:
            print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
