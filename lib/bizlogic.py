#!/usr/bin/env python3
"""Business-logic, auth, CAPTCHA, and 2FA replay/mutation runner for captured HTTP requests."""

import copy
import http.client
import json
import re
import ssl
import sys
from urllib.parse import parse_qsl, urlencode, urlsplit

MONEY = re.compile(
    r"(?i)\b(price|amount|total|subtotal|cost|qty|quantity|sum|balance|credit|points?|"
    r"fee|shipping|tax|grand[_-]?total|order[_-]?total|unit[_-]?price|value)\b"
)
CURRENCY = re.compile(r"(?i)\b(currency|curr|iso_?currency)\b")
COUPON = re.compile(r"(?i)\b(coupon|promo|voucher|discount|promocode|gift[_-]?card)\b")
CAPTCHA = re.compile(
    r"(?i)(g-?recaptcha-?response|h-?captcha-?response|cf-?turnstile-?response|"
    r"recaptcha|captcha|challenge[_-]?token|captcha[_-]?token)"
)
OTP = re.compile(
    r"(?i)\b(otp|mfa|totp|2fa|twofa|two[_-]?factor|otp[_-]?code|"
    r"verification[_-]?code|verify[_-]?code|auth[_-]?code|security[_-]?code|"
    r"one[_-]?time[_-]?(code|password|pass)|sms[_-]?code|email[_-]?code|pin|passcode)\b"
)
OTP_SKIP = [
    "skip_2fa", "skip_mfa", "skip_otp", "otp_verified", "mfa_verified", "2fa_verified",
    "is_verified", "verified", "two_factor_passed", "mfa_passed", "otp_required", "mfa_required",
]
OTP_COMMON = ["000000", "123456", "111111", "654321", "0000", "1234", "00000000", "111111"]
ERR = re.compile(
    r"(?i)(invalid|error|failed|denied|forbidden|unauthor|not allowed|must be|minimum|"
    r"positive|required|captcha|expired|incorrect|rejected|cannot)"
)
OK = re.compile(r'(?i)(success|order|confirmed|complete|thank|paid|accepted|welcome|"ok"|token|dashboard)')
THROTTLE = re.compile(r"(?i)(too many|rate.?limit|locked|lock.?out|slow down|try again later|throttl|429)")


def out(sev, tag, msg):
    print(f"{sev}\t{tag}\t{msg}")


def parse_request(path):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        raw = fh.read().replace("\r\n", "\n")
    head, _, body = raw.partition("\n\n")
    lines = head.split("\n")
    method, target, _ = (lines[0].split() + ["", ""])[:3]
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    return method or "GET", target, headers, body


def send(scheme, host, port, method, path, headers, body, timeout=20):
    fwd = {k: v for k, v in headers.items() if k.lower() not in ("content-length", "host", "accept-encoding")}
    try:
        if scheme == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl._create_unverified_context())
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        payload = body.encode() if isinstance(body, str) else body
        conn.request(method, path, body=payload or None, headers=fwd)
        resp = conn.getresponse()
        data = resp.read(300_000).decode("utf-8", "replace")
        conn.close()
        return resp.status, data
    except Exception as exc:
        return 0, f"__ERR__ {exc}"


def load_body(headers, body):
    ct = headers.get("Content-Type", "").lower()
    if "json" in ct or body.strip()[:1] in "{[":
        try:
            return "json", json.loads(body)
        except Exception:
            pass
    if "=" in body:
        return "form", dict(parse_qsl(body, keep_blank_values=True))
    return "raw", body


def dump_body(kind, obj):
    if kind == "json":
        return json.dumps(obj)
    if kind == "form":
        return urlencode(obj)
    return obj


def walk_scalars(obj, path=()):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                yield from walk_scalars(v, path + (k,))
            else:
                yield path + (k,), k, v
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            if isinstance(v, (dict, list)):
                yield from walk_scalars(v, path + (i,))
            else:
                yield path + (i,), i, v


def set_path(obj, path, val):
    cur = obj
    for p in path[:-1]:
        cur = cur[p]
    cur[path[-1]] = val


def delete_path(obj, path):
    cur = obj
    for p in path[:-1]:
        cur = cur[p]
    try:
        del cur[path[-1]]
    except Exception:
        pass


def main(argv):
    args = [a for a in argv if not a.startswith("--")]
    opts = {a.split("=")[0]: (a.split("=", 1)[1] if "=" in a else True) for a in argv if a.startswith("--")}
    if not args:
        print("usage: bizlogic.py <request-file> [--https] [--host H] [--only payment,coupon,captcha,auth,otp]", file=sys.stderr)
        return 2

    only = set((opts.get("--only") or "payment,coupon,captcha,auth,otp").split(","))
    method, target, headers, body = parse_request(args[0])

    if target.startswith("http"):
        u = urlsplit(target)
        scheme = u.scheme
        host = u.hostname
        port = u.port or (443 if scheme == "https" else 80)
        path = u.path + (("?" + u.query) if u.query else "")
    else:
        host = opts.get("--host") or headers.get("Host", "").split(":")[0]
        scheme = "https" if opts.get("--https") else ("http" if opts.get("--http") else "https")
        hp = headers.get("Host", host)
        port = int(hp.split(":")[1]) if ":" in hp else (443 if scheme == "https" else 80)
        path = target

    if not host:
        out("INFO", "", "could not determine host (add a Host: header or --host)")
        return 1

    base_path = path.split("?")[0]
    out("INFO", "", f"replaying {method} {scheme}://{host}:{port}{base_path}")

    bstatus, bbody = send(scheme, host, port, method, path, headers, body)
    if bbody.startswith("__ERR__"):
        out("INFO", "", f"baseline request failed ({bbody})")
        return 1
    blen = len(bbody)
    out("INFO", "", f"baseline: HTTP {bstatus} ({blen} bytes)")

    def accepted(st, bd):
        if st == 0 or bd.startswith("__ERR__") or st >= 400:
            return False
        if ERR.search(bd) and not OK.search(bd):
            return False
        return abs(len(bd) - blen) < max(80, blen * 0.25) or bool(OK.search(bd))

    kind, parsed = load_body(headers, body)
    qsurface = dict(parse_qsl(urlsplit(path).query, keep_blank_values=True))

    def replay_with(newbody=None, newpath=None):
        nb = body if newbody is None else newbody
        np = path if newpath is None else newpath
        return send(scheme, host, port, method, np, headers, nb)

    if "payment" in only and kind in ("json", "form"):
        for p, key, val in list(walk_scalars(parsed)):
            ks = str(key)
            if not (MONEY.search(ks) or CURRENCY.search(ks)):
                continue
            if CURRENCY.search(ks):
                tries = ["XXX", "usd" if str(val).lower() != "usd" else "inr"]
            else:
                tries = ["0", "-1", "0.01", "-0.01", "0.001", "99999999", "-" + str(val), 0, -1]
            for trial in tries:
                mut = copy.deepcopy(parsed)
                try:
                    casted = type(val)(trial) if isinstance(val, (int, float)) and not isinstance(trial, str) else trial
                    set_path(mut, p, casted)
                except Exception:
                    set_path(mut, p, trial)
                st, bd = replay_with(newbody=dump_body(kind, mut))
                if accepted(st, bd):
                    is_crit = CURRENCY.search(ks) or str(trial).startswith("-") or str(trial) in ("0", "0.001")
                    sev = "CRIT" if is_crit else "HIGH"
                    what = "currency" if CURRENCY.search(ks) else "amount/quantity"
                    out(sev, "a04-business", f"PAYMENT TAMPERING ACCEPTED: '{ks}' = {trial!r} returned HTTP {st}; server trusts client-side {what}.")
                    break

    if "coupon" in only and kind in ("json", "form"):
        if any(COUPON.search(str(k)) for _, k, _ in walk_scalars(parsed)):
            s1, b1 = replay_with()
            s2, b2 = replay_with()
            if accepted(s1, b1) and accepted(s2, b2) and not ERR.search(b2):
                out("HIGH", "a04-business", "COUPON REUSE: discount/coupon request succeeded twice without single-use enforcement.")

    if "captcha" in only:
        cap_in_body = kind in ("json", "form") and any(CAPTCHA.search(str(k)) for _, k, _ in walk_scalars(parsed))
        cap_in_q = any(CAPTCHA.search(k) for k in qsurface)
        if cap_in_body or cap_in_q:
            if kind in ("json", "form"):
                mut = copy.deepcopy(parsed)
                for p, k, _ in list(walk_scalars(parsed)):
                    if CAPTCHA.search(str(k)):
                        delete_path(mut, p)
                st, bd = replay_with(newbody=dump_body(kind, mut))
                if accepted(st, bd):
                    out("HIGH", "", f"CAPTCHA NOT ENFORCED: stripping CAPTCHA token still returned HTTP {st}.")

                for dummy in ("", "x", "test"):
                    mut = copy.deepcopy(parsed)
                    for p, k, _ in walk_scalars(parsed):
                        if CAPTCHA.search(str(k)):
                            set_path(mut, p, dummy)
                    st, bd = replay_with(newbody=dump_body(kind, mut))
                    if accepted(st, bd):
                        out("HIGH", "", f"CAPTCHA BYPASS: dummy/empty token ({dummy!r}) accepted (HTTP {st}).")
                        break

            s1, b1 = replay_with()
            s2, b2 = replay_with()
            if accepted(s1, b1) and accepted(s2, b2):
                out("MED", "", "CAPTCHA TOKEN REPLAY: same CAPTCHA token accepted on back-to-back requests.")

    if "auth" in only and kind == "json" and isinstance(parsed, dict):
        mut = copy.deepcopy(parsed)
        mut.update({
            "role": "admin",
            "isAdmin": True,
            "is_admin": True,
            "admin": True,
            "user_type": "admin",
            "privilege": "admin",
            "is_verified": True,
        })
        st, bd = replay_with(newbody=dump_body("json", mut))
        if accepted(st, bd) and re.search(r'(?i)"(role|isadmin|is_admin|admin|privilege|user_type)"\s*:\s*(true|"admin")', bd):
            out("HIGH", "a08-mass-assign", "MASS ASSIGNMENT: injected privileged fields (role=admin / isAdmin=true) reflected in response.")

    if "otp" in only and kind in ("json", "form"):
        otp_fields = [(p, k, v) for p, k, v in walk_scalars(parsed) if OTP.search(str(k))]
        if otp_fields:
            where = ",".join(str(k) for _, k, _ in otp_fields)

            mut = copy.deepcopy(parsed)
            for p, _, _ in otp_fields:
                delete_path(mut, p)
            st, bd = replay_with(newbody=dump_body(kind, mut))
            if accepted(st, bd):
                out("CRIT", "a07-2fa", f"2FA NOT ENFORCED: removing OTP field(s) '{where}' succeeded (HTTP {st}) at {base_path}.")

            if kind == "json" and isinstance(parsed, dict):
                mut = copy.deepcopy(parsed)
                mut.update({f: True for f in ("otp_verified", "mfa_verified", "2fa_verified", "is_verified", "two_factor_passed", "mfa_passed")})
                mut.update({f: False for f in ("otp_required", "mfa_required")})
                st, bd = replay_with(newbody=dump_body("json", mut))
                if accepted(st, bd):
                    out("CRIT", "a07-2fa", f"2FA CLIENT-TRUSTED FLAG: injected verified/required flag accepted (HTTP {st}) at {base_path}.")

            s1, b1 = replay_with()
            s2, b2 = replay_with()
            if accepted(s1, b1) and accepted(s2, b2) and not THROTTLE.search(b2):
                out("HIGH", "a07-2fa", f"OTP REPLAY: same code in '{where}' accepted twice at {base_path}.")

            # Bounded check for weak defaults and missing rate-limit (not a full brute force)
            p0, k0, _ = otp_fields[0]
            throttled = False
            weak_hit = False
            for code in OTP_COMMON:
                mut = copy.deepcopy(parsed)
                set_path(mut, p0, code)
                st, bd = replay_with(newbody=dump_body(kind, mut))
                if THROTTLE.search(bd) or st == 429:
                    throttled = True
                    break
                if accepted(st, bd):
                    out("HIGH", "a07-2fa", f"WEAK/DEFAULT OTP ACCEPTED: '{k0}' = {code!r} accepted (HTTP {st}) at {base_path}.")
                    weak_hit = True
                    break
            if not throttled and not weak_hit:
                out("HIGH", "a07-2fa", f"OTP NO RATE-LIMIT: {len(OTP_COMMON)} guesses on '{k0}' at {base_path} triggered no 429 or lockout.")

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
