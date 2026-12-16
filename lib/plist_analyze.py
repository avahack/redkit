#!/usr/bin/env python3
"""Analyze an iOS Info.plist and optional entitlements plist; emit SEV<TAB>TAG<TAB>message."""

import plistlib
import sys


def load(path):
    try:
        with open(path, "rb") as fh:
            return plistlib.load(fh)
    except Exception:
        return None


def out(sev, tag, msg):
    print(f"{sev}\t{tag}\t{msg}")


def info_plist(p):
    bid = p.get("CFBundleIdentifier", "?")
    ver = p.get("CFBundleShortVersionString", "?")
    mino = p.get("MinimumOSVersion") or p.get("LSMinimumSystemVersion") or "?"
    out("INFO", "", f"bundle: {bid}  v{ver}  (min iOS {mino})")

    ats = p.get("NSAppTransportSecurity") or {}
    if ats.get("NSAllowsArbitraryLoads") is True:
        out("HIGH", "a02-cleartext", "ATS NSAllowsArbitraryLoads=true: cleartext HTTP and weak TLS allowed app-wide")
    if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
        out("LOW", "a02-cleartext", "ATS allows arbitrary loads in web content (WebView traffic unprotected)")
    if ats.get("NSAllowsArbitraryLoadsForMedia") is True:
        out("LOW", "a02-cleartext", "ATS allows arbitrary loads for media")
    for dom, cfg in (ats.get("NSExceptionDomains") or {}).items():
        if not isinstance(cfg, dict):
            continue
        if cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True or cfg.get("NSThirdPartyExceptionAllowsInsecureHTTPLoads") is True:
            out("MED", "a02-cleartext", f"ATS exception: insecure HTTP permitted to '{dom}'")
        mtls = cfg.get("NSExceptionMinimumTLSVersion") or cfg.get("NSThirdPartyExceptionMinimumTLSVersion")
        if mtls and str(mtls) in ("TLSv1.0", "TLSv1.1"):
            out("LOW", "a02-weak-tls", f"ATS exception: '{dom}' permits legacy {mtls}")
        if cfg.get("NSExceptionRequiresForwardSecrecy") is False:
            out("LOW", "a02-weak-tls", f"ATS exception: '{dom}' does not require forward secrecy")
    if not ats:
        out("INFO", "", "no NSAppTransportSecurity dict; platform ATS defaults apply (HTTPS+TLS1.2)")

    schemes = []
    for t in p.get("CFBundleURLTypes") or []:
        schemes += t.get("CFBundleURLSchemes") or []
    if schemes:
        out("MED", "", f"custom URL scheme(s): {', '.join(schemes)}; fuzz deep-link openURL handlers")
    if p.get("com.apple.developer.associated-domains"):
        out("INFO", "", "associated-domains present (universal links); review apple-app-site-association and handlers")

    if p.get("UIFileSharingEnabled") is True:
        out("MED", "", "UIFileSharingEnabled=true: app Documents/ exposed over Files app / iTunes share")
    if p.get("LSSupportsOpeningDocumentsInPlace") is True:
        out("LOW", "", "LSSupportsOpeningDocumentsInPlace=true: review document-in-place file handling")

    perms = [k for k in p if k.startswith("NS") and k.endswith("UsageDescription")]
    if perms:
        out("INFO", "", "privacy permissions: " + ", ".join(sorted(x.replace("UsageDescription", "") for x in perms)))
    if p.get("UIBackgroundModes"):
        out("INFO", "", "background modes: " + ", ".join(p["UIBackgroundModes"]))
    if p.get("ITSAppUsesNonExemptEncryption") is False:
        out("INFO", "", "declares no non-exempt encryption (ITSAppUsesNonExemptEncryption=false)")


def entitlements(p):
    if p.get("get-task-allow") is True:
        out("HIGH", "", "entitlement get-task-allow=true: binary is debuggable (Frida/debugger can attach)")
    if p.get("application-identifier"):
        out("INFO", "", f"app id: {p['application-identifier']}  team: {p.get('com.apple.developer.team-identifier', '?')}")
    kg = p.get("keychain-access-groups")
    if kg:
        out("INFO", "", "keychain-access-groups: " + ", ".join(kg))
    ag = p.get("com.apple.security.application-groups")
    if ag:
        out("INFO", "", "app groups (shared container): " + ", ".join(ag))
    if p.get("aps-environment"):
        out("INFO", "", f"aps-environment: {p['aps-environment']}")
    if p.get("com.apple.developer.associated-domains"):
        out("INFO", "", "associated-domains: " + ", ".join(p["com.apple.developer.associated-domains"]))
    dp = p.get("com.apple.developer.default-data-protection")
    if dp and dp != "NSFileProtectionComplete":
        out("LOW", "", f"default data protection is {dp} (files readable while device locked)")


def main(argv):
    if not argv:
        print("usage: plist_analyze.py <Info.plist> [entitlements.plist]", file=sys.stderr)
        return 2
    ip = load(argv[0])
    if ip is None:
        print("ERR\t\tcould not parse Info.plist", file=sys.stderr)
        return 1
    info_plist(ip)
    if len(argv) > 1:
        ent = load(argv[1])
        if isinstance(ent, dict):
            entitlements(ent)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
