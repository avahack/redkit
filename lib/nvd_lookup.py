#!/usr/bin/env python3
"""Query NVD 2.0 API for CVEs matching a product/version string."""

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def severity_of(cve):
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            data = entries[0].get("cvssData", {})
            score = data.get("baseScore")
            sev = data.get("baseSeverity") or entries[0].get("baseSeverity") or ""
            if sev == "" and score is not None:
                sev = "LOW" if score < 4 else ("MEDIUM" if score < 7 else "HIGH")
            return (score if score is not None else -1.0), sev.upper()
    return -1.0, "UNKNOWN"


def describe(cve):
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            return " ".join(d.get("value", "").split())[:160]
    return ""


def main(argv):
    if not argv:
        print("usage: nvd_lookup.py <product> [version]", file=sys.stderr)
        return 2
    keyword = " ".join(argv).strip()
    query = urllib.parse.urlencode({"keywordSearch": keyword, "resultsPerPage": 20})
    req = urllib.request.Request(
        f"{API}?{query}",
        headers={"User-Agent": "pentest-toolkit/1.0", "Accept": "application/json"},
    )
    key = os.environ.get("NVD_API_KEY")
    if key:
        req.add_header("apiKey", key)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.load(resp)
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        print(f"NVD query failed for '{keyword}': {exc}", file=sys.stderr)
        return 2

    rows = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cid = cve.get("id")
        if not cid:
            continue
        score, sev = severity_of(cve)
        rows.append((score, cid, sev, describe(cve)))

    rows.sort(key=lambda r: r[0], reverse=True)
    for score, cid, sev, desc in rows:
        shown = "n/a" if score < 0 else f"{score:.1f}"
        print(f"{cid}\t{shown}\t{sev}\t{desc}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
