#!/usr/bin/env python3
"""Export run findings to JSON or CSV."""

import argparse
import csv
import json
import os
import re
import sys

ORDER = ["CRIT", "HIGH", "MED", "LOW", "INFO", "GOOD"]
LABEL = {"CRIT": "critical", "HIGH": "high", "MED": "medium", "LOW": "low", "INFO": "info", "GOOD": "good"}
FIELDS = ["severity", "finding", "type", "confidence", "why", "confirm"]


def read_summary(path):
    meta = {}
    notes = {}
    current = None
    if not os.path.exists(path):
        return meta, notes
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            m = re.match(r"- \*\*(Target|When):\*\* (.*)", line)
            if m:
                meta[m.group(1).lower()] = m.group(2)
            elif line.startswith("# ") and "title" not in meta:
                meta["title"] = line[2:]
            elif line.startswith("- "):
                current = line[2:]
                notes.setdefault(current, [])
            elif line.strip().startswith("↳") and current is not None:
                notes[current].append(line.strip()[1:].strip())
            elif not line.strip():
                current = None
    return meta, notes


def explain(lines):
    out = {"type": "", "confidence": "", "why": "", "confirm": ""}
    for line in lines:
        m = re.match(r"TYPE:\s*(.*?)(?:\s*·\s*CONFIDENCE:\s*(.*))?$", line)
        if m:
            out["type"] = m.group(1)
            out["confidence"] = m.group(2) or out["confidence"]
            continue
        m = re.match(r"(WHY|CONFIRM):\s*(.*)", line)
        key, text = (m.group(1).lower(), m.group(2)) if m else ("why", line)
        out[key] = f"{out[key]} {text}".strip()
    return out


def csv_safe(value):
    # Prevent spreadsheet formula injection from target-controlled banners/output.
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def main():
    ap = argparse.ArgumentParser(prog="pentest.sh export")
    ap.add_argument("dir", help="scan output directory")
    ap.add_argument("-f", "--format", choices=["json", "csv"], default="json")
    ap.add_argument("-o", "--out", help="output file (default: <dir>/findings.<format>)")
    ap.add_argument(
        "--min-severity",
        choices=list(LABEL.values()),
        default="good",
        help="drop anything below this (default: keep everything)",
    )
    args = ap.parse_args()

    source = os.path.join(args.dir, ".findings")
    if not os.path.isfile(source):
        print(f"[x] no .findings in {args.dir} (nuclei and takeover runs don't write one)", file=sys.stderr)
        return 1

    meta, notes = read_summary(os.path.join(args.dir, "SUMMARY.md"))
    keep = ORDER[: [LABEL[s] for s in ORDER].index(args.min_severity) + 1]
    findings = []
    with open(source, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            cols = line.rstrip("\n").split("\t")
            sev = cols[0]
            msg = cols[1] if len(cols) > 1 else ""
            if sev in keep:
                findings.append({"severity": LABEL[sev], "finding": msg, **explain(notes.get(msg, []))})
    findings.sort(key=lambda f: list(LABEL.values()).index(f["severity"]))

    out = args.out or os.path.join(args.dir, f"findings.{args.format}")
    with open(out, "w", encoding="utf-8", newline="") as fh:
        if args.format == "json":
            payload = {**meta, "run": os.path.basename(os.path.normpath(args.dir)), "findings": findings}
            json.dump(payload, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        else:
            writer = csv.DictWriter(fh, fieldnames=FIELDS)
            writer.writeheader()
            for f in findings:
                writer.writerow({k: csv_safe(v) for k, v in f.items()})
    print(f"[+] {len(findings)} finding(s) -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
