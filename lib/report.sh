#!/usr/bin/env bash
# Build an HTML (and optional WeasyPrint PDF) report from SUMMARY.md.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/common.sh"

DIR=""
TITLE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --title)   TITLE="$2"; shift 2 ;;
    -h|--help) echo "Usage: $(basename "$0") <output-dir> [--title ...]"; exit 0 ;;
    *)         DIR="$1"; shift ;;
  esac
done

[ -n "$DIR" ] && [ -d "$DIR" ] || { err "give a scan output directory"; exit 1; }
SM="$DIR/SUMMARY.md"
[ -f "$SM" ] || { err "no SUMMARY.md in $DIR"; exit 1; }
[ -n "$TITLE" ] || TITLE="Security Assessment: $(basename "$DIR")"
HTML="$DIR/report.html"
PDF="$DIR/report.pdf"

md2html() {
  python3 -I - "$1" <<'PY'
import html
import sys

with open(sys.argv[1], encoding="utf-8", errors="replace") as fh:
    lines = fh.read().splitlines()

out = []
inlist = False

def close():
    global inlist
    if inlist:
        out.append("</ul>")
        inlist = False

for ln in lines:
    e = html.escape(ln)
    if ln.startswith("### "):
        close()
        out.append(f"<h3>{e[4:]}</h3>")
    elif ln.startswith("## "):
        close()
        out.append(f"<h2>{e[3:]}</h2>")
    elif ln.startswith("# "):
        close()
        out.append(f"<h1>{e[2:]}</h1>")
    elif ln.strip().startswith("↳") or ln.strip().startswith("&#8627;"):
        out.append(f'<div class="note">{e.strip()}</div>')
    elif ln.startswith("- "):
        if not inlist:
            out.append("<ul>")
            inlist = True
        out.append(f"<li>{e[2:]}</li>")
    elif not ln.strip():
        close()
    else:
        close()
        out.append(f"<p>{e}</p>")
close()
print("\n".join(out))
PY
}

BODY="$(md2html "$SM")"
AI=""
[ -f "$DIR/AI_ANALYSIS.md" ] && AI="<hr><section class='ai'>$(md2html "$DIR/AI_ANALYSIS.md")</section>"

shots_build() {
  python3 -I - "$DIR" <<'PY'
import base64
import mimetypes
import os
import sys

d = sys.argv[1]
imgs = []
for root in (d, os.path.join(d, "screens")):
    if not os.path.isdir(root):
        continue
    for name in sorted(os.listdir(root)):
        if name.lower().endswith((".png", ".jpg", ".jpeg", ".webp")):
            imgs.append(os.path.join(root, name))
if not imgs:
    sys.exit(0)
print("<hr><h2>Screenshots</h2>")
for p in imgs:
    try:
        with open(p, "rb") as fh:
            data = fh.read()
    except OSError:
        continue
    if len(data) > 6_000_000:
        continue
    mime = mimetypes.guess_type(p)[0] or "image/png"
    b64 = base64.b64encode(data).decode()
    label = os.path.relpath(p, d)
    print(f'<figure class="shot"><img src="data:{mime};base64,{b64}" alt="{label}"><figcaption>{label}</figcaption></figure>')
PY
}

SHOTS="$(shots_build)"
[ -n "$SHOTS" ] && ok "embedded screenshots in the report"

cat > "$HTML" <<HTMLDOC
<!DOCTYPE html><html><head><meta charset="utf-8"><title>$TITLE</title>
<style>
 @page{size:A4;margin:18mm 15mm}
 body{font-family:'Helvetica Neue',Arial,sans-serif;color:#23262b;font-size:10.5pt;line-height:1.5}
 h1{font-size:20pt;color:#1b2430;border-bottom:3px solid #f0a33c;padding-bottom:6px}
 h2{font-size:14pt;color:#1b2430;border-bottom:1px solid #e2e5e9;padding-bottom:3px;margin-top:22px}
 h3{font-size:11.5pt;margin:14px 0 2px}
 ul{margin:4px 0 10px;padding-left:18px} li{margin:3px 0}
 .note{color:#4b5563;font-size:9pt;margin:0 0 6px 14px;border-left:2px solid #cbd0d6;padding-left:8px}
 .ai{background:#f6f8fb;padding:2px 14px;border-radius:8px}
 .meta{color:#6b7280;font-size:8.5pt;margin-top:4px}
 code{background:#f4f5f7;padding:1px 4px;border-radius:3px;font-family:monospace;font-size:9pt}
 figure.shot{margin:10px 0;page-break-inside:avoid}
 figure.shot img{max-width:100%;border:1px solid #d0d5db;border-radius:6px}
 figure.shot figcaption{color:#6b7280;font-size:8.5pt;margin-top:3px;font-family:monospace}
</style></head><body>
<h1>$TITLE</h1>
<p class="meta">Generated $(date '+%Y-%m-%d %H:%M') | source: $(basename "$DIR") | Confidential</p>
$BODY
$SHOTS
$AI
</body></html>
HTMLDOC
ok "HTML report -> $HTML"

if command -v weasyprint >/dev/null 2>&1; then
  weasyprint "$HTML" "$PDF" 2>/dev/null && ok "PDF report -> $PDF" || warn "weasyprint failed; HTML is still available"
else
  warn "weasyprint not installed (sudo apt install weasyprint); HTML only"
fi
