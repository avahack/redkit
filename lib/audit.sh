#!/usr/bin/env bash
# Runs web + attack (and optionally api) and builds an OWASP/CWE coverage report.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/common.sh"
ROOT="$TOOLKIT_ROOT"

TARGET=""
APISCAN=0
DEEP=1
TOKEN=""
OUTBASE="$TOOLKIT_ROOT/output"

usage() {
  cat <<U
Usage: $(basename "$0") -t <url> [--api] [--token <t>] [--deep|--light] [-o outdir]
  -t, --target  target URL (required)
  --api         also run the API module
  --token       bearer token for API checks (env:NAME / @file supported)
  --deep        enable full web + attack scans (default)
  --light       quick pass
  -o, --out     output base directory
U
}

while [ $# -gt 0 ]; do
  case "$1" in
    -t|--target) TARGET="$2"; shift 2 ;;
    --api)       APISCAN=1; shift ;;
    --token)     TOKEN="$2"; shift 2 ;;
    --deep)      DEEP=1; shift ;;
    --light|--quick|--fast) DEEP=0; shift ;;
    -o|--out)    OUTBASE="$2"; shift 2 ;;
    -h|--help)   usage; exit 0 ;;
    *)           err "unknown option: $1"; usage; exit 1 ;;
  esac
done
[ -n "$TARGET" ] || { err "need -t <url>"; usage; exit 1; }
scope_notice "$TARGET"

HOST="$(host_of "$TARGET")"
URL="$(url_of "$TARGET")"
OUT="$(make_outdir "$OUTBASE" "audit-$HOST")"
SCANS="$OUT/scans"
mkdir -p "$SCANS"
log "target $URL  |  output $OUT"
printf '\n%s┌─[ OWASP/CWE audit: %s ]%s\n' "${C_CYN:-}" "$HOST" "${C_RST:-}"

WEBFLAGS=()
ATKFLAGS=()
if [ "$DEEP" = 1 ]; then
  WEBFLAGS=(--full)
  ATKFLAGS=(--deep)
fi

section "1. Web recon & detection"
"$ROOT/web/webscan.sh" -t "$URL" "${WEBFLAGS[@]}" -o "$SCANS" || warn "web module exited non-zero"
WEBRUN="$(find "$SCANS" -maxdepth 1 -type d -name 'web-*' | sort | tail -1)"

section "2. Active confirmation (attack)"
AT=(-t "$URL" "${ATKFLAGS[@]}" -o "$SCANS")
[ -n "$WEBRUN" ] && AT+=(--run "$WEBRUN")
"$ROOT/attack/attackscan.sh" "${AT[@]}" || warn "attack module exited non-zero"

if [ "$APISCAN" = 1 ]; then
  section "3. API checks"
  AP=(-t "$URL" -o "$SCANS")
  [ -n "$TOKEN" ] && AP+=(--token "$TOKEN")
  "$ROOT/api/apiscan.sh" "${AP[@]}" || warn "api module exited non-zero"
fi

section "Merging findings"
: > "$OUT/.findings"
while IFS= read -r f; do
  cat "$f" >> "$OUT/.findings"
done < <(find "$SCANS" -name '.findings')
sort -u "$OUT/.findings" -o "$OUT/.findings"
nf=$(grep -c . "$OUT/.findings" 2>/dev/null)
nf=${nf:-0}
note "aggregated $nf finding(s) from $(find "$SCANS" -name .findings | wc -l) sub-scan(s)"

SUM_OUT="$OUT"
SUM_FINDINGS="$OUT/.findings"
SUM_TITLE="OWASP/CWE audit: $HOST"
SUM_TARGET="$URL"
SUM_START=$(date +%s)
export SUM_OUT SUM_FINDINGS SUM_TITLE SUM_TARGET SUM_START
sum_finalize

section "OWASP Top 10 / CWE Top 25 coverage"
if python3 -I "$TOOLKIT_ROOT/lib/owasp_map.py" "$OUT/.findings" > "$OUT/OWASP_COVERAGE.md" 2>/dev/null; then
  ok "coverage map -> $OUT/OWASP_COVERAGE.md"
else
  warn "coverage map failed"
fi
if [ -f "$OUT/OWASP_COVERAGE.md" ]; then
  grep -E '^## ' "$OUT/OWASP_COVERAGE.md" | sed 's/^## /  /'
fi
ok "READ: $OUT/SUMMARY.md + $OUT/OWASP_COVERAGE.md"
