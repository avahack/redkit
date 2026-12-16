#!/usr/bin/env bash
# Nuclei wrapper that feeds results into SUMMARY.md.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"

URL=""
LIST=""
SEV="low,medium,high,critical"
TAGS=""
OUTBASE="$TOOLKIT_ROOT/output"

usage() {
  cat <<U
Usage: $(basename "$0") (-u <url> | -l <list>) [-s severities] [-t tags] [-o outdir]
  -u url / -l list   target(s)
  -s severities      default: $SEV
  -t tags            nuclei template tags (e.g. cves,exposures,misconfig)
U
}

while [ $# -gt 0 ]; do
  case "$1" in
    -u|--url)      URL="$2"; shift 2 ;;
    -l|--list)     LIST="$2"; shift 2 ;;
    -s|--severity) SEV="$2"; shift 2 ;;
    -t|--tags)     TAGS="$2"; shift 2 ;;
    -o|--out)      OUTBASE="$2"; shift 2 ;;
    -h|--help)     usage; exit 0 ;;
    *)             err "unknown option: $1"; usage; exit 1 ;;
  esac
done

[ -n "$URL$LIST" ] || { err "need -u or -l"; usage; exit 1; }
need nuclei nuclei || exit 1
scope_notice ${URL:+"$URL"}

OUT="$(make_outdir "$OUTBASE" "nuclei")"
RES="$OUT/results.txt"
sum_init "$OUT" "Nuclei scan" "${URL:-$LIST}"
log "updating templates..."
nuclei -update-templates -silent 2>/dev/null || true

ARGS=(-severity "$SEV" -silent -o "$RES" -stats)
[ -n "$TAGS" ] && ARGS+=(-tags "$TAGS")

if [ -n "$URL" ]; then
  ARGS+=(-u "$URL")
else
  if [ -n "${PENTEST_SCOPE:-}" ]; then
    cp "$LIST" "$OUT/targets.txt"
    LIST="$OUT/targets.txt"
    scope_filter_file "$LIST"
    [ -s "$LIST" ] || { err "no in-scope targets in list"; exit 3; }
  fi
  ARGS+=(-l "$LIST")
fi

section "nuclei scan"
nuclei "${ARGS[@]}" 2>/dev/null

if [ -s "$RES" ]; then
  ok "findings -> $RES"
  cat "$RES"
  while IFS= read -r l; do
    case "$l" in
      *'[critical]'*) crit "nuclei: $l" ;;
      *'[high]'*)     high "nuclei: $l" ;;
      *'[medium]'*)   issue "nuclei: $l" ;;
      *'[low]'*)      low "nuclei: $l" ;;
      *'[info]'*)     note "nuclei: $l" ;;
      *)              note "nuclei: $l" ;;
    esac
  done < "$RES"
else
  ok "no findings at severities: $SEV"
fi

sum_finalize
ok "READ THIS FIRST -> $OUT/SUMMARY.md"
