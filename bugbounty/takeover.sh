#!/usr/bin/env bash
# Subdomain takeover checker against a host or host list.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"

LIST=""
ONE=""
OUTBASE="$TOOLKIT_ROOT/output"

usage() { echo "Usage: $(basename "$0") (-l <list.txt> | -d <host>) [-o outdir]"; }

while [ $# -gt 0 ]; do
  case "$1" in
    -l|--list)   LIST="$2"; shift 2 ;;
    -d|--domain) ONE="$2"; shift 2 ;;
    -o|--out)    OUTBASE="$2"; shift 2 ;;
    -h|--help)   usage; exit 0 ;;
    *)           err "unknown option: $1"; usage; exit 1 ;;
  esac
done

[ -n "$LIST$ONE" ] || { err "need -l <list> or -d <host>"; usage; exit 1; }
need dig dnsutils || exit 1
scope_notice ${ONE:+"$ONE"}

OUT="$(make_outdir "$OUTBASE" "takeover")"
HITS="$OUT/candidates.txt"
: > "$HITS"
sum_init "$OUT" "Subdomain-takeover check" "${ONE:-$LIST}"

check() {
  local host="$1"
  local cname
  scope_allows "$host" || { warn "skipping out-of-scope host: $host"; return; }
  if ! takeover_check_host "$host" "$HITS"; then
    cname=$(dig +short CNAME "$host" 2>/dev/null | sed 's/\.$//' | head -1)
    [ -n "$cname" ] && printf '  ok: %s -> %s\n' "$host" "$cname"
  fi
}

section "Subdomain takeover check"
if [ -n "$ONE" ]; then
  check "$ONE"
else
  while read -r h; do
    [ -n "$h" ] && check "$h"
  done < "$LIST"
fi

section "done"
if [ -s "$HITS" ]; then
  warn "candidates -> $HITS (confirm manually)"
else
  ok "no takeover candidates matched"
fi
sum_finalize
ok "READ THIS FIRST -> $OUT/SUMMARY.md"
