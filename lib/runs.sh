#!/usr/bin/env bash
# List past scan runs newest-first with severity counts.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/common.sh"

BASE="$TOOLKIT_ROOT/output"
FILTER=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o|--out)  BASE="$2"; shift 2 ;;
    -h|--help) echo "Usage: $(basename "$0") [filter] [-o output-base]"; exit 0 ;;
    *)         FILTER="$1"; shift ;;
  esac
done

[ -d "$BASE" ] || { warn "no runs yet ($BASE doesn't exist)"; exit 0; }

printf '%-16s %4s %4s %4s %4s %4s  %s\n' WHEN CRIT HIGH MED LOW INFO RUN
n=0

# Sort by the trailing -YYYYmmdd-HHMMSS timestamp rather than module prefix.
while IFS= read -r d; do
  name="$(basename "$d")"
  case "$name" in *"$FILTER"*) ;; *) continue ;; esac
  n=$((n + 1))
  ts="${name: -15}"
  when="${ts:0:4}-${ts:4:2}-${ts:6:2} ${ts:9:2}:${ts:11:2}"
  if [ -f "$d/.findings" ]; then
    read -r c h m l i < <(awk -F'\t' '{k[$1]++} END{print k["CRIT"]+0, k["HIGH"]+0, k["MED"]+0, k["LOW"]+0, k["INFO"]+0}' "$d/.findings")
    printf '%-16s %4s %4s %4s %4s %4s  %s\n' "$when" "$c" "$h" "$m" "$l" "$i" "$name"
  else
    printf '%-16s %4s %4s %4s %4s %4s  %s\n' "$when" - - - - - "$name"
  fi
done < <(find "$BASE" -mindepth 1 -maxdepth 1 -type d -name '*-[0-9]*-[0-9]*' \
  | awk '{print substr($0, length($0)-14) "\t" $0}' | sort -r | cut -f2-)

[ "$n" -gt 0 ] || warn "no matching runs in $BASE"
