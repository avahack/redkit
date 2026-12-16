#!/usr/bin/env bash
# Run a module sequentially against a list of targets.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/common.sh"
ROOT="$(cd "$HERE/.." && pwd)"

MODULE="${1:-}"
shift || true

case "$MODULE" in
  web)   SCRIPT="$ROOT/web/webscan.sh";     TFLAG="-t" ;;
  net)   SCRIPT="$ROOT/network/netscan.sh"; TFLAG="-t" ;;
  api)   SCRIPT="$ROOT/api/apiscan.sh";     TFLAG="-t" ;;
  llm)   SCRIPT="$ROOT/llm/llmscan.sh";     TFLAG="-t" ;;
  apk)   SCRIPT="$ROOT/mobile/apkscan.sh";  TFLAG="-t" ;;
  recon) SCRIPT="$ROOT/bugbounty/recon.sh"; TFLAG="-d" ;;
  ""|-h|--help)
    cat <<U
Usage: ./pentest.sh [globals] batch <module> (-t a,b,... | -T file) [module args...]
  modules: web | net | api | llm | apk | recon
  -t LIST   comma/space-separated targets (repeatable)
  -T FILE   targets file, one per line (# comments allowed)
U
    [ -z "$MODULE" ] && exit 1 || exit 0
    ;;
  *)
    err "batch: unknown module '$MODULE' (web|net|api|llm|apk|recon)"
    exit 1
    ;;
esac

TARGETS=()
PASS=()
while [ $# -gt 0 ]; do
  case "$1" in
    -t|--target|-d|--domain)
      IFS=', ' read -r -a _t <<< "$2"
      TARGETS+=("${_t[@]}")
      shift 2
      ;;
    -T|--targets-file)
      [ -f "$2" ] || { err "batch: no such file: $2"; exit 1; }
      while read -r line; do
        line="${line%%#*}"
        line="$(echo "$line" | tr -d '[:space:]')"
        [ -n "$line" ] && TARGETS+=("$line")
      done < "$2"
      shift 2
      ;;
    *)
      PASS+=("$1")
      shift
      ;;
  esac
done

[ "${#TARGETS[@]}" -gt 0 ] || { err "batch: no targets (use -t a,b or -T file)"; exit 1; }

n=${#TARGETS[@]}
i=0
okc=0
failc=0
section "batch $MODULE ($n target(s))"
for t in "${TARGETS[@]}"; do
  i=$((i + 1))
  printf '\n%s[batch %d/%d]%s %s\n' "${C_CYN:-}" "$i" "$n" "${C_RST:-}" "$t"
  if "$SCRIPT" "$TFLAG" "$t" "${PASS[@]}"; then
    okc=$((okc + 1))
  else
    rc=$?
    failc=$((failc + 1))
    if [ "$rc" = 3 ]; then
      warn "batch: '$t' out of scope, skipped"
    else
      warn "batch: '$t' exited $rc, continuing"
    fi
  fi
done
printf '\n%s──── batch done ────%s  %d ok | %d skipped/failed | results under %s\n' \
  "${C_CYN:-}" "${C_RST:-}" "$okc" "$failc" "$ROOT/output"
