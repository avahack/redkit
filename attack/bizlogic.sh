#!/usr/bin/env bash
# Wrapper for lib/bizlogic.py supporting raw request files, proxy captures, and form synthesis.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"

REQ=""
HTTPS=0
ONLY=""
HOSTOVR=""
OUTBASE="$TOOLKIT_ROOT/output"
FROM_PROXY=0
CAPTURE_URL=""
MATCH=""
ALL_CAPS=0
LIST_CAPS=0
CAPDIR=""
COOKIE=""

usage() {
  cat <<U
Usage: $(basename "$0") (-r <file> | --from-proxy | --capture <url>) [--only ...] [--https|--http] [opts]
  -r, --request FILE   captured HTTP request file (Burp "Copy to file" format)
  --from-proxy         pick latest state-changing request from UI proxy captures
  --capture URL        fetch URL and synthesize a request from its HTML form
  --match REGEX        filter captured requests (default: auth/payment/otp/checkout...)
  --all-captures       with --from-proxy: replay all matching captured requests
  --list-captures      list proxy-captured requests and exit
  --captures-dir DIR   proxy captures directory (default: \$OUT/proxy-captures)
  --cookie "k=v"       extra Cookie header for --capture
  --only LIST          payment,coupon,captcha,auth,otp (default: all)
  --https / --http     force scheme
  --host H             override target host
  -o, --out DIR        output base dir
U
}

while [ $# -gt 0 ]; do
  case "$1" in
    -r|--request)    REQ="$2"; shift 2 ;;
    --from-proxy)    FROM_PROXY=1; shift ;;
    --capture)       CAPTURE_URL="$2"; shift 2 ;;
    --match)         MATCH="$2"; shift 2 ;;
    --all-captures)  ALL_CAPS=1; FROM_PROXY=1; shift ;;
    --list-captures) LIST_CAPS=1; shift ;;
    --captures-dir)  CAPDIR="$2"; shift 2 ;;
    --cookie)        COOKIE="$2"; shift 2 ;;
    --https)         HTTPS=1; shift ;;
    --http)          HTTPS=2; shift ;;
    --only)          ONLY="$2"; shift 2 ;;
    --host)          HOSTOVR="$2"; shift 2 ;;
    -o|--out)        OUTBASE="$2"; shift 2 ;;
    -h|--help)       usage; exit 0 ;;
    *)               err "unknown option: $1"; usage; exit 1 ;;
  esac
done

[ -n "$CAPDIR" ] || CAPDIR="$OUTBASE/proxy-captures"
DEFMATCH='login|signin|sign-in|auth|session|otp|2fa|mfa|verify|token|checkout|payment|order|coupon|cart|promo|discount'
SELMATCH="${MATCH:-$DEFMATCH}"

list_captures() {
  if [ ! -d "$CAPDIR" ] || [ -z "$(ls -A "$CAPDIR"/*.txt 2>/dev/null)" ]; then
    warn "no proxy captures in $CAPDIR"
    note "run './pentest.sh ui', proxy browser traffic through it, and drive the flow first"
    return 1
  fi
  section "Proxy-captured requests ($CAPDIR)"
  for f in $(ls -t "$CAPDIR"/*.txt 2>/dev/null); do
    printf '  %s\n' "$(head -1 "$f")   [$(basename "$f")]"
  done
}

if [ "$LIST_CAPS" = 1 ]; then
  list_captures
  exit $?
fi

REQFILES=()
if [ -n "$REQ" ]; then
  [ -f "$REQ" ] || { err "request file not found: $REQ"; exit 1; }
  REQFILES=("$REQ")
elif [ -n "$CAPTURE_URL" ]; then
  scope_allows "$CAPTURE_URL" || { err "out of scope: $CAPTURE_URL"; exit 1; }
  tmp="$(mktemp "${TMPDIR:-/tmp}/biz-capture-XXXXXX.txt")"
  log "fetching $CAPTURE_URL and synthesizing request from form..."
  CAPARGS=("$CAPTURE_URL" "--out=$tmp")
  [ -n "$MATCH" ] && CAPARGS+=("--match=$MATCH")
  [ -n "$COOKIE" ] && CAPARGS+=("--cookie=$COOKIE")
  if python3 -I "$TOOLKIT_ROOT/lib/req_from_form.py" "${CAPARGS[@]}"; then
    REQFILES=("$tmp")
  else
    err "could not synthesize request from $CAPTURE_URL"
    note "for authenticated flows, drive through the UI proxy and use --from-proxy"
    rm -f "$tmp"
    exit 1
  fi
elif [ "$FROM_PROXY" = 1 ]; then
  if [ ! -d "$CAPDIR" ] || [ -z "$(ls -A "$CAPDIR"/*.txt 2>/dev/null)" ]; then
    err "no proxy captures in $CAPDIR"
    note "start './pentest.sh ui', drive the flow via proxy, then re-run"
    exit 1
  fi
  mapfile -t matched < <(ls -t "$CAPDIR"/*.txt 2>/dev/null | while read -r f; do
    head -1 "$f" | grep -qiE "$SELMATCH" && echo "$f"
  done)
  if [ "${#matched[@]}" -eq 0 ]; then
    err "no captured request matched /$SELMATCH/ in $CAPDIR"
    note "widen with --match '<regex>', or check --list-captures"
    exit 1
  fi
  if [ "$ALL_CAPS" = 1 ]; then
    REQFILES=("${matched[@]}")
  else
    REQFILES=("${matched[0]}")
  fi
  note "auto-captured ${#REQFILES[@]} request(s) from proxy (match: /$SELMATCH/)"
else
  err "need a request source: -r <file> | --from-proxy | --capture <url>"
  usage
  exit 1
fi

rec_line() {
  local sev="$1" tag="$2" msg="$3"
  case "$sev" in
    CRIT) [ -n "$tag" ] && crit -t "$tag" "$msg" || crit "$msg" ;;
    HIGH) [ -n "$tag" ] && high -t "$tag" "$msg" || high "$msg" ;;
    MED)  [ -n "$tag" ] && issue -t "$tag" "$msg" || issue "$msg" ;;
    LOW)  [ -n "$tag" ] && low -t "$tag" "$msg" || low "$msg" ;;
    *)    note "$msg" ;;
  esac
}

process_request() {
  local reqf="$1"
  local host="$HOSTOVR"
  [ -n "$host" ] || host=$(grep -m1 -iE '^(GET|POST|PUT|PATCH|DELETE) https?://' "$reqf" \
    | grep -oE 'https?://[^/ ]+' | head -1 | sed -E 's#https?://##;s/:.*//')
  [ -n "$host" ] || host=$(grep -m1 -i '^Host:' "$reqf" | awk '{print $2}' | tr -d '\r' | cut -d: -f1)
  [ -n "$host" ] || { warn "skipping $reqf (could not determine target host)"; return; }
  if ! scope_allows "$host"; then
    warn "skipping out-of-scope host: $host ($reqf)"
    return
  fi

  local OUT
  OUT="$(make_outdir "$OUTBASE" "biz-$host")"
  sum_init "$OUT" "Business-logic / auth abuse: $host" "$host"
  cp "$reqf" "$OUT/request.txt" 2>/dev/null
  warn "replaying and mutating request against $host"

  section "Business-logic / auth / CAPTCHA / 2FA ($(head -1 "$reqf"))"
  local PYARGS=("$reqf")
  [ "$HTTPS" = 1 ] && PYARGS+=(--https)
  [ "$HTTPS" = 2 ] && PYARGS+=(--http)
  [ -n "$ONLY" ] && PYARGS+=("--only=$ONLY")
  [ -n "$HOSTOVR" ] && PYARGS+=("--host=$HOSTOVR")
  python3 -I "$TOOLKIT_ROOT/lib/bizlogic.py" "${PYARGS[@]}" 2>/dev/null \
    | while IFS=$'\t' read -r s t m; do
        [ -n "$s" ] && rec_line "$s" "$t" "$m"
      done

  section "done"
  sum_finalize
  ok "READ THIS FIRST -> $OUT/SUMMARY.md"
}

scope_notice
for rf in "${REQFILES[@]}"; do
  process_request "$rf"
done
[ -n "$CAPTURE_URL" ] && rm -f "${REQFILES[0]}"
note "confirm findings manually (settlement, step-skipping, race conditions, and IDOR via ./pentest.sh access)"
