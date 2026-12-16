#!/usr/bin/env bash
# Authenticated access-control / IDOR tester (unauth, second user, ID tamper, logout).

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"

TARGET=""
COOKIEA=""
COOKIEB=""
HDRA=()
HDRB=()
URLSFILE=""
RUN=""
CRAWL=0
LOGOUT=""
OUTBASE="$TOOLKIT_ROOT/output"

usage() {
  cat <<U
Usage: $(basename "$0") -t <base-url> (--cookie 'k=v' | -H 'Authorization: Bearer ..') [opts]
  -t, --target     base URL of the app (required)
  --cookie C       session cookie(s) for user A
  -H, --header H   extra request header for user A (repeatable)
  --cookie2 C      session cookie(s) for user B (enables cross-user IDOR tests)
  -H2, --header2 H extra header for user B (repeatable)
  --urls FILE      file of authenticated URLs
  --run DIR        reuse a web run's crawl_urls.txt / urls_params.txt
  --crawl          crawl as user A (needs katana)
  --logout URL     test session invalidation after logout
  -o, --out        output base dir
U
}

while [ $# -gt 0 ]; do
  case "$1" in
    -t|--target)   TARGET="$2"; shift 2 ;;
    --cookie)      COOKIEA="$2"; shift 2 ;;
    --cookie2)     COOKIEB="$2"; shift 2 ;;
    -H|--header)   HDRA+=("$2"); shift 2 ;;
    -H2|--header2) HDRB+=("$2"); shift 2 ;;
    --urls)        URLSFILE="$2"; shift 2 ;;
    --run)         RUN="$2"; shift 2 ;;
    --crawl)       CRAWL=1; shift ;;
    --logout)      LOGOUT="$2"; shift 2 ;;
    -o|--out)      OUTBASE="$2"; shift 2 ;;
    -h|--help)     usage; exit 0 ;;
    *)             err "unknown option: $1"; usage; exit 1 ;;
  esac
done

[ -n "$TARGET" ] || { err "need -t <base-url>"; usage; exit 1; }
if [ -z "$COOKIEA" ] && [ ${#HDRA[@]} -eq 0 ]; then
  err "need user A's session (--cookie or -H)"
  usage
  exit 1
fi
scope_notice "$TARGET"

HOST="$(host_of "$TARGET")"
URL="$(url_of "$TARGET")"
OUT="$(make_outdir "$OUTBASE" "access-$HOST")"
UA="$(rand_ua)"
BC=(curl -sk --max-time 20 -A "$UA")

CA=("${BC[@]}")
[ -n "$COOKIEA" ] && CA+=(-b "$COOKIEA")
for h in "${HDRA[@]}"; do
  CA+=(-H "$h")
done

CN=("${BC[@]}")
CB=("${BC[@]}")
[ -n "$COOKIEB" ] && CB+=(-b "$COOKIEB")
for h in "${HDRB[@]}"; do
  CB+=(-H "$h")
done

HAVE_B=0
{ [ -n "$COOKIEB" ] || [ ${#HDRB[@]} -gt 0 ]; } && HAVE_B=1

log "target $URL  |  output $OUT"
sum_init "$OUT" "Access control / IDOR: $HOST" "$URL"
warn "authenticated access-control testing: authorized apps only"

_similar() {
  awk -v a="$1" -v b="$2" 'BEGIN{a+=0;b+=0; if(a<20||b<20){exit 1} d=(a>b)?a-b:b-a; exit (d/a<0.15)?0:1}'
}

sa=$("${CA[@]}" -o /dev/null -w '%{size_download}' "$URL" 2>/dev/null)
sn=$("${CN[@]}" -o /dev/null -w '%{size_download}' "$URL" 2>/dev/null)
if [ "$sa" = "$sn" ]; then
  warn "authed and unauth responses to $URL match; verify session/Authorization header"
fi

section "Collecting authenticated URLs"
: > "$OUT/urls.txt"
[ -n "$URLSFILE" ] && [ -f "$URLSFILE" ] && cat "$URLSFILE" >> "$OUT/urls.txt"
[ -n "$RUN" ] && cat "$RUN/crawl_urls.txt" "$RUN/urls_params.txt" "$RUN/js_endpoints.txt" 2>/dev/null >> "$OUT/urls.txt"
if [ "$CRAWL" = 1 ] && have katana; then
  note "crawling as user A (katana)..."
  timeout 150 katana -u "$URL" ${COOKIEA:+-H "Cookie: $COOKIEA"} "${HDRA[@]/#/-H }" -silent -jc -d 2 -c 8 2>/dev/null >> "$OUT/urls.txt"
fi

sed -E "s#^/#${URL}/#" "$OUT/urls.txt" | grep -aoE 'https?://[^ "'"'"'<>]+' | grep -F "$HOST" | sort -u > "$OUT/.u" \
  && mv "$OUT/.u" "$OUT/urls.txt"
if [ ! -s "$OUT/urls.txt" ]; then
  printf '%s\n' "$URL" "$URL/account" "$URL/profile" "$URL/dashboard" "$URL/settings" "$URL/api/user" "$URL/api/me" "$URL/admin" > "$OUT/urls.txt"
fi
ntest=$(grep -c . "$OUT/urls.txt")
note "testing $ntest URL(s) (urls.txt)${HAVE_B:+ with user B}"

section "Access-control matrix"
: > "$OUT/matrix.txt"
tested=0
while read -r u; do
  [ -n "$u" ] || continue
  scope_allows "$u" || continue
  tested=$((tested + 1))
  if [ "$tested" -gt 300 ]; then
    note "capped at 300 URLs"
    break
  fi

  a=$("${CA[@]}" -o "$OUT/.a" -w '%{http_code} %{size_download}' "$u" 2>/dev/null)
  ac="${a%% *}"
  as="${a##* }"
  [ "$ac" = 200 ] || continue
  row="  A=$ac($as)"

  n=$("${CN[@]}" -o "$OUT/.n" -w '%{http_code} %{size_download}' "$u" 2>/dev/null)
  nc="${n%% *}"
  ns="${n##* }"
  row="$row  anon=$nc($ns)"
  anon_open=0
  if printf '%s' "$nc" | grep -qE '^(200|201)$' && _similar "$as" "$ns"; then
    anon_open=1
    case "$u" in
      *api*|*account*|*admin*|*user*|*profile*|*order*|*/me*|*settings*|*dashboard*|*private*|*id=*|*token*|*export*|*download*|*invoice*|*report*)
        high -t a01-idor "BROKEN ACCESS CONTROL: $u returns authenticated content with no session (anon 200)" ;;
      *)
        low -t a01-idor "reachable without a session (verify if public): $u" ;;
    esac
  fi

  if [ "$HAVE_B" = 1 ]; then
    b=$("${CB[@]}" -o "$OUT/.b" -w '%{http_code} %{size_download}' "$u" 2>/dev/null)
    bc="${b%% *}"
    bs="${b##* }"
    row="$row  B=$bc($bs)"
    if [ "$anon_open" = 0 ] && printf '%s' "$bc" | grep -qE '^(200|201)$'; then
      if cmp -s "$OUT/.a" "$OUT/.b"; then
        high -t a01-idor "IDOR / horizontal authz bypass: user B gets identical protected response to user A for $u"
      elif _similar "$as" "$bs"; then
        issue -t a01-idor "IDOR candidate: user B gets similar-size 200 for $u (verify ownership)"
      fi
    fi
  fi

  id=$(printf '%s' "$u" | grep -oiE '([?&/](id|uid|user|userid|account|acct|order|orderid|doc|docid|file|fileid|invoice|num|number|pid|record|item)=?/?)[0-9]+' | grep -oE '[0-9]+$' | tail -1)
  if [ -n "$id" ] && [ "$id" -lt 100000000 ] 2>/dev/null; then
    for delta in -1 1 -2; do
      nid=$((id + delta))
      [ "$nid" -ge 0 ] || continue
      fu=$(printf '%s' "$u" | sed -E "s/(^|[?&/=])${id}([^0-9]|\$)/\1${nid}\2/")
      [ "$fu" = "$u" ] && continue
      f=$("${CA[@]}" -o "$OUT/.f" -w '%{http_code} %{size_download}' "$fu" 2>/dev/null)
      fc="${f%% *}"
      fs="${f##* }"
      if printf '%s' "$fc" | grep -qE '^(200|201)$' && [ "${fs:-0}" -gt 20 ] && ! cmp -s "$OUT/.a" "$OUT/.f"; then
        issue -t a01-idor "IDOR candidate: $fu (id $id->$nid) returned a different 200 object"
        break
      fi
    done
  fi
  echo "$row  $u" >> "$OUT/matrix.txt"
done < "$OUT/urls.txt"
rm -f "$OUT/.a" "$OUT/.n" "$OUT/.b" "$OUT/.f"
ok "per-URL matrix -> matrix.txt"
note "also test state-changing verbs (POST/PUT/DELETE) as user B and cross-swap A's object IDs"

section "Session management"
if [ -n "$LOGOUT" ]; then
  case "$LOGOUT" in
    http*) lu="$LOGOUT" ;;
    /*)    lu="${URL%/}$LOGOUT" ;;
    *)     lu="${URL%/}/$LOGOUT" ;;
  esac
  authed=$(awk 'NR==1{print}' "$OUT/urls.txt")
  before=$("${CA[@]}" -o /dev/null -w '%{http_code}' "$authed" 2>/dev/null)
  "${CA[@]}" -o /dev/null "$lu" >/dev/null 2>&1
  "${CA[@]}" -o /dev/null -X POST "$lu" >/dev/null 2>&1
  after=$("${CA[@]}" -o /dev/null -w '%{http_code}' "$authed" 2>/dev/null)
  if [ "$before" = 200 ] && [ "$after" = 200 ]; then
    high -t a07-session "SESSION NOT INVALIDATED ON LOGOUT: cookie still returns 200 for $authed after $lu"
  elif [ "$before" = 200 ]; then
    good "logout invalidated session ($authed: $before -> $after)"
  else
    note "could not establish authed baseline for logout check ($authed -> $before)"
  fi
else
  note "pass --logout <url> to test cookie invalidation on logout"
fi

section "done"
sum_finalize
ok "READ THIS FIRST -> $OUT/SUMMARY.md"
note "confirm object ownership manually before reporting IDOR findings"
