#!/usr/bin/env bash
# REST/GraphQL API security checks (OWASP API Top-10).

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"

BASE=""
SPEC=""
TOKEN="${API_TOKEN:-}"
TOKEN2="${API_TOKEN2:-}"
OUTBASE="$TOOLKIT_ROOT/output"

usage() {
  cat <<U
Usage: $(basename "$0") -t <base_url> [--spec <url|file>] [--token <jwt>] [-o outdir]
  -t, --target   API base URL (required)
  --spec         OpenAPI/Swagger URL or local file
  --token        bearer token (supports env:NAME and @file)
  --token-file   read bearer token from file
  --token2       second account token for BOLA/IDOR tests
  -o, --out      output base dir
U
}

while [ $# -gt 0 ]; do
  case "$1" in
    -t|--target)   BASE="$2"; shift 2 ;;
    --spec)        SPEC="$2"; shift 2 ;;
    --token)       TOKEN="$(resolve_secret "$2")"; shift 2 ;;
    --token-file)  TOKEN="$(cat "$2" 2>/dev/null)"; shift 2 ;;
    --token2)      TOKEN2="$(resolve_secret "$2")"; shift 2 ;;
    -o|--out)      OUTBASE="$2"; shift 2 ;;
    -h|--help)     usage; exit 0 ;;
    *)             err "unknown option: $1"; usage; exit 1 ;;
  esac
done

[ -n "$BASE" ] || { err "need -t <base_url>"; usage; exit 1; }
case "$SPEC" in
  http*) scope_notice "$BASE" "$SPEC" ;;
  *)     scope_notice "$BASE" ;;
esac

BASE="${BASE%/}"
HOST="$(host_of "$BASE")"
OUT="$(make_outdir "$OUTBASE" "api-$HOST")"
CURL=(curl -sk --max-time 20)
log "api $BASE  |  output $OUT"
sum_init "$OUT" "API scan: $HOST" "$BASE"

section "Discover API definition"
if [ -z "$SPEC" ]; then
  for p in swagger.json openapi.json v2/swagger.json v3/api-docs api-docs swagger/v1/swagger.json \
           swagger-ui.html swagger openapi.yaml .well-known/openapi; do
    code=$("${CURL[@]}" -o /dev/null -w '%{http_code}' "$BASE/$p")
    if [ "$code" = 200 ]; then
      SPEC="$BASE/$p"
      issue -t a05-misconfig "OpenAPI/Swagger exposed: /$p"
      break
    fi
  done
fi
[ -n "$SPEC" ] && "${CURL[@]}" "$SPEC" -o "$OUT/spec.json" 2>/dev/null

for g in graphql graphiql v1/graphql api/graphql; do
  code=$("${CURL[@]}" -o /dev/null -w '%{http_code}' -X POST "$BASE/$g" -H 'Content-Type: application/json' --data '{"query":"{__typename}"}')
  [ "$code" = 200 ] || continue
  note "GraphQL endpoint: /$g"
  intro=$("${CURL[@]}" -X POST "$BASE/$g" -H 'Content-Type: application/json' \
    --data '{"query":"{__schema{mutationType{fields{name}} queryType{fields{name}}}}"}')
  echo "$intro" > "$OUT/graphql_schema.json"
  if echo "$intro" | grep -qi '"fields"'; then
    issue -t a05-misconfig "GraphQL introspection enabled at /$g (full schema disclosure)"
    muts=$(echo "$intro" | grep -oE '"name":"[a-zA-Z0-9_]+"' | sed 's/"name":"//;s/"//' | sort -u | head -40 | tr '\n' ' ')
    [ -n "$muts" ] && note "GraphQL operations exposed: $muts (graphql_schema.json)"
  fi
  batch=$("${CURL[@]}" -o /dev/null -w '%{http_code}' -X POST "$BASE/$g" -H 'Content-Type: application/json' \
    --data '[{"query":"{__typename}"},{"query":"{__typename}"}]')
  [ "$batch" = 200 ] && low "GraphQL accepts query batching (brute-force amplification risk)"
  getq=$("${CURL[@]}" -o /dev/null -w '%{http_code}' -G "$BASE/$g" --data-urlencode 'query={__typename}')
  [ "$getq" = 200 ] && low -t a01-csrf "GraphQL answers over GET (CSRF risk if mutations allowed)"
done

section "Endpoints"
: > "$OUT/endpoints.txt"
if [ -s "$OUT/spec.json" ]; then
  grep -oE '"/[A-Za-z0-9_{}/.-]+"' "$OUT/spec.json" | tr -d '"' | sort -u > "$OUT/endpoints.txt"
  note "extracted $(wc -l < "$OUT/endpoints.txt") paths from API spec (endpoints.txt)"
  python3 -I "$TOOLKIT_ROOT/lib/openapi_parse.py" "$OUT/spec.json" > "$OUT/operations.tsv" 2>/dev/null
  [ -s "$OUT/operations.tsv" ] && note "parsed $(wc -l < "$OUT/operations.tsv") operation(s) from spec (operations.tsv)"
else
  for e in / health status version users user account orders products api/v1 api/v2 admin me config; do
    echo "/$e" >> "$OUT/endpoints.txt"
  done
  warn "no spec found; probing built-in path list"
fi

section "Access control & methods per endpoint"
: > "$OUT/access.txt"
while read -r ep; do
  [ -n "$ep" ] || continue
  url="$BASE$(printf '%s' "$ep" | sed 's/{[^}]*}/1/g')"
  anon=$("${CURL[@]}" -o /dev/null -w '%{http_code}' "$url")
  if [ -n "$TOKEN" ]; then
    authed=$("${CURL[@]}" -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$url")
    echo "  anon=$anon auth=$authed  $ep" >> "$OUT/access.txt"
    { [ "$anon" = 200 ] && [ "$ep" != "/" ]; } && issue -t a01-idor "endpoint reachable without auth: $ep"
  else
    echo "  anon=$anon  $ep" >> "$OUT/access.txt"
    [ "$anon" = 200 ] && [ "$ep" != "/" ] && note "anonymous 200: $ep (verify if public)"
  fi
done < "$OUT/endpoints.txt"
ok "per-endpoint results -> access.txt"

if [ -s "$OUT/operations.tsv" ]; then
  section "Spec-driven operation tests"
  note "testing $(wc -l < "$OUT/operations.tsv") operation(s) with declared HTTP methods"
  : > "$OUT/operations_results.txt"
  while IFS=$'\t' read -r METH EP SEC PNAMES; do
    [ -n "$METH" ] || continue
    url="$BASE$(printf '%s' "$EP" | sed 's/{[^}]*}/1/g')"
    anon=$("${CURL[@]}" -o /dev/null -w '%{http_code}' -X "$METH" "$url")
    row="  $METH $EP  secured=$SEC  anon=$anon"
    if [ -n "$TOKEN" ]; then
      authed=$("${CURL[@]}" -o /dev/null -w '%{http_code}' -X "$METH" -H "Authorization: Bearer $TOKEN" "$url")
      row="$row  auth=$authed"
    fi
    echo "$row" >> "$OUT/operations_results.txt"
    if [ "$SEC" = 1 ] && printf '%s' "$anon" | grep -qE '^(200|201|202|204)$'; then
      high -t a01-idor "BROKEN FUNCTION-LEVEL AUTHZ: $METH $EP marked secured in spec but returned $anon anonymously (API1/API5)"
    fi
    case "$METH" in
      PUT|POST|DELETE|PATCH)
        if printf '%s' "$anon" | grep -qE '^(200|201|204)$' && [ "$SEC" != 1 ]; then
          note "$METH $EP reachable anonymously ($anon); confirm whether public"
        fi
        ;;
    esac
  done < "$OUT/operations.tsv"
  ok "per-operation results -> operations_results.txt"
fi

section "Rate limiting (API4)"
rl=$(for _ in $(seq 1 20); do "${CURL[@]}" -o /dev/null -w '%{http_code} ' "$BASE/"; done)
if printf '%s' "$rl" | grep -q 429; then
  note "server returned 429 under 20 rapid requests (rate limiting active)"
else
  low "no 429 after 20 rapid requests to / (weak/missing rate limiting, API4)"
fi

section "Headers, CORS & error handling"
"${CURL[@]}" -D - -o /dev/null "$BASE/" > "$OUT/headers.txt"
acao=$("${CURL[@]}" -D - -o /dev/null -H "Origin: https://evil.example.com" "$BASE/" | grep -i access-control-allow-origin | tr -d '\r')
echo "$acao" | grep -qi evil.example.com && high -t a01-cors "CORS reflects arbitrary Origin"
err=$("${CURL[@]}" "$BASE/%27%22%3C%3E")
echo "$err" | grep -qiE "stack trace|at system\.|sql syntax|traceback|exception" && issue -t a05-misconfig "verbose error / stack trace leaked"

section "HTTP method-override"
mo_base=$("${CURL[@]}" -o /dev/null -w '%{http_code}' -X GET "$BASE/")
for ov in "X-HTTP-Method-Override: DELETE" "X-HTTP-Method: PUT" "X-Method-Override: DELETE"; do
  moc=$("${CURL[@]}" -o /dev/null -w '%{http_code}' -H "$ov" "$BASE/")
  case "$moc" in
    200|201|204)
      [ "$moc" != "$mo_base" ] && issue -t a01-method "method-override '$ov' changed response ($mo_base -> $moc)" ;;
  esac
done

section "API version & hidden paths"
for v in v1 v2 v3 v4 beta internal private admin api/internal actuator debug test; do
  code=$("${CURL[@]}" -o /dev/null -w '%{http_code}' "$BASE/$v")
  case "$code" in
    200)     note "reachable API path: /$v (HTTP 200)" ;;
    401|403) note "protected API path: /$v ($code)" ;;
  esac
done

if [ -n "$TOKEN" ] && [ -n "$TOKEN2" ]; then
  section "BOLA / IDOR (two-account test)"
  : > "$OUT/bola.txt"
  while read -r ep; do
    case "$ep" in *"{"*"}"*|*/[0-9]*) : ;; *) continue ;; esac
    probe="$BASE$(printf '%s' "$ep" | sed 's/{[^}]*}/1/g')"
    a1=$("${CURL[@]}" -o "$OUT/.a1" -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$probe")
    a2=$("${CURL[@]}" -o "$OUT/.a2" -w '%{http_code}' -H "Authorization: Bearer $TOKEN2" "$probe")
    echo "  $ep  acct1=$a1 acct2=$a2" >> "$OUT/bola.txt"
    if [ "$a1" = 200 ] && [ "$a2" = 200 ] && cmp -s "$OUT/.a1" "$OUT/.a2"; then
      high -t a01-idor "possible BOLA/IDOR: both accounts got identical 200 for $ep"
    fi
  done < "$OUT/endpoints.txt"
  rm -f "$OUT/.a1" "$OUT/.a2"
  note "two-account results -> bola.txt (confirm object ownership manually)"
fi

section "Mass assignment"
ma=$("${CURL[@]}" -w '\n%{http_code}' -X POST -H "Content-Type: application/json" \
  ${TOKEN:+-H "Authorization: Bearer $TOKEN"} \
  --data '{"role":"admin","isAdmin":true,"is_verified":true,"account_balance":999999}' "$BASE/users" 2>/dev/null)
if echo "$ma" | tail -1 | grep -qE '^(200|201)$' \
  && echo "$ma" | grep -qiE '"role"\s*:\s*"admin"|"isAdmin"\s*:\s*true|"is_verified"\s*:\s*true'; then
  high -t a08-mass-assign "possible mass assignment: POST /users echoed injected privileged fields"
fi

if [ -n "$TOKEN" ]; then
  section "JWT inspection"
  hdr=$(echo "$TOKEN" | cut -d. -f1 | tr '_-' '/+' | base64 -d 2>/dev/null)
  pay=$(echo "$TOKEN" | cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null)
  echo "  header:  $hdr" | tee "$OUT/jwt.txt"
  echo "  payload: $pay" | tee -a "$OUT/jwt.txt"
  echo "$hdr" | grep -qiE '"alg"[[:space:]]*:[[:space:]]*"none"' && high -t a07-jwt "JWT alg:none (signature not verified)"
  echo "$hdr" | grep -qiE '"alg"[[:space:]]*:[[:space:]]*"(rs|es|ps)256"' && note "JWT is RS/ES/PS; test HS256 algorithm-confusion with public key"
  echo "$hdr" | grep -qiE '"kid"[[:space:]]*:' && note "JWT has 'kid' header; test for path traversal / SQLi"
  echo "$hdr" | grep -qiE '"(jku|x5u)"[[:space:]]*:' && issue -t a07-jwt "JWT has jku/x5u header (test key-URL fetch / SSRF)"

  if echo "$hdr" | grep -qiE '"alg"[[:space:]]*:[[:space:]]*"hs256"'; then
    sig=$(echo "$TOKEN" | cut -d. -f3)
    msg=$(echo "$TOKEN" | cut -d. -f1-2)
    cracked=""
    : > "$OUT/.jwtwl"
    printf '%s\n' secret password 123456 changeme admin key jwt secretkey test your-256-bit-secret \
      s3cr3t supersecret private qwerty root token hmac default Sn1f jwtsecret >> "$OUT/.jwtwl"
    for wl in "${JWT_WORDLIST:-}" /usr/share/wordlists/rockyou.txt \
              /usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-10000.txt; do
      if [ -n "$wl" ] && [ -f "$wl" ]; then
        head -100000 "$wl" >> "$OUT/.jwtwl"
        note "JWT: cracking HS256 against $(basename "$wl") (top 100k)"
        break
      fi
    done
    sort -u "$OUT/.jwtwl" -o "$OUT/.jwtwl"
    note "JWT HS256: testing $(wc -l < "$OUT/.jwtwl") candidate secrets"
    while IFS= read -r sec; do
      [ -n "$sec" ] || continue
      want=$(printf '%s' "$msg" | openssl dgst -sha256 -hmac "$sec" -binary 2>/dev/null | base64 2>/dev/null | tr '+/' '-_' | tr -d '=')
      if [ "$want" = "$sig" ]; then
        cracked="$sec"
        break
      fi
    done < "$OUT/.jwtwl"
    rm -f "$OUT/.jwtwl"
    if [ -n "$cracked" ]; then
      high -t a07-jwt "JWT HS256 secret CRACKED: '$cracked'"
    else
      note "JWT HS256 secret not in built-in list; try hashcat -m 16500 or JWT_WORDLIST"
    fi
  fi

  echo "$pay" | grep -qiE '"exp"[[:space:]]*:' || low -t a07-session "JWT has no exp claim (tokens never expire)"

  if [ -s "$OUT/operations.tsv" ]; then
    secep=$(awk -F'\t' '$3==1{print $1"\t"$2; exit}' "$OUT/operations.tsv")
    if [ -n "$secep" ]; then
      sm=$(printf '%s' "$secep" | cut -f1)
      sp=$(printf '%s' "$secep" | cut -f2)
      surl="$BASE$(printf '%s' "$sp" | sed 's/{[^}]*}/1/g')"
      forged=$(python3 -I -c 'import base64,sys; p=sys.argv[1].split("."); b=base64.urlsafe_b64encode(b"{\"alg\":\"none\",\"typ\":\"JWT\"}").rstrip(b"=").decode(); print(b+"."+(p[1] if len(p)>1 else "")+".")' "$TOKEN")
      an=$("${CURL[@]}" -o /dev/null -w '%{http_code}' -X "$sm" "$surl")
      fn=$("${CURL[@]}" -o /dev/null -w '%{http_code}' -X "$sm" -H "Authorization: Bearer $forged" "$surl")
      if { [ "$an" = 401 ] || [ "$an" = 403 ]; } && printf '%s' "$fn" | grep -qE '^(200|201|202|204)$'; then
        high -t a07-jwt "CONFIRMED JWT alg:none accepted on $sm $sp (anon=$an, forged=$fn)"
      fi
    fi
  fi
fi

section "Manual follow-ups"
note "HINT: API1 BOLA/IDOR (swap IDs across accounts)"
note "HINT: API2 broken auth (logout reuse, weak JWT, missing rate limit)"
note "HINT: API3 mass assignment (privileged fields in POST/PUT body)"
note "HINT: API5 function-level authz (admin routes as low-priv user)"
note "HINT: API6 business logic (negative values, replay, race conditions)"

section "done"
sum_finalize
ok "READ THIS FIRST -> $OUT/SUMMARY.md"
