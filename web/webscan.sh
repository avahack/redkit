#!/usr/bin/env bash
# Web application recon and passive/light-active enumeration.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"

TARGET=""
FULL=1
SHOT=0
NIKTO=0
COOKIE=""
OUTBASE="$TOOLKIT_ROOT/output"
EXTRA_HDRS=()
WAFBYPASS=0

usage() {
  cat <<U
Usage: $(basename "$0") -t <target> [--light] [--nikto] [--screenshot] [--waf-bypass] [--cookie ...] [-o outdir]
  -t, --target         URL or host (required)
  --light              fast pass (skips nikto, full nuclei tags, dir brute, param mining)
  --full               full scan (default)
  --nikto              force nikto scan
  --screenshot         capture page screenshot (chromium)
  --waf-bypass         run WAF bypass and origin-IP probes if WAF/CDN detected
  --cookie "k=v"       session cookie for authenticated scanning
  -H, --header "H: v"  extra request header (repeatable)
  -o, --out            output base dir (default: $OUTBASE)
U
}

while [ $# -gt 0 ]; do
  case "$1" in
    -t|--target)    TARGET="$2"; shift 2 ;;
    --full)         FULL=1; shift ;;
    --light|--quick|--fast) FULL=0; shift ;;
    --nikto)        NIKTO=1; shift ;;
    --screenshot)   SHOT=1; shift ;;
    --waf-bypass)   WAFBYPASS=1; shift ;;
    --cookie)       COOKIE="$2"; shift 2 ;;
    -H|--header)    EXTRA_HDRS+=(-H "$2"); shift 2 ;;
    -o|--out)       OUTBASE="$2"; shift 2 ;;
    -h|--help)      usage; exit 0 ;;
    *)              err "unknown option: $1"; usage; exit 1 ;;
  esac
done

[ -n "$TARGET" ] || { err "need -t <target>"; usage; exit 1; }
scope_notice "$TARGET"

HOST="$(host_of "$TARGET")"
URL="$(url_of "$TARGET")"
OUT="$(make_outdir "$OUTBASE" "web-$HOST")"
UA="$(rand_ua)"
CURL=(curl -sk --max-time 20 -A "$UA")
[ -n "$COOKIE" ] && CURL+=(-b "$COOKIE")
[ ${#EXTRA_HDRS[@]} -gt 0 ] && CURL+=("${EXTRA_HDRS[@]}")

log "target $URL  |  output $OUT"
sum_init "$OUT" "Web enumeration: $HOST" "$URL"
stealth_note
[ -n "$COOKIE" ] || [ ${#EXTRA_HDRS[@]} -gt 0 ] && note "authenticated scan (custom cookie/headers)"

rl=$(for _ in 1 2 3 4 5; do "${CURL[@]}" -o /dev/null -w '%{http_code} ' "$URL"; done)
echo "$rl" | grep -q 429 && low "server returned HTTP 429 (rate-limiting active); consider --stealth"

bcode=$("${CURL[@]}" -o /dev/null -w '%{http_code}' "$URL/?q=1" 2>/dev/null)
acode=$("${CURL[@]}" -o "$OUT/.wafp" -w '%{http_code}' -G "$URL" --data-urlencode "q=<script>alert(1)</script>' OR 1=1-- -" 2>/dev/null)
if printf '%s' "$acode" | grep -qE '^(403|406|419|429|501|503)$' && [ "$acode" != "$bcode" ]; then
  high "WAF/edge blocking attack-like requests (malicious=$acode vs benign=$bcode); automated results may have false negatives"
elif grep -qiE 'cloudflare|access denied|request blocked|incapsula|akamai|captcha|attention required' "$OUT/.wafp" 2>/dev/null; then
  high "edge/WAF challenge returned on attack-like probe; test authenticated or behind WAF"
fi
rm -f "$OUT/.wafp"

section "DNS, whois & ASN"
if have dig; then
  {
    echo "A:"; dig +short "$HOST" A
    echo "AAAA:"; dig +short "$HOST" AAAA
    echo "CNAME:"; dig +short "$HOST" CNAME
    echo "MX:"; dig +short "$HOST" MX
    echo "NS:"; dig +short "$HOST" NS
    echo "TXT:"; dig +short "$HOST" TXT
  } | tee "$OUT/dns.txt"
fi
IP=$(dig +short "$HOST" A 2>/dev/null | head -1)
[ -n "$IP" ] && note "resolves to $IP"
if have whois; then
  whois "$HOST" 2>/dev/null > "$OUT/whois.txt"
  whois "$IP" 2>/dev/null | grep -iE "origin|netname|org|country" >> "$OUT/whois.txt"
fi

section "Subdomain takeover"
cnrec=$(dig +short CNAME "$HOST" 2>/dev/null | sed 's/\.$//' | head -1)
if [ -n "$cnrec" ]; then
  note "$HOST is a CNAME -> $cnrec"
  takeover_check_host "$HOST" "$OUT/takeover_candidates.txt" \
    || ok "CNAME resolves and backing resource appears claimed"
else
  ok "$HOST has no CNAME"
fi
note "takeover check covers $HOST only; sweep subdomains with ./pentest.sh recon -d <apex> + takeover"

section "TLS / certificate"
if need sslscan sslscan; then
  sslscan --no-colour "$HOST" 2>/dev/null | tee "$OUT/tls.txt" \
    | grep -iE "enabled|weak|expired|self.signed|RC4|DES|NULL|Subject:|Not valid" | head -30
  grep -qiE "^(TLSv1\.0|TLSv1\.1|SSLv[23]) +enabled" "$OUT/tls.txt" && low -t a02-weak-tls "legacy TLS/SSL protocol enabled (TLSv1.0/1.1/SSLv2-3)"
  grep -qiE "RC4|  NULL|EXP-|  DES-" "$OUT/tls.txt" && low -t a02-weak-tls "weak cipher suite(s) offered"
  grep -qiE "expired" "$OUT/tls.txt" && high -t a02-weak-tls "certificate expired"
fi

section "HTTP headers"
"${CURL[@]}" -D - -o /dev/null "$URL" | tee "$OUT/headers.txt"
grep -iE "^server:|^x-powered-by:|^x-aspnet" "$OUT/headers.txt" | while read -r l; do
  note "banner: $l"
done

section "Security headers"
for h in strict-transport-security content-security-policy x-frame-options x-content-type-options referrer-policy permissions-policy; do
  if grep -qi "^$h:" "$OUT/headers.txt"; then
    ok "present : $h"
  else
    low -t a05-header "missing security header: $h"
  fi
done
grep -qi "^content-security-policy:" "$OUT/headers.txt" \
  && ! grep -i "^content-security-policy:" "$OUT/headers.txt" | grep -qiE "script-src|default-src" \
  && low -t a05-header "CSP present without script-src/default-src"
grep -i "^content-security-policy:" "$OUT/headers.txt" | grep -qiE "unsafe-inline|unsafe-eval" \
  && low -t a05-header "CSP allows unsafe-inline/unsafe-eval"

csp=$(grep -i "^content-security-policy:" "$OUT/headers.txt" | head -1 | tr -d '\r' | sed 's/^[^:]*: *//')
if [ -n "$csp" ]; then
  ssrc=$(printf '%s' "$csp" | tr ';' '\n' | grep -iE '^[[:space:]]*script-src' | head -1)
  [ -n "$ssrc" ] || ssrc=$(printf '%s' "$csp" | tr ';' '\n' | grep -iE '^[[:space:]]*default-src' | head -1)
  nonced=$(printf '%s' "$ssrc" | grep -qiE "'nonce-|'strict-dynamic'|'sha(256|384|512)-" && echo 1 || echo 0)
  printf '%s' "$ssrc" | grep -qE '(^| )\*( |$)|: \*|https?: ' && low -t a05-header "CSP script source allows wildcard/scheme host"
  printf '%s' "$ssrc" | grep -qiE "data:" && low -t a05-header "CSP allows data: in script-src"
  printf '%s' "$ssrc" | grep -qiE "'unsafe-inline'" && [ "$nonced" = 0 ] && low -t a05-header "CSP script-src 'unsafe-inline' without nonce/hash"
  printf '%s' "$csp" | grep -qiE "object-src" || low -t a05-header "CSP missing object-src"
  printf '%s' "$csp" | grep -qiE "base-uri" || low -t a05-header "CSP missing base-uri"
fi

grep -qi "^content-security-policy-report-only:" "$OUT/headers.txt" \
  && ! grep -qi "^content-security-policy:" "$OUT/headers.txt" \
  && low -t a05-header "CSP is Report-Only (not enforced)"

if ! grep -qi "^x-frame-options:" "$OUT/headers.txt" && ! printf '%s' "$csp" | grep -qiE "frame-ancestors"; then
  issue -t a05-header "no clickjacking protection (missing X-Frame-Options and CSP frame-ancestors)"
fi

section "Cookie flags"
grep -i "set-cookie" "$OUT/headers.txt" | tee "$OUT/cookies.txt"
if grep -iq "set-cookie" "$OUT/headers.txt"; then
  while IFS= read -r ck; do
    cname=$(printf '%s' "$ck" | sed -E 's/^[Ss]et-[Cc]ookie: *([^=]+)=.*/\1/' | tr -d '\r')
    printf '%s' "$ck" | grep -viq "httponly" && issue -t a02-cookie-flag "cookie '$cname' missing HttpOnly"
    printf '%s' "$ck" | grep -viq "secure"   && issue -t a02-cookie-flag "cookie '$cname' missing Secure"
    printf '%s' "$ck" | grep -viq "samesite" && low -t a02-cookie-flag "cookie '$cname' missing SameSite"
    printf '%s' "$ck" | grep -qiE "samesite=none" && ! printf '%s' "$ck" | grep -qi "secure" \
      && issue -t a02-cookie-flag "cookie '$cname' SameSite=None without Secure"
    case "$cname" in
      __Host-*)
        if ! { printf '%s' "$ck" | grep -qi "secure" && printf '%s' "$ck" | grep -qiE "path=/( |;|$)" && ! printf '%s' "$ck" | grep -qi "domain="; }; then
          issue -t a02-cookie-flag "cookie '$cname' violates __Host- prefix rules (needs Secure, Path=/, no Domain)"
        fi
        ;;
      __Secure-*)
        printf '%s' "$ck" | grep -qi "secure" || issue -t a02-cookie-flag "cookie '$cname' uses __Secure- without Secure flag"
        ;;
    esac
  done < <(grep -i "^set-cookie:" "$OUT/headers.txt")
fi

section "CORS reflection"
corsh=$("${CURL[@]}" -D - -o /dev/null -H "Origin: https://evil.example.com" "$URL")
acao=$(printf '%s' "$corsh" | grep -i "access-control-allow-origin" | tr -d '\r')
acac=$(printf '%s' "$corsh" | grep -i "access-control-allow-credentials" | tr -d '\r')
echo "  $acao"
[ -n "$acac" ] && echo "  $acac"
if printf '%s' "$acao" | grep -qi "evil.example.com"; then
  if printf '%s' "$acac" | grep -qi "true"; then
    crit -t a01-cors "CORS reflects arbitrary Origin with credentials allowed"
  else
    high -t a01-cors "CORS reflects arbitrary Origin"
  fi
fi
if printf '%s' "$acao" | grep -qi "\*"; then
  if printf '%s' "$acac" | grep -qi "true"; then
    high -t a01-cors "CORS wildcard origin with credentials"
  else
    low -t a01-cors "CORS allows wildcard origin (*)"
  fi
fi
nullo=$("${CURL[@]}" -D - -o /dev/null -H "Origin: null" "$URL" | grep -i "access-control-allow-origin" | tr -d '\r')
printf '%s' "$nullo" | grep -qi "null" && issue -t a01-cors "CORS trusts Origin: null"

section "HTTP methods"
"${CURL[@]}" -D - -o /dev/null -X OPTIONS "$URL" | grep -i "^allow:" | tee "$OUT/methods.txt" || echo "  no Allow header"
base_len=$("${CURL[@]}" -o /dev/null -w '%{size_download}' "$URL")
for m in PUT DELETE TRACE PATCH; do
  resp=$("${CURL[@]}" -o /dev/null -w '%{http_code} %{size_download}' -X "$m" "$URL")
  c=${resp%% *}
  len=${resp##* }
  echo "  $m -> $c (${len}b)" | tee -a "$OUT/methods.txt"
  case "$m" in
    PUT|DELETE|PATCH)
      case "$c" in
        201|204)
          issue -t a01-method "$m returned $c (possible write access)" ;;
        200)
          if [ "$len" != "$base_len" ]; then
            issue -t a01-method "$m returned 200 with non-baseline body"
          else
            echo "       (200 matches GET baseline; catch-all routing ignored)"
          fi
          ;;
      esac
      ;;
    TRACE)
      if [ "$c" = 200 ]; then
        body=$("${CURL[@]}" -X TRACE -H "X-Probe: XST$$" "$URL")
        if echo "$body" | grep -q "XST$$"; then
          low "TRACE echoes request (Cross-Site Tracing / XST)"
        else
          note "TRACE enabled but does not echo request"
        fi
      fi
      ;;
  esac
done

section "Fingerprint, WAF, favicon, CMS"
need whatweb whatweb && whatweb -a 3 --colour=never "$URL" 2>/dev/null | tee "$OUT/whatweb.txt"
if waf_check "$URL" "$OUT"; then
  STEALTH=1
  export PENTEST_STEALTH=1
  stealth_note
  if [ "$WAFBYPASS" = 1 ]; then
    waf_bypass "$URL" "$OUT"
  else
    note "WAF bypass probing is off (pass --waf-bypass to run)"
  fi
else
  ok "no WAF/CDN fingerprinted"
fi

fav=$("${CURL[@]}" "$URL/favicon.ico" 2>/dev/null | python3 -c "import sys,mmh3,base64" 2>/dev/null \
  && "${CURL[@]}" "$URL/favicon.ico" | python3 -c "import sys,mmh3,base64; d=base64.encodebytes(sys.stdin.buffer.read()); print(mmh3.hash(d))" 2>/dev/null)
[ -n "${fav:-}" ] && note "favicon mmh3 hash: $fav (shodan http.favicon.hash:$fav)"

if grep -qi "wp-content\|wordpress" "$OUT/whatweb.txt" 2>/dev/null; then
  note "WordPress detected"
  if [ "$FULL" = 1 ] && need wpscan wpscan; then
    wpscan --url "$URL" --no-banner --random-user-agent -e vp,u 2>/dev/null | tee "$OUT/wpscan.txt"
  fi
fi

section "robots.txt & sitemap"
"${CURL[@]}" "$URL/robots.txt" -o "$OUT/robots.txt" -w "  robots.txt -> %{http_code}\n"
grep -iE "disallow|allow" "$OUT/robots.txt" 2>/dev/null | sed 's/^/    /' | head
grep -iE "disallow" "$OUT/robots.txt" 2>/dev/null | awk '{print $2}' | grep -q . && note "robots.txt lists paths (robots.txt)"
"${CURL[@]}" "$URL/sitemap.xml" -o "$OUT/sitemap.xml" -w "  sitemap.xml -> %{http_code}\n"

section "Page content mining"
"${CURL[@]}" "$URL" -o "$OUT/index.html"
grep -ohoE 'src="[^"]+\.js[^"]*"' "$OUT/index.html" | sed 's/src="//;s/"$//' | sort -u > "$OUT/js_urls.txt"
: > "$OUT/js_versions.txt"
: > "$OUT/js_endpoints.txt"
: > "$OUT/js_secrets.txt"
: > "$OUT/js_all.js"

while read -r js; do
  case "$js" in
    /*)    ju="$URL${js}" ;;
    http*) ju="$js" ;;
    *)     ju="$URL/$js" ;;
  esac
  scope_allows "$ju" || { warn "skipping out-of-scope script: $ju"; continue; }
  body=$("${CURL[@]}" "$ju" 2>/dev/null)
  printf '/* %s */\n%s\n' "$ju" "$body" >> "$OUT/js_all.js"
  v=$(printf '%s' "$body" | grep -aoiE "(jquery|bootstrap|angular|react|vue|lodash|dataTables|fancybox|moment|handlebars)[^0-9]{0,12}v?[0-9]+\.[0-9]+(\.[0-9]+)?" | head -1)
  [ -n "$v" ] && echo "$v  <= $js" >> "$OUT/js_versions.txt"
  printf '%s' "$body" | grep -aoE '"(/[A-Za-z0-9_./-]{2,})"|https?://[A-Za-z0-9._~:/?#@!$&+-]+' | tr -d '"' >> "$OUT/js_endpoints.txt"
  printf '%s' "$body" | grep -aoiE '(AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|(api[_-]?key|secret|token|authorization|bearer)["'"'"' :=]{1,4}[A-Za-z0-9/_.+-]{10,})' >> "$OUT/js_secrets.txt"
done < "$OUT/js_urls.txt"

sort -u "$OUT/js_endpoints.txt" -o "$OUT/js_endpoints.txt"
sort -u "$OUT/js_secrets.txt" -o "$OUT/js_secrets.txt"
if [ -s "$OUT/js_versions.txt" ]; then
  note "fingerprinted JS libs: $(wc -l < "$OUT/js_versions.txt") (js_versions.txt)"
  sed 's/^/    /' "$OUT/js_versions.txt"
fi
[ -s "$OUT/js_endpoints.txt" ] && note "extracted $(wc -l < "$OUT/js_endpoints.txt") endpoints from JS (js_endpoints.txt)"
[ -s "$OUT/js_secrets.txt" ]   && high -t a02-secret "possible secrets in JS (js_secrets.txt)"

while read -r js; do
  [ -n "$js" ] || continue
  case "$js" in
    /*)    ju="$URL${js}" ;;
    http*) ju="$js" ;;
    *)     ju="$URL/$js" ;;
  esac
  scope_allows "$ju" || { warn "skipping out-of-scope script: $ju"; continue; }
  code=$("${CURL[@]}" -o /dev/null -w '%{http_code}' "${ju}.map")
  if [ "$code" = 200 ]; then
    issue -t a08-sourcemap "exposed source map: ${js}.map (HTTP 200)"
    break
  fi
done < "$OUT/js_urls.txt"

grep -oE '<!--.*-->' "$OUT/index.html" > "$OUT/html_comments.txt" 2>/dev/null
[ -s "$OUT/html_comments.txt" ] && note "$(wc -l < "$OUT/html_comments.txt") HTML comments captured (html_comments.txt)"

grep -oiE '<form[^>]*>' "$OUT/index.html" > "$OUT/forms.txt" 2>/dev/null
grep -oiE 'name="[^"]+"' "$OUT/index.html" | sed 's/name="//;s/"$//' | sort -u > "$OUT/params.txt"
[ -s "$OUT/forms.txt" ] && note "$(wc -l < "$OUT/forms.txt") form(s) found (forms.txt / params.txt)"

section "Deep crawl & endpoint discovery"
: > "$OUT/crawl_urls.txt"
if have katana; then
  KA=(-silent -jc -kf all -d 3 -c 10 -timeout 10)
  [ "$STEALTH" = 1 ] && KA=(-silent -jc -d 2 -c 3 -rl 20)
  timeout 200 katana -u "$URL" "${KA[@]}" 2>/dev/null >> "$OUT/crawl_urls.txt"
elif have hakrawler; then
  printf '%s\n' "$URL" | timeout 150 hakrawler -d 3 -u 2>/dev/null >> "$OUT/crawl_urls.txt"
elif have gospider; then
  timeout 150 gospider -s "$URL" -d 3 -q 2>/dev/null | grep -aoE 'https?://[^ ]+' >> "$OUT/crawl_urls.txt"
else
  {
    grep -oiE 'href="[^"]+"' "$OUT/index.html"
    grep -oiE 'loc>[^<]+' "$OUT/sitemap.xml" 2>/dev/null
  } | sed -E 's/href="//;s/loc>//;s/"$//' | while read -r l; do
    case "$l" in
      http*) echo "$l" ;;
      /*)    echo "${URL}${l}" ;;
    esac
  done >> "$OUT/crawl_urls.txt"
  note "no crawler installed; used link-only fallback (install katana for SPA/JS crawling)"
fi

have gau && timeout 60 gau "$HOST" 2>/dev/null >> "$OUT/crawl_urls.txt"
have waybackurls && timeout 60 waybackurls "$HOST" 2>/dev/null >> "$OUT/crawl_urls.txt"
grep -aoE 'https?://[^ "'"'"'<>]+' "$OUT/crawl_urls.txt" 2>/dev/null | grep -F "$HOST" | sort -u > "$OUT/.cu" \
  && mv "$OUT/.cu" "$OUT/crawl_urls.txt"

ncrawl=$(grep -c . "$OUT/crawl_urls.txt" 2>/dev/null)
ncrawl=${ncrawl:-0}
[ "$ncrawl" -gt 0 ] && note "crawled/collected $ncrawl same-host URL(s) (crawl_urls.txt)"

grep -aE '\?[^ ]*=' "$OUT/crawl_urls.txt" 2>/dev/null | sort -u > "$OUT/urls_params.txt"
grep -aoE '[?&][A-Za-z0-9_.-]+=' "$OUT/urls_params.txt" "$OUT/js_endpoints.txt" 2>/dev/null \
  | sed -E 's/.*[?&]([A-Za-z0-9_.-]+)=/\1/' | sort -u >> "$OUT/params.txt"
sort -u "$OUT/params.txt" -o "$OUT/params.txt"

nup=$(grep -c . "$OUT/urls_params.txt" 2>/dev/null)
nup=${nup:-0}
[ "$nup" -gt 0 ] && note "$nup parameterized URL(s) -> urls_params.txt; $(grep -c . "$OUT/params.txt") param name(s) in params.txt"

: > "$OUT/sourcemap_src.txt"
while read -r js; do
  [ -n "$js" ] || continue
  case "$js" in
    /*)    ju="$URL${js}" ;;
    http*) ju="$js" ;;
    *)     ju="$URL/$js" ;;
  esac
  [ "$("${CURL[@]}" -o "$OUT/.map" -w '%{http_code}' "${ju}.map")" = 200 ] || continue
  python3 -I -c '
import json, sys
try:
    with open(sys.argv[1]) as fh:
        d = json.load(fh)
except Exception:
    sys.exit()
print("\n".join(d.get("sourcesContent") or []))
' "$OUT/.map" 2>/dev/null >> "$OUT/sourcemap_src.txt"
done < "$OUT/js_urls.txt"

if [ -s "$OUT/sourcemap_src.txt" ]; then
  grep -aoiE '(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|(api[_-]?key|secret|token|password|authorization|bearer)["'"'"' :=]{1,4}[A-Za-z0-9/_+.-]{10,})' "$OUT/sourcemap_src.txt" \
    | sort -u | head -40 > "$OUT/sourcemap_secrets.txt"
  [ -s "$OUT/sourcemap_secrets.txt" ] && high -t a08-sourcemap "exposed JS source maps leak source + secrets (sourcemap_secrets.txt)"
  grep -aoE '"/(api|v[0-9]+|graphql|internal|admin|rest)[A-Za-z0-9_./-]*"' "$OUT/sourcemap_src.txt" \
    | tr -d '"' | sort -u >> "$OUT/js_endpoints.txt"
  sort -u "$OUT/js_endpoints.txt" -o "$OUT/js_endpoints.txt"
fi
rm -f "$OUT/.map"

api_seen=0
for gq in graphql api/graphql v1/graphql graphql/console query gql; do
  gc=$("${CURL[@]}" -o "$OUT/.gq" -w '%{http_code}' -X POST "$URL/$gq" -H 'Content-Type: application/json' --data '{"query":"{__typename}"}' 2>/dev/null)
  if [ "$gc" = 200 ] && grep -qi '__typename\|"data"' "$OUT/.gq" 2>/dev/null; then
    issue "GraphQL endpoint found: /$gq (test with ./pentest.sh api -t '$URL')"
    intro=$("${CURL[@]}" -X POST "$URL/$gq" -H 'Content-Type: application/json' --data '{"query":"{__schema{types{name}}}"}' 2>/dev/null)
    printf '%s' "$intro" | grep -qi '"types"' && high -t a05-misconfig "GraphQL introspection enabled at /$gq"
    api_seen=1
    break
  fi
done
rm -f "$OUT/.gq"

grep -oiE '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' "$OUT/index.html" | sort -u > "$OUT/emails.txt"
[ -s "$OUT/emails.txt" ] && note "emails found: $(tr '\n' ' ' < "$OUT/emails.txt")"

section "Form & parameter analysis"
while IFS=$'\t' read -r sev msg; do
  [ -n "$sev" ] || continue
  case "$sev" in
    CRIT) crit "$msg" ;;
    HIGH) high "$msg" ;;
    MED)  issue "$msg" ;;
    LOW)  low "$msg" ;;
    *)    note "$msg" ;;
  esac
done < <(python3 -I "$TOOLKIT_ROOT/lib/form_analyze.py" "$OUT/index.html" "$URL" "$OUT/forms_analysis.txt" 2>/dev/null)
[ -s "$OUT/forms_analysis.txt" ] && note "form analysis -> forms_analysis.txt"

if [ -s "$OUT/params.txt" ]; then
  while read -r pname; do
    [ -n "$pname" ] || continue
    case "$pname" in *[!A-Za-z0-9_-]*) continue ;; esac
    PCAN="qpx${RANDOM}z"
    pr=$("${CURL[@]}" -G "$URL" --data-urlencode "${pname}=${PCAN}\"><u>" 2>/dev/null)
    jitter
    if printf '%s' "$pr" | grep -q "${PCAN}\"><u>"; then
      issue -t a03-xss "param '$pname' reflected unencoded (XSS candidate)"
    elif printf '%s' "$pr" | grep -q "$PCAN"; then
      note "param '$pname' reflected (encoded)"
    fi
    printf '%s' "$pr" | grep -qiE "sql syntax|unclosed quotation|odbc|you have an error in your sql|warning: mysqli|pg_query|sqlite3" \
      && issue -t a03-sqli "param '$pname' triggers SQL error on injection chars"
  done < <(head -25 "$OUT/params.txt")
fi

section "Active-test candidates"
if [ -s "$OUT/params.txt" ]; then
  ssrfp=$(grep -ixE '(url|uri|link|src|source|dest|destination|redirect|redirect_uri|redirect_url|next|return|returnurl|returnto|continue|callback|webhook|fetch|load|site|host|domain|feed|path|target|out|to|image|img|file|document|data|proxy|forward|ref|remote|download|api|endpoint)' "$OUT/params.txt" 2>/dev/null | sort -u | tr '\n' ' ')
  if [ -n "$ssrfp" ]; then
    issue -t a10-ssrf "SSRF-candidate parameter(s): ${ssrfp}(./pentest.sh attack -t '$URL' -p ${ssrfp// /,} --only ssrf)"
  fi
  nosqlp=$(grep -ixE '(filter|query|where|search|q|json|conditions|sort|order|match|find|params)' "$OUT/params.txt" 2>/dev/null | sort -u | tr '\n' ' ')
  if [ -n "$nosqlp" ] || grep -qi 'application/json' "$OUT/headers.txt" 2>/dev/null; then
    note "NoSQL/JSON query surface (${nosqlp:-json responses}): ./pentest.sh attack -t '$URL' --run $OUT --only nosqli"
  fi
fi

if [ -s "$OUT/forms.txt" ] && grep -qiE 'no anti-csrf|without a csrf|missing csrf|anti-csrf token|csrf' "$OUT/forms_analysis.txt" 2>/dev/null; then
  issue -t a01-csrf "form(s) without anti-CSRF token (build PoC with ./pentest.sh attack -t '$URL' --run $OUT)"
fi

if grep -qiE 'multipart/form-data|type="file"' "$OUT/index.html" 2>/dev/null; then
  issue -t a05-upload "file-upload form present (test with ./pentest.sh attack -t '$URL' --run $OUT --only upload)"
fi

bizp=$(grep -ixE '(price|amount|total|subtotal|cost|qty|quantity|currency|discount|coupon|promo|voucher|balance|credit|points|fee|shipping|tax|cart|order_total|grand_total)' "$OUT/params.txt" 2>/dev/null | sort -u | tr '\n' ' ')
grep -qiE 'name="(price|amount|total|qty|quantity|cost|currency|discount|coupon)"' "$OUT/index.html" 2>/dev/null && bizp="${bizp}(hidden form field) "
if [ -n "$bizp" ]; then
  high -t a04-business "BUSINESS-LOGIC / PAYMENT-TAMPERING surface: client-controlled field(s) [ ${bizp}] (test via proxy / ./pentest.sh biz)"
fi

if grep -qiE 'type="password"|name="password"' "$OUT/index.html" 2>/dev/null; then
  if grep -qiE 'captcha|recaptcha|hcaptcha|turnstile' "$OUT/index.html" 2>/dev/null; then
    note "auth form has CAPTCHA; verify server-side enforcement and single-use tokens"
  else
    issue "auth form has no visible CAPTCHA/anti-automation; test rate limits and credential stuffing"
  fi
fi

if [ -s "$OUT/urls_params.txt" ]; then
  section "Reflection / SQL-error probe on parameterized URLs"
  while read -r pu; do
    [ -n "$pu" ] || continue
    scope_allows "$pu" || continue
    can="qd${RANDOM}z"
    tu=$(printf '%s' "$pu" | sed -E "s/=([^&]*)/=${can}%22%3E%3Cu%3E/g")
    pr=$("${CURL[@]}" "$tu" 2>/dev/null)
    jitter
    printf '%s' "$pr" | grep -q "${can}\"><u>" && issue -t a03-xss "reflected-XSS candidate on endpoint: $pu"
    printf '%s' "$pr" | grep -qiE "sql syntax|unclosed quotation|odbc|you have an error in your sql|warning: (mysqli|pg_)|sqlite3|ORA-[0-9]|SQLSTATE|syntax error at or near" \
      && issue -t a03-sqli "SQL error on endpoint: $pu"
    case "$pu" in
      *redirect*|*return*|*url=*|*next=*|*dest=*)
        loc=$("${CURL[@]}" -o /dev/null -D - "$(printf '%s' "$pu" | sed -E 's/=([^&]*)/=https:\/\/evilqmz.example.com\//')" 2>/dev/null | grep -i '^location:' | tr -d '\r')
        case "$loc" in
          *evilqmz.example.com*) issue -t a01-open-redirect "open redirect on endpoint: $pu -> $loc" ;;
        esac
        ;;
    esac
  done < <(head -40 "$OUT/urls_params.txt")
  note "tested up to 40 parameterized URLs; feed remaining targets to ./pentest.sh attack"
fi

section "Client-side code review (DOM sinks)"
{
  grep -oziE '<script[^>]*>[^<]*</script>' "$OUT/index.html" 2>/dev/null | tr '\0' '\n'
  cat "$OUT/js_all.js" 2>/dev/null
} > "$OUT/.jsblob" 2>/dev/null

if [ -s "$OUT/.jsblob" ]; then
  : > "$OUT/dom_sinks.txt"
  has_src=$(grep -aoiE 'location\.(hash|search|href)|document\.(URL|documentURI|referrer|cookie)|window\.name|postMessage' "$OUT/.jsblob" | sort -u)
  for sink in 'innerHTML' 'outerHTML' 'insertAdjacentHTML' 'document\.write' 'eval\(' 'new Function' 'setTimeout\("|setTimeout\(.{0,40}\+' '\.html\(' 'dangerouslySetInnerHTML'; do
    m=$(grep -aoniE "$sink" "$OUT/.jsblob" | head -3)
    [ -n "$m" ] && printf 'SINK %s:\n%s\n' "$sink" "$m" >> "$OUT/dom_sinks.txt"
  done
  if [ -s "$OUT/dom_sinks.txt" ]; then
    nsink=$(grep -c '^SINK' "$OUT/dom_sinks.txt")
    nsink=${nsink:-0}
    if [ -n "$has_src" ]; then
      issue -t a03-xss "DOM-XSS candidate: $nsink sink type(s) and user-controlled source(s) present (dom_sinks.txt)"
      note "sources seen: $(printf '%s' "$has_src" | tr '\n' ' ')"
    else
      low "$nsink risky JS sink type(s) found without obvious user source (dom_sinks.txt)"
    fi
  else
    ok "no obvious DOM-XSS sinks in collected JS"
  fi
  grep -aqiE 'console\.(log|debug)\(|debugger;|TODO|FIXME|XXX|HACK|BUG:' "$OUT/.jsblob" \
    && note "debug/TODO markers present in client JS"
  rm -f "$OUT/.jsblob"
fi

section "Third-party resources (SRI / mixed content)"
ext_noint=0
while read -r tag; do
  printf '%s' "$tag" | grep -qiE 'src="https?://' || continue
  s=$(printf '%s' "$tag" | sed -E 's/.*src="([^"]+)".*/\1/')
  sh=$(host_of "$s")
  [ "$sh" = "$HOST" ] && continue
  if ! printf '%s' "$tag" | grep -qi 'integrity='; then
    echo "  no SRI: $s" >> "$OUT/third_party.txt"
    ext_noint=$((ext_noint + 1))
  fi
done < <(grep -oiE '<script[^>]+src="[^"]+"[^>]*>' "$OUT/index.html" 2>/dev/null)
[ "$ext_noint" -gt 0 ] && low -t a08-sri "$ext_noint third-party script(s) loaded without SRI (third_party.txt)"

case "$URL" in
  https://*)
    grep -oiE '(src|href)="http://[^"]+"' "$OUT/index.html" 2>/dev/null | sort -u > "$OUT/mixed_content.txt"
    [ -s "$OUT/mixed_content.txt" ] && issue -t a02-cleartext "mixed content: HTTPS page loads http:// resources ($(wc -l < "$OUT/mixed_content.txt"))"
    ;;
esac

st=$("${CURL[@]}" -o "$OUT/security.txt" -w '%{http_code}' "$URL/.well-known/security.txt")
[ "$st" = 200 ] && note "security.txt present: $(grep -iE '^contact:' "$OUT/security.txt" 2>/dev/null | head -1 | tr -d '\r')"

section "Open redirect"
OR="https://evilqmz.example.com/"
for rp in redirect redirect_uri redirectUrl url next return returnUrl returnTo dest destination continue r u to out goto; do
  loc=$("${CURL[@]}" -s -o /dev/null -D - -G "$URL" --data-urlencode "${rp}=${OR}" 2>/dev/null | grep -i '^location:' | tr -d '\r' | head -1)
  case "$loc" in
    *evilqmz.example.com*)
      issue -t a01-open-redirect "open redirect: parameter '$rp' redirects to external URL ($loc)"
      break
      ;;
  esac
done

section "Detected components"
: > "$OUT/.products"
if [ -s "$OUT/js_versions.txt" ]; then
  while read -r line; do
    p=$(printf '%s' "$line" | grep -oiE "(jquery-ui|jquery|bootstrap|angularjs|angular|react|vue|lodash|datatables|fancybox|moment|handlebars)" | head -1 | tr 'A-Z' 'a-z')
    v=$(printf '%s' "$line" | grep -oE "[0-9]+\.[0-9]+(\.[0-9]+)?" | head -1)
    [ -n "$p" ] && [ -n "$v" ] && echo "$p $v" >> "$OUT/.products"
  done < "$OUT/js_versions.txt"
fi
banner=$(grep -iE "^server:|^x-powered-by:" "$OUT/headers.txt" | sed 's/^[^:]*: *//' | tr -d '\r' | head -1)
bp=$(printf '%s' "$banner" | grep -oE '^[A-Za-z][A-Za-z-]+' | tr 'A-Z' 'a-z')
bv=$(printf '%s' "$banner" | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)
[ -n "$bp" ] && [ -n "$bv" ] && echo "$bp $bv" >> "$OUT/.products"
sort -u "$OUT/.products" -o "$OUT/.products" 2>/dev/null
if [ -s "$OUT/.products" ]; then
  note "components to verify: $(wc -l < "$OUT/.products")"
  sed 's/^/    /' "$OUT/.products"
fi

section "Nuclei"
if [ "$FULL" = 0 ]; then
  note "nuclei skipped in --light mode"
elif need nuclei nuclei; then
  TAGS="tech,cve,exposure,misconfig"
  [ "$FULL" = 1 ] && TAGS="tech,cve,exposure,misconfig,default-login,takeover"
  NRL=()
  [ "$STEALTH" = 1 ] && NRL=(-rate-limit 20 -c 5 -timeout 10)
  timeout 300 nuclei -u "$URL" -tags "$TAGS" -severity info,low,medium,high,critical "${NRL[@]}" -silent -o "$OUT/nuclei.txt" 2>/dev/null || true
  if [ -s "$OUT/nuclei.txt" ]; then
    note "nuclei: $(wc -l < "$OUT/nuclei.txt") template hit(s) (nuclei.txt)"
    grep -iE '\[(high|critical)\]' "$OUT/nuclei.txt" | while read -r l; do
      high "nuclei: $l"
    done
  else
    ok "nuclei: no template hits"
  fi
fi

section "Cross-tool vulnerability correlation"
vuln_correlate "$OUT" "$OUT/.products" "$OUT/nuclei.txt" "$FULL"

if [ "${PENTEST_ONLINE:-0}" = 1 ]; then
  section "Online CVE lookup (NVD)"
  exploits_online "$OUT" "$OUT/.products"
fi

section "Stack hints"
kb_tech_hints "$OUT/whatweb.txt" "$OUT/index.html"

section "Recognition checks"
CAN="qmz${RANDOM}x"
rb=$("${CURL[@]}" "$URL/?qmz=${CAN}%22%3E%3Cu%3E" 2>/dev/null)
if printf '%s' "$rb" | grep -q "${CAN}\"><u>"; then
  issue -t a03-xss "reflected input echoed unencoded (XSS candidate)"
elif printf '%s' "$rb" | grep -q "$CAN"; then
  note "reflected input (encoded); test attribute/JS contexts"
fi

for d in images img uploads files js css assets static backup; do
  printf '%s' "$("${CURL[@]}" "$URL/$d/" 2>/dev/null)" | grep -qiE "<title>Index of|Directory listing for" \
    && issue -t a01-dirlist "directory listing enabled: /$d/"
done

eb=$("${CURL[@]}" "$URL/?id=%27%22%3C%3E&page[]=1" 2>/dev/null)
printf '%s' "$eb" | grep -qiE "stack trace|at system\.|at microsoft\.|\.java:[0-9]|traceback \(most recent|sql syntax|odbc|unclosed quotation|exception in" \
  && issue -t a05-misconfig "verbose error / stack trace leaked"

hh=$("${CURL[@]}" -D - -o "$OUT/.hh" -H "Host: evilqmz.example.com" "$URL" 2>/dev/null; cat "$OUT/.hh" 2>/dev/null)
rm -f "$OUT/.hh"
printf '%s' "$hh" | grep -qi "evilqmz.example.com" && issue -t a01-host-header "Host header reflected (cache-poisoning / reset-poisoning candidate)"

for fh_hdr in X-Forwarded-Host X-Forwarded-Scheme X-Forwarded-Prefix X-Host X-Original-URL; do
  fb=$("${CURL[@]}" -D - -o "$OUT/.fh" -H "$fh_hdr: evilqmz.example.com" "$URL" 2>/dev/null; cat "$OUT/.fh" 2>/dev/null)
  rm -f "$OUT/.fh"
  if printf '%s' "$fb" | grep -qi "evilqmz.example.com"; then
    issue -t a01-host-header "'$fh_hdr' reflected in response (unkeyed cache-poisoning candidate)"
    break
  fi
done

if [ -s "$OUT/params.txt" ]; then
  section "HTTP parameter pollution"
  pp=$(head -1 "$OUT/params.txt" 2>/dev/null)
  case "$pp" in ''|*[!A-Za-z0-9_-]*) pp="" ;; esac
  if [ -n "$pp" ]; then
    hppb=$("${CURL[@]}" -G "$URL" --data-urlencode "${pp}=qhppA" --data-urlencode "${pp}=qhppB" 2>/dev/null)
    if printf '%s' "$hppb" | grep -q "qhppA" && printf '%s' "$hppb" | grep -q "qhppB"; then
      low "parameter pollution: duplicated '$pp' values both reflected"
    fi
  fi
fi

section "Backup / source-leak files"
: > "$OUT/backups.txt"
{
  echo "$URL/index.php"
  echo "$URL/index.html"
  echo "$URL/config.php"
  echo "$URL/web.config"
  head -15 "$OUT/js_urls.txt" 2>/dev/null | while read -r j; do
    case "$j" in
      /*)    echo "$URL$j" ;;
      http*) echo "$j" ;;
      *)     echo "$URL/$j" ;;
    esac
  done
} | sort -u | while read -r base; do
  [ -n "$base" ] || continue
  scope_allows "$base" || continue
  for ext in .bak '~' .old .save .orig .swp .txt .1; do
    code=$("${CURL[@]}" -o /dev/null -w '%{http_code}' "${base}${ext}")
    if [ "$code" = 200 ]; then
      issue -t a08-sourcemap "backup/source file reachable: ${base}${ext} (HTTP 200)"
      echo "${base}${ext}" >> "$OUT/backups.txt"
      break
    fi
  done
done
[ -s "$OUT/backups.txt" ] || note "no backup/source-leak variants found"

section "Sensitive / common paths"
: > "$OUT/paths.txt"
for p in robots.txt sitemap.xml .git/config .git/HEAD .env .env.bak web.config appsettings.json \
         .well-known/security.txt backup.zip backup.tar.gz db.sql dump.sql phpinfo.php info.php \
         server-status server-info actuator actuator/env actuator/health api api/swagger.json \
         swagger-ui.html openapi.json wp-login.php wp-admin/ administrator/ admin/ login \
         .DS_Store .svn/entries config.php.bak id_rsa crossdomain.xml; do
  code=$("${CURL[@]}" -o /dev/null -w '%{http_code}' "$URL/$p")
  echo "  $code  /$p" >> "$OUT/paths.txt"
  case "$code" in
    200)     issue -t a05-misconfig "reachable: /$p (HTTP 200)" ;;
    401|403) note "protected: /$p (HTTP $code)" ;;
  esac
  case "$p" in
    api|api/swagger.json|swagger-ui.html|openapi.json) [ "$code" = 200 ] && api_seen=1 ;;
  esac
done

if [ "${api_seen:-0}" = 1 ]; then
  if auto_enabled; then
    auto_run api "$URL" -t "$URL"
  else
    note "API/GraphQL/Swagger surface detected (run ./pentest.sh api -t '$URL' or add --auto)"
  fi
fi

if "${CURL[@]}" -o "$OUT/.githead" -w '%{http_code}' "$URL/.git/HEAD" | grep -q 200 && grep -qi "ref:" "$OUT/.githead" 2>/dev/null; then
  high -t a05-exposed "exposed .git directory; dumping repository"
  if have git-dumper; then
    git-dumper "$URL/.git/" "$OUT/gitdump" >/dev/null 2>&1
  else
    mkdir -p "$OUT/gitdump/.git"
    for gf in config HEAD index logs/HEAD packed-refs COMMIT_EDITMSG; do
      "${CURL[@]}" "$URL/.git/$gf" -o "$OUT/gitdump/.git/$(basename "$gf")" 2>/dev/null
    done
    note "git-dumper not installed; pulled config/index/logs only"
  fi
  if [ -d "$OUT/gitdump" ]; then
    grep -rhoiE '(password|passwd|secret|api[_-]?key|token|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY)[^ ]{0,60}' "$OUT/gitdump" 2>/dev/null \
      | sort -u | head -40 > "$OUT/git_secrets.txt"
    grep -aoiE 'https?://[^ "'"'"']+' "$OUT/gitdump/.git/config" 2>/dev/null | sort -u >> "$OUT/git_secrets.txt"
    [ -s "$OUT/git_secrets.txt" ] && crit -t a02-secret "secrets/remotes recovered from exposed .git (git_secrets.txt)"
  fi
  rm -f "$OUT/.githead"
fi

if [ "$NIKTO" = 1 ] || [ "$FULL" = 1 ]; then
  section "nikto"
  if need nikto nikto; then
    NEV=()
    if [ "$STEALTH" = 1 ]; then
      NEV=(-Pause 2 -evasion 1)
      note "nikto throttled (-Pause 2 -evasion 1)"
    fi
    nikto -host "$URL" -maxtime 400 -nointeractive "${NEV[@]}" -Format txt -output "$OUT/nikto.txt" 2>/dev/null | tail -40
    if [ -s "$OUT/nikto.txt" ]; then
      nf=$(grep -c '^+ ' "$OUT/nikto.txt" 2>/dev/null)
      nf=${nf:-0}
      note "nikto: $nf item(s) (nikto.txt)"
      grep -iE '^\+ .*(OSVDB|CVE-|outdated|default (file|account)|backup|/admin|config|directory indexing|X-Frame|dangerous|allowed http|uncommon header)' "$OUT/nikto.txt" 2>/dev/null \
        | sed 's/^+ *//' | head -12 | while read -r l; do
          issue "nikto: $l"
        done
    fi
  fi
fi

if [ "$FULL" = 1 ]; then
  section "directory brute-force"
  wl="/usr/share/wordlists/dirb/common.txt"
  [ -f /usr/share/seclists/Discovery/Web-Content/common.txt ] && wl=/usr/share/seclists/Discovery/Web-Content/common.txt
  if have feroxbuster && [ -f "$wl" ]; then
    FX=()
    [ "$STEALTH" = 1 ] && FX=(--rate-limit 20 --threads 5)
    feroxbuster -u "$URL" -w "$wl" -q "${FX[@]}" -o "$OUT/dirs.txt" 2>/dev/null
    [ -s "$OUT/dirs.txt" ] && note "dir brute hits: $(wc -l < "$OUT/dirs.txt") (dirs.txt)"
  elif have ffuf && [ -f "$wl" ]; then
    FU=()
    [ "$STEALTH" = 1 ] && FU=(-rate 20 -p 0.2)
    ffuf -u "$URL/FUZZ" -w "$wl" -mc 200,204,301,302,307,401,403 "${FU[@]}" -of csv -o "$OUT/dirs.csv" 2>/dev/null
  fi

  section "parameter mining"
  if have arjun; then
    arjun -u "$URL" -oT "$OUT/params_arjun.txt" 2>/dev/null
    [ -s "$OUT/params_arjun.txt" ] && note "arjun found hidden params (params_arjun.txt)"
  else
    warn "arjun not installed (pipx install arjun); skipping param mining"
  fi
fi

if [ "$SHOT" = 1 ] && have chromium; then
  section "screenshot"
  chromium --headless=new --no-sandbox --disable-gpu --hide-scrollbars --window-size=1366,2200 \
    --screenshot="$OUT/screenshot.png" "$URL" 2>/dev/null && ok "saved screenshot.png"
fi

auto_domain_followups "$HOST"

section "done"
sum_finalize
ok "READ THIS FIRST -> $OUT/SUMMARY.md"
