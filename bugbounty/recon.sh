#!/usr/bin/env bash
# Bug-bounty recon pipeline: subdomains -> live hosts -> URLs -> params -> nuclei/screens.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"

DOMAIN=""
RUN_NUCLEI=1
SCREENS=1
OUTBASE="$TOOLKIT_ROOT/output"

usage() {
  cat <<USAGE
Usage: $(basename "$0") -d <domain> [--nuclei] [--screens] [--light] [-o outdir]
  -d, --domain    root domain, e.g. example.com (required)
  --nuclei        run nuclei against discovered live hosts
  --screens       screenshot each live host (chromium)
  --light         skip nuclei and screenshots
  -o, --out       output base dir (default: $OUTBASE)
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    -d|--domain) DOMAIN="$2"; shift 2 ;;
    --nuclei)    RUN_NUCLEI=1; shift ;;
    --light|--quick|--fast) RUN_NUCLEI=0; SCREENS=0; shift ;;
    --screens)   SCREENS=1; shift ;;
    -o|--out)    OUTBASE="$2"; shift 2 ;;
    -h|--help)   usage; exit 0 ;;
    *)           err "unknown option: $1"; usage; exit 1 ;;
  esac
done

[ -n "$DOMAIN" ] || { err "need -d <domain>"; usage; exit 1; }
scope_notice "$DOMAIN"
warn "Only test domains authorized by the program scope."

OUT="$(make_outdir "$OUTBASE" "bb-$DOMAIN")"
log "domain : $DOMAIN"
log "output : $OUT"
sum_init "$OUT" "Bug-bounty recon: $DOMAIN" "$DOMAIN"
SUBS="$OUT/subdomains.txt"
LIVE="$OUT/live.txt"
: > "$SUBS"

section "Subdomain enumeration (passive)"
if have subfinder; then
  subfinder -d "$DOMAIN" -silent 2>/dev/null >> "$SUBS"
  ok "subfinder done"
else
  warn "subfinder missing (go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest)"
fi
if have amass; then
  amass enum -passive -d "$DOMAIN" 2>/dev/null >> "$SUBS"
  ok "amass (passive) done"
else
  need amass amass
fi
have assetfinder && assetfinder --subs-only "$DOMAIN" 2>/dev/null >> "$SUBS"

if have curl; then
  curl -s --max-time 25 "https://crt.sh/?q=%25.$DOMAIN&output=json" 2>/dev/null \
    | grep -oE '"name_value":"[^"]+"' | sed 's/"name_value":"//;s/"$//' | tr '\\n' '\n' \
    | sed 's/^\*\.//' | grep -iE "\.?${DOMAIN//./\\.}\$" >> "$SUBS" && ok "crt.sh done"
fi

echo "$DOMAIN" >> "$SUBS"
sort -u "$SUBS" -o "$SUBS"
scope_filter_file "$SUBS"
note "unique subdomains discovered: $(wc -l < "$SUBS") (subdomains.txt)"
[ -s "$SUBS" ] && auto_run takeover "$DOMAIN" -l "$SUBS"

section "Probe live hosts (httpx)"
if have httpx && httpx -h 2>&1 | grep -q -- -tech-detect; then
  httpx -l "$SUBS" -silent -status-code -title -tech-detect -o "$LIVE" 2>/dev/null
  cut -d' ' -f1 "$LIVE" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' > "$OUT/live_urls.txt"
  note "live hosts: $(wc -l < "$LIVE") (live.txt / live_urls.txt)"
else
  warn "ProjectDiscovery httpx not found; falling back to curl probing"
  : > "$OUT/live_urls.txt"
  while read -r s; do
    for sch in https http; do
      code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 "$sch://$s")
      if [ "$code" != "000" ]; then
        echo "$sch://$s [$code]" >> "$LIVE"
        echo "$sch://$s" >> "$OUT/live_urls.txt"
        break
      fi
    done
  done < "$SUBS"
fi

section "Historical URL collection"
: > "$OUT/urls.txt"
have gau && gau "$DOMAIN" 2>/dev/null >> "$OUT/urls.txt"
have waybackurls && waybackurls "$DOMAIN" 2>/dev/null >> "$OUT/urls.txt"
if have katana && [ -s "$OUT/live_urls.txt" ]; then
  katana -list "$OUT/live_urls.txt" -silent 2>/dev/null >> "$OUT/urls.txt"
fi
sort -u "$OUT/urls.txt" -o "$OUT/urls.txt" 2>/dev/null
ok "collected URLs: $(wc -l < "$OUT/urls.txt" 2>/dev/null || echo 0) -> $OUT/urls.txt"
[ -s "$OUT/urls.txt" ] || warn "no URL-collection tools (gau/waybackurls/katana) installed"

section "Parameter & pattern mining"
: > "$OUT/interesting_params.txt"
if have gf && [ -s "$OUT/urls.txt" ]; then
  for pat in xss sqli ssrf redirect lfi rce idor; do
    gf "$pat" < "$OUT/urls.txt" 2>/dev/null | sed "s/^/[$pat] /"
  done >> "$OUT/interesting_params.txt"
fi

grep -aoiE 'https?://[^ ]*[?&](url|redirect|redirect_uri|next|return|returnurl|dest|destination|file|path|page|id|q|search|cmd|exec|load|template|include|document|data|feed|host|domain)=[^ &]*' \
  "$OUT/urls.txt" 2>/dev/null | sort -u >> "$OUT/interesting_params.txt"
sort -u "$OUT/interesting_params.txt" -o "$OUT/interesting_params.txt" 2>/dev/null

npar=$(grep -c . "$OUT/interesting_params.txt" 2>/dev/null)
npar=${npar:-0}
[ "$npar" -gt 0 ] && note "$npar URL(s) with injectable parameters -> interesting_params.txt"

grep -aoiE 'https?://[^ ]+\.(bak|old|sql|zip|tar\.gz|tgz|env|config|conf|ini|log|git|json|yml|yaml|pem|key)([?#]|$)' \
  "$OUT/urls.txt" 2>/dev/null | sort -u > "$OUT/juicy_urls.txt"
[ -s "$OUT/juicy_urls.txt" ] && issue "$(wc -l < "$OUT/juicy_urls.txt") historical URL(s) point at sensitive files (juicy_urls.txt)"

if [ "$RUN_NUCLEI" = "1" ] && [ -s "$OUT/live_urls.txt" ]; then
  section "nuclei"
  need nuclei nuclei && nuclei -l "$OUT/live_urls.txt" -severity low,medium,high,critical -silent -o "$OUT/nuclei.txt" 2>/dev/null
  if [ -s "$OUT/nuclei.txt" ]; then
    issue "nuclei: $(wc -l < "$OUT/nuclei.txt") finding(s) (nuclei.txt)"
    grep -iE '\[(high|critical)\]' "$OUT/nuclei.txt" | while read -r l; do
      high "nuclei: $l"
    done
  else
    ok "nuclei: no findings at chosen severities"
  fi
fi

if [ "$SCREENS" = "1" ] && have chromium && [ -s "$OUT/live_urls.txt" ]; then
  section "screenshots"
  mkdir -p "$OUT/screens"
  i=0
  while read -r u; do
    i=$((i + 1))
    safe=$(echo "$u" | tr -c 'A-Za-z0-9' '_')
    chromium --headless=new --no-sandbox --disable-gpu --hide-scrollbars --window-size=1366,1000 \
      --screenshot="$OUT/screens/$safe.png" "$u" 2>/dev/null
  done < "$OUT/live_urls.txt"
  ok "screenshots -> $OUT/screens/ ($i attempted)"
fi

section "done"
sum_finalize
ok "READ THIS FIRST -> $OUT/SUMMARY.md"
echo "  next: ./takeover.sh -l $SUBS | mine $OUT/urls.txt with gf"
