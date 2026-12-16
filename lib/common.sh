#!/usr/bin/env bash
# Shared shell helpers sourced by toolkit modules.

if [ -t 1 ]; then
  C_RED=$'\033[0;31m'
  C_GRN=$'\033[0;32m'
  C_YEL=$'\033[0;33m'
  C_BLU=$'\033[0;34m'
  C_CYN=$'\033[0;36m'
  C_DIM=$'\033[2m'
  C_RST=$'\033[0m'
else
  C_RED=
  C_GRN=
  C_YEL=
  C_BLU=
  C_CYN=
  C_DIM=
  C_RST=
fi

log()     { printf '%s[*]%s %s\n' "$C_BLU" "$C_RST" "$*"; }
ok()      { printf '%s[+]%s %s\n' "$C_GRN" "$C_RST" "$*"; }
warn()    { printf '%s[!]%s %s\n' "$C_YEL" "$C_RST" "$*" >&2; }
err()     { printf '%s[x]%s %s\n' "$C_RED" "$C_RST" "$*" >&2; }
section() { printf '\n%s===== %s =====%s\n' "$C_CYN" "$*" "$C_RST"; }

_last_sigint=0
_on_sigint() {
  local now
  now=$(date +%s)
  if [ $(( now - _last_sigint )) -le 3 ]; then
    printf '\n%s[x]%s Aborting, writing partial results...\n' "${C_RED:-}" "${C_RST:-}"
    type sum_finalize >/dev/null 2>&1 && sum_finalize 2>/dev/null
    exit 130
  fi
  _last_sigint=$now
  printf '\n%s[!]%s Interrupt caught. Press Ctrl+C again within 3s to exit.\n' "${C_YEL:-}" "${C_RST:-}"
}
trap _on_sigint INT

have() { command -v "$1" >/dev/null 2>&1; }

need() {
  if have "$1"; then
    return 0
  fi
  warn "missing tool: $1${2:+  (install: sudo apt install $2)}"
  return 1
}

make_outdir() {
  local base="$1"
  local label="$2"
  local ts d
  ts="$(date +%Y%m%d-%H%M%S)"
  d="${base%/}/${label}-${ts}"
  mkdir -p "$d"
  # Output dirs may hold extracted tokens or creds.
  chmod 700 "${base%/}" "$d" 2>/dev/null || true
  printf '%s\n' "$d"
}

# Expand env:VAR or @/path/file so secrets stay out of `ps`.
resolve_secret() {
  local v="$1"
  local n
  case "$v" in
    env:*) n="${v#env:}"; printf '%s' "${!n:-}" ;;
    @?*)   cat "${v#@}" 2>/dev/null ;;
    *)     printf '%s' "$v" ;;
  esac
}

TOOLKIT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export TOOLKIT_ROOT

case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) [ -d "$HOME/.local/bin" ] && PATH="$PATH:$HOME/.local/bin" ;;
esac
if command -v go >/dev/null 2>&1; then
  _gb="$(go env GOPATH 2>/dev/null)/bin"
  case ":$PATH:" in
    *":$_gb:"*) ;;
    *) [ -d "$_gb" ] && PATH="$PATH:$_gb" ;;
  esac
fi
export PATH

# shellcheck disable=SC1091
source "$TOOLKIT_ROOT/lib/vulnkb.sh" 2>/dev/null || kb_lookup() { :; }
# shellcheck disable=SC1091
source "$TOOLKIT_ROOT/lib/exploitdb.sh" 2>/dev/null || { edb_search() { :; }; kb_tech_hints() { :; }; vuln_correlate() { :; }; }
# shellcheck disable=SC1091
source "$TOOLKIT_ROOT/lib/ai.sh" 2>/dev/null || ai_analyze() { :; }
# shellcheck disable=SC1091
source "$TOOLKIT_ROOT/lib/waf.sh" 2>/dev/null || { waf_check() { return 1; }; waf_bypass() { :; }; }
# shellcheck disable=SC1091
source "$TOOLKIT_ROOT/lib/online.sh" 2>/dev/null || exploits_online() { :; }
# shellcheck disable=SC1091
source "$TOOLKIT_ROOT/lib/bounty.sh" 2>/dev/null || bounty_report() { :; }

# shellcheck disable=SC1091
[ -f "$HOME/.pentestrc" ] && source "$HOME/.pentestrc"
# shellcheck disable=SC1091
[ -f "$TOOLKIT_ROOT/.pentestrc" ] && source "$TOOLKIT_ROOT/.pentestrc"

STEALTH="${PENTEST_STEALTH:-0}"
UA_POOL=(
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15"
  "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0"
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1"
)
rand_ua() { echo "${UA_POOL[$((RANDOM % ${#UA_POOL[@]}))]}"; }
jitter() { [ "$STEALTH" = "1" ] && sleep "$(awk 'BEGIN{srand();printf "%.1f",1+rand()*2}')" 2>/dev/null || true; }
nmap_timing() {
  if [ "$STEALTH" = "1" ]; then
    echo "-T2 --scan-delay 250ms --max-retries 1 --max-rate 50"
  else
    echo "-T4"
  fi
}
stealth_note() { [ "$STEALTH" = "1" ] && note "STEALTH mode ON (slow timing, UA rotation, request jitter)"; }

scope_notice() {
  [ "${PENTEST_ACK:-0}" = "1" ] || warn "Only scan assets you are authorized to test. Set PENTEST_ACK=1 to hide this."
  [ -n "${PENTEST_SCOPE:-}" ] || return 0
  if python3 -I "$TOOLKIT_ROOT/lib/scope_check.py" check "$PENTEST_SCOPE" "$@"; then
    ok "scope enforced ($PENTEST_SCOPE)${*:+ (in scope: $*)}"
  else
    err "OUT OF SCOPE: refusing to run (scope file: $PENTEST_SCOPE)"
    exit 3
  fi
}

scope_allows() {
  [ -n "${PENTEST_SCOPE:-}" ] || return 0
  python3 -I "$TOOLKIT_ROOT/lib/scope_check.py" check "$PENTEST_SCOPE" "$1" 2>/dev/null
}

scope_filter_file() {
  [ -n "${PENTEST_SCOPE:-}" ] || return 0
  local tmp="$1.scope"
  local dropped="$1.out-of-scope"
  if ! python3 -I "$TOOLKIT_ROOT/lib/scope_check.py" filter "$PENTEST_SCOPE" "$1" > "$tmp" 2> "$dropped"; then
    rm -f "$tmp"
    : > "$1"
    err "scope filter failed; emptied $1 rather than scan unchecked targets"
    return 1
  fi
  mv "$tmp" "$1"
  if [ -s "$dropped" ]; then
    note "scope: dropped $(wc -l < "$dropped") out-of-scope target(s) ($(basename "$dropped"))"
  else
    rm -f "$dropped"
  fi
}

sum_init() {
  SUM_OUT="$1"
  SUM_TITLE="$2"
  SUM_TARGET="${3:-}"
  SUM_FINDINGS="$SUM_OUT/.findings"
  : > "$SUM_FINDINGS"
  SUM_START=$(date +%s)
  export SUM_OUT SUM_TITLE SUM_TARGET SUM_FINDINGS SUM_START
  printf '\n%s┌─[ %s ]%s\n' "${C_CYN:-}" "$SUM_TITLE" "${C_RST:-}"
  printf '%s│%s  target : %s\n' "${C_CYN:-}" "${C_RST:-}" "${SUM_TARGET:-n/a}"
  printf '%s│%s  started: %s\n' "${C_CYN:-}" "${C_RST:-}" "$(date '+%H:%M:%S')"
  printf '%s└─%s output : %s\n' "${C_CYN:-}" "${C_RST:-}" "$SUM_OUT"
}

_rec() {
  [ -n "${SUM_FINDINGS:-}" ] || return 0
  local sev="$1"
  local tag="$2"
  local msg="$3"
  if [ -n "$tag" ]; then
    printf '%s\t%s\t%s\n' "$sev" "$msg" "$tag" >> "$SUM_FINDINGS"
  else
    printf '%s\t%s\n' "$sev" "$msg" >> "$SUM_FINDINGS"
  fi
}

# Parse optional "-t <tag>" and leave TAG and MSG set in the caller's dynamic scope.
_tagopt() {
  TAG=""
  if [ "${1:-}" = "-t" ]; then
    TAG="$2"
    shift 2
  fi
  MSG="$*"
}

crit()  { local TAG MSG; _tagopt "$@"; err  "$MSG"; _rec CRIT "$TAG" "$MSG"; }
high()  { local TAG MSG; _tagopt "$@"; err  "$MSG"; _rec HIGH "$TAG" "$MSG"; }
issue() { local TAG MSG; _tagopt "$@"; warn "$MSG"; _rec MED  "$TAG" "$MSG"; }
low()   { local TAG MSG; _tagopt "$@"; warn "$MSG"; _rec LOW  "$TAG" "$MSG"; }
note()  { local TAG MSG; _tagopt "$@"; log  "$MSG"; _rec INFO "$TAG" "$MSG"; }
good()  { local TAG MSG; _tagopt "$@"; ok   "$MSG"; _rec GOOD "$TAG" "$MSG"; }

sum_finalize() {
  [ -n "${SUM_OUT:-}" ] || return 0
  local md="$SUM_OUT/SUMMARY.md"
  local f sev n
  {
    echo "# ${SUM_TITLE:-Scan summary}"
    echo
    echo "- **Target:** ${SUM_TARGET:-n/a}"
    echo "- **When:** $(date '+%Y-%m-%d %H:%M:%S %Z')"
    echo "- **Output dir:** \`$SUM_OUT\`"
    [ -n "${PENTEST_SCOPE:-}" ] && echo "- **Scope file:** \`$PENTEST_SCOPE\`"
    echo
    echo "## Findings"
    if [ -s "${SUM_FINDINGS:-/dev/null}" ]; then
      printf '%s\n' "$(awk -F'\t' '{c[$1]++} END{for(s in c) printf "%s:%d  ",s,c[s]}' "$SUM_FINDINGS")"
      echo
      for sev in CRIT HIGH MED LOW INFO GOOD; do
        n=$(awk -F'\t' -v s="$sev" '$1==s' "$SUM_FINDINGS" | wc -l)
        [ "$n" -eq 0 ] && continue
        case "$sev" in
          CRIT) echo "### Critical" ;;
          HIGH) echo "### High" ;;
          MED)  echo "### Medium" ;;
          LOW)  echo "### Low" ;;
          INFO) echo "### Informational / interesting" ;;
          GOOD) echo "### Strengths" ;;
        esac
        while IFS=$'\t' read -r fsev fmsg ftag; do
          [ "$fsev" = "$sev" ] || continue
          echo "- $fmsg"
          kb_lookup "$fmsg"
        done < "$SUM_FINDINGS"
        echo
      done
    else
      echo "_No flagged findings; review raw output below._"
      echo
    fi
    echo "## Raw output files"
    for f in "$SUM_OUT"/* "$SUM_OUT"/*/; do
      [ -e "$f" ] || continue
      case "$f" in
        */SUMMARY.md|*/.findings) continue ;;
      esac
      n=$(basename "$f")
      if [ -d "$f" ]; then
        echo "- \`$n/\` ($(find "$f" -type f | wc -l) files)"
      else
        echo "- \`$n\` ($(wc -l < "$f" 2>/dev/null || echo 0) lines)"
      fi
    done
  } > "$md"

  if bounty_report "$SUM_FINDINGS" "$SUM_OUT/BOUNTY_REPORT.md" "$SUM_TITLE" "$SUM_TARGET" 2>/dev/null \
    && [ -f "$SUM_OUT/BOUNTY_REPORT.md" ]; then
    log "bug-bounty report -> BOUNTY_REPORT.md"
  fi

  ai_analyze "$md" "$SUM_OUT/AI_ANALYSIS.md" \
    "$SUM_OUT/headers.txt" "$SUM_OUT/js_versions.txt" "$SUM_OUT/vuln_correlation.txt" \
    "$SUM_OUT/nuclei.txt" "$SUM_OUT/tcp.nmap" "$SUM_OUT/paths.txt" 2>/dev/null

  if command -v notify-send >/dev/null 2>&1; then
    local nf
    nf=$(wc -l < "${SUM_FINDINGS:-/dev/null}" 2>/dev/null || echo 0)
    notify-send "pentest: ${SUM_TITLE:-scan} done" "${nf} findings | ${SUM_OUT}" 2>/dev/null || true
  fi

  local nC nH nM nL nI el top ff="${SUM_FINDINGS:-/dev/null}"
  nC=$(awk -F'\t' '$1=="CRIT"' "$ff" 2>/dev/null | wc -l)
  nH=$(awk -F'\t' '$1=="HIGH"' "$ff" 2>/dev/null | wc -l)
  nM=$(awk -F'\t' '$1=="MED"'  "$ff" 2>/dev/null | wc -l)
  nL=$(awk -F'\t' '$1=="LOW"'  "$ff" 2>/dev/null | wc -l)
  nI=$(awk -F'\t' '$1=="INFO"' "$ff" 2>/dev/null | wc -l)
  el=$(( $(date +%s) - ${SUM_START:-$(date +%s)} ))
  printf '\n%s──────────────── scan complete ────────────────%s\n' "${C_CYN:-}" "${C_RST:-}"
  printf '  elapsed : %dm %02ds\n' $((el/60)) $((el%60))
  printf '  findings: %sCRIT %d%s  %sHIGH %d%s  %sMED %d%s  %sLOW %d%s  %sINFO %d%s\n' \
    "${C_RED:-}" "$nC" "${C_RST:-}" "${C_RED:-}" "$nH" "${C_RST:-}" "${C_YEL:-}" "$nM" "${C_RST:-}" \
    "${C_BLU:-}" "$nL" "${C_RST:-}" "${C_DIM:-}" "$nI" "${C_RST:-}"
  for s in CRIT HIGH MED LOW; do
    top=$(awk -F'\t' -v s="$s" '$1==s{print $2; exit}' "$ff" 2>/dev/null)
    if [ -n "$top" ]; then
      printf '  %stop     : %s%s\n' "${C_RED:-}" "$top" "${C_RST:-}"
      break
    fi
  done
  printf '  %sREAD    : %s%s\n' "${C_GRN:-}" "$md" "${C_RST:-}"
  [ -f "$SUM_OUT/AI_ANALYSIS.md" ] && printf '  AI      : %s\n' "$SUM_OUT/AI_ANALYSIS.md"
  printf '%s────────────────────────────────────────────────%s\n' "${C_CYN:-}" "${C_RST:-}"
}

host_of() {
  local t="$1"
  t="${t#http://}"
  t="${t#https://}"
  t="${t%%/*}"
  t="${t%%:*}"
  printf '%s\n' "$t"
}

url_of() {
  case "$1" in
    http://*|https://*) printf '%s\n' "$1" ;;
    *) printf 'https://%s\n' "$1" ;;
  esac
}

declare -gA TAKEOVER_FP=(
  [github.io]="There isn't a GitHub Pages site here"
  [herokuapp]="No such app"
  [herokudns]="No such app"
  [s3.amazonaws]="NoSuchBucket"
  [s3-website]="NoSuchBucket"
  [cloudfront.net]="Bad request"
  [azurewebsites]="404 Web Site not found"
  [cloudapp.net]="404 Web Site not found"
  [trafficmanager.net]="404 Web Site not found"
  [blob.core.windows.net]="The specified bucket does not exist"
  [fastly]="Fastly error: unknown domain"
  [pantheonsite]="The gods are wise"
  [surge.sh]="project not found"
  [bitbucket.io]="Repository not found"
  [ghost.io]="Domain error"
  [wpengine]="is not configured"
  [zendesk.com]="Help Center Closed"
  [readthedocs]="unknown to Read the Docs"
  [unbouncepages]="The requested URL was not found"
  [netlify]="Not Found - Request ID"
  [tilda]="Please renew your subscription"
  [wordpress.com]="Do you want to register"
  [tumblr.com]="Whatever you were looking for doesn't currently exist"
  [helpscoutdocs]="No settings were found for this company"
  [cargocollective]="If you're moving your domain away"
  [smartling]="Domain is not configured"
  [brightcove]="<p class=\"bc-gallery-error-code\">Error Code: 404"
  [desk.com]="Please try again or try Desk.com free"
  [teamwork.com]="Oops - We didn't find your site"
  [intercom]="Uh oh. That page doesn't exist"
  [launchrock]="It looks like you may have taken a wrong turn"
  [statuspage.io]="You are being redirected"
)

takeover_check_host() {
  local host="$1"
  local cfile="${2:-}"
  local cname body svc rc=1
  have dig || { warn "dig not installed; cannot check subdomain takeover for $host"; return 1; }

  local tk_py="$TOOLKIT_ROOT/lib/takeover_fp.py"
  local tk_db="$TOOLKIT_ROOT/lib/data/takeover_fingerprints.json"
  if have python3 && [ -f "$tk_py" ] && [ -f "$tk_db" ]; then
    local tk_out
    tk_out=$(python3 -I "$tk_py" check "$host" ${cfile:+"$cfile"} 2>/dev/null)
    rc=$?
    if [ -n "$tk_out" ]; then
      while IFS=$'\t' read -r sev tag msg; do
        [ -n "$msg" ] || continue
        case "$sev" in
          HIGH) high -t "${tag:-a05-takeover}" "$msg" ;;
          MED)  issue -t "${tag:-a05-takeover}" "$msg" ;;
          LOW)  low -t "${tag:-a05-takeover}" "$msg" ;;
          *)    note "$msg" ;;
        esac
      done <<< "$tk_out"
    fi
    return $rc
  fi

  cname=$(dig +short CNAME "$host" 2>/dev/null | sed 's/\.$//' | head -1)
  [ -n "$cname" ] || return 1

  if dig "$cname" 2>/dev/null | grep -q 'status: NXDOMAIN'; then
    [ -n "$cfile" ] && echo "$host -> $cname (NXDOMAIN)" >> "$cfile"
    high -t a05-takeover "subdomain takeover candidate: $host -> $cname returns NXDOMAIN (dangling CNAME)"
    return 0
  fi

  for svc in "${!TAKEOVER_FP[@]}"; do
    case "$cname" in
      *"$svc"*)
        body=$(curl -sk --max-time 10 "http://$host" 2>/dev/null)
        if printf '%s' "$body" | grep -qiF "${TAKEOVER_FP[$svc]}"; then
          [ -n "$cfile" ] && echo "$host -> $cname ($svc)" >> "$cfile"
          high -t a05-takeover "subdomain takeover candidate: $host -> $cname ($svc) matched unclaimed-service fingerprint"
          rc=0
        else
          low -t a05-takeover "dangling CNAME: $host -> $cname ($svc); verify backing resource is claimed"
          rc=0
        fi
        return $rc
        ;;
    esac
  done
  return 1
}

PENTEST_AUTO="${PENTEST_AUTO:-0}"
PENTEST_AUTO_DEPTH="${PENTEST_AUTO_DEPTH:-0}"
PENTEST_AUTO_MAXDEPTH="${PENTEST_AUTO_MAXDEPTH:-3}"
auto_enabled() { [ "${PENTEST_AUTO:-0}" = "1" ]; }

_is_domain() {
  local h="$1"
  case "$h" in */*|*:*|localhost) return 1 ;; esac
  case "$h" in *[!0-9.]*) : ;; *) return 1 ;; esac
  case "$h" in *.*) return 0 ;; *) return 1 ;; esac
}

auto_run() {
  auto_enabled || return 0
  local mod="$1"
  local tgt="$2"
  shift 2
  if [ "${PENTEST_AUTO_DEPTH:-0}" -ge "${PENTEST_AUTO_MAXDEPTH:-3}" ]; then
    note "auto: max chain depth (${PENTEST_AUTO_MAXDEPTH}) reached; run '$mod $*' manually"
    return 0
  fi
  scope_allows "$tgt" || { note "auto: $tgt out of scope; skipping $mod"; return 0; }
  [ -n "${PENTEST_AUTO_LEDGER:-}" ] || PENTEST_AUTO_LEDGER="$(mktemp "${TMPDIR:-/tmp}/pentest-auto-XXXXXX")"
  local key="$mod|$*"
  grep -qxF "$key" "$PENTEST_AUTO_LEDGER" 2>/dev/null && return 0
  printf '%s\n' "$key" >> "$PENTEST_AUTO_LEDGER"
  section "AUTO-CHAIN -> $mod $*"
  note "auto-continuing into '$mod' (pass --no-auto to disable)"
  PENTEST_AUTO=1 \
  PENTEST_AUTO_DEPTH="$(( ${PENTEST_AUTO_DEPTH:-0} + 1 ))" \
  PENTEST_AUTO_LEDGER="$PENTEST_AUTO_LEDGER" \
    "$TOOLKIT_ROOT/pentest.sh" "$mod" "$@" </dev/null || warn "auto: '$mod $*' exited non-zero"
}

auto_domain_followups() {
  auto_enabled || return 0
  [ "${PENTEST_AUTO_DEPTH:-0}" = "0" ] || return 0
  local host="${1#www.}"
  _is_domain "$host" || return 0
  auto_run recon "$host" -d "$host"
}
