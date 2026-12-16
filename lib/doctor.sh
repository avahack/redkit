#!/usr/bin/env bash
# Check which required and optional external tools are available per module.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/common.sh"

# module | install dir | required tools | optional tools
MODULES=(
  "web|web|curl|dig whois sslscan whatweb wafw00f nuclei searchsploit msfconsole wpscan nikto feroxbuster ffuf arjun katana gau chromium"
  "net|network|nmap|searchsploit smbclient enum4linux snmpwalk nc showmount curl"
  "apk|mobile||unzip apktool aapt jadx d2j-dex2jar"
  "ios|ios|unzip python3|openssl rabin2"
  "api|api|curl|"
  "llm|llm|curl python3|"
  "wifi|wireless|airodump-ng|airmon-ng aireplay-ng aircrack-ng wash reaver bully"
  "openvas|openvas|gvm-cli|"
  "recon|bugbounty|curl|subfinder amass assetfinder httpx gau waybackurls katana nuclei chromium"
  "takeover|bugbounty|dig curl|"
  "nuclei|bugbounty|nuclei|"
  "report|.||python3 weasyprint"
  "ui|ui|python3|openssl"
  "audit|.|curl python3|nuclei sqlmap dalfox"
  "attack|attack|curl python3|sqlmap dalfox interactsh-client"
  "brute|attack|curl|hydra"
  "access|attack|curl|katana"
  "biz|attack|python3|"
  "exploit|attack|curl nmap|searchsploit msfconsole hydra nc sshpass msfvenom pwncat-cs"
  "privesc|privesc||getcap sshpass nc"
  "ctf|ctf|curl nmap|searchsploit msfconsole hydra nc"
  "ad|ad||netexec nxc crackmapexec impacket-GetUserSPNs certipy bloodhound-python bloodyAD ldapdomaindump kerbrute responder enum4linux-ng gMSADumper.py hashcat john evil-winrm ldapsearch nmap"
)

ONLY="${1:-}"
case "$ONLY" in
  -h|--help) echo "Usage: $(basename "$0") [module]"; exit 0 ;;
esac

GOBIN_DIR="$(go env GOPATH 2>/dev/null)/bin"
[ "$GOBIN_DIR" = "/bin" ] && GOBIN_DIR="$HOME/go/bin"

status() {
  if ! have "$1"; then
    if [ -x "$GOBIN_DIR/$1" ]; then
      echo "installed but not on PATH (add $GOBIN_DIR)"
    else
      echo "missing"
    fi
  elif [ "$1" = httpx ] && ! httpx -h 2>&1 | grep -q -- -tech-detect; then
    echo "wrong tool: $(command -v httpx) is Python httpx, not ProjectDiscovery httpx"
  fi
}

matched=0
for row in "${MODULES[@]}"; do
  IFS='|' read -r mod dir req opt <<< "$row"
  [ -z "$ONLY" ] || [ "$ONLY" = "$mod" ] || continue
  matched=1
  broken=0
  absent=()
  for t in $req; do
    s="$(status "$t")"
    if [ -n "$s" ]; then
      err "$mod: required $t ($s)"
      broken=1
    fi
  done
  ntotal=0
  for t in $opt; do
    ntotal=$((ntotal + 1))
    s="$(status "$t")"
    case "$s" in
      "") ;;
      missing) absent+=("$t") ;;
      *) warn "$mod: $t ($s)"; absent+=("$t") ;;
    esac
  done
  if [ "$broken" = 1 ]; then
    err "$mod: WON'T RUN (sudo ./$dir/install.sh)"
  elif [ ${#absent[@]} -eq 0 ]; then
    ok "$mod: ready"
  else
    warn "$mod: $((ntotal - ${#absent[@]}))/$ntotal optional tools; skips: ${absent[*]}"
  fi
done
[ "$matched" = 1 ] || { err "unknown module: $ONLY"; exit 1; }

[ -n "$ONLY" ] && exit 0
section "Other"
if have nuclei; then
  if [ -d "$HOME/nuclei-templates" ] || [ -d "$HOME/.local/nuclei-templates" ]; then
    ok "nuclei templates present"
  else
    warn "nuclei templates missing: nuclei -update-templates"
  fi
fi
if [ -n "${ANTHROPIC_API_KEY:-}" ]; then
  ok "AI triage available (--ai)"
else
  log "AI triage off: ANTHROPIC_API_KEY not set (optional)"
fi
if [ -n "${PENTEST_SCOPE:-}" ]; then
  if python3 -I "$TOOLKIT_ROOT/lib/scope_check.py" check "$PENTEST_SCOPE"; then
    ok "scope file valid: $PENTEST_SCOPE"
  else
    err "scope file invalid: $PENTEST_SCOPE"
  fi
else
  log "no scope file set (optional: --scope FILE or PENTEST_SCOPE)"
fi
