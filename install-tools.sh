#!/usr/bin/env bash
# Idempotent installer for external scanner dependencies.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/lib/common.sh"

have_all=1

APT=(
  nmap masscan whatweb nikto wafw00f sslscan sslyze wpscan amass gobuster ffuf feroxbuster
  dnsutils whois smbclient enum4linux snmp onesixtyone nbtscan exploitdb
  apktool dex2jar jadx aapt chromium jq unzip
  aircrack-ng reaver bully hcxtools gvm-tools
  hydra sqlmap metasploit-framework netcat-traditional sshpass libcap2-bin ldap-utils
)

section "apt packages"
missing_apt=()
for p in "${APT[@]}"; do
  bin="$p"
  case "$p" in
    dnsutils)            bin=dig ;;
    snmp)                bin=snmpwalk ;;
    dex2jar)             bin=d2j-dex2jar ;;
    exploitdb)           bin=searchsploit ;;
    aircrack-ng)         bin=airodump-ng ;;
    hcxtools)            bin=hcxpcapngtool ;;
    gvm-tools)           bin=gvm-cli ;;
    metasploit-framework) bin=msfconsole ;;
    netcat-traditional)  bin=nc ;;
    libcap2-bin)         bin=getcap ;;
    ldap-utils)          bin=ldapsearch ;;
  esac
  have "$bin" || missing_apt+=("$p")
done

if [ ${#missing_apt[@]} -gt 0 ]; then
  warn "installing: ${missing_apt[*]}"
  sudo apt-get update -qq && sudo apt-get install -y "${missing_apt[@]}" \
    || warn "some apt packages failed (names may differ on this distro)"
else
  ok "all apt tools present"
fi

section "Go recon tools"
if have go; then
  export PATH="$PATH:$(go env GOPATH)/bin"
  declare -A GO=(
    [subfinder]="github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    [httpx]="github.com/projectdiscovery/httpx/cmd/httpx@latest"
    [nuclei]="github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    [katana]="github.com/projectdiscovery/katana/cmd/katana@latest"
    [dnsx]="github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
    [assetfinder]="github.com/tomnomnom/assetfinder@latest"
    [waybackurls]="github.com/tomnomnom/waybackurls@latest"
    [gau]="github.com/lc/gau/v2/cmd/gau@latest"
    [qsreplace]="github.com/tomnomnom/qsreplace@latest"
    [gf]="github.com/tomnomnom/gf@latest"
    [dalfox]="github.com/hahwul/dalfox/v2@latest"
    [interactsh-client]="github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"
  )
  for b in "${!GO[@]}"; do
    if have "$b"; then
      ok "$b present"
    else
      warn "go install $b..."
      if go install "${GO[$b]}" 2>/dev/null; then
        ok "installed $b"
      else
        warn "failed: $b"
        have_all=0
      fi
    fi
  done
  warn "add Go bins to PATH if needed: export PATH=\$PATH:\$(go env GOPATH)/bin"
else
  warn "Go not installed; skipping Go recon tools (sudo apt install golang-go)"
  have_all=0
fi

section "pipx tools"
pyinstall() {
  local pkg="$1"
  local bin="${2:-$1}"
  have "$bin" && { ok "$pkg present"; return; }
  if have pipx; then
    pipx install "$pkg" >/dev/null 2>&1 && ok "$pkg" || warn "$pkg install failed (optional)"
  elif have pip3; then
    (pip3 install --user "$pkg" >/dev/null 2>&1 \
      || pip3 install --user --break-system-packages "$pkg" >/dev/null 2>&1) \
      && ok "$pkg" || warn "$pkg install failed"
  fi
}

if ! have pipx; then
  warn "pipx missing, installing it"
  sudo apt-get install -y pipx 2>/dev/null
  pipx ensurepath 2>/dev/null
fi
pyinstall arjun
pyinstall pwncat-cs pwncat-cs
command -v pipx >/dev/null 2>&1 && pipx ensurepath >/dev/null 2>&1
warn "if a pipx tool isn't found, open a new shell (or export PATH=\$PATH:\$HOME/.local/bin)"

if have nuclei; then
  section "nuclei templates"
  nuclei -update-templates -silent 2>/dev/null && ok "templates updated"
fi

section "done"
if [ "$have_all" = 1 ]; then
  ok "toolkit fully provisioned"
else
  warn "some optional tools missing; modules will skip unavailable steps"
fi
