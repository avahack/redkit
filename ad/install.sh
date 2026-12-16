#!/usr/bin/env bash
set -uo pipefail

echo "[*] AD tooling: python (pipx preferred)..."
PIPX="$(command -v pipx || true)"
pyi() {
  if [ -n "$PIPX" ]; then
    pipx install "$1" 2>/dev/null || pipx install "$1" --force 2>/dev/null
  else
    pip3 install --user "$1" 2>/dev/null
  fi
}

pyi netexec
pyi impacket
pyi certipy-ad
pyi bloodhound
pyi bloodyAD
pip3 install --user ldapdomaindump gMSADumper 2>/dev/null || true

echo "[*] AD tooling: apt..."
sudo apt-get update -qq 2>/dev/null
sudo apt-get install -y responder enum4linux-ng ldap-utils smbclient krb5-user hashcat john \
  evil-winrm nmap 2>/dev/null || echo "[!] some apt packages differ on this distro; install manually"

if ! command -v kerbrute >/dev/null 2>&1; then
  if command -v go >/dev/null 2>&1; then
    go install github.com/ropnop/kerbrute@latest 2>/dev/null \
      && echo "[+] kerbrute installed (add \$(go env GOPATH)/bin to PATH)"
  else
    echo "[!] kerbrute: install Go then run 'go install github.com/ropnop/kerbrute@latest'"
  fi
fi
echo "[*] done; verify with: ./pentest.sh doctor ad"
