#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ../lib/installer.sh
APT="whatweb nikto wafw00f sslscan sslyze wpscan nuclei ffuf feroxbuster gobuster chromium searchsploit:exploitdb dig:dnsutils whois jq"
GO="httpx:github.com/projectdiscovery/httpx/cmd/httpx@latest katana:github.com/projectdiscovery/katana/cmd/katana@latest"
PIP="arjun"
run_install
