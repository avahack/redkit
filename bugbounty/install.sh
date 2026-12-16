#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ../lib/installer.sh
APT="amass nuclei jq"
GO="subfinder:github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
httpx:github.com/projectdiscovery/httpx/cmd/httpx@latest \
katana:github.com/projectdiscovery/katana/cmd/katana@latest \
assetfinder:github.com/tomnomnom/assetfinder@latest \
waybackurls:github.com/tomnomnom/waybackurls@latest \
gau:github.com/lc/gau/v2/cmd/gau@latest \
dalfox:github.com/hahwul/dalfox/v2@latest \
gf:github.com/tomnomnom/gf@latest \
qsreplace:github.com/tomnomnom/qsreplace@latest"
run_install
