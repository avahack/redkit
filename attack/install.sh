#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ../lib/installer.sh
APT="curl python3 sqlmap hydra"
GO="dalfox:github.com/hahwul/dalfox/v2@latest"
run_install
