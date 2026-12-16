#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ../lib/installer.sh
APT="gvm-cli:gvm-tools"
PIP="gvm-tools"
run_install
echo "[!] This installs gvm-cli only. Set up the GVM server separately:"
echo "    sudo apt install gvm && sudo gvm-setup && sudo gvm-check-setup"
