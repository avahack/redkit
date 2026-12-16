#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ../lib/installer.sh
APT="python3"
run_install
echo "[*] Start UI: ./pentest.sh ui"
echo "[*] Change password: ./pentest.sh ui --set-password"
