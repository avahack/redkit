#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ../lib/installer.sh
APT="airodump-ng:aircrack-ng reaver bully pixiewps hcxdumptool hcxpcapngtool:hcxtools"
run_install
echo "[!] A wireless adapter supporting monitor mode is required."
