#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ../lib/installer.sh
APT="curl python3"
run_install
