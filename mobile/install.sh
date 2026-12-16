#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ../lib/installer.sh
APT="apktool dex2jar jadx aapt adb unzip"
run_install
