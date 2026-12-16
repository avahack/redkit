#!/usr/bin/env bash
set -uo pipefail
echo "[*] iOS static-analysis tools..."
sudo apt-get update -qq 2>/dev/null
sudo apt-get install -y unzip openssl radare2 2>/dev/null || echo "[!] install unzip, openssl, and radare2 manually"
echo "[*] dynamic testing requires a jailbroken device with frida/objection."
echo "[*] done; verify with: ./pentest.sh doctor ios"
