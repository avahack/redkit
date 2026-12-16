#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ../lib/installer.sh
APT="nmap masscan hping3 tcpdump arp-scan nbtscan enum4linux smbclient snmpwalk:snmp onesixtyone rpcclient:samba-common-bin searchsploit:exploitdb nc:netcat-traditional showmount:nfs-common curl"
run_install
