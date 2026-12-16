#!/usr/bin/env bash
# Wi-Fi recon and WPA handshake capture wrapper (aircrack-ng suite).

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"

IFACE=""
ACTION="scan"
SECS=30
BSSID=""
CH=""
DEAUTH=0
OUTBASE="$TOOLKIT_ROOT/output"

usage() {
  cat <<U
Usage: sudo $(basename "$0") -i <iface> [--monitor|--scan|--wps|--handshake] [options]
  -i, --iface      wireless interface (required)
  --monitor        enable monitor mode (airmon-ng)
  --scan           survey nearby APs & clients (default)
  --wps            list WPS-enabled APs (wash)
  --handshake      capture WPA(2) handshake (needs -b and -c)
  -b, --bssid      target AP BSSID
  -c, --channel    target channel
  -s, --seconds    scan duration (default $SECS)
  --deauth         send deauth frames to speed handshake capture (disruptive)
  -o, --out        output base dir
U
}

while [ $# -gt 0 ]; do
  case "$1" in
    -i|--iface)   IFACE="$2"; shift 2 ;;
    --monitor)    ACTION="monitor"; shift ;;
    --scan)       ACTION="scan"; shift ;;
    --wps)        ACTION="wps"; shift ;;
    --handshake)  ACTION="handshake"; shift ;;
    -b|--bssid)   BSSID="$2"; shift 2 ;;
    -c|--channel) CH="$2"; shift 2 ;;
    -s|--seconds) SECS="$2"; shift 2 ;;
    --deauth)     DEAUTH=1; shift ;;
    -o|--out)     OUTBASE="$2"; shift 2 ;;
    -h|--help)    usage; exit 0 ;;
    *)            err "unknown option: $1"; usage; exit 1 ;;
  esac
done

[ -n "$IFACE" ] || { err "need -i <iface>"; usage; exit 1; }
[ "$(id -u)" = 0 ] || { err "wireless ops need root (run with sudo)"; exit 1; }
need airodump-ng aircrack-ng || { err "install aircrack-ng: sudo apt install aircrack-ng"; exit 1; }
scope_notice

OUT="$(make_outdir "$OUTBASE" "wifi-$IFACE")"
log "iface $IFACE  |  action $ACTION  |  output $OUT"
sum_init "$OUT" "Wi-Fi $ACTION: $IFACE" "$IFACE"

case "$ACTION" in
  monitor)
    section "Enabling monitor mode"
    airmon-ng check kill >/dev/null 2>&1
    airmon-ng start "$IFACE" | tee "$OUT/monitor.txt"
    note "monitor mode enabled; re-run with the *mon interface and --scan"
    ;;
  scan)
    section "Surveying for ${SECS}s"
    timeout "$SECS" airodump-ng --write "$OUT/survey" --output-format csv "$IFACE" >/dev/null 2>&1 || true
    csv=$(ls -t "$OUT"/survey-*.csv 2>/dev/null | head -1)
    if [ -n "$csv" ]; then
      # AP rows appear before the "Station MAC" section header.
      awk 'BEGIN{ap=1} /Station MAC/{ap=0} ap' "$csv" \
        | tail -n +2 \
        | awk -F, 'NF>13 && $1 ~ /:/{printf "  %s ch%s %s  %s\n",$1,$4,$6,$14}' \
        | tee "$OUT/aps.txt"
      grep -i "OPN" "$csv" 2>/dev/null | awk -F, '$1 ~ /:/{print $1 $14}' | grep -qi . \
        && issue "OPEN (no encryption) network present; traffic is cleartext (aps.txt)"
      grep -i "WEP" "$csv" 2>/dev/null | grep -q WEP \
        && high "WEP network present; trivially crackable (aircrack-ng)"
      note "WPA/WPA2 networks: capture a handshake (--handshake) then crack offline."
    else
      warn "no results; ensure interface is in monitor mode (--monitor)"
    fi
    ;;
  wps)
    section "WPS survey (wash)"
    if need wash reaver; then
      timeout "$SECS" wash -i "$IFACE" 2>/dev/null | tee "$OUT/wps.txt"
      grep -qiE "yes" "$OUT/wps.txt" && issue "WPS-enabled AP(s) found; test Pixie-Dust / PIN brute (reaver, bully)"
    fi
    ;;
  handshake)
    [ -n "$BSSID" ] && [ -n "$CH" ] || { err "handshake mode needs -b <BSSID> and -c <channel>"; exit 1; }
    section "Capturing handshake for $BSSID on ch $CH"
    timeout "$SECS" airodump-ng -c "$CH" --bssid "$BSSID" -w "$OUT/hs" "$IFACE" >/dev/null 2>&1 &
    AP=$!
    if [ "$DEAUTH" = 1 ]; then
      warn "sending deauth frames (disruptive); authorized networks only"
      sleep 5
      aireplay-ng --deauth 5 -a "$BSSID" "$IFACE" >/dev/null 2>&1 || true
    fi
    wait $AP 2>/dev/null || true
    cap=$(ls -t "$OUT"/hs-*.cap 2>/dev/null | head -1)
    if [ -n "$cap" ] && aircrack-ng "$cap" 2>/dev/null | grep -qi "1 handshake"; then
      issue "WPA handshake captured ($cap); crack with aircrack-ng or hashcat -m 22000"
    else
      note "no handshake yet; retry with a connected client or add --deauth"
    fi
    ;;
esac

section "done"
sum_finalize
ok "READ THIS FIRST -> $OUT/SUMMARY.md"
