#!/usr/bin/env bash
# Out-of-band collaborator (interactsh -> self-hosted DNS -> self-hosted HTTP) for blind SSRF/XXE/RCE.

_oob_lhost() {
  local ip
  ip=$(ip -4 addr show tun0 2>/dev/null | grep -oE 'inet [0-9.]+' | awk '{print $2}' | head -1)
  [ -n "$ip" ] || ip=$(ip route get 1.1.1.1 2>/dev/null | grep -oE 'src [0-9.]+' | awk '{print $2}' | head -1)
  printf '%s' "${ip:-127.0.0.1}"
}

_oob_http() {
  setsid python3 -I -c '
import http.server, socketserver, sys
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def do_GET(self):
        with open(sys.argv[2], "a") as fh:
            fh.write("HTTP " + self.headers.get("Host", "") + self.path + "\n")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")
    do_POST = do_GET
socketserver.TCPServer(("0.0.0.0", int(sys.argv[1])), H).serve_forever()
' "$1" "$2" >/dev/null 2>&1 </dev/null &
  echo $!
}

_oob_dns() {
  setsid python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", int(sys.argv[1])))
log = sys.argv[2]
while True:
    try:
        data, addr = s.recvfrom(512)
        i = 12
        labels = []
        while i < len(data) and data[i] != 0:
            l = data[i]
            labels.append(data[i + 1 : i + 1 + l].decode("latin1", "replace"))
            i += l + 1
        with open(log, "a") as fh:
            fh.write("DNS " + ".".join(labels) + " from " + addr[0] + "\n")
        try:
            s.sendto(data[:2] + b"\x81\x80" + data[4:6] + b"\x00\x00\x00\x00\x00\x00" + data[12:], addr)
        except Exception:
            pass
    except Exception:
        pass
' "$1" "$2" >/dev/null 2>&1 </dev/null &
  echo $!
}

oob_init() {
  OOB_DIR="${1:-/tmp}"
  mkdir -p "$OOB_DIR" 2>/dev/null
  OOB_LOG="$OOB_DIR/.oob.log"
  : > "$OOB_LOG"
  OOB_MODE=""
  OOB_PIDS=()

  if command -v interactsh-client >/dev/null 2>&1; then
    setsid interactsh-client -v >"$OOB_LOG" 2>&1 </dev/null &
    OOB_PIDS+=($!)
    local n
    for n in 1 2 3 4 5 6 7 8 9 10; do
      OOB_BASE=$(grep -oE '[a-z0-9]+\.(oast\.[a-z]+|interact\.sh)' "$OOB_LOG" 2>/dev/null | head -1)
      [ -n "$OOB_BASE" ] && break
      sleep 0.6
    done
    if [ -n "${OOB_BASE:-}" ]; then
      OOB_MODE=interactsh
      return 0
    fi
    kill "${OOB_PIDS[0]}" 2>/dev/null
    OOB_PIDS=()
  fi

  if [ -n "${OOB_COLLAB_DOMAIN:-}" ] && command -v python3 >/dev/null 2>&1; then
    OOB_PIDS+=("$(_oob_dns "${OOB_DNS_PORT:-53}" "$OOB_LOG")")
    OOB_BASE="$OOB_COLLAB_DOMAIN"
    OOB_MODE=dns
    sleep 0.4
    return 0
  fi

  if command -v python3 >/dev/null 2>&1; then
    local port=$(( (RANDOM % 20000) + 20000 ))
    OOB_PIDS+=("$(_oob_http "$port" "$OOB_LOG")")
    OOB_BASE="$(_oob_lhost):$port"
    OOB_MODE=http
    sleep 0.4
    return 0
  fi

  OOB_MODE=none
  return 1
}

oob_host() { printf '%s.%s' "$1" "$OOB_BASE"; }

oob_url() {
  case "$OOB_MODE" in
    http) printf 'http://%s/%s' "$OOB_BASE" "$1" ;;
    *)    printf 'http://%s.%s/%s' "$1" "$OOB_BASE" "$1" ;;
  esac
}

oob_seen() {
  case "$OOB_MODE" in
    http) grep -q "/$1" "$OOB_LOG" 2>/dev/null ;;
    *)    grep -qi "$1" "$OOB_LOG" 2>/dev/null ;;
  esac
}

oob_shutdown() {
  local p
  for p in "${OOB_PIDS[@]:-}"; do
    [ -n "$p" ] && kill "$p" 2>/dev/null
  done
}
