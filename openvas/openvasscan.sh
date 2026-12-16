#!/usr/bin/env bash
# Greenbone / OpenVAS scan driver over GMP (gvm-cli).

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"

TARGET=""
GHOST=""
URL=""
GPORT="9390"
GUSER="${GVM_USER:-}"
GPASS="${GVM_PASS:-}"
CONN="tls"
SOCK="/run/gvmd/gvmd.sock"
WAIT=0
TASKID=""
RFMT="PDF"
OUTBASE="$TOOLKIT_ROOT/output"

# OpenVAS defaults: Full and fast config, OpenVAS Default scanner, All IANA assigned TCP
CONFIG_ID="daba56c8-73ec-11df-a475-002264764cea"
SCANNER_ID="08b69003-5fc2-4037-a479-93b440211c73"
PORTLIST_ID="33d0cd82-57c6-11e1-8ed1-406186ea4fc5"

usage() {
  cat <<U
Usage: $(basename "$0") -t <target> (--url <gvm-url> | --host <h>) --user <u> --pass <p> [options]
  -t, --target     target host / IP / CIDR (required unless --task)
  --url            GVM/GSA URL (host extracted; GMP uses --port)
  --host           GVM host (alternative to --url)
  --port           GMP port (default 9390)
  --user --pass    GMP credentials (or GVM_USER/GVM_PASS)
  --conn           tls (default) | socket | ssh
  --socket         unix socket path for --conn socket (default $SOCK)
  --config         scan config UUID
  --wait           poll until finished and download report
  --format         PDF (default) | XML
  --task <id>      download report for an existing task ID
  -o, --out        output base dir
U
}

while [ $# -gt 0 ]; do
  case "$1" in
    -t|--target) TARGET="$2"; shift 2 ;;
    --url)       URL="$2"; shift 2 ;;
    --host)      GHOST="$2"; shift 2 ;;
    --port)      GPORT="$2"; shift 2 ;;
    --user)      GUSER="$2"; shift 2 ;;
    --pass)      GPASS="$2"; shift 2 ;;
    --conn)      CONN="$2"; shift 2 ;;
    --socket)    SOCK="$2"; shift 2 ;;
    --config)    CONFIG_ID="$2"; shift 2 ;;
    --wait)      WAIT=1; shift ;;
    --format)    RFMT="$2"; shift 2 ;;
    --task)      TASKID="$2"; shift 2 ;;
    -o|--out)    OUTBASE="$2"; shift 2 ;;
    -h|--help)   usage; exit 0 ;;
    *)           err "unknown option: $1"; usage; exit 1 ;;
  esac
done

command -v gvm-cli >/dev/null 2>&1 || { err "gvm-cli not found (install gvm-tools)"; exit 1; }
[ -n "$URL" ] && GHOST="$(host_of "$URL")"
[ "$CONN" = socket ] || [ -n "$GHOST" ] || { err "need --host or --url (or --conn socket)"; exit 1; }
[ -n "$GUSER" ] && [ -n "$GPASS" ] || { err "need --user/--pass (or GVM_USER/GVM_PASS)"; exit 1; }
scope_notice ${TARGET:+"$TARGET"}

SAFE="$(echo "${TARGET:-$TASKID}" | tr '/ :.' '____')"
OUT="$(make_outdir "$OUTBASE" "openvas-$SAFE")"
log "gvm $GHOST:$GPORT ($CONN) target ${TARGET:-<task $TASKID>} | output $OUT"
sum_init "$OUT" "OpenVAS scan: ${TARGET:-task $TASKID}" "${TARGET:-$TASKID}"

gmp() {
  local conn_args
  case "$CONN" in
    socket) conn_args=(socket --sockpath "$SOCK") ;;
    ssh)    conn_args=(ssh --hostname "$GHOST" --port "$GPORT") ;;
    *)      conn_args=(tls --hostname "$GHOST" --port "$GPORT") ;;
  esac
  gvm-cli --gmp-username "$GUSER" --gmp-password "$GPASS" "${conn_args[@]}" --xml "$1" 2>>"$OUT/gmp_errors.log"
}

idof() { grep -oE 'id="[0-9a-f-]{36}"' | head -1 | sed -E 's/id="|"//g'; }

section "Authenticate / version"
ver="$(gmp '<get_version/>')"
if ! echo "$ver" | grep -q 'status="200"'; then
  err "GMP auth/connection failed; see gmp_errors.log"
  cat "$OUT/gmp_errors.log" 2>/dev/null
  exit 1
fi
ok "connected: $(echo "$ver" | grep -oE '<version>[^<]+' | sed 's/<version>//')"

if [ -n "$TASKID" ]; then
  section "Fetching report for task $TASKID"
  rid=$(gmp "<get_tasks task_id=\"$TASKID\"/>" | grep -oE '<last_report>.*</last_report>' | idof)
  [ -n "$rid" ] || { err "no report found for task $TASKID"; exit 1; }
  fmt_id="c402cc3e-b531-11e1-9163-406186ea4fc5"
  [ "$RFMT" = XML ] && fmt_id="a994b278-1f62-11e1-96ac-406186ea4fc5"
  ext=$([ "$RFMT" = PDF ] && echo pdf.b64 || echo xml)
  gmp "<get_reports report_id=\"$rid\" format_id=\"$fmt_id\" details=\"1\"/>" > "$OUT/report.$ext"
  issue "OpenVAS report downloaded (task $TASKID) -> report.$ext"
  sum_finalize
  ok "SUMMARY -> $OUT/SUMMARY.md"
  exit 0
fi

section "Create target"
[ -n "$TARGET" ] || { err "need -t <target> to start a scan"; exit 1; }
tname="pentest-$(date +%s)"
tgt_resp=$(gmp "<create_target><name>$tname</name><hosts>$TARGET</hosts><port_list id=\"$PORTLIST_ID\"/></create_target>")
TID=$(echo "$tgt_resp" | idof)
[ -n "$TID" ] || { err "create_target failed: $tgt_resp"; exit 1; }
ok "target id: $TID"

section "Create task"
task_resp=$(gmp "<create_task><name>$tname</name><config id=\"$CONFIG_ID\"/><target id=\"$TID\"/><scanner id=\"$SCANNER_ID\"/></create_task>")
TASK=$(echo "$task_resp" | idof)
[ -n "$TASK" ] || { err "create_task failed: $task_resp"; exit 1; }
ok "task id: $TASK (resume with: --task $TASK)"
note "OpenVAS task created: $TASK"

section "Start scan"
start_resp=$(gmp "<start_task task_id=\"$TASK\"/>")
if echo "$start_resp" | grep -q 'status="202"'; then
  ok "scan started"
else
  warn "start_task response: $start_resp"
fi
echo "$TASK" > "$OUT/task_id.txt"

if [ "$WAIT" = 1 ]; then
  section "Waiting for completion (polling every 60s)"
  while :; do
    st=$(gmp "<get_tasks task_id=\"$TASK\"/>" | grep -oE '<status>[^<]+' | head -1 | sed 's/<status>//')
    prog=$(gmp "<get_tasks task_id=\"$TASK\"/>" | grep -oE '<progress>[^<]*' | head -1 | sed 's/<progress>//')
    echo "  status=$st progress=${prog}%"
    case "$st" in
      Done) break ;;
      Stopped|Interrupted) warn "scan $st"; break ;;
    esac
    sleep 60
  done
  rid=$(gmp "<get_tasks task_id=\"$TASK\"/>" | grep -oE '<last_report>.*</last_report>' | idof)
  if [ -n "$rid" ]; then
    gmp "<get_reports report_id=\"$rid\" format_id=\"a994b278-1f62-11e1-96ac-406186ea4fc5\" details=\"1\"/>" > "$OUT/report.xml"
    for sev in High Medium Low; do
      n=$(grep -oiE "<threat>$sev</threat>" "$OUT/report.xml" 2>/dev/null | wc -l)
      if [ "$n" -gt 0 ]; then
        case "$sev" in
          High)   high "OpenVAS: $n High finding(s) (report.xml)" ;;
          Medium) issue "OpenVAS: $n Medium finding(s)" ;;
          Low)    low "OpenVAS: $n Low finding(s)" ;;
        esac
      fi
    done
    ok "report -> $OUT/report.xml"
  fi
else
  note "scan running; fetch later with --task $TASK --host $GHOST --user $GUSER --wait"
fi

section "done"
sum_finalize
ok "READ THIS FIRST -> $OUT/SUMMARY.md"
