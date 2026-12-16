#!/usr/bin/env bash
# Network host discovery, port/service scanning, CVE mapping, and service enumeration.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"

TARGET=""
MODE="full"
UDP=0
ENUM=1
VULN=1
OUTBASE="$TOOLKIT_ROOT/output"

usage() {
  cat <<U
Usage: $(basename "$0") -t <host|cidr> [--light|--discover] [--udp] [-o outdir]
  -t, --target    IP, hostname, or CIDR (required)
  --light         top-1000 TCP, no vuln scripts, no per-service enum
  --discover      host discovery sweep only
  --udp           also scan top-100 UDP
  --full/--vuln/--enum   enabled by default
  -o, --out       output base dir (default: $OUTBASE)
U
}

while [ $# -gt 0 ]; do
  case "$1" in
    -t|--target) TARGET="$2"; shift 2 ;;
    --light|--quick|--fast) MODE="default"; VULN=0; ENUM=0; shift ;;
    --discover)  MODE="discover"; shift ;;
    --full)      MODE="full"; shift ;;
    --udp)       UDP=1; shift ;;
    --vuln)      VULN=1; shift ;;
    --enum)      ENUM=1; shift ;;
    -o|--out)    OUTBASE="$2"; shift 2 ;;
    -h|--help)   usage; exit 0 ;;
    *)           err "unknown option: $1"; usage; exit 1 ;;
  esac
done

[ -n "$TARGET" ] || { err "need -t <host|cidr>"; usage; exit 1; }
need nmap nmap || exit 1
scope_notice "$TARGET"

if [ "$(id -u)" = 0 ]; then
  SCAN="-sS"
  OSOPT="-O"
else
  SCAN="-sT"
  OSOPT=""
  warn "not root: using TCP connect scan (-sT) without OS detection"
fi

SAFE="$(echo "$TARGET" | tr '/ :' '___')"
OUT="$(make_outdir "$OUTBASE" "net-$SAFE")"
log "target $TARGET  |  output $OUT"
sum_init "$OUT" "Network scan: $TARGET" "$TARGET"
stealth_note

case "$TARGET" in
  *[a-zA-Z]*)
    if have dig; then
      cdnhit=$({ dig +short CNAME "$TARGET"; dig +short "$TARGET"; } 2>/dev/null \
        | grep -iE 'cloudflare|akamai|fastly|cloudfront|incapsula|sucuri|edgekey|edgesuite' | head -1)
      firstip=$(dig +short "$TARGET" A 2>/dev/null | grep -E '^[0-9]' | head -1)
      case "$firstip" in
        104.1[6-9].*|104.2[0-7].*|172.6[4-9].*|172.7[0-1].*|162.158.*|198.41.*|141.101.*)
          cdnhit="${cdnhit:-cloudflare (IP range)}" ;;
      esac
      if [ -n "$cdnhit" ]; then
        high "target resolves to a CDN/WAF ($cdnhit); scan is hitting the edge, not origin (use --waf-bypass or DNS history to locate origin)"
      fi
    fi
    ;;
esac

read -r -a TIMING <<< "$(nmap_timing)"

section "Host discovery"
nmap -sn "$TARGET" -oG "$OUT/discovery.gnmap" >/dev/null 2>&1
grep -oE 'Host: [0-9.]+' "$OUT/discovery.gnmap" 2>/dev/null | awk '{print $2}' | sort -u > "$OUT/live_hosts.txt"
LIVE=$(cat "$OUT/live_hosts.txt")
nlive=$(grep -c . "$OUT/live_hosts.txt" 2>/dev/null)
nlive=${nlive:-0}
note "live hosts: $nlive"
sed 's/^/    /' "$OUT/live_hosts.txt"
if [ "$MODE" = discover ]; then
  sum_finalize
  ok "SUMMARY -> $OUT/SUMMARY.md"
  exit 0
fi

section "TCP scan ($MODE) + service/version + default NSE${OSOPT:+ + OS}"
PORTS="--top-ports 1000"
[ "$MODE" = full ] && PORTS="-p-"
# shellcheck disable=SC2086
nmap $SCAN $PORTS -sV -sC $OSOPT -Pn "${TIMING[@]}" "$TARGET" -oA "$OUT/tcp" 2>/dev/null | tee "$OUT/tcp.txt"

grep -E '^[0-9]+/tcp +open' "$OUT/tcp.nmap" 2>/dev/null | while read -r line; do
  note "open: $(echo "$line" | awk '{printf "%s %s %s", $1,$3,$4" "$5" "$6" "$7}' | sed 's/ *$//')"
done
osline=$(grep -i "OS details\|Running:" "$OUT/tcp.nmap" 2>/dev/null | head -1)
[ -n "$osline" ] && note "OS: ${osline#*: }"

section "Exploit-DB (searchsploit --nmap)"
if command -v searchsploit >/dev/null 2>&1 && [ -f "$OUT/tcp.xml" ]; then
  searchsploit --nmap "$OUT/tcp.xml" 2>/dev/null > "$OUT/exploitdb.txt"
  hits=$(grep -c '|' "$OUT/exploitdb.txt" 2>/dev/null)
  hits=${hits:-0}
  if [ "$hits" -gt 0 ]; then
    issue -t a06-component "Exploit-DB: $hits candidate exploit(s) across detected services (exploitdb.txt)"
  else
    note "Exploit-DB: no direct matches (verify version strings manually)"
  fi
else
  warn "searchsploit missing or no nmap XML; skipping"
fi

if [ "${PENTEST_ONLINE:-0}" = 1 ]; then
  section "Online CVE lookup (NVD)"
  grep -E '^[0-9]+/tcp +open ' "$OUT/tcp.nmap" 2>/dev/null \
    | sed -E 's#^[0-9]+/tcp +open +[A-Za-z0-9_.-]+ +##' \
    | grep -oE '^[A-Za-z][A-Za-z0-9._+-]+ [0-9]+\.[0-9]+(\.[0-9]+)?' | sort -u > "$OUT/.products"
  exploits_online "$OUT" "$OUT/.products"
fi

if [ "$UDP" = 1 ]; then
  section "UDP top-100"
  nmap -sU --top-ports 100 -Pn "${TIMING[@]}" "$TARGET" -oA "$OUT/udp" 2>/dev/null | tee "$OUT/udp.txt"
  grep -E '^[0-9]+/udp +open ' "$OUT/udp.nmap" 2>/dev/null | while read -r l; do
    note "open/udp: $(echo "$l" | awk '{print $1,$3}')"
  done
fi

if [ "$VULN" = 1 ]; then
  section "NSE vuln scripts + vulners CVE mapping"
  op=$(grep -E '^[0-9]+/tcp +open' "$OUT/tcp.nmap" 2>/dev/null | cut -d/ -f1 | paste -sd, -)
  vscripts="vuln"
  nmap --script-help vulners >/dev/null 2>&1 && vscripts="vuln,vulners"
  if [ -n "$op" ]; then
    nmap -sV --script "$vscripts" -p "$op" -Pn "${TIMING[@]}" "$TARGET" -oN "$OUT/vuln.txt" 2>/dev/null \
      | tee -a "$OUT/vuln_console.txt"
  fi
  grep -iE "VULNERABLE|CVE-" "$OUT/vuln.txt" 2>/dev/null | sed 's/^ *//' | sort -u | while read -r v; do
    high -t a06-component "NSE: $v"
  done
  top=$(grep -oE 'CVE-[0-9]{4}-[0-9]+[[:space:]]+[0-9]+\.[0-9]+' "$OUT/vuln.txt" 2>/dev/null | sort -k2 -gr | head -1)
  [ -n "$top" ] && note "highest-CVSS CVE from vulners: $top (vuln.txt)"
fi

if [ "$ENUM" = 1 ]; then
  OPEN="$OUT/tcp.nmap"

  if grep -qiE '21/tcp +open' "$OPEN"; then
    section "FTP"
    nmap -p21 --script "ftp-anon,ftp-syst" -Pn "$TARGET" -oN "$OUT/ftp.txt" 2>/dev/null >/dev/null
    grep -qi "Anonymous FTP login allowed" "$OUT/ftp.txt" "$OPEN" 2>/dev/null \
      && high -t a05-exposed "FTP anonymous login allowed"
  fi

  if grep -qiE '22/tcp +open' "$OPEN"; then
    section "SSH"
    nmap -p22 --script ssh2-enum-algos,ssh-auth-methods -Pn "$TARGET" -oN "$OUT/ssh.txt" 2>/dev/null >/dev/null
    grep -qiE "password" "$OUT/ssh.txt" 2>/dev/null && note "SSH accepts password auth"
  fi

  tlsports=$(grep -E '^(443|8443|993|995|465|636|989|990|5986)/tcp +open' "$OPEN" 2>/dev/null | cut -d/ -f1 | paste -sd, -)
  if [ -n "$tlsports" ]; then
    section "TLS"
    nmap -p"$tlsports" --script "ssl-cert,ssl-enum-ciphers,ssl-dh-params" -Pn "$TARGET" -oN "$OUT/tls_nse.txt" 2>/dev/null >/dev/null
    grep -qiE "SSLv2|SSLv3|TLSv1\.0|TLSv1\.1" "$OUT/tls_nse.txt" 2>/dev/null && low -t a02-weak-tls "legacy SSL/TLS offered (tls_nse.txt)"
    grep -qiE "expired|self-signed" "$OUT/tls_nse.txt" 2>/dev/null && issue -t a02-weak-tls "TLS cert expired/self-signed (tls_nse.txt)"
  fi

  if grep -qiE '139/tcp +open|445/tcp +open' "$OPEN"; then
    section "SMB"
    note "SMB open; enumerating"
    for h in $LIVE; do
      have smbclient && { echo "### $h"; smbclient -L "//$h" -N 2>/dev/null; } >> "$OUT/smb_shares.txt"
      have enum4linux && enum4linux -a "$h" > "$OUT/enum4linux_$h.txt" 2>/dev/null
      nmap -p139,445 --script "smb-vuln-*,smb-os-discovery,smb-enum-shares" -Pn "$h" -oN "$OUT/smb_nse_$h.txt" 2>/dev/null >/dev/null
      grep -qi "VULNERABLE" "$OUT/smb_nse_$h.txt" 2>/dev/null && high -t a06-component "SMB vuln on $h (smb_nse_$h.txt)"
    done
  fi

  if grep -qiE '161/udp +open' "$OUT/udp.nmap" 2>/dev/null; then
    section "SNMP"
    for h in $LIVE; do
      have snmpwalk && snmpwalk -v2c -c public "$h" 2>/dev/null | head -60 > "$OUT/snmp_$h.txt"
      [ -s "$OUT/snmp_$h.txt" ] && high -t a05-exposed "SNMP readable with community 'public' on $h"
    done
  fi

  if grep -qiE '25/tcp +open|587/tcp +open' "$OPEN"; then
    section "SMTP"
    nmap -p25,587 --script smtp-commands,smtp-enum-users -Pn "$TARGET" -oN "$OUT/smtp.txt" 2>/dev/null >/dev/null
  fi

  for hp in $(grep -E '^(80|443|8080|8443)/tcp +open' "$OPEN" 2>/dev/null | cut -d/ -f1); do
    sch=http
    { [ "$hp" = 443 ] || [ "$hp" = 8443 ]; } && sch=https
    section "HTTP :$hp"
    case "$TARGET" in
      */*)
        note "web service on :$hp; run ./pentest.sh web -t $sch://<host>:$hp" ;;
      *)
        if auto_enabled; then
          auto_run web "$sch://$TARGET:$hp" -t "$sch://$TARGET:$hp"
        else
          note "web service on :$hp; follow up: ./pentest.sh web -t $sch://$TARGET:$hp (or pass --auto)"
        fi ;;
    esac
  done

  section "Unauthenticated data services"
  for h in $LIVE; do
    if grep -qE '^6379/tcp +open' "$OPEN"; then
      r=$(printf 'INFO server\r\nQUIT\r\n' | timeout 8 nc -w5 "$h" 6379 2>/dev/null)
      printf '%s' "$r" | grep -qi "redis_version" && high -t a05-exposed "Redis on $h:6379 allows unauthenticated INFO"
    fi
    if grep -qE '^9200/tcp +open' "$OPEN" && have curl; then
      curl -s --max-time 8 "http://$h:9200/_cat/indices" 2>/dev/null | grep -qE '.' \
        && high -t a05-exposed "Elasticsearch on $h:9200 is unauthenticated (_cat/indices)"
    fi
    if grep -qE '^27017/tcp +open' "$OPEN"; then
      note "MongoDB open on $h:27017 (test unauthenticated access with mongosh)"
    fi
    if grep -qE '^11211/tcp +open' "$OPEN"; then
      s=$(printf 'stats\r\nquit\r\n' | timeout 8 nc -w5 "$h" 11211 2>/dev/null)
      printf '%s' "$s" | grep -qi "STAT " && high -t a05-exposed "memcached on $h:11211 is unauthenticated (stats responded)"
    fi
    if grep -qE '^(2049|111)/tcp +open' "$OPEN" && have showmount; then
      showmount -e "$h" 2>/dev/null | grep -qE '/' && high -t a05-exposed "NFS on $h exports shares (showmount -e)"
    fi
    if grep -qE '^873/tcp +open' "$OPEN"; then
      rs=$(printf '\n' | timeout 8 nc -w5 "$h" 873 2>/dev/null)
      printf '%s' "$rs" | grep -qiE "@RSYNCD" && note "rsync daemon on $h:873 (rsync rsync://$h/)"
    fi
    if have curl; then
      if grep -qE '^237[56]/tcp +open' "$OPEN"; then
        curl -s --max-time 8 "http://$h:2375/version" 2>/dev/null | grep -qi '"ApiVersion"' \
          && high -t a05-exposed "Docker Engine API unauthenticated on $h:2375"
      fi
      if grep -qE '^10250/tcp +open' "$OPEN"; then
        curl -sk --max-time 8 "https://$h:10250/pods" 2>/dev/null | grep -qi '"kind"' \
          && high -t a05-exposed "kubelet read API unauthenticated on $h:10250 (/pods)"
      fi
      if grep -qE '^5984/tcp +open' "$OPEN"; then
        curl -s --max-time 8 "http://$h:5984/_all_dbs" 2>/dev/null | grep -qE '^\[' \
          && high -t a05-exposed "CouchDB unauthenticated on $h:5984 (_all_dbs)"
      fi
      if grep -qE '^8080/tcp +open' "$OPEN"; then
        curl -s --max-time 8 "http://$h:8080/script" 2>/dev/null | grep -qi "Groovy\|Script Console" \
          && high -t a05-exposed "Jenkins script console reachable on $h:8080/script"
      fi
    fi
    if grep -qE '^389/tcp +open' "$OPEN" && have ldapsearch; then
      ldapsearch -x -H "ldap://$h" -s base -b "" 2>/dev/null | grep -qiE "namingContexts|defaultNamingContext" \
        && high -t a05-exposed "LDAP anonymous bind allowed on $h:389"
    fi
    if grep -qE '^5900/tcp +open' "$OPEN"; then
      vb=$(printf '' | timeout 6 nc -w5 "$h" 5900 2>/dev/null | head -c 12)
      printf '%s' "$vb" | grep -qi "RFB 003" && note "VNC open on $h:5900 (test with nmap --script vnc-info)"
    fi
  done
fi

auto_domain_followups "$TARGET"

section "done"
sum_finalize
ok "READ THIS FIRST -> $OUT/SUMMARY.md (tcp.nmap/.gnmap/.xml)"
