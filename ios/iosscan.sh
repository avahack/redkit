#!/usr/bin/env bash
# Static analysis for iOS .ipa archives.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"

IPA=""
OUTBASE="$TOOLKIT_ROOT/output"

usage() {
  cat <<U
Usage: $(basename "$0") -t <app.ipa> [-o outdir]
  -t, --target   path to the .ipa file (required)
  -o, --out      output base dir (default: $OUTBASE)
U
}

while [ $# -gt 0 ]; do
  case "$1" in
    -t|--target) IPA="$2"; shift 2 ;;
    -o|--out)    OUTBASE="$2"; shift 2 ;;
    -h|--help)   usage; exit 0 ;;
    *)           err "unknown option: $1"; usage; exit 1 ;;
  esac
done

[ -n "$IPA" ] || { err "need -t <app.ipa>"; usage; exit 1; }
[ -f "$IPA" ] || { err "file not found: $IPA"; exit 1; }
scope_notice

BASE="$(basename "${IPA%.ipa}")"
OUT="$(make_outdir "$OUTBASE" "ios-$BASE")"
log "ipa    : $IPA"
log "output : $OUT"
sum_init "$OUT" "iOS static analysis: $BASE" "$IPA"

rec_line() {
  local sev="$1" tag="$2" msg="$3"
  case "$sev" in
    CRIT) [ -n "$tag" ] && crit -t "$tag" "$msg" || crit "$msg" ;;
    HIGH) [ -n "$tag" ] && high -t "$tag" "$msg" || high "$msg" ;;
    MED)  [ -n "$tag" ] && issue -t "$tag" "$msg" || issue "$msg" ;;
    LOW)  [ -n "$tag" ] && low -t "$tag" "$msg" || low "$msg" ;;
    GOOD) good "$msg" ;;
    *)    note "$msg" ;;
  esac
}

rec_stream() {
  while IFS=$'\t' read -r s t m; do
    [ -n "$s" ] && rec_line "$s" "$t" "$m"
  done
}

section "Unpack"
WORK="$OUT/extract"
mkdir -p "$WORK"
unzip -o -q "$IPA" -d "$WORK" 2>/dev/null || { err "could not unzip .ipa"; sum_finalize; exit 1; }
APP="$(find "$WORK/Payload" -maxdepth 1 -name '*.app' -type d 2>/dev/null | head -1)"
[ -n "$APP" ] || { err "no Payload/*.app in archive"; sum_finalize; exit 1; }
ok "app bundle: $(basename "$APP")"

PLIST="$APP/Info.plist"
EXE="$(python3 -I -c 'import plistlib,sys; print(plistlib.load(open(sys.argv[1],"rb")).get("CFBundleExecutable",""))' "$PLIST" 2>/dev/null)"
BIN="$APP/$EXE"
[ -f "$BIN" ] || BIN="$(find "$APP" -maxdepth 1 -type f -perm -u+x ! -name '*.*' 2>/dev/null | head -1)"

section "Info.plist, App Transport Security & URL schemes"
PROV="$APP/embedded.mobileprovision"
ENT=""
if [ -f "$PROV" ] && have openssl; then
  { openssl smime -inform DER -verify -noverify -in "$PROV" 2>/dev/null \
    || openssl cms -inform DER -verify -noverify -in "$PROV" 2>/dev/null; } > "$OUT/provision.plist"
  if [ -s "$OUT/provision.plist" ]; then
    python3 -I -c '
import plistlib, sys
with open(sys.argv[1], "rb") as fh:
    ent = plistlib.load(fh).get("Entitlements", {})
with open(sys.argv[2], "wb") as out:
    plistlib.dump(ent, out)
' "$OUT/provision.plist" "$OUT/entitlements.plist" 2>/dev/null && ENT="$OUT/entitlements.plist"

    python3 -I -c '
import plistlib, sys
with open(sys.argv[1], "rb") as fh:
    p = plistlib.load(fh)
print("INFO\t\tprovisioning: team=%s  expires=%s" % (p.get("TeamName", "?"), p.get("ExpirationDate", "?")))
d = p.get("ProvisionedDevices")
if d:
    print("MED\t\tad-hoc/development provisioning profile embedded (%d device UDID(s) listed)" % len(d))
' "$OUT/provision.plist" 2>/dev/null | rec_stream
  fi
fi

[ -f "$PLIST" ] && python3 -I "$TOOLKIT_ROOT/lib/plist_analyze.py" "$PLIST" ${ENT:+"$ENT"} 2>/dev/null | rec_stream
python3 -I -c '
import json, plistlib, sys
with open(sys.argv[1], "rb") as fh:
    print(json.dumps(plistlib.load(fh), default=str, indent=2))
' "$PLIST" > "$OUT/Info.plist.json" 2>/dev/null

section "Mach-O binary hardening"
ENCRYPTED=0
if [ -n "${BIN:-}" ] && [ -f "$BIN" ] && have rabin2; then
  rabin2 -I "$BIN" 2>/dev/null | tee "$OUT/macho_info.txt" \
    | grep -iE 'arch|bits|canary|pic|nx|crypto|stripped|lang|static' | sed 's/^/    /'
  grep -qiE '^pic +false'    "$OUT/macho_info.txt" && high "binary is not position-independent (no PIE/ASLR)"
  grep -qiE '^canary +false' "$OUT/macho_info.txt" && issue "no stack canaries (-fstack-protector)"
  grep -qiE '^nx +false'     "$OUT/macho_info.txt" && issue "NX/DEP not set on binary"
  if grep -qiE '^crypto +true' "$OUT/macho_info.txt"; then
    ENCRYPTED=1
    note "binary is FairPlay encrypted (cryptid set); decrypt on jailbroken device for full static analysis"
  fi
  rabin2 -s "$BIN" 2>/dev/null | grep -qiE 'objc_release|objc_retainAutorelease' \
    || low "no ARC indicators (objc_release); check manual ObjC memory management"
else
  [ -z "${BIN:-}" ] && warn "could not locate Mach-O executable"
  have rabin2 || warn "rabin2 (radare2) not installed; skipping Mach-O checks"
fi

section "Hard-coded secrets, keys & endpoints"
SRC="$WORK"
grep -rhoaE 'https?://[A-Za-z0-9._~:/?#@!$&+-]+' "$SRC" 2>/dev/null \
  | grep -viE 'apple.com|w3.org|schema|localhost' | sort -u | head -80 > "$OUT/urls.txt"
[ -s "$OUT/urls.txt" ] && note "$(wc -l < "$OUT/urls.txt") endpoint(s) extracted (urls.txt)"

grep -rhoaE '(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|ya29\.[0-9A-Za-z_-]+|xox[baprs]-[0-9A-Za-z-]{10,}|sk_live_[0-9A-Za-z]{16,}|ghp_[0-9A-Za-z]{36}|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}|(api[_-]?key|secret|password|token)["'"'"' :=]{1,4}[A-Za-z0-9/_+-]{8,})' "$SRC" 2>/dev/null \
  | sort -u | head -60 > "$OUT/secrets.txt"
if [ -s "$OUT/secrets.txt" ]; then
  high -t a02-secret "possible hard-coded secrets ($(wc -l < "$OUT/secrets.txt")) -> secrets.txt"
else
  good "no obvious secret patterns"
fi

grep -rhoaE '[a-z0-9.-]+\.s3[.-][a-z0-9.-]*amazonaws\.com|[a-z0-9.-]+\.firebaseio\.com|storage\.googleapis\.com/[a-z0-9._-]+' "$SRC" 2>/dev/null \
  | sort -u | head -20 > "$OUT/buckets.txt"
[ -s "$OUT/buckets.txt" ] && note "cloud backends referenced ($(wc -l < "$OUT/buckets.txt")) (buckets.txt)"

section "Insecure API usage"
STR="$OUT/.strings"
{
  [ -n "${BIN:-}" ] && [ -f "$BIN" ] && strings -a "$BIN"
  grep -rhoaE '[[:print:]]{4,}' "$SRC" 2>/dev/null
} > "$STR" 2>/dev/null

ins() { grep -qaiE "$1" "$STR" 2>/dev/null && rec_line "$2" "$3" "$4"; }
ins 'NSAllowsArbitraryLoads'                              LOW  a02-cleartext "references NSAllowsArbitraryLoads in code/resources"
ins 'UIWebView'                                          MED  ""            "uses deprecated UIWebView (migrate to WKWebView)"
ins 'loadHTMLString|loadData:MIMEType|evaluateJavaScript' LOW ""            "WebView loads dynamic HTML/JS; check for DOM/JS injection"
ins 'setJavaScriptEnabled|allowFileAccessFromFileURLs|allowUniversalAccessFromFileURLs' MED "" "WebView JS/file access enabled"
ins '\bCC_MD5\b|CC_SHA1|kCCAlgorithmDES|kCCAlgorithm3DES|kCCOptionECBMode|/ECB' LOW a02-weak-tls "weak crypto indicators (MD5/SHA1/DES/ECB)"
ins 'arc4random\(\)|[^_]rand\(\)|srand\('                LOW  ""            "weak/predictable random (rand/srand/arc4random); use SecRandomCopyBytes"
ins 'UIPasteboard|generalPasteboard'                    LOW  ""            "uses general UIPasteboard (clipboard leak risk)"
ins 'NSUserDefaults|standardUserDefaults'               LOW  ""            "uses NSUserDefaults; verify no secrets stored outside Keychain"
ins 'sqlite3_open|sqlite3_exec|FMDatabase'              LOW  ""            "local SQLite storage; confirm parameterized queries and no plaintext secrets"
ins 'NSLog|os_log'                                      INFO ""            "logging present (NSLog/os_log); check for sensitive data in logs"

if grep -qaiE 'TrustKit|SecTrustEvaluate|pinnedCertificates|publicKeyHashes|SSLPinning' "$STR" 2>/dev/null; then
  good "certificate pinning indicators present; verify enforcement"
else
  low "no certificate-pinning indicators found"
fi
grep -qaiE 'jailbroken|/Applications/Cydia|/bin/bash|/usr/sbin/sshd|canOpenURL.*cydia|fork\(' "$STR" 2>/dev/null \
  && note "jailbreak-detection indicators present"
grep -qaiE 'LAContext|evaluatePolicy|kSecAccessControlBiometryAny' "$STR" 2>/dev/null \
  && note "LocalAuthentication biometrics present; confirm server/keychain enforcement"
rm -f "$STR"

section "Embedded frameworks"
if [ -d "$APP/Frameworks" ]; then
  find "$APP/Frameworks" -maxdepth 1 \( -name '*.framework' -o -name '*.dylib' \) -printf '%f\n' 2>/dev/null \
    | sort > "$OUT/frameworks.txt"
  [ -s "$OUT/frameworks.txt" ] && note "$(wc -l < "$OUT/frameworks.txt") embedded framework(s)/dylib(s) (frameworks.txt)"
fi

if [ "$ENCRYPTED" = 0 ] && [ -n "${BIN:-}" ] && [ -f "$BIN" ] && have rabin2; then
  rabin2 -qc "$BIN" 2>/dev/null > "$OUT/classes.txt"
  [ -s "$OUT/classes.txt" ] && note "ObjC/Swift class dump -> classes.txt ($(grep -c '::' "$OUT/classes.txt" 2>/dev/null) methods)"
fi

section "done"
sum_finalize
ok "READ THIS FIRST -> $OUT/SUMMARY.md"
warn "Dynamic testing (Frida/objection, traffic intercept, keychain dump) requires a jailbroken device."
