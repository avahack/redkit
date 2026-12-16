#!/usr/bin/env bash
# Static analysis for Android APK files.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"

APK=""
OUTBASE="$TOOLKIT_ROOT/output"

usage() {
  cat <<USAGE
Usage: $(basename "$0") -t <app.apk> [-o outdir]
  -t, --target   path to .apk file (required)
  -o, --out      output base dir (default: $OUTBASE)
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    -t|--target) APK="$2"; shift 2 ;;
    -o|--out)    OUTBASE="$2"; shift 2 ;;
    -h|--help)   usage; exit 0 ;;
    *)           err "unknown option: $1"; usage; exit 1 ;;
  esac
done

[ -n "$APK" ] || { err "need -t <app.apk>"; usage; exit 1; }
[ -f "$APK" ] || { err "file not found: $APK"; exit 1; }
scope_notice

BASE="$(basename "${APK%.apk}")"
OUT="$(make_outdir "$OUTBASE" "apk-$BASE")"
log "apk    : $APK"
log "output : $OUT"
sum_init "$OUT" "APK static analysis: $BASE" "$APK"

section "Decode (apktool)"
if need apktool apktool; then
  apktool d -f -o "$OUT/apktool" "$APK" >/dev/null 2>&1 && ok "decoded -> $OUT/apktool"
  MANIFEST="$OUT/apktool/AndroidManifest.xml"
else
  MANIFEST=""
fi

section "Manifest summary"
if need aapt aapt; then
  aapt dump badging "$APK" 2>/dev/null \
    | grep -iE "package:|sdkVersion|uses-permission|application-debuggable|launchable" \
    | tee "$OUT/badging.txt"
fi

if [ -n "${MANIFEST:-}" ] && [ -f "$MANIFEST" ]; then
  echo "-- flags --"
  grep -oE 'android:(debuggable|allowBackup|usesCleartextTraffic)="[^"]*"' "$MANIFEST" | sort -u | tee "$OUT/manifest_flags.txt"
  grep -qi 'debuggable="true"'           "$MANIFEST" && issue "android:debuggable=true (app is debuggable)"
  grep -qi 'allowBackup="true"'          "$MANIFEST" && issue "android:allowBackup=true (data extractable via adb backup)"
  grep -qi 'usesCleartextTraffic="true"' "$MANIFEST" && issue -t a02-cleartext "cleartext (HTTP) traffic allowed"

  echo "-- exported components (exported=true) --"
  grep -oE '<(activity|service|receiver|provider)[^>]*exported="true"[^>]*>' "$MANIFEST" | tee "$OUT/exported_components.txt" | head -30
  nexp=$(wc -l < "$OUT/exported_components.txt" 2>/dev/null)
  nexp=${nexp:-0}
  [ "$nexp" -gt 0 ] && note "$nexp exported component(s) (exported_components.txt)"
  grep -qE '<provider[^>]*exported="true"' "$MANIFEST" \
    && high -t a01-idor "exported content provider(s): test content:// URIs for auth bypass / SQLi / traversal"

  grep -oE 'android:scheme="[^"]+"' "$MANIFEST" | sort -u > "$OUT/deeplinks.txt" 2>/dev/null
  [ -s "$OUT/deeplinks.txt" ] \
    && note "deep-link schemes ($(wc -l < "$OUT/deeplinks.txt")): $(tr '\n' ' ' < "$OUT/deeplinks.txt") (deeplinks.txt)"

  if grep -qi 'android:networkSecurityConfig' "$MANIFEST"; then
    note "networkSecurityConfig referenced; inspect permitted cleartext domains and trust anchors"
  else
    low "no networkSecurityConfig; defaults depend on targetSdk"
  fi

  TSDK=$(grep -oE "targetSdkVersion:'[0-9]+'" "$OUT/badging.txt" 2>/dev/null | grep -oE '[0-9]+' | head -1)
  [ -n "$TSDK" ] || TSDK=$(grep -oE 'targetSdkVersion="[0-9]+"' "$MANIFEST" 2>/dev/null | grep -oE '[0-9]+' | head -1)
  MSDK=$(grep -oE "sdkVersion:'[0-9]+'" "$OUT/badging.txt" 2>/dev/null | grep -oE '[0-9]+' | head -1)
  if [ -n "$TSDK" ]; then
    note "targetSdk=$TSDK${MSDK:+ minSdk=$MSDK}"
    [ "$TSDK" -lt 28 ] 2>/dev/null && issue -t a02-cleartext "targetSdk $TSDK < 28: cleartext HTTP permitted by default"
    [ "$TSDK" -lt 24 ] 2>/dev/null && low "targetSdk $TSDK < 24: app trusts user-installed CAs by default"
    [ -n "$MSDK" ] && [ "$MSDK" -lt 17 ] 2>/dev/null && high "minSdk $MSDK < 17: addJavascriptInterface exposes RCE"
  fi

  nsc=$(find "$OUT/apktool/res" -iname 'network_security_config*.xml' 2>/dev/null | head -1)
  if [ -n "$nsc" ]; then
    cp "$nsc" "$OUT/network_security_config.xml" 2>/dev/null
    grep -qiE 'cleartextTrafficPermitted="true"' "$nsc" && issue -t a02-cleartext "network_security_config permits cleartext traffic"
    grep -qiE '<certificates[^>]*src="user"' "$nsc" && low "network_security_config trusts user CA store"
    grep -qiE 'overridePins|<pin ' "$nsc" || note "network_security_config defines no certificate pins"
  fi
fi

section "Hard-coded secrets, keys & endpoints"
WORK="$OUT/unzip"
mkdir -p "$WORK"
unzip -o -q "$APK" -d "$WORK" 2>/dev/null
SRC="$OUT/apktool"
[ -d "$SRC" ] || SRC="$WORK"

grep -rInoE 'https?://[A-Za-z0-9._~:/?#@!$&+-]+' "$SRC" 2>/dev/null \
  | grep -viE 'schemas.android.com|w3.org|apache.org' | sort -u -t: -k3 | head -60 > "$OUT/urls.txt"
ok "endpoints -> $OUT/urls.txt ($(wc -l < "$OUT/urls.txt") lines)"

grep -rInoE '(AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|ya29\.[0-9A-Za-z_-]+|-----BEGIN [A-Z ]*PRIVATE KEY-----|(api[_-]?key|secret|password|token)["'"'"' :=]{1,4}[A-Za-z0-9/_+-]{8,})' "$SRC" 2>/dev/null \
  | head -60 > "$OUT/secrets.txt"
grep -rhoE 'xox[baprs]-[0-9A-Za-z-]{10,}|sk_live_[0-9A-Za-z]{16,}|ghp_[0-9A-Za-z]{36}|glpat-[0-9A-Za-z_-]{20}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}' "$SRC" 2>/dev/null \
  | sort -u | head -20 >> "$OUT/secrets.txt"
sort -u "$OUT/secrets.txt" -o "$OUT/secrets.txt" 2>/dev/null

if [ -s "$OUT/secrets.txt" ]; then
  high -t a02-secret "possible hard-coded secrets ($(wc -l < "$OUT/secrets.txt")) -> secrets.txt"
else
  good "no obvious secret patterns"
fi
[ -s "$OUT/urls.txt" ] && note "$(wc -l < "$OUT/urls.txt") endpoints extracted (urls.txt)"

grep -rhoE '[a-z0-9.-]+\.s3[.-][a-z0-9.-]*amazonaws\.com|s3://[a-z0-9._-]+|storage\.googleapis\.com/[a-z0-9._-]+|[a-z0-9._-]+\.blob\.core\.windows\.net' "$SRC" 2>/dev/null \
  | sort -u | head -20 > "$OUT/buckets.txt"
[ -s "$OUT/buckets.txt" ] && note "cloud storage buckets referenced ($(wc -l < "$OUT/buckets.txt")) (buckets.txt)"

nlibs=$(find "$WORK/lib" -name '*.so' 2>/dev/null | wc -l)
[ "${nlibs:-0}" -gt 0 ] && note "$nlibs native library (.so) file(s) present under lib/"

section "Insecure code patterns"
grep -rIl "addJavascriptInterface" "$SRC" >/dev/null 2>&1 \
  && issue "WebView addJavascriptInterface() used; review exposed bridge methods"
grep -rIl "setAllowFileAccess(true)\|setAllowUniversalAccessFromFileURLs(true)\|setJavaScriptEnabled(true)" "$SRC" >/dev/null 2>&1 \
  && note "WebView with JS/file access enabled; review loadUrl() inputs"
grep -rIl "MODE_WORLD_READABLE\|MODE_WORLD_WRITEABLE" "$SRC" >/dev/null 2>&1 \
  && high "world-readable/writable storage mode (MODE_WORLD_*)"
grep -rIl "ExternalStorage\|getExternalStorageDirectory" "$SRC" >/dev/null 2>&1 \
  && note "writes to external storage; confirm no sensitive data stored there"

grep -rInoE "DES|ECB|MD5|SHA1|AES/ECB|SecureRandom\(0\)|setSeed" "$SRC" 2>/dev/null | head -20 > "$OUT/weak_crypto.txt"
[ -s "$OUT/weak_crypto.txt" ] && low -t a02-weak-tls "weak-crypto indicators (DES/ECB/MD5/SHA1/static seed) -> weak_crypto.txt"

if grep -rIl "CertificatePinner\|network_security_config\|TrustManager\|checkServerTrusted" "$SRC" >/dev/null 2>&1; then
  note "TLS pinning / custom TrustManager code present; verify certificate validation is not bypassed"
else
  low "no certificate-pinning indicators found"
fi

fb=$(grep -rhoE 'https://[a-z0-9.-]+\.firebaseio\.com' "$SRC" 2>/dev/null | sort -u | head -5)
if [ -n "$fb" ] && have curl; then
  for f in $fb; do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$f/.json")
    if [ "$code" = 200 ]; then
      high -t a05-exposed "OPEN Firebase database: $f/.json returns 200 (unauthenticated read)"
    else
      note "Firebase backend: $f (/.json -> $code)"
    fi
  done
fi

section "Decompile to Java (jadx)"
if need jadx jadx; then
  jadx -d "$OUT/jadx" "$APK" >/dev/null 2>&1 && ok "java source -> $OUT/jadx/sources"
elif need d2j-dex2jar dex2jar; then
  d2j-dex2jar "$APK" -o "$OUT/$BASE.jar" >/dev/null 2>&1 && ok "jar -> $OUT/$BASE.jar"
fi

section "done"
sum_finalize
ok "READ THIS FIRST -> $OUT/SUMMARY.md"
warn "Dynamic testing (Frida/objection, traffic intercept) requires a device/emulator."
