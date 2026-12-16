#!/usr/bin/env bash
# Opt-in NVD CVE lookup for fingerprinted components (--online / PENTEST_ONLINE=1).

exploits_online() {
  [ "${PENTEST_ONLINE:-0}" = "1" ] || return 0
  local outdir="$1"
  local prods="${2:-}"
  command -v python3 >/dev/null 2>&1 || { warn "online: python3 required, skipping"; return 0; }
  [ -s "$prods" ] || { note "online: no component versions to look up"; return 0; }

  local out="$outdir/online_cves.txt"
  : > "$out"
  [ -n "${NVD_API_KEY:-}" ] || note "online: NVD_API_KEY unset; using public rate limit"

  local first=1 prod ver label n crit hi rows
  while read -r prod ver _; do
    [ -n "$prod" ] || continue
    label="$prod${ver:+ $ver}"
    # Public NVD rate limit is ~5 requests / 30s.
    [ "$first" = 1 ] || sleep "${NVD_DELAY:-6}"
    first=0
    rows="$(python3 -I "$TOOLKIT_ROOT/lib/nvd_lookup.py" "$prod" "$ver" 2>/dev/null)"
    if [ -z "$rows" ]; then
      note "online: NVD returned no CVEs for '$label'"
      continue
    fi
    {
      echo "### $label"
      printf '%s\n' "$rows" | sed 's/^/  /'
      echo
    } >> "$out"
    n=$(printf '%s\n' "$rows" | grep -c .)
    crit=$(printf '%s\n' "$rows" | awk -F'\t' '$3=="CRITICAL"' | grep -c .)
    hi=$(printf '%s\n' "$rows" | awk -F'\t' '$3=="HIGH"' | grep -c .)
    if [ "$crit" -gt 0 ] || [ "$hi" -gt 0 ]; then
      local top_cves
      top_cves=$(printf '%s\n' "$rows" | awk -F'\t' '$3=="CRITICAL"||$3=="HIGH"{print $1}' | head -4 | paste -sd, -)
      high "NVD online: $label has $crit critical / $hi high CVE(s): $top_cves (online_cves.txt)"
    else
      note "NVD online: $label has $n CVE(s), none high/critical (online_cves.txt)"
    fi
  done < "$prods"
  [ -s "$out" ] && ok "online CVE lookup -> $out"
}
