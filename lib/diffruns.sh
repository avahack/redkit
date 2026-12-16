#!/usr/bin/env bash
# Compare two run directories to list new, fixed, and persisting findings.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/common.sh"

OLD="${1:-}"
NEW="${2:-}"
case "$OLD" in
  -h|--help) echo "Usage: $(basename "$0") <old-dir> <new-dir>"; exit 0 ;;
esac
[ -d "${OLD:-}" ] && [ -d "${NEW:-}" ] || { err "usage: $(basename "$0") <old-dir> <new-dir>"; exit 1; }

OF="$OLD/.findings"
NF="$NEW/.findings"
[ -f "$OF" ] && [ -f "$NF" ] || { err "both runs need a .findings file"; exit 1; }

# Drop the optional tag column and normalize IPs/counts so matching findings align across runs.
norm() {
  cut -f1,2 "$1" \
    | sed -E 's/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/IP/g; s/[0-9]+ (finding|hit|template|line|form|comment|endpoint)/N \1/g' \
    | sort -u
}

TOLD=$(mktemp)
TNEW=$(mktemp)
norm "$OF" > "$TOLD"
norm "$NF" > "$TNEW"

section "Retest diff"
echo "old: $OLD"
echo "new: $NEW"
echo

printf '%s=== NEW (appeared since last run) ===%s\n' "${C_RED:-}" "${C_RST:-}"
comm -13 "$TOLD" "$TNEW" | sed 's/^[A-Z]*\t/  + /' | grep . || echo "  (none)"
echo
printf '%s=== FIXED (gone since last run) ===%s\n' "${C_GRN:-}" "${C_RST:-}"
comm -23 "$TOLD" "$TNEW" | sed 's/^[A-Z]*\t/  - /' | grep . || echo "  (none)"
echo
printf '%s=== PERSISTING ===%s\n' "${C_YEL:-}" "${C_RST:-}"
comm -12 "$TOLD" "$TNEW" | sed 's/^[A-Z]*\t/  = /' | grep . || echo "  (none)"

n_new=$(comm -13 "$TOLD" "$TNEW" | grep -c .)
n_fix=$(comm -23 "$TOLD" "$TNEW" | grep -c .)
n_same=$(comm -12 "$TOLD" "$TNEW" | grep -c .)
echo
ok "summary: $n_new new | $n_fix fixed | $n_same persisting"
rm -f "$TOLD" "$TNEW"
