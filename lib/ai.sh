#!/usr/bin/env bash
# Optional AI triage via Anthropic API (--ai / PENTEST_AI=1).

ai_analyze() {
  [ "${PENTEST_AI:-0}" = "1" ] || return 0
  if [ -z "${ANTHROPIC_API_KEY:-}" ]; then
    warn "AI: ANTHROPIC_API_KEY not set, skipping"
    return 0
  fi
  if ! command -v curl >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
    warn "AI: need curl and python3"
    return 0
  fi

  local sm="$1"
  local out="$2"
  shift 2 || true
  local model="${AI_MODEL:-claude-haiku-5-5}"
  log "AI: asking $model to triage findings..."

  local ctx f
  ctx="$(cat "$sm" 2>/dev/null)"
  for f in "$@"; do
    if [ -f "$f" ]; then
      ctx="${ctx}"$'\n\n=== '"$(basename "$f")"$' ===\n'"$(head -c 3500 "$f" 2>/dev/null)"
    fi
  done

  local sysprompt='You are a senior offensive-security engineer triaging automated scan output for another pentester. Be concise and practical. Using ONLY the provided data, write Markdown with these sections:
## Top priorities
3-5 findings most worth attention right now, why they matter, and confidence (high/medium/low).
## Likely exploit chains
Realistic ways to combine findings (or say if none are evident).
## Probable false positives / noise
Findings likely to be noise and why.
## Next manual tests
Exact copy-pasteable commands or payloads to run next.
If the data is thin, say so rather than inventing issues.'

  local payload
  payload="$(python3 -I -c '
import json, sys
print(json.dumps({
    "model": sys.argv[1],
    "max_tokens": 1800,
    "system": sys.argv[2],
    "messages": [{"role": "user", "content": "Here are the scan findings:\n\n" + sys.argv[3]}],
}))
' "$model" "$sysprompt" "$ctx" 2>/dev/null)"
  [ -n "$payload" ] || { warn "AI: could not build request"; return 0; }

  local resp
  resp="$(curl -s --max-time 120 https://api.anthropic.com/v1/messages \
    -H "x-api-key: $ANTHROPIC_API_KEY" \
    -H "anthropic-version: 2023-06-01" \
    -H "content-type: application/json" \
    --data "$payload" 2>/dev/null)"

  local text
  text="$(printf '%s' "$resp" | python3 -I -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    print("")
    sys.exit()
c = d.get("content")
if isinstance(c, list):
    print("".join(b.get("text", "") for b in c))
else:
    print("ERROR: " + str(d.get("error", {}).get("message", "unknown")))
' 2>/dev/null)"

  if [ -n "$text" ] && [ "${text#ERROR}" = "$text" ]; then
    {
      echo "# AI triage: $(basename "$(dirname "$sm")")"
      echo
      echo "_Model: $model | $(date '+%Y-%m-%d %H:%M')_"
      echo
      echo "$text"
    } > "$out"
    good "AI triage written -> $out"
  else
    warn "AI: no analysis (${text:-check API key/network}) $(printf '%s' "$resp" | head -c 160)"
  fi
}
