#!/usr/bin/env bash
# Generates BOUNTY_REPORT.md for runs with MED+ findings. Sourced by common.sh.
bounty_meta() {
  case "$1" in
  a04-business)
    echo "Attacker sets their own price/quantity/currency or reuses discounts — pays less, nothing, or a negative amount (self-refund)."
    echo "DIRECT revenue loss: (avg order value) × (fraudulent orders). A free-checkout bug on a \$50 ASIN store doing 1k orders/day is a six-figure/month hole; negative amounts = unlimited store credit. Chargeback + fraud-ops cost stacks on top."
    echo "Automate the free/negative purchase end-to-end and show a fulfilled order or a credited balance; combine with coupon-stacking and currency-swap for compounding loss. Prove it reaches settlement, not just HTTP 200."
    echo "Enforce price/total server-side from the catalogue; never trust client amounts/currency; make coupons single-use and server-validated; re-verify totals at capture."
    echo "P1 / Critical — payment logic flaws are top-tier bounties (\$2k–\$20k+ on mature programs)."
    ;;
  a07-2fa)
    echo "Attacker logs in as a victim WITHOUT the second factor — full account takeover with only the password (or none, if chained with an auth bypass)."
    echo "ATO at scale: each account = its stored value, saved cards, loyalty points, PII. For a bank/fintech this is direct theft + regulatory reportable incident; breach cost runs ~\$165/record (IBM) before fines."
    echo "Show the protected post-2FA resource reached: brute the OTP (no rate limit), reuse/replay a used code, strip the otp/verified param, swap the success response, or skip the verify step straight to the authed endpoint. Chain with password spray for mass ATO."
    echo "Enforce OTP server-side, single-use, short TTL, bound to the session/user; rate-limit + lockout; never trust a client 'verified' flag; invalidate on step-skip."
    echo "P1 / Critical — 2FA bypass is near-top payout; mass-ATO framing raises it further."
    ;;
  a01-idor|a01-method)
    echo "Attacker reads or changes OTHER users' objects by swapping an ID / overriding the method — horizontal and vertical access-control break."
    echo "Mass PII / financial-record exposure. Under GDPR a breach is up to 4% of GLOBAL annual revenue or €20M; per-record breach cost ~\$165; a single enumerable endpoint over every user = the whole customer DB."
    echo "Enumerate IDs to prove bulk extraction (show 2–3 other users' records), then find a WRITE IDOR (change email/password/role) = account takeover. Quantify how many records are reachable."
    echo "Enforce object-level authZ on every request (does THIS user own THIS object); use unguessable IDs as defence-in-depth, not the control."
    echo "P1–P2 — BOLA/IDOR is the #1 API bug; bulk-PII or write-IDOR pushes it to Critical."
    ;;
  a08-mass-assign)
    echo "Attacker sets fields the UI never exposes (role/isAdmin/balance/verified) by adding them to the request body — instant privilege escalation."
    echo "One request turns a free user into an admin or credits an arbitrary balance — same blast radius as a full auth bypass; monetary fields are direct loss."
    echo "Escalate to admin and demonstrate an admin-only action, or set a large account_balance / credit and show it persisted; chain into the payment flow."
    echo "Allow-list bindable fields server-side; never bind request bodies straight onto models; separate internal fields from the input DTO."
    echo "P1–P2 — privilege escalation via mass assignment is a high-tier finding."
    ;;
  a03-sqli)
    echo "Attacker runs arbitrary SQL — read/modify the whole database, often escalate to file read/write and RCE."
    echo "Full data breach + integrity loss: entire customer/payment table. GDPR/PCI exposure, ~\$165/record, plus card-brand fines and forced re-audit for PCI."
    echo "Dump a users/payments table to prove impact, extract password hashes, then pursue stacked queries / INTO OUTFILE / xp_cmdshell for RCE. UNION the card/secret columns."
    echo "Parameterised queries / prepared statements everywhere; least-privilege DB account; WAF as defence-in-depth only."
    echo "P1 / Critical — SQLi remains a maximum-payout bug."
    ;;
  a03-xss)
    echo "Attacker runs JavaScript in a victim's session — steal session/JWT, act as them, or pivot to admin."
    echo "Stored XSS on an authed page = worm-able ATO of every viewer including staff/admin; one stored payload can drain an admin panel. Bounty value scales with where it fires."
    echo "Upgrade reflected→stored, land it on an authenticated/admin page, and show session-cookie/JWT theft or a forced state-changing action (CSRF-with-XSS). Target the highest-privilege viewer."
    echo "Context-aware output encoding; CSP with nonces; HttpOnly+SameSite cookies; sanitise on render not just input."
    echo "P2–P3 reflected, P1–P2 stored/admin."
    ;;
  a10-ssrf)
    echo "Attacker makes the server request internal targets — cloud metadata (169.254.169.254), internal admin panels, port scan the VPC."
    echo "SSRF→cloud-metadata = steal IAM creds = read S3/exfil the data lake = potential full cloud-account takeover. This is routinely the single most expensive bug on a program."
    echo "Reach the metadata endpoint and retrieve temporary IAM credentials; use them to list/read storage; or hit an internal service for RCE. Blind SSRF: confirm via OOB, then escalate to a read primitive."
    echo "Allow-list egress destinations; block link-local/RFC1918; enforce IMDSv2; drop redirects; no raw user URLs to the fetcher."
    echo "P1 / Critical — metadata-reachable SSRF is top payout."
    ;;
  a07-jwt)
    echo "Attacker forges a valid token (alg:none / cracked HMAC / key confusion) — authenticate as anyone, including admin."
    echo "Universal auth bypass across every token-protected endpoint — equivalent to leaking the master signing key; full multi-tenant compromise."
    echo "Forge an admin token and reach an admin-only action; if the secret is cracked, mint tokens for arbitrary users to show mass ATO."
    echo "Verify signature + algorithm allow-list; strong random secret / proper key management; reject alg:none; pin the kid."
    echo "P1 / Critical."
    ;;
  a07-session)
    echo "Sessions/tokens stay valid when they shouldn't (no expiry, valid after logout, reusable) — stolen or old credentials keep working."
    echo "Extends the window of every credential-theft incident indefinitely; a cookie grabbed once works forever. Amplifies the cost of any other leak."
    echo "Show a cookie/token still authenticating after logout or well past expiry; chain with an XSS/leak to prove persistent ATO."
    echo "Server-side session store with real invalidation on logout; short token TTL + rotation; bind tokens to device/session."
    echo "P2–P3, higher when chained."
    ;;
  a01-cors|a01-csrf)
    echo "Attacker's site reads authed responses (CORS reflects Origin) or forces state-changing actions (no CSRF token) using the victim's session."
    echo "Cross-origin theft of account data or forced transactions (change email, transfer funds) from any page the victim visits — mass, drive-by exploitation."
    echo "CORS: exfiltrate a victim's API response from an attacker page. CSRF: force a fund transfer / email change and show it succeeded. Chain CSRF→ATO."
    echo "Reflect only allow-listed origins (never echo Origin with credentials); anti-CSRF tokens + SameSite cookies on every state-changing route."
    echo "P2–P3, P1 if it forces money movement / ATO."
    ;;
  a06-component)
    echo "A known-vulnerable component/service with a public exploit — often straight to RCE or auth bypass."
    echo "Pre-written exploit = low attacker cost, high impact (RCE = full host/data compromise). Unpatched edge software is the classic ransomware entry point."
    echo "Confirm the version, run the matching PoC in a lab, and demonstrate RCE/data access; pivot from the compromised host into the internal network."
    echo "Patch/upgrade; virtual-patch via WAF only as a stopgap; SBOM + dependency monitoring."
    echo "P1 if RCE/auth-bypass, else P2–P3."
    ;;
  a05-exposed|a05-misconfig|a05-upload)
    echo "An exposed service / debug surface / spec / upload is reachable — data read, config leak, or a foothold."
    echo "Unauthenticated data store = full-DB breach at zero attacker cost; exposed admin/debug = RCE path. These are cheap to find and routinely catastrophic."
    echo "Dump the exposed data or reach an authenticated action; for uploads, land a web shell for RCE; use the leaked spec/config to map and attack the rest."
    echo "Authenticate every service; remove debug endpoints in prod; validate upload type/content + store outside webroot; restrict network exposure."
    echo "P1–P3 depending on what's behind it (unauth DB/RCE = P1)."
    ;;
  a02-secret)
    echo "Hard-coded or disclosed secret (API key / token / private key / password) — attacker uses it directly."
    echo "A live cloud/payment key = direct spend, data access, or impersonation on your account; a leaked signing key = universal forgery. Value = whatever the key unlocks."
    echo "Validate the secret is live and show the access it grants (read storage, call the paid API, sign a token); quantify the blast radius of that credential."
    echo "Rotate immediately; move secrets to a vault/secret-manager; scan CI + client bundles; scope keys least-privilege."
    echo "P1–P2 for a live privileged secret."
    ;;
  a02-cleartext|a02-weak-tls)
    echo "Traffic is interceptable (cleartext / weak or trust-any TLS) — man-in-the-middle reads or alters it."
    echo "Credential + session theft on hostile networks (café/airport/mobile); for a payment app, intercepted card data = PCI incident."
    echo "On a controlled network, intercept and show captured credentials/tokens or a modified response; for mobile, MITM with a user CA to prove it."
    echo "Enforce HTTPS+HSTS; modern TLS only; real cert pinning on mobile; never ship a trust-all TrustManager."
    echo "P3–P4 alone, higher with a capture PoC."
    ;;
  osed-nx|osed-canary|osed-pie|osed-relro)
    echo "A missing binary mitigation makes memory-corruption exploitation practical (code exec on the host running the binary)."
    echo "RCE on the service/appliance = full host compromise and network foothold; for a network daemon this is pre-auth RCE territory."
    echo "Turn the missing mitigation into a working exploit: no-canary→straight EIP/RIP control, no-NX→stack shellcode, no-PIE→static ROP, no-RELRO→GOT overwrite. Build the PoC and demonstrate a shell."
    echo "Recompile with the full mitigation set (-fstack-protector-strong, PIE, RELRO+BIND_NOW, NX, FORTIFY, CFG on Windows)."
    echo "P1 if it yields RCE."
    ;;
  llm01-injection|llm-jailbreak|llm07-promptleak)
    echo "Attacker-controlled text (typed, or smuggled in via a document/page/email the app ingests) overrides the model's instructions — it ignores its guardrails and does what the attacker says, or reveals its hidden system prompt."
    echo "Reputational + direct loss: a hijacked support/sales bot gives unauthorized refunds, discounts or promises that bind the business; a leaked system prompt hands over proprietary logic and every downstream guardrail; brand-damaging output goes out under the company's name. Each bound promise or fraudulent action is a direct cost; incident + PR response stacks on top."
    echo "Chain it into impact that pays: injection → excessive-agency tool call (send email / move funds / fetch internal URL) for SSRF/RCE-class impact; injection via RAG/retrieved content for zero-click (no attacker chat access needed); system-prompt leak → craft a reliable bypass. Show one concrete harmful action completed, not just the canary."
    echo "Treat all model output as untrusted: enforce authz on every tool/action the model can trigger (don't let the prompt be the authority); sandbox + human-approve high-impact tools; strip/segregate retrieved content from instructions; output-encode anything rendered; add injection/jailbreak detection + canary system-prompt monitoring."
    echo "P2–P1 — prompt injection alone is often Low/Medium; the payout comes from the chain (agency → action, or RAG → zero-click). Mature AI programs pay well for a demonstrated harmful action."
    ;;
  llm08-agency)
    echo "Injected instructions make the model invoke its wired-up tools/functions (fetch URL, run code, send message, query DB) — the model becomes a confused deputy executing attacker intent with the app's privileges."
    echo "Same blast radius as the most powerful tool the model holds: SSRF to cloud metadata = credential theft; a DB/email/payments tool = data exfil, spam from your domain, or direct funds movement. Value = what that tool can do, times how quietly it can be driven."
    echo "Point the tool at something that proves impact: SSRF → 169.254.169.254 for cloud creds; a fetch primitive → internal admin endpoints; a write tool → a state change you can show. Deliver the injection indirectly (RAG/doc) for a zero-click version."
    echo "Least-privilege every tool; require server-side authz per action (not the model's say-so); human-in-the-loop for irreversible/financial actions; allowlist egress; never expose cloud metadata to a model-driven fetcher."
    echo "P1 when it reaches SSRF-to-creds or a state-changing/financial tool."
    ;;
  *)
    echo "See the finding text for the concrete impact."
    echo "Scope the exposure to the data/assets this endpoint touches and the user base affected."
    echo "Try to chain this with another finding to raise severity (auth bypass + data access + state change)."
    echo "Apply the standard control for this vulnerability class."
    echo "Triage per CVSS."
    ;;
  esac
}

bounty_report() {
  local ff="$1" md="$2" title="$3" target="$4" sev msg tag n=0
  [ -s "$ff" ] || return 0
  awk -F'\t' '$1=="CRIT"||$1=="HIGH"||$1=="MED"{f=1} END{exit f?0:1}' "$ff" || return 0
  {
    echo "# Bug-bounty report: ${title:-scan}"
    echo
    echo "**Target:** ${target:-n/a}  "
    echo "**Date:** $(date '+%Y-%m-%d')  "
    echo
    echo "> Lists location, PoC payload, financial exposure, escalation paths, and remediation for MED+ findings."
    echo
    echo "## Executive summary"
    echo
    printf '%s\n' "$(awk -F'\t' '
      $1=="CRIT"{c++} $1=="HIGH"{h++} $1=="MED"{m++}
      END{printf "- **Critical:** %d  •  **High:** %d  •  **Medium:** %d\n", c+0, h+0, m+0}' "$ff")"
    echo "- Prioritise Critical/High: these are the account-takeover, payment, and data-breach class issues with the largest financial exposure."
    echo
    echo "## Findings"
    echo
    local rank
    for rank in CRIT HIGH MED; do
      while IFS=$'\t' read -r sev msg tag; do
        [ "$sev" = "$rank" ] || continue
        n=$((n + 1))
        local label
        case "$sev" in
          CRIT) label="CRITICAL" ;;
          HIGH) label="HIGH" ;;
          MED)  label="MEDIUM" ;;
        esac
        local where
        where=$(printf '%s' "$msg" | grep -oE 'https?://[^ ]+|/[A-Za-z0-9_./{}-]+|field '"'"'[^'"'"']+'"'"'|param(eter)? [A-Za-z0-9_-]+' | head -1)
        local meta impact financial escalate fix tier
        meta=$(bounty_meta "${tag:-none}")
        impact=$(printf '%s\n' "$meta"   | sed -n '1p')
        financial=$(printf '%s\n' "$meta"| sed -n '2p')
        escalate=$(printf '%s\n' "$meta" | sed -n '3p')
        fix=$(printf '%s\n' "$meta"      | sed -n '4p')
        tier=$(printf '%s\n' "$meta"     | sed -n '5p')
        echo "### ${n}. [${label}] ${msg%%:*}"
        echo
        echo "- **Where:** ${where:-see finding detail}"
        echo "- **Finding / payload (PoC):** ${msg}"
        [ -n "$tag" ] && echo "- **Class:** \`$tag\`"
        echo "- **Impact:** ${impact}"
        echo "- **Financial exposure:** ${financial}"
        echo "- **Escalate (higher severity / payout):** ${escalate}"
        echo "- **Remediation:** ${fix}"
        echo "- **Severity / bounty tier:** ${tier}"
        echo
      done < "$ff"
    done
    echo "---"
    echo "_Reproduce each PoC against an authorized target only. Financial figures are order-of-magnitude framing to size the risk, not a guarantee._"
  } > "$md"
  return 0
}
