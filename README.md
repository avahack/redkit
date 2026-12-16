# pentest toolkit

Modular bash and Python wrappers that automate common enumeration and testing workflows across network, web, API, LLM, mobile, Active Directory, and bug-bounty engagements. Every run writes raw tool logs plus a consolidated `SUMMARY.md` under `output/<module>-<target>-<timestamp>/`.

> Only run these tools against systems you are authorized to test. Set `PENTEST_ACK=1` to suppress the per-run reminder. Pressing Ctrl+C once prompts for confirmation; press twice within 3s to abort while writing partial results.

## Usage

All modules run in full/deep mode by default. Pass `--light` (or `--quick`/`--fast`) for a lighter pass.

```bash
./pentest.sh web      -t https://example.com [--light] [--screenshot] [--waf-bypass]
sudo ./pentest.sh net -t 10.10.10.0/24 [--light] [--udp]
./pentest.sh api      -t https://api.example.com [--spec URL] [--token JWT]
./pentest.sh llm      -t https://app/api/chat [--template '{"message":"__PROMPT__"}']
./pentest.sh apk      -t app.apk
./pentest.sh ios      -t app.ipa
./pentest.sh audit    -t https://site [--api --token env:T] [--light]
./pentest.sh attack   -t 'https://site/p?id=1' [--run <web-dir>] [--only xss,sqli,...]
./pentest.sh access   -t https://app --cookie 's=A' [--cookie2 's=B'] [--run <web-dir>] [--logout /logout]
./pentest.sh biz      -r request.txt | --from-proxy | --capture https://site/login
./pentest.sh brute    --i-am-authorized form -t https://site/login --data 'u=^USER^&p=^PASS^' --fail Invalid -U u.txt -P p.txt
./pentest.sh recon    -d example.com [--light]
./pentest.sh takeover -l subs.txt
./pentest.sh nuclei   -u https://example.com [-s high,critical]
sudo ./pentest.sh wifi -i wlan0 [--monitor|--scan|--wps|--handshake]
./pentest.sh openvas  -t 10.0.0.0/24 --url https://gvm:9392 --user admin --pass '***' --wait
./pentest.sh report   output/web-example.com-...
./pentest.sh diff     <old-dir> <new-dir>
./pentest.sh runs     [filter]
./pentest.sh export   <output-dir> [-f json|csv] [--min-severity high]
./pentest.sh doctor   [module]
./pentest.sh batch    web -t a.com,b.com [--light]
./pentest.sh ui       [--port 8777] [--mitm]
```

Gated active modules (require `--i-am-authorized`):

```bash
./pentest.sh exploit  -t 10.10.10.5 --i-am-authorized [--run <net-dir>]
./pentest.sh privesc  --i-am-authorized [--ssh user@host]
./pentest.sh ad       -d corp.local --dc-ip 10.10.10.10 --i-am-authorized [--auto|--all]
./pentest.sh ctf      -t 10.10.10.5 --i-am-authorized
```

## Web console (`ui`)

A stdlib-only local web UI that drives the CLI modules over subprocesses:

```bash
./pentest.sh ui                     # prints generated password on first run; serves 127.0.0.1:8777
./pentest.sh ui --set-password
./pentest.sh --scope scope.txt ui
```

- **Scan / Runs**: launch modules, stream live output alongside parsed findings, stop running process groups, and browse past `SUMMARY.md` runs.
- **Repeater**: craft or replay HTTP(S) requests.
- **Proxy**: listens on `127.0.0.1:8778` by default. Records HTTP traffic and mirrors state-changing requests to `output/proxy-captures/` for `biz --from-proxy`. Pass `--mitm` (requires `openssl`) to mint a local CA in `~/.pentest-ui/ca/` and decrypt HTTPS traffic, or enable **Intercept** to hold, edit, forward, or drop live requests.

Keep the UI bound to loopback; never expose it to an untrusted network.

## Scope enforcement

Pass `--scope scope.txt` (or set `PENTEST_SCOPE`) to restrict targets before any request is sent:

```text
example.com            # exact host, any port
example.com:443        # exact host, port 443 only
*.example.com          # subdomains only (list apex separately)
10.10.10.0/24          # CIDR or single IP
!admin.example.com     # exclusion (always overrides allow rules)
!example.com:8080      # exclude a specific port
```

Scope checking fails closed (exit code 3) on missing files, invalid rules, or unparseable targets, and also filters discovered subdomains, `nuclei -l` / `takeover -l` lists, external JS URLs, and WAF origin-IP candidates.

## Global flags & configuration

- `--scope FILE`: enforce target scope file.
- `--stealth` / `--slow`: slower timing, request jitter, and user-agent rotation (auto-enabled if a WAF is detected).
- `--online`: query the public NVD 2.0 API for CVEs matching fingerprinted component versions (`NVD_API_KEY` optional).
- `--ai` / `--ai-model ID`: optional post-scan triage via Anthropic API (`ANTHROPIC_API_KEY` required); writes `AI_ANALYSIS.md`.
- `--auto`: follow recon leads into related modules (e.g., `net` -> `web`, `web` -> `api`, domain -> `recon` + `takeover`), scope-checked and depth-limited.
- `-y` / `--yes`: skip the authorization warning.

Copy `.pentestrc.example` to `~/.pentestrc` to persist defaults.

## Module overview

- **`web`**: DNS/whois, TLS ciphers/expiry (`sslscan`), security headers & CSP directives, cookie flags, CORS, HTTP methods, WAF detection (`--waf-bypass` for bypass/origin-IP probing), JS library/endpoint/secret/source-map extraction, crawling (`katana`/`hakrawler`/`gospider`), form analysis (`lib/form_analyze.py`), DOM-XSS sink checks, nuclei, nikto, dir brute-force (`feroxbuster`/`ffuf`), parameter mining (`arjun`), and multi-tool version correlation (`lib/exploitdb.sh`).
- **`net`**: host discovery, TCP (`nmap -sV -sC`), optional UDP, NSE `vuln`/`vulners`, service enumeration (FTP, SSH, TLS, SMB, SNMP, SMTP, HTTP, Redis, Elasticsearch, MongoDB, memcached, NFS, rsync, Docker, kubelet, CouchDB, Jenkins, LDAP, VNC), and `searchsploit --nmap`.
- **`audit`**: chains `web`, `attack`, and optional `api`, merges findings, and builds `OWASP_COVERAGE.md` via `lib/owasp_map.py`.
- **`attack`**: tests parameters for reflected XSS (with WAF evasion), SQLi (error, boolean, time-based + JSON login), LFI/traversal (`php://filter`, Windows), SSTI, OS command injection, open redirect, SSRF (metadata + OOB via `lib/oob.sh`), CRLF, NoSQLi, 403 bypass, XXE (in-band + OOB), file upload to webshell, CSRF PoC generation, `sqlmap`, and `dalfox`.
- **`access`**: authenticated IDOR/BOLA testing across no-auth, second-user (`--cookie2`/`-H2`), ID tampering, and logout session invalidation.
- **`biz`**: replays and mutates captured requests (`-r`, `--from-proxy`, or `--capture`) for payment/quantity/currency tampering, coupon reuse, CAPTCHA bypass/replay, mass assignment, and 2FA/OTP logic flaws.
- **`api`**: OpenAPI/Swagger/GraphQL discovery, per-operation authz testing (`lib/openapi_parse.py`), rate-limit checks, CORS, method overrides, BOLA (`--token2`), mass assignment, and JWT checks (`alg:none`, `kid`/`jku`, HS256 secret cracking).
- **`llm`**: canary-based tests for prompt injection, system-prompt leakage, jailbreaks, unescaped HTML output, encoding/obfuscation bypasses, tool agency, SSRF, and OOB fetch.
- **`apk` / `ios`**: static analysis for Android `.apk` (`apktool`, `aapt`, `jadx`) and iOS `.ipa` (`plistlib`, `openssl`, `rabin2`).
- **`ad`**: Active Directory recon, password policy, user enum, share spidering/GPP, LDAP dump, spraying, AS-REP/Kerberoasting, delegation, AD CS (`certipy`), LLMNR/relay/coercion, BloodHound path finding (`lib/bh_path.py`) and execution (`walk`), gMSA/LAPS, and DCSync/Golden/Diamond ticket pivots.
- **`exploit` / `privesc` / `ctf`**: gated initial access (Metasploit map, default creds, cred reuse, web RCE reverse/bind shells), local/SSH privesc (`privesc/enum.sh`), and automated CTF chaining.
- **`recon` / `takeover` / `nuclei`**: subdomain enum (`subfinder`, `amass`, `assetfinder`, `crt.sh`), `httpx`, URL/param mining (`gau`, `waybackurls`, `katana`, `gf`), and dangling-CNAME takeover checks (`lib/takeover_fp.py`).

## Installation & development

```bash
sudo ./install-tools.sh          # install all optional tools
sudo ./web/install.sh            # or install tools for one module
./pentest.sh doctor              # check tool availability
make check                       # run shellcheck, py_compile/ruff, and pytest
```

## Contributing

Contributions are welcome. If you spot a bug, have a false positive to tighten up, or want to add a new check, fingerprint, or module improvement, feel free to open an issue or send a pull request.

A few helpful things when putting together a PR:
- Keep module scripts self-contained and fail gracefully when optional external tools are missing.
- Route new findings through the existing severity helpers and tags in `lib/common.sh` / `lib/owasp_map.py`.
- Run `make check` before pushing so shellcheck, Python checks, and tests stay green.
