#!/usr/bin/env bash
# Vulnerability knowledge base notes appended to SUMMARY.md findings.

kb() { printf '    ↳ %s\n' "$1"; }

kb_lookup() {
  local f
  f="$(printf '%s' "$1" | tr 'A-Z' 'a-z')"
  case "$f" in
    *"reflected input"*|*"reflected "*"canary"*)
      kb "TYPE: Cross-Site Scripting (reflected)  ·  CONFIDENCE: medium (unencoded reflection seen; confirm execution)"
      kb "WHY: user input is echoed into the page unencoded — the classic pre-condition for reflected XSS."
      kb "CONFIRM: load the URL in a browser with a payload like ?x=<svg onload=alert(1)>; if it executes, it's XSS. Try different contexts (attribute, script, HTML)." ;;
    *"exploit-db"*)
      kb "TYPE: known-CVE / public exploit  ·  CONFIDENCE: HIGH only if the version matches exactly — verify before firing."
      kb "CONFIRM: searchsploit -x <id> to read it; searchsploit -m <id> to copy locally. Match the exact version, read the exploit, test in a lab first." ;;
    *"corroborated by"*|*"independent tools"*)
      kb "TYPE: known-vulnerability (multi-tool corroborated)  ·  CONFIDENCE: HIGH"
      kb "WHY: two or more independent engines flag the same component, so it's unlikely to be a version mis-match. Still read the actual exploit/CVE and confirm the exact version before exploiting." ;;
    *"only 1 tool flags"*|*"possible vuln"*)
      kb "TYPE: unconfirmed known-vuln candidate  ·  CONFIDENCE: LOW"
      kb "WHY: a single tool can mis-match on version strings (e.g. a plugin version read as core lib). Verify the real version (view-source / Retire.js), then check the CVE actually applies." ;;
    *"cors reflects arbitrary origin"*)
      kb "WHY: the server trusts any Origin and returns Access-Control-Allow-Origin=<attacker>. With credentials, a malicious site can read authenticated responses (account data theft)."
      kb "CONFIRM: curl -H 'Origin: https://evil.com' and check ACAO echoes it AND Access-Control-Allow-Credentials:true." ;;
    *"cors allows wildcard"*)
      kb "WHY: ACAO:* exposes responses to any site. Lower impact without credentials, but leaks any data the endpoint returns unauthenticated." ;;
    *"cookie missing httponly"*)
      kb "WHY: JavaScript can read the cookie, so an XSS can steal the session. HttpOnly is the main defence that keeps session cookies out of script reach." ;;
    *"cookie missing secure"*)
      kb "WHY: the cookie can be sent over plain HTTP and captured by a network attacker (MITM)." ;;
    *"csp present but no script-src"*|*"missing security header: content-security-policy"*)
      kb "WHY: no script-source policy means CSP won't contain an XSS. It's defence-in-depth — on its own, missing CSP isn't exploitable, but it removes a safety net." ;;
    *"missing security header: x-frame-options"*)
      kb "WHY: without X-Frame-Options / CSP frame-ancestors the page can be framed → clickjacking (trick a logged-in user into clicking hidden UI)." ;;
    *"missing security header: strict-transport-security"*|*"hsts"*)
      kb "WHY: no HSTS means a user's first/clear-text request can be downgraded or intercepted (sslstrip)." ;;
    *"legacy tls"*|*"weak cipher"*)
      kb "WHY: TLS 1.0/1.1 and weak ciphers are deprecated and broken against modern attacks; many compliance regimes fail on them." ;;
    *"trace echoes"*|*"xst"*)
      kb "WHY: TRACE that reflects the request enables Cross-Site Tracing — reading headers/cookies that are otherwise HttpOnly. Disable TRACE." ;;
    *"reachable: /.git"*|*".git/"*)
      kb "WHY: an exposed .git lets anyone reconstruct your ENTIRE source code (and often secrets in history)."
      kb "CONFIRM: git-dumper <url>/.git/ ./out  — then grep the source for creds/keys." ;;
    *"reachable: /.env"*|*".env"*)
      kb "WHY: .env usually holds DB passwords, API keys, and app secrets in plaintext. Treat as a critical secret leak if real values are present." ;;
    *"reachable: /.svn"*)
      kb "WHY: exposed .svn leaks source like .git. Use svn-extractor to dump it." ;;
    *backup*|*dump.sql*|*db.sql*|*".bak"*)
      kb "WHY: downloadable backups/DB dumps can contain the whole database, source, or credentials. Download and inspect." ;;
    *swagger*|*openapi*|*"api/"*)
      kb "WHY: exposed API docs reveal every endpoint & parameter — a map for finding authz/IDOR/injection bugs. Enumerate each route for missing auth." ;;
    *actuator*)
      kb "WHY: Spring Boot actuator endpoints can leak env vars, heap dumps, and sometimes allow RCE (/actuator/env, /heapdump, /jolokia). Check each one." ;;
    *"possible secrets in js"*|*"hard-coded secret"*|*"secrets ("*)
      kb "WHY: API keys/tokens shipped to the browser or app are attacker-readable. Validate each: cloud keys (AWS/GCP) and private keys are high impact; test what they unlock." ;;
    *"directory listing"*)
      kb "WHY: the server lists folder contents, exposing files not meant to be linked (backups, configs, uploads). Browse it for sensitive files." ;;
    *"verbose error"*|*"stack trace"*)
      kb "WHY: stack traces leak framework/version, file paths, and sometimes SQL — fingerprinting and a hint of injection points. Also signals debug mode left on." ;;
    *"host header"*)
      kb "WHY: if the app reflects the Host header into links/password-reset emails or cache keys, it enables web-cache poisoning and password-reset poisoning."
      kb "CONFIRM: resend with Host: evil.com and look for evil.com reflected in the body or Location." ;;
    *"put returned"*|*"delete returned"*|*"write access"*)
      kb "WHY: a working PUT/DELETE can upload a webshell or delete content. CONFIRM with a benign PUT of a test file then GET it back." ;;
    *"fingerprinted js libs"*|*"outdated"*)
      kb "WHY: old libraries carry public CVEs. Map each version at security.snyk.io / Retire.js; a vuln only bites if untrusted data reaches the affected API, so trace the data flow." ;;
    *"ftp anonymous"*)
      kb "WHY: anonymous FTP = unauthenticated file access, sometimes writable (upload webshell if it's web-served)." ;;
    *"snmp readable"*|*"community 'public'"*)
      kb "WHY: SNMP 'public' leaks device config, interfaces, routes, and sometimes credentials (snmpwalk / snmp-check)." ;;
    *"smb"*|*"445/tcp"*|*"139/tcp"*)
      kb "WHY: SMB often allows null/guest share listing or carries MS17-010-class RCE. CONFIRM: smbclient -L, crackmapexec smb, nmap --script smb-vuln-*." ;;
    *"open:"*)
      case "$f" in
        *"21/tcp"*)  kb "SERVICE FTP(21): test anonymous login; clear-text creds on the wire.";;
        *"23/tcp"*)  kb "SERVICE Telnet(23): clear-text remote admin — creds sniffable; default creds common.";;
        *"3389/tcp"*)kb "SERVICE RDP(3389): check NLA, BlueKeep (CVE-2019-0708), and password spraying.";;
        *"6379/tcp"*)kb "SERVICE Redis(6379): often unauthenticated → read/write keys, sometimes RCE via module/CONFIG. Try: redis-cli -h <ip> info.";;
        *"27017/tcp"*)kb "SERVICE MongoDB(27017): historically no-auth by default → full DB read/write. Try: mongo <ip>.";;
        *"9200/tcp"*)kb "SERVICE Elasticsearch(9200): frequently open & unauthenticated → full index read. curl <ip>:9200/_cat/indices.";;
        *"3306/tcp"*)kb "SERVICE MySQL(3306): test default/weak creds; check remote-access exposure.";;
        *"5432/tcp"*)kb "SERVICE PostgreSQL(5432): test default creds (postgres/postgres); exposed to the internet is a finding.";;
        *"25/tcp"*|*"587/tcp"*)kb "SERVICE SMTP: test open relay and VRFY/EXPN user enumeration.";;
        *"161/udp"*)kb "SERVICE SNMP(161): try community 'public'/'private' with snmpwalk.";;
      esac ;;
    *"submits a password via get"*|*"password via get"*)
      kb "WHY: GET puts the password in the URL — it's logged by the server, proxies and your browser history, and leaks via Referer to third parties."
      kb "FIX: use POST over HTTPS. CONFIRM: submit and check the server/access logs or browser history for the value." ;;
    *"non-https action"*|*"credentials to a non-https"*|*"served over http"*)
      kb "WHY: credentials sent over plain HTTP are readable by anyone on the path (MITM / sslstrip)."
      kb "FIX: force HTTPS for the whole auth flow and set HSTS." ;;
    *"anti-csrf"*|*"no anti-csrf token"*|*"possible csrf"*)
      kb "WHY: without an unpredictable per-request token (or strict SameSite cookies) an attacker's site can make the victim's browser submit this form — CSRF."
      kb "CONFIRM: replay the request from a different origin with the session cookie but no token; if it succeeds, it's vulnerable. FIX: synchronizer token + SameSite=Lax/Strict." ;;
    *"autocomplete"*)
      kb "WHY: minor — shared/kiosk browsers may cache the secret. FIX: autocomplete=new-password (signup) / current-password (login)." ;;
    *"file-upload form"*|*"unrestricted upload"*)
      kb "WHY: weak upload validation can let an attacker drop a webshell or stored-XSS file. FIX: allow-list type by magic bytes, store outside webroot, randomise names."
      kb "CONFIRM: upload a .php/.svg/.html, a double extension (shell.php.jpg), and a mismatched Content-Type; then try to fetch what you uploaded." ;;
    *"parameter-tampering"*|*"mass-assignment"*|*"hidden field"*)
      kb "WHY: hidden/client-set fields (role, price, isAdmin, redirect) are fully attacker-controlled. Trusting them → privilege escalation, price manipulation, open redirect."
      kb "CONFIRM: change the value and resubmit; try injecting extra fields like role=admin. FIX: enforce the value and authorization server-side." ;;
    *"login form"*)
      kb "TYPE: authentication surface. TEST: rate-limiting + lockout on failed logins, username enumeration (different error/timing for bad user vs bad password), default/weak creds, missing MFA, session fixation."
      kb "FIX: identical generic error for any failure, throttle + lockout, MFA, rotate the session id on login." ;;
    *"signup form"*)
      kb "TYPE: registration surface. TEST: user enumeration ('email already registered'), weak/absent password policy, no email verification, bot mass-registration."
      kb "FIX: verify email before activation, enforce a password policy, rate-limit + CAPTCHA, and return a generic 'check your email' message." ;;
    *"password-reset form"*)
      kb "TYPE: account-recovery surface. TEST: user enumeration, host-header poisoning of the reset link, token entropy/expiry/single-use, reset without proving old password."
      kb "FIX: generic response regardless of account existence, high-entropy single-use short-lived token, never build the link from the Host header." ;;
    *"dom-xss candidate"*|*"risky js sink"*|*"dom sink"*)
      kb "WHY: a user-controllable source (location.hash/search, document.referrer, postMessage) flowing into a sink (innerHTML, document.write, eval, .html()) is client-side (DOM) XSS — it never touches the server, so server-side filters miss it."
      kb "CONFIRM: trace each source to each sink in dom_sinks.txt; test e.g. #<img src=x onerror=alert(1)>. FIX: use textContent / safe DOM APIs, sanitise with Trusted Types / DOMPurify." ;;
    *"possible sql injection"*|*"sql error on injection"*)
      kb "WHY: a SQL error triggered by a quote means user input reaches a query unsanitised — classic SQL injection, often fully exploitable."
      kb "CONFIRM: sqlmap -u '<url>' -p <param> (authorized targets only). FIX: parameterised queries / prepared statements." ;;
    *"open redirect"*)
      kb "WHY: the app redirects to a user-supplied URL without validation — used for phishing (trusted domain → attacker site) and to bypass SSRF/OAuth allow-lists / steal OAuth tokens via redirect_uri."
      kb "CONFIRM: load the URL and watch the Location header. FIX: allow-list redirect targets or only permit relative paths." ;;
    *"samesite=none without secure"*)
      kb "WHY: SameSite=None requires Secure; without it modern browsers drop the cookie, and where accepted it rides cross-site over plain HTTP." ;;
    *"missing samesite"*)
      kb "WHY: SameSite=Lax/Strict stops the cookie riding along on cross-site requests — a cheap, strong CSRF defence. FIX: set SameSite on session cookies." ;;
    *"trusts origin: null"*)
      kb "WHY: 'null' origin comes from sandboxed iframes, data:/file: documents and some redirects — an attacker can produce it, so trusting it is an exploitable CORS hole with credentials." ;;
    *"subresource integrity"*|*"without subresource"*)
      kb "WHY: a third-party script with no integrity= hash runs with full page privileges; if that CDN/host is compromised, your users execute attacker JS (Magecart-style supply-chain attack)."
      kb "FIX: add integrity=\"sha384-…\" crossorigin on external <script>/<link>, or self-host." ;;
    *"mixed content"*)
      kb "WHY: an HTTPS page loading http:// resources can be tampered with in transit (script injection) and browsers block/limit them. FIX: load every subresource over https." ;;
    *"confirmed reflected xss"*)
      kb "TYPE: Cross-Site Scripting (reflected) · CONFIDENCE: HIGH — a markup canary was reflected unencoded and would execute."
      kb "IMPACT: run JS in victims' sessions (steal tokens, act as them). FIX: context-aware output encoding + CSP." ;;
    *"confirmed sql injection"*|*"boolean-based sqli"*)
      kb "TYPE: SQL injection · CONFIDENCE: HIGH (error) / MEDIUM (boolean). IMPACT: read/modify the database, often auth bypass or data theft."
      kb "NEXT: confirm/enumerate with  sqlmap -u '<url>' -p <param> --batch  (authorized only). FIX: parameterised queries." ;;
    *"confirmed path traversal"*|*"lfi"*)
      kb "TYPE: Path traversal / Local File Inclusion · CONFIDENCE: HIGH — /etc/passwd was returned. IMPACT: read arbitrary files (configs, keys, source)."
      kb "FIX: canonicalise + allow-list paths; never pass user input to file APIs." ;;
    *"confirmed template injection"*|*"ssti"*)
      kb "TYPE: Server-Side Template Injection · CONFIDENCE: HIGH — 7*7 evaluated to 49. IMPACT: frequently escalates to RCE depending on the engine."
      kb "NEXT: map the engine (Jinja2/Twig/Freemarker…) and its sandbox escape. FIX: don't render user input as a template." ;;
    *"confirmed os command injection"*|*"blind command injection"*)
      kb "TYPE: OS command injection · CONFIDENCE: HIGH — 'id' executed (or a timed delay fired). IMPACT: full command execution on the host."
      kb "FIX: avoid shelling out; if unavoidable, pass args as a list and strictly allow-list input." ;;
    *"valid basic credential"*|*"valid form credential"*|*"valid credential"*)
      kb "TYPE: weak/guessable credentials · CONFIDENCE: HIGH. IMPACT: account takeover."
      kb "FIX: enforce strong passwords, rate-limit + lockout, MFA, and alert on spraying." ;;
    *"confirmed ssrf"*)
      kb "TYPE: Server-Side Request Forgery · CONFIDENCE: HIGH — the server fetched an internal/metadata URL."
      kb "IMPACT: read cloud metadata (steal IAM creds), reach internal services, pivot. FIX: allow-list egress hosts, block link-local 169.254.169.254, disable redirects." ;;
    *"confirmed crlf"*|*"header injection"*)
      kb "TYPE: CRLF / HTTP response-header injection · CONFIDENCE: HIGH. IMPACT: set cookies, poison caches, or split responses (→ XSS)."
      kb "FIX: strip CR/LF from anything reflected into headers; use the framework's header API." ;;
    *"confirmed nosql injection"*|*"nosql operator injection"*)
      kb 'TYPE: NoSQL injection · CONFIDENCE: HIGH (error) / MEDIUM (diff). IMPACT: auth bypass, data extraction via operator injection ($ne/$gt/$where).'
      kb "FIX: validate types, reject objects where a string is expected, use safe query builders." ;;
    *"confirmed xxe"*)
      kb "TYPE: XML External Entity · CONFIDENCE: HIGH — an external entity resolved. IMPACT: read local files, SSRF, sometimes RCE."
      kb "FIX: disable DTD/external-entity processing in the XML parser (FEATURE_SECURE_PROCESSING / disallow-doctype-decl)." ;;
    *"confirmed 403 bypass"*|*"403 bypass"*)
      kb "TYPE: access-control bypass · CONFIDENCE: HIGH — a protected URL returned 200 via a path/header trick."
      kb "IMPACT: reach restricted functionality. FIX: enforce authz at the app layer, not just the edge/proxy; normalise paths before the access check." ;;
    *"redis"*"unauthenticated"*|*"redis"*"responded"*)
      kb "TYPE: unauthenticated data store · CONFIDENCE: HIGH. IMPACT: read/overwrite keys; often RCE via CONFIG SET + module/cron. FIX: require AUTH, bind to localhost, enable protected-mode." ;;
    *"elasticsearch"*"unauthenticated"*|*"memcached"*"unauthenticated"*|*"mongodb"*)
      kb "TYPE: unauthenticated data service · CONFIDENCE: HIGH. IMPACT: full data read (and write). FIX: enable auth, firewall the port, never expose to the internet." ;;
    *"nfs"*"exports"*)
      kb "TYPE: world-readable NFS export · CONFIDENCE: HIGH. IMPACT: mount and read/write files, sometimes UID-spoof to root. FIX: restrict exports by host, use root_squash + Kerberos." ;;
    *"jwt is rs/es/ps"*|*"algorithm-confusion"*)
      kb "TYPE: JWT algorithm confusion · verify the server rejects HS256 tokens signed with its RSA public key (CVE-class). FIX: pin the expected alg server-side." ;;
    *"method-override"*)
      kb "WHY: if the app honours X-HTTP-Method-Override, a GET-allowed request can smuggle a PUT/DELETE past edge rules that only filter real verbs. FIX: ignore override headers or apply authz after resolving the effective method." ;;
    *"mass assignment"*)
      kb "WHY: the endpoint bound attacker-supplied fields (role/isAdmin/balance) straight onto the object. IMPACT: privilege escalation. FIX: allow-list bindable fields (DTOs), never bind the raw request." ;;
    *) : ;;
  esac
}
