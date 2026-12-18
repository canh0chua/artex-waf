# artex-waf

Defensive research repo: WAF / edge rules and SIEM queries to detect and
blunt ARTEX-style agentic AI pentest attacks (BaaRai/ARTEX and forks),
for AWS WAF, Cloudflare, Splunk, Datadog, AWS GuardDuty/EventBridge, and GCP SCC/Cloud Armor.

This repo is DEFENSIVE. It contains detection rules and mitigations for
web/WAF and SIEM layers. It does not contain attack tooling.

---

## Evidence base

- FBI FLASH-20261113-001 (ic3.gov/CSA/2026/261113.pdf): ARTEX TTPs, IOCs
- Microsoft Threat Intelligence, 2026-10-21 / 11-05 / 11-25 posts: Storm-0940
  ARTEX campaigns, defender guidance, hunting queries
- MalwareMustDie MMD-072-2026: ARTEX detection signature pack (Sigma,
  Suricata, Snort, KQL, osquery, YARA, STIX)
- CrowdStrike / Zscaler / Check Point / Censys / Wiz campaign write-ups

---

## Key ARTEX edge fingerprints

User agents (D0 - cheap, spoofable, still useful as signals):

- artex-enrich/1.0 - enrichment probe; short GET, no redirects, reads only
  the page title
- norma/0.4 - built-in web-fetch of the Norma SDK agent core (also used by
  other agents; treat as context, not proof)
- ArtEx/1.0 (Mozilla/5.0 (compatible; ArtEx/1.0)) - WorkOS incident
- Fork UAs: ARTEX-Nuclei-Fingerprint/1.0, ARTEX-CredHunter/2.0,
  artex-selfupdate, scopeweaver, Mozilla/5.0 (spa-api-recon), ayven, spectrum,
  kartex, artex-ai, evil-artex, 4rt3x, k1_artex, artex_verify_first,
  artex-ultra, antifox, diting, baize, artex-cc, codescan-artex, artext,
  artex-advloop, wsartex, prtseek, artex-forensics, proofline, artex-iot
- Behavioral baseline: high-frequency automated requests with sequential
  enumeration against login/search endpoints (Zscaler), machine-tempo
  bursts, iterative retries after blocks

Behavioral (D2 - durable, spoof-resistant):

- Sequential ID enumeration on record endpoints (IDOR hunting at machine
  speed)
- Password spraying across identity providers with rotating UAs but stable
  ASN/source
- .env / config / key file path probing bursts
- Short-lived web shells with incrementing filenames, each running one
  command (correct-until-clean loop)
- Outbound C2-style egress to webhook.site / rotating endpoints (server-side
  detection, out of WAF scope but paired with IR)
- SQL error-farming markers, e.g. S-RM observed `ARTEX' UNION SELECT 1--`

---

## Repo layout

- rules/aws-waf/ - AWS WAFv2 rule groups (Terraform + JSON)
- rules/cloudflare/ - Cloudflare WAF custom rules + rate limit rules
- rules/splunk/ - Splunk SPL detection queries
- rules/datadog/ - Datadog log queries + monitors
- rules/aws-guardduty/ - AWS GuardDuty managed-finding mapping + CloudTrail/EventBridge patterns for post-compromise IAM/Bedrock/S3 activity
- rules/gcp-scc/ - GCP SCC Event Threat Detection findings + Cloud Audit Logs custom queries + Cloud Armor rules
- fixtures/ - sample malicious/benign requests for rule tests
- tools/ - fixture test harness

---

## AWS WAF: ARTEXAgenticDetection rule group

(`rules/aws-waf/artex-detection-rules.json`, 7 rules, ~110 WCU)

| # | Rule | Action | Purpose |
|---|---|---|---|
| 1 | artex-ua-known | Block | `artex-enrich/*`, `norma/*`, `artex-selfupdate`, `ArtEx/1.0` - zero-FP strings |
| 2 | artex-fork-ua | Count -> Block | fork UAs (23 tokens; Count-first): scopeweaver, spa-api-recon, credhunter, kartex, artex-ai, evil-artex, 4rt3x, k1_artex, artex_verify_first, artex-ultra, antifox, diting, baize, artex-cc, codescan-artex, artext, artex-advloop, wsartex, prtseek, artex-forensics, proofline, artex-iot - rotates fast, count first |
| 3 | artex-secret-path-probe | Count | `/.env`, `/etc/shadow`, IAM role paths - burst-probing signature |
| 4 | artex-sqli-marker | Count | S-RM observed `ARTEX' UNION SELECT 1--`, attribution telemetry |
| 5 | artex-enumeration-tempo | RateBased, Count | 300 req/min scoped to login/search/api paths - the D2 behavioral brake |

### Deployment (Terraform sketch)

    resource "aws_wafv2_rule_group" "artex" {
      name     = "ARTEXAgenticDetection"
      scope    = "CLOUDFRONT"
      capacity = 110
      # paste rules from rules/aws-waf/artex-detection-rules.json
      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = "ARTEXAgenticDetection"
        sampled_requests_enabled   = true
      }
    }

Attach to the WebACL, ship in Count for 7 days (MalwareMustDie playbook:
validate against benign data before Block), then flip priorities 1 to
Block and evaluate the rest weekly against your own traffic peaks. The
fork-UA rule (priority 2) is Count-first by design: rebrands rotate fast,
so read its counts weekly and only promote once you see a stable match
rate. Rule 6/7 (JA4 tempo + token-in-URL) are new in v2 and cover the
UA-rotating fork shape - they stay Count for the same 7-day window.

---

## Cloudflare: zone custom rules

(`rules/cloudflare/artex-custom-rules.md`)

### Rule 1: known ARTEX user agents (Block)

    (http.user_agent starts_with "artex-enrich") or
    (http.user_agent starts_with "norma/") or
    (http.user_agent contains "ArtEx/1.0") or
    (http.user_agent starts_with "artex-selfupdate") or
    (http.user_agent contains "ARTEX-Nuclei-Fingerprint") or
    (http.user_agent contains "ARTEX-CredHunter") or
    (http.user_agent contains "scopeweaver") or
    (http.user_agent contains "spa-api-recon") or
    (http.user_agent contains "kartex") or
    (http.user_agent contains "artex-ai") or
    (http.user_agent contains "evil-artex") or
    (http.user_agent contains "4rt3x") or
    (http.user_agent contains "k1_artex") or
    (http.user_agent contains "artex_verify_first") or
    (http.user_agent contains "artex-ultra") or
    (http.user_agent contains "antifox") or
    (http.user_agent contains "diting") or
    (http.user_agent contains "baize") or
    (http.user_agent contains "artex-cc") or
    (http.user_agent contains "codescan-artex") or
    (http.user_agent contains "artext") or
    (http.user_agent contains "artex-advloop") or
    (http.user_agent contains "wsartex") or
    (http.user_agent contains "prtseek") or
    (http.user_agent contains "artex-forensics") or
    (http.user_agent contains "proofline") or
    (http.user_agent contains "artex-iot")

Action: **Block** (custom response body, do not echo the reason).
Note: `norma/` is shared SDK - start in Log on mixed-traffic zones.

### Rule 2: machine-tempo enumeration (Managed Challenge)

Rate limiting rule, custom:

    (http.request.uri.path matches "(?i)(login|signin|search|/api/)" and
     not cf.bot_management.verified_bot)

Threshold: >150 requests / 1 min / per JA4+IP combination. Action:
**Managed Challenge**. With Bot Management (paid): require
`cf.bot_management.score >= 30` on record-read endpoints, log JA4
(ARTEX workers = stock Go/python clients, distinct JA4s vs real
browsers).

### Rule 3: secret/credential path probing (Managed Challenge)

    (http.request.uri.path matches
     "(?i)(\\.env$|\\.git/config|/etc/shadow|id_rsa|\\.aws/credentials|web\\.config|\\.ssh/)")

### Rule 4: LLM-enrichment request shape (Log only)

    (http.request.method eq "GET" and
     len(http.request.headers["accept"][0]) == 0 and
     len(http.request.headers["referer"][0]) == 0 and
     http.user_agent eq "")

Generic bot shape alone - log only, correlate with Rule 2 state.

### Rule 5: S-RM SQL marker (Block)

    (http.request.body.raw contains "ARTEX' UNION SELECT 1--" or
     http.request.uri.query contains "ARTEX%27%20UNION%20SELECT%201--")

### Tuning notes

- Rate limits aggregate best on JA4+IP when available, else IP. ARTEX
  rotates UAs and uses residential proxies; UA blocks catch lazy forks,
  tempo+JA4 catches the rest.
- Put identity/login endpoints behind Cloudflare Access or Turnstile on
  forms - spraying is ARTEX's most common first move against logins
  (Storm-0940 M365 password spraying via ConnectWise identities).
- Log all five rules to Logpush/SIEM; review the shape signals monthly.

---

## Splunk SPL queries

(`rules/splunk/artex-detection-queries.spl`)

Deploy as alert searches (5-15 min cron) or risk rules feeding an
"Agentic Offensive Framework" risk object. Correlate, do not
auto-block. Field names assume Splunk CIM; adjust sourcetypes.

### 1. Known ARTEX user agents

    index=web OR index=waf
    | regex http_user_agent="(?i)(artex-enrich|artex-selfupdate|ARTEX-Nuclei-Fingerprint|ARTEX-CredHunter|scopeweaver|spa-api-recon|kartex|artex-ai|evil-artex|4rt3x|k1_artex|artex_verify_first|artex-ultra|antifox|diting|baize|artex-cc|codescan-artex|artext|artex-advloop|wsartex|prtseek|artex-forensics|proofline|artex-iot|ArtEx/1\.0)"
    | stats count dc(http_user_agent) as uas values(http_user_agent) as ua_list
            min(_time) as first_seen max(_time) as last_seen values(url) as urls by clientip
    | eval duration=last_seen-first_seen
    | sort - count

Risk(score=50) + notable; block-list upstream if repeated.
`norma/*` UA is shared SDK - risk(score=15), correlates only.

### 2. Machine-tempo sequential enumeration (the durable D2 signal)

    index=web sourcetype=access_combined
    | regex uri="(?i)/(login|signin|search|api/)"
    | rex field=uri "(?<base_uri>[^\?]*?)(?<=\d)(\?\S*)?$"
    | streamstats count as seq by clientip base_uri _time
    | eventstats count as burst_count dc(uri) as distinct_uris by clientip
    | where burst_count > 150 AND distinct_uris / burst_count > 0.7
    | stats count as requests values(uri) as sample_uris
            min(_time) as first max(_time) as last by clientip base_uri
    | eval tempo_per_min = requests / max(1, (last-first)/60)
    | where tempo_per_min > 60

Risk(score=70). ARTEX signature: >60 req/min on one endpoint class with
70%+ distinct URIs (enumeration, not retry).

UA-rotation variant (spoof-aware):

    index=web sourcetype=access_combined
    | bucket _time span=5m
    | stats dc(http_user_agent) as ua_rotation count as requests by clientip _time
    | where ua_rotation >= 4 AND requests > 100

Risk(score=60). Legit clients rarely rotate >2 UAs per 5 min.

### 3. Secret / credential path probing bursts

    index=web
    | regex uri="(?i)(\.env$|/etc/shadow|id_rsa|\.aws/credentials|web\.config|\.ssh/|\.git/config|/\.git/HEAD)"
    | stats count dc(uri) as probes values(uri) as uris by clientip
    | where count > 10

Risk(score=60) + notable. >10 distinct secret paths per src in window.

### 4. Password spray / credential stuffing (identity plane)

AWS CloudTrail variant:

    index=aws_cloudtrail sourcetype=aws:cloudtrail
      eventName=ConsoleLogin OR eventName=AssumeRole
    | stats count as attempts dc(userName) as principals
            values(eventType) as events by sourceIPAddress
    | where attempts > 20 AND principals > 5
    | join sourceIPAddress [
      search index=aws_cloudtrail eventName=ConsoleLogin
      | search "responseElements.ConsoleLogin"="*Success*"
      | stats count as successes by sourceIPAddress ]
    | where successes > 0

Risk(score=90) - failures across many principals + any success from
same src = spray-then-escalate, the ARTEX cloud pattern.

Entra ID variant (needs Splunk Add-on for Microsoft Security):

    index=microsoft_entra
      status.errorCode IN ("7000215","7000222","50126","50053")
    | stats count as failures dc(userPrincipalName) as principals by ipAddress
    | where failures > 15 AND principals > 3
    | join ipAddress [
      search index=microsoft_entra SignInLogs status.errorCode=0
      | stats count as successes by ipAddress ]

Risk(score=90) + notable, page on success-after-spray. Microsoft 25 Nov:
one source, several principals, AADSTS7000215/7000222 failures then a
success within the hour.

### 5. Cognito anonymous self-registration burst (MMD v1.1.1)

    index=aws_cloudtrail eventName IN ("SignUp","ConfirmSignUp","InitiateAuth","GetId","GetCredentialsForIdentity")
      eventSource="cognito-idp.amazonaws.com" OR eventSource="cognito-identity.amazonaws.com"
    | stats count as events dc(eventName) as stages values(userName) as users by sourceIPAddress
    | where stages >= 3 AND events > 20

Risk(score=65). Anonymous-identity farming at machine speed.

### 6. Web shell deployment + incrementing shells

    index=web sourcetype=access_combined method=POST
    | regex uri="(?i)\.(aspx|jsp|jspx|asp|ashx)$"
    | regex uri="(?i)(upload|uploadfile|attachments|tmp|static|media)"
    | stats count values(uri) as shells by clientip, http_user_agent
    | where count > 3

Risk(score=85) + notable. WAF sees the POST; incrementing-name loop is
server-side (MMD osquery/YARA rules).

### 7. ARTEX marker payloads + console probes (attribution)

    index=web
    | regex _raw="ARTEX' UNION SELECT 1--"
    | stats count by clientip, uri, http_user_agent

    index=web uri_path="/api/intercept/history" OR uri_path="/setup"
    | regex response="(?i)(artex|intercept)"
    | stats count by clientip, uri_path, status

Risk(score=40). Generic SQLi handled by WAF managed rules; this
attributes the operator. Console probes = someone enumerating the
1,600+ exposed consoles (Censys).

### 8. LLM API egress from your infrastructure (server-side, not WAF)

FBI/Zscaler: api.deepseek.com, open.bigmodel.cn, api.x.ai,
api.anthropic.com; unexpected outbound = agent loop running inside.

    index=proxy OR index=dns OR sourcetype=pan:traffic
    | regex dest="(?i)(api\.deepseek\.com|open\.bigmodel\.cn|api\.x\.ai|api\.anthropic\.com|api\.openai\.com|webhook\.site)"
    | stats count values(dest) as destinations dc(dest) as dest_count by src_ip
    | where dest_count >= 2

Risk(score=75) + notable. Multiple distinct LLM/webhook destinations
from one internal host = agentic framework beaconing.

### 9. WAF enforcement telemetry

    index=waf (rule="ARTEXAgenticDetection" OR rule="ArtexUaKnown" OR rule="ArtexEnumTempo")
    | stats count by rule, action, clientip
    | sort - count

Feed dashboards; rising EnumTempo counts = tempo brake holding, source
deserves a block review.

### 10. Risk-based correlation (the actual alert)

    index=risk risk_object_type="ip"
      risk_message IN ("*artex*", "*enumeration*", "*secret-path*", "*spray*")
    | stats sum(risk_score) as total_risk dc(analysis_type) as signal_diversity
            values(risk_message) as signals by risk_object
    | where total_risk >= 100 AND signal_diversity >= 2

Notable, severity=critical. Two independent signals (e.g. UA match +
tempo) beats any single rule; single-signal stays a risk bump.

---

## Datadog log queries + monitors

(`rules/datadog/artex-detection-queries.md`)

Log Management queries + scheduled monitors (5-15 min eval) feeding
Security > Signals. Assumes standard facets (http.url, http.useragent,
network.client.ip, @evt.name); adjust to your pipeline. Group related
signals on `@network.client.ip` so UA match + tempo burst + secret
probes from one IP collapse into one investigation.

### 1. Known ARTEX user agents

    service:(web OR api) @http.useragent:("*artex-enrich*" OR
    "*artex-selfupdate*" OR "*ARTEX-Nuclei-Fingerprint*" OR
    "*ARTEX-CredHunter*" OR "*scopeweaver*" OR "*spa-api-recon*" OR "*kartex*" OR "*artex-ai*" OR "*evil-artex*" OR "*4rt3x*" OR "*k1_artex*" OR "*artex_verify_first*" OR
    "*artex-ultra*" OR "*antifox*" OR "*diting*" OR "*baize*" OR "*artex-cc*" OR "*codescan-artex*" OR "*artext*" OR "*artex-advloop*" OR "*wsartex*" OR "*prtseek*" OR "*artex-forensics*" OR "*proofline*" OR "*artex-iot*" OR
    "*ArtEx/1.0*")

Group by `@network.client.ip`. Monitor: >5 events / 15 min -> High.
`*norma/*` UA shared SDK -> log-only, correlate with tempo (#2).

### 2. Machine-tempo sequential enumeration

    service:(web OR api)
    @http.url_details.path:(*login* OR *signin* OR *search* OR *api/*)
    @http.useragent:("Mozilla*" OR "*python*" OR "Go-http-client*" OR "")

Group by `@network.client.ip` + `@http.url_details.path`. Monitor:
>300 requests / 5 min per IP on scoped paths -> High; >600 ->
Critical + upstream block nomination.

ARTEX fingerprint: 70%+ distinct URIs on one endpoint class at machine
tempo (enumeration) vs retries of the same URI (brute).

### 3. Secret / credential path probing

    service:(web OR api)
    @http.url_details.path:("*.env" OR "*etc/shadow*" OR "*id_rsa*" OR
    "*.aws/credentials*" OR "*web.config*" OR "*.ssh/*" OR "*/.git/*")

Monitor: >10 distinct paths / 15 min -> High. ATT&CK tag T1552.

### 4. Identity plane: password spray

Entra:

    @evt.name:(UserSignIn) @status.errorCode:(7000215 OR 7000222 OR
    50126 OR 50053)

Monitor: >15 failures across >3 distinct users from one IP / 15 min ->
High. Success-after-spray watcher:

    @evt.name:(UserSignIn) @status.errorCode:0
    @network.client.ip:<failed-spray-ip-in-last-24h>

CloudTrail:

    @evt.name:(ConsoleLogin OR AssumeRole) @evt.outcome:(failure)

Monitor: >20 failures / >5 principals / 15 min -> High; same
success-followup shape. The escalation (success after failures across
principals) is the page-the-oncall signal.

### 5. Cognito anonymous self-registration burst

    @evt.name:(SignUp OR ConfirmSignUp OR InitiateAuth OR GetId OR
    GetCredentialsForIdentity)
    @evt.source:(cognito-idp.amazonaws.com OR
    cognito-identity.amazonaws.com)

Monitor: >=3 distinct stages AND >20 events from one IP / 15 min ->
High (MMD v1.1.1, Datadog MadPot case).

### 6. Web shell POST echo

    service:(web OR api) @http.method:POST
    @http.url_details.path:(*.aspx OR *.jsp OR *.jspx OR *.asp OR
    *.ashx)
    @http.url_details.path:(*upload* OR *attachments* OR *tmp* OR
    *static* OR *media*)

Monitor: >3 POSTs to script-extension paths in upload dirs from one IP
/ 15 min -> Critical. Pair with osquery/YARA server-side (MMD-072).

### 7. LLM API egress (server-side beacon detection)

    @network.destination.name:(*api.deepseek.com* OR
    *open.bigmodel.cn* OR *api.x.ai* OR *api.anthropic.com* OR
    *api.openai.com*) OR
    @dns.question.name:(api.deepseek.com OR open.bigmodel.cn OR
    api.x.ai OR api.anthropic.com OR webhook.site)

Monitor: >=2 distinct LLM/webhook destinations from one internal host
/ 30 min -> High. FBI FLASH: unexpected outbound LLM calls +
CLIProxyAPI/New API reseller endpoints = agentic framework inside
your perimeter.

### 8. WAF enforcement telemetry

Cloudflare Logpush or AWS WAF logs:

    @waf.ruleId:(*artex*) @waf.action:(block OR count)

Dashboard: block counts by rule + IP over 24h. Rising `count` action
volume on the tempo rule = brake holding; nominate those IPs for
block-list review.

### Monitor priority mapping

| Query | Monitor condition | Priority |
|---|---|---|
| 1 UA known | >5 / 15 min | High |
| 2 Tempo | >300 / 5 min | High/Critical |
| 3 Secret probe | >10 distinct / 15 min | High |
| 4 Spray + success | any success after spray | Critical |
| 5 Cognito farm | 3 stages + >20 / 15 min | High |
| 6 Webshell POST | >3 / 15 min | Critical |
| 7 LLM egress | 2+ destinations / 30 min | High |
| 8 WAF telemetry | rising count | Dashboard |

---

## Research notes

### Where the edge can actually see ARTEX

| ATT&CK phase | Edge-visible? | Signal |
|---|---|---|
| Initial recon (T1595) | Yes | UA strings, request tempo, path probes |
| Initial access (T1190) | Partial | SQLi/SSTI/XXE payloads, but modern ARTEX favors valid creds + logic abuse |
| Foothold (T1505.003) | No (post-exploitation) | server-side EDR/log detection only |
| PrivEsc / internal recon | No | identity plane (Entra/CloudTrail), not WAF |
| C2 | No (outbound) | egress proxy / DNS, not WAF |

Key insight from the campaign data (Storm-0940 ConnectWise, Korea
finance, Vapor Panda): ARTEX's most common web entry is NOT exotic
payloads - it is password spraying, credential stuffing, IDOR
enumeration at machine tempo, and abuse of valid-but-overprivileged
identities. WAF rules must therefore lean behavioral
(rate/tempo/sequence), with string rules as cheap wins.

### Signal tiers (after MalwareMustDie D0/D1/D2 durability axis)

- D0 (fragile strings): UA tokens, response markers, payload strings.
  Block-worthy only when zero-FP (artex-enrich, ArtEx/1.0). Spoofed in
  seconds by a competent fork.
- D1 (semi-durable): default ports (8787/8790), console title,
  /opt/artex paths, realm="ARTEX". Useful on origin responses, not
  requests.
- D2 (durable behavior): machine-tempo enumeration, sequential ID
  iteration, retry-after-block loops, rotating UA + stable ASN. This is
  what survives across 45+ known forks (GitGuardian count) and what the
  rules here weight most.

### UA inventory (observed in the wild)

| UA | Origin | Tier |
|---|---|---|
| artex-enrich/1.0 | upstream + WorkOS incident | block |
| norma/0.4 | Norma SDK web-fetch (upstream) | log, shared with other agents |
| ArtEx/1.0 (compatible) | WorkOS incident | block |
| artex-selfupdate | fork tooling | block |
| ARTEX-Nuclei-Fingerprint/1.0 | fork | block |
| ARTEX-CredHunter/2.0 | fork | block |
| scopeweaver, spa-api-recon | ScopeWeaver fork | log (T2) |
| ayven, spectrum | forks | log |
| kartex, artex-ai, evil-artex, 4rt3x, k1_artex, artex_verify_first | rebrands / iterators | log |
| artex-ultra, antifox, diting, baize, artex-cc, codescan-artex, artext, artex-advloop, wsartex, prtseek, artex-forensics, proofline, artex-iot | rebrands / iterators / rebuilds (2026-12-13..18) | log |
| curl/7.88.1, python-requests | generic, JPCERT examples | enrichment only |

### Machine-tempo thresholds seen in campaign data

- Zscaler: "high-frequency automated requests with sequential
  enumeration against login/search endpoints"
- Microsoft: one source signing in for several service principals
  within the hour, invalid-secret + expired-secret failures then a
  success
- FBI: initial targeting to privileged access < 3 hours (compressed
  detection window is the whole problem - hence edge rate limits matter
  even though they are blunt)

### AWS WAF vs Cloudflare capability mapping

| Need | AWS WAFv2 | Cloudflare |
|---|---|---|
| UA matching | ByteMatch on SingleHeader | http.user_agent expr |
| Rate per IP | RateBasedStatement (per-IP or forwarded-IP) | rate limiting rules, JA4 key (paid) |
| Bot scoring | none native (Bot Control = paid add-on) | bot_management.score (paid) |
| JA4 fingerprinting | no | yes (paid, logs + rule key) |
| Challenge interstitial | CAPTCHA/Challenge actions | Managed Challenge |
| Sequence memory | no (stateless rules) | no (stateless; approximate w/ rate) |
| Response inspection | response inspections on web ACLs | transform rules / workers |

Neither has first-class sequence state - true D2 sequence detection
needs origin/SIEM (Sigma Class F correlations from MMD-072-2026) or a
bot management product. The WAF layer is a tempo brake, not a brain.

### False-positive watchlist

- norma/ prefix: shared SDK, watch legit integrations
- /api/ scoped rate: partner integrations with bursty batch pulls -
  scope down or whitelist known partner UAs/IPs
- .env probe rule: some SPA devtools request /env - URL_DECODE +
  ENDS_WITH on ".env" exact, not ".env.*"
- Rate thresholds: start at 2x observed peak of your own top API
  client, halve weekly toward target

---

## Testing

Fixture harness (`tools/test_fixtures.py`, 33 cases, all pass):

    python3 tools/test_fixtures.py

- `fixtures/malicious.json` - artex-enrich probe, norma fetch,
  credhunter fork, .env probe, S-RM SQL marker, WorkOS ArtEx UA,
  ScopeWeaver fork, KARTEX/4RT3X/EVIL-ARTEX/ARTEX_verify_first/ARTEX-AI/
  K1_ARTEX rebrands, ayven/spectrum forks (log-only), ARTEX-Ultra/Antifox/
  DITING/BaiZe/ARTEX-CC/CodeScan-Artex/ARText/artex-advloop/WSARTEX/PRTSeek/
  artex-forensics/proofline/ARTEX-IOT rebrands
- `fixtures/benign.json` - Chrome browser, partner API client, SPA
  /env/settings route, curl health check, legit "union station" query

Same request shapes drive both the WAF rules and the Splunk/Datadog
monitors.

---

## Cloud-native packs (AWS + GCP)

Pre-post-compromise AWS activity is covered by `rules/aws-waf/` (edge);
the post-compromise cloud side (IAM, Bedrock, S3) is covered by
`rules/aws-guardduty/`. GCP has its own pack at `rules/gcp-scc/` covering
Security Command Center Event Threat Detection, Cloud Audit Logs, and
Cloud Armor.

AWS (`rules/aws-guardduty/`):
- GuardDuty findings mapped to ARTEX stages: `AttackSequence:IAM/CompromisedCredentials` (Critical), `Exfiltration:S3/AnomalousBehavior`, `Stealth:IAMUser/CloudTrailLoggingDisabled` (page immediately), plus AI Protection findings for stolen-Bedrock staging: `AnomalousModelInvocation`, `CostHarvesting`, `PromptInjection.Direct`
- 10 CloudTrail/EventBridge patterns A1-A10 (JSON at `rules/aws-guardduty/artex-eventbridge-patterns.json`): access key created for another user, credential-report generation, IAM enumeration burst, cross-account AssumeRole burst, trail tampering, bucket-made-public, console-login-without-MFA, Bedrock invocation via Go-http-client UA, Bedrock model enumeration, secrets-manager burst read
- Zero-FP detections (A5, A6, A7, key-created, trail tampering) wire straight to incident; tempo-based ones start as 7-day log-review and promote

GCP (`rules/gcp-scc/`):
- SCC Event Threat Detection: AI-agent findings (`AGENT_ENGINE_EXCESSIVE_FAILED_ATTEMPT`, port-scanning-from-AI-agent, metadata-token theft, token-creator grants to agents, BQ/CloudSQL agent-initiated exfil, `AGENT_SERVICE_ACCOUNT_MUTATION_ATTEMPT`), IAM data-access findings, brute force
- Cloud Audit Logs queries G1-G8: SA key on dormant account, bulk IAM enumeration, cross-project impersonation burst, logging sink tampering, key upload, BQ export to external project, metadata-token storm, firewall-weakening
- Cloud Armor: CA1/CA2 UA rules, CA3 secret-path probing, CA4 SQLi marker, CA5 rate-based ban 100/60s, CA6 login-endpoint throttle 429, CA7 JA4-keyed rate limit (catches UA-rotating forks); Threat Intelligence: deny Tor exits, preview known-malicious; NEVER deny cloud-IP lists

Both packs follow the same 7-day monitor/preview playbook. Deployable rule
files are committed alongside the README; the README is the single reference.

---

## Fork shape (Dec 2026)

Recent forks cluster into a few shapes: English-re-release / translation
(BaaRai, jiwoochris/artex-global, scopeweaver, bdg9412/artex-ko-plus,
Ernket/CodeScan-Artex), rebrand/re-skin (kartex, artex-ai, evil-artex,
4rt3x, k1_artex, artex_verify_first, artex-ultra, antifox, diting,
baize, artex-cc, artext, artex-advloop, wsartex, prtseek, artex-forensics,
proofline, artex-iot), from-scratch rebuilds (jdmoore0883/ARTEX-NX,
kvx07/artex-nova, juhanimerilehto/artex-lite, mcorreiam/artex-robotizeme,
Xorions/ARTEX-code), and deception-resistant honeypot-handling variants.

All of them ship a distinctive UA token (mostly `artex*`, `*ultra*`,
`*antifox*`, `*diting*`, `*baize*`, `*cc*`, `*codescan*`, `*forensics*`,
`proofline`, etc.) and the same hunting tempo. Treat the UA tokens as
cheap first-line D0 signals and weight the tempo/sequence rules for
detection. The 2026-12-13..18 batch adds ARTEX-Ultra (markmini1234,
honeypot-detection variant, 1,046+ stars), antifox (AntiFox-AI, v2.2.0),
DITING (bluechips-zhao, LLM-driver), BaiZe (Aqr325, RuoJi6-based
memory/agent improvements), ARTEX-CC (sresarehumantoo, Claude Code
MCP platform), CodeScan-Artex (Ernket/osaco, code-audit), ARText
(markzhong88, ARKit-derived), artex-advloop (luoate, loop iterations),
WSARTEX (willsurpass, multi-agent local panel), PRTSeek
(Team-intN18-SoybeanSeclab, CTF agent), artex-forensics (darkfibr,
forensics bundle), proofline (nemo-crypto, mirror), ARTEX-IOT
(buobo, IOT protocol adapter).

Detection posture: every variant is in Count/log mode here (D0), with no
fork token validated for Block yet. New forks are added as tokens, not
as new rules.

## Status

Research scaffold. All rules monitor/count mode first; promote to
block after 7-day benign validation in your own environment
(MalwareMustDie playbook guidance, and just good WAF hygiene).

## Sources

- FBI FLASH-20261113-001, Threat Overview of ARTEX Autonomous Penetration
  Testing Framework (ic3.gov/CSA/2026/261113.pdf)
- Microsoft Threat Intelligence: Storm-0940 ARTEX ConnectWise supply chain
  (2026-10-21); ARTEX abuse expands to financial sector (2026-11-06); What
  defenders need to know about ARTEX (2026-11-25)
- MalwareMustDie MMD-072-2026 ARTEX detection signature pack v1.1.7
  (Sigma/Suricata/Snort/KQL/osquery/YARA/STIX)
- Zscaler ThreatLabz: ARTEX targeting South Korean financial institutions
  (2026-10-14)
- CrowdStrike: ARTEX South Korea finance (2026-10-07); VAPOR PANDA ARTEX
  global espionage campaign
- Censys: ARTEX Agentic Asbestos (2026-11-05)
- S-RM IR markers; GitGuardian 45 sibling frameworks; WorkOS CSA report
