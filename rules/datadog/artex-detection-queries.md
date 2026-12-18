# Datadog queries for ARTEX attack-traffic monitoring
#
# Log Management queries + monitors. Assumes log pipelines tagging:
# service, env, and standard attributes (http.url, http.useragent,
# network.client.ip, @evt.name for identity events). Adjust facet names
# to your pipeline. Ship as scheduled monitors (5-15 min eval) feeding
# a "Security > Signals" workflow with `--severity` mapped from
# MAL-WARE-TAXI / MMD-072 severity suggestions.

## 1. Known ARTEX user agents (web logs)

Log query:

    service:(web OR api) @http.useragent:("*artex-enrich*" OR
    "*artex-selfupdate*" OR "*ARTEX-Nuclei-Fingerprint*" OR
    "*ARTEX-CredHunter*" OR "*scopeweaver*" OR "*kartex*" OR "*artex-ai*" OR "*evil-artex*" OR "*4rt3x*" OR "*k1_artex*" OR "*artex_verify_first*" OR "*spa-api-recon*" OR
    "*artex-ultra*" OR "*antifox*" OR "*diting*" OR "*baize*" OR "*artex-cc*" OR "*codescan-artex*" OR "*artext*" OR "*artex-advloop*" OR "*wsartex*" OR "*prtseek*" OR "*artex-forensics*" OR "*proofline*" OR "*artex-iot*" OR "*ARTEX-Assessment/1.0*" OR "*artex-update-check*" OR
    "*ArtEx/1.0*")

Group by: `@network.client.ip`. Monitor: >5 events in 15 min -> High.
Feed into signal with `network.client.ip` as the actor.

Note: `*norma/*` UA is shared by other agent SDKs -> Log-only query,
correlate with tempo before paging (see #2).

## 2. Machine-tempo sequential enumeration (D2 behavioral)

Datadog has no cross-event sequence state in queries; approximate with
count-by-facet monitors plus a dashboard:

Log query (burst):

    service:(web OR api)
    @http.url_details.path:(*login* OR *signin* OR *search* OR *api/*)
    @http.useragent:("Mozilla*" OR "*python*" OR "Go-http-client*" OR "")

Group by: `@network.client.ip`, second group by
`@http.url_details.path` to expose the enumeration shape.

Monitor: count by `@network.client.ip` > 300 / 5 min per IP on the
scoped paths -> High; > 600 -> Critical + upstream block nomination.

Dashboard panel: distinct path count per IP over 15 min window -

    service:(web OR api) status:(2* OR 3*)
    | count by @network.client.ip, @http.url_details.path

_ARTEX fingerprint_: 70%+ distinct URIs on one endpoint class at
machine tempo (enumeration), vs retries of the same URI (brute).

## 3. Secret/credential path probing

    service:(web OR api)
    @http.url_details.path:("*.env" OR "*etc/shadow*" OR "*id_rsa*" OR
    "*.aws/credentials*" OR "*web.config*" OR "*.ssh/*" OR "*/.git/*")

Group by: `@network.client.ip`. Monitor: >10 distinct paths in 15 min
-> High. Ship as Signal with MITRE ATT&CK tag T1552.

## 4. Identity plane: password spray (Entra via Datadog Microsoft
## Sentinel/Entra integration, or AWS CloudTrail)

Entra sign-in logs:

    @evt.name:(UserSignIn) @status.errorCode:(7000215 OR 7000222 OR
    50126 OR 50053)

Group by: `@network.client.ip`, `@usr.name`. Monitor: >15 failures
across >3 distinct users from one IP in 15 min, then a separate
watcher for success-after-failures:

    @evt.name:(UserSignIn) @status.errorCode:0
    @network.client.ip:<failed-spray-ip-in-last-24h>

CloudTrail variant:

    @evt.name:(ConsoleLogin OR AssumeRole)
    @evt.outcome:(failure)

Group by `@network.client.ip` -> >20 failures / >5 principals / 15 min
-> High. Success-followup query same shape as Entra.

The 25 Nov Microsoft report: failures AADSTS7000215/7000222 across
multiple service principals within one hour from one source, then a
success - that escalation is the page-the-oncall signal.

## 5. Cognito anonymous self-registration burst

    @evt.name:(SignUp OR ConfirmSignUp OR InitiateAuth OR GetId OR
    GetCredentialsForIdentity)
    @evt.source:(cognito-idp.amazonaws.com OR
    cognito-identity.amazonaws.com)

Group by: `@network.client.ip`, `@evt.name`. Monitor: >=3 distinct
event stages AND >20 events from one IP in 15 min -> High
(MMD v1.1.1, Datadog MadPot case).

## 6. Web shell POST echo

    service:(web OR api) @http.method:POST
    @http.url_details.path:(*.aspx OR *.jsp OR *.jspx OR *.asp OR
    *.ashx)
    @http.url_details.path:(*upload* OR *attachments* OR *tmp* OR
    *static* OR *media*)

Monitor: >3 POSTs to script-extension paths in upload dirs from one IP
/ 15 min -> Critical (web shell staging; pair with osquery/YARA
server-side rules from MMD-072).

## 7. LLM API egress (server-side beacon detection)

Network/Cloudtrail/egress proxy logs:

    @network.destination.name:(*api.deepseek.com* OR
    *open.bigmodel.cn* OR *api.x.ai* OR *api.anthropic.com* OR
    *api.openai.com*) OR
    @dns.question.name:(api.deepseek.com OR open.bigmodel.cn OR
    api.x.ai OR api.anthropic.com OR webhook.site)

Group by: `@network.client.ip`, `@network.destination.name`.
Monitor: >=2 distinct LLM/webhook destinations from one internal host
in 30 min -> High. FBI FLASH: unexpected outbound LLM calls +
CLIProxyAPI/New API reseller endpoints = agentic framework running
inside your perimeter.

## 8. WAF enforcement telemetry (artex-waf rules back-reference)

If Cloudflare: Log push of `web_logs` with
`@waf.action:("block" OR "managed_challenge")` and
`@waf.ruleId:(artex-*)` or the AWS WAF group name
`ARTEXAgenticDetection`:

    @waf.ruleId:(*artex*) @waf.action:(block OR count)

Dashboard: block counts by rule + IP over 24h. Rising `count` action
volume on the tempo rule = the brake is holding; nominating those IPs
to the block list is the manual follow-up.

## Monitor priority mapping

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

## Notes

- UAs rotate (D0 rot), tempo and identity signals do not (D2) - keep
  the UA monitors as cheap first-line noise, the tempo/spray monitors
  as the paging ones.
- Correlate across queries with Datadog Security > Signals: set
  related-signal grouping key to `@network.client.ip` so UA match +
  tempo burst + secret probes from one IP collapse into one
  investigation.
- Test with the fixtures in `../../fixtures/` - same request shapes
  that drive the WAF rules drive these monitors.
