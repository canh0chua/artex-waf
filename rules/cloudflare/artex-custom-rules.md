# Cloudflare WAF custom rules for ARTEX (and forks)

Zone-level custom rules (Security > WAF > Custom rules). Order matters:
cheapest and most specific first. All rules ship in Log action first;
promote to Block after a 7-day validation on your own traffic.

## Rule 1: known ARTEX user agents (Block)

ARTEX and its direct forks ship distinctive UA strings. These are D0
signals (cheap, spoofable) but zero-FP in practice: no legitimate product
uses them.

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
    (http.user_agent contains "artex-iot") or
    (http.user_agent contains "ARTEX-Assessment/1.0") or
    (http.user_agent contains "artex-update-check")

Action: **Block** (add a custom response body, do not echo the reason).

Note on `norma/`: the Norma SDK is shared by other agent frameworks
(MalwareMustDie v3 notes), so on mixed-traffic zones start this term in
**Log** and watch for legit automation before blocking.

## Rule 2: behavioral - machine-tempo sequential enumeration (Managed Challenge)

ARTEX's durable fingerprint is behavior, not strings (D2): sequential
enumeration of login/search/record endpoints at machine tempo. Cloudflare
expression language has no per-session sequence memory, so approximate
with rate limiting + a managed challenge:

Rate limiting rule (Security > WAF > Rate limiting rules), custom:

    (http.request.uri.path matches "(?i)(login|signin|search|/api/)" and
     not cf.bot_management.verified_bot)

Threshold: >150 requests / 1 min / per JA4+IP combination. Action:
**Managed Challenge**.

If you have Bot Management (paid): require `cf.bot_management.score >= 30`
on record-read endpoints, and enable JA4 fingerprinting in logs; ARTEX
workers run stock Go/python clients whose JA4s differ from real browsers,
correlate JA4 + URI sequence for the real signal.

## Rule 3: secret/credential path probing (Managed Challenge)

    (http.request.uri.path matches "(?i)(\\.env$|\\.git/config|/etc/shadow|id_rsa|\\.aws/credentials|web\\.config|\\.ssh/)")

Action: **Managed Challenge** (or Block on pure-API zones). This overlaps
the stock Cloudflare Managed Ruleset but is worth an explicit cheap rule
because ARTEX probes these in bursts with rotating UAs.

## Rule 4: LLM-enrichment request shape (Log)

The `artex-enrich` probe is a short GET that closes the connection after
reading the title. Edge-side shape signal:

    (http.request.method eq "GET" and
     len(http.request.headers["accept"][0]) == 0 and
     len(http.request.headers["referer"][0]) == 0 and
     http.user_agent eq "")

Action: **Log** only. On its own it is a generic bot shape; combined with
Rule 2 rate state it becomes a strong correlate. Do not block on shape
alone.

## Rule 5: S-RM observed SQL marker (Block)

    (http.request.body.raw contains "ARTEX' UNION SELECT 1--" or
     http.request.uri.query contains "ARTEX%27%20UNION%20SELECT%201--")

Action: **Block**. Fork-specific payload string; add your local variants
from incident data. The generic SQLi is already covered by the Managed
Ruleset - keep this for telemetry attribution.

## Tuning notes

- Rate limits aggregate best on JA4+IP when available, else IP. ARTEX
  rotates UAs and uses residential proxies; UA-based blocks catch lazy
  forks, tempo+JA4 catches the rest.
- Put identity/login endpoints behind Cloudflare Access or Turnstile on
  forms - spraying is ARTEX's most common first move against logins
  (Storm-0940 M365 password spraying via ConnectWise identities).
- Log all five rules to Logpush/SIEM; the block-on-UA rule will slowly
  rot as forks rename UAs - review the `spa-api-recon` style shape
  signals monthly.
