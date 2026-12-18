# ARTEX detections: GCP (SCC Event Threat Detection + Cloud Audit Logs + Cloud Armor)

DEFENSIVE. Maps ARTEX kill-chain stages to native GCP detections. Two halves:

1. Post-compromise GCP IAM/agent activity -> Security Command Center Event Threat Detection
   (managed, AI-agent-aware findings) + Cloud Audit Logs custom detections via Log Analytics.
2. Web entry traffic -> Cloud Armor rules (the GCP counterpart of the AWS WAF rules in `rules/aws-waf/`).

Deployment follows the MMD-072-2026 playbook: monitor/preview mode for 7 days against benign
traffic before enforcement.

## 1. Security Command Center: Event Threat Detection findings to enable

Premium tier, activated at ORGANIZATION level (project-level activation misses most AI-agent and
Workspace findings). Many ARTEX-relevant findings are Preview — still deliver to the finding feed;
treat as signals, not verdicts.

### Directly ARTEX-shaped (AI agent + credential abuse)

| Stage | ETD finding (category) | Severity | Why it maps to ARTEX |
|---|---|---|---|
| Initial access | `Initial Access: AI Agent Identity Excessive Permission Denied Actions` (`AGENT_ENGINE_EXCESSIVE_FAILED_ATTEMPT`) | Medium | The signature agentic-recon behavior: repeated cross-service denied attempts from an agent identity |
| Discovery | `Discovery: Evidence of Port Scanning from AI Agent` (`AGENT_ENGINE_PORT_SCANNING_EVIDENCE`) | Low | Agent Engine workloads doing horizontal/vertical scans — exactly what a compromised/abused agent runtime does |
| Discovery | `Discovery: AI Agent Unauthorized Service Account API Call` (`AGENT_ENGINE_UNAUTHORIZED_SERVICE_ACCOUNT_API_CALL`) | Low→Medium | SA calling outside its project through an agent |
| Discovery | `Discovery: AI Agent Service Account Self-Investigation` (`AGENT_ENGINE_IAM_ANOMALOUS_BEHAVIOR_SERVICE_ACCOUNT_GETS_OWN_IAM_POLICY`) | Low/High | getIamPolicy self-inspection — ARTEX discovery step 1 after credential theft |
| Credential access | `Credential Access: AI Agent Anomalous Access to Metadata Service` (`AGENT_ENGINE_ANOMALOUS_ACCESS_TO_METADATA_SERVICE`) | Low | Agent fetching SA token from metadata server — token-theft class |
| Privilege escalation | `Privilege Escalation: AI Agent Cross-Project Access Token Generation` (+ OpenID / Implicit Delegation / signJwt variants) | High | Token minting chains = ARTEX lateral movement pattern |
| Privilege escalation | `Privilege Escalation: Anomalous Service Account Impersonator for (AI) Admin Activity` | varies | Impersonation anomalies |
| Privilege escalation | `Privilege Escalation: Agentic Principal Attempt to Tamper with Custom Roles or Tags` (`AGENT_ROLE_AND_TAG_MUTATION_ATTEMPT`) | Medium | Role/tag mutation attempts from an agent principal |
| Persistence | `Persistence: Agentic Principal Attempt to Modify Service Accounts or Keys` (`AGENT_SERVICE_ACCOUNT_MUTATION_ATTEMPT`) | High | Key create/upload/delete from agent identity — near-critical |
| Persistence | `Persistence: Sensitive Role Granted by AI Agent` (`SENSITIVE_ROLE_GRANTED_BY_AI_AGENT`) | Med/High | Agent self-granting roles |
| Persistence | `Persistence: Sensitive Role Granted to External AI Agent` (`EXTERNAL_AI_AGENT_GRANTED_SENSITIVE_ROLE`) | Med/High | Cross-org agent grant |
| Defense evasion | `Defense Evasion: (Org/Folder/Project) TokenCreator Role Granted to AI Agent` (`AI_AGENT_GRANTED_TOKEN_CREATOR_ROLE_*`) | High | Impersonation capability grant |
| Exfiltration | `Exfiltration: AI Agent Initiated BigQuery Data Exfiltration to External Table` (`AGENT_ENGINE_BIG_QUERY_EXFIL_TO_EXTERNAL_TABLE`) | High | BQ copy/transfer out of org by agent |
| Exfiltration | `Exfiltration: AI Agent Initiated BigQuery Data Extraction` (`AGENT_ENGINE_BIG_QUERY_EXFIL_TO_CLOUD_STORAGE`) | Low→Medium | BQ extract to external/public GCS |
| Exfiltration | `Exfiltration: AI Agent Initiated BigQuery VPC Perimeter Violation` (`AGENT_ENGINE_BIG_QUERY_EXFIL_VPC_PERIMETER_VIOLATION`) | Low | VPC-SC bypass attempts from agent |
| Exfiltration | `Exfiltration: AI Agent Initiated CloudSQL Exfiltration to External Bucket` (`AGENT_ENGINE_CLOUDSQL_EXFIL_EXPORT_TO_EXTERNAL_GCS`) | High | DB export out of org |
| Exfiltration | `Exfiltration: Agentic Principal Making Resource Public` (`AGENT_RESOURCE_MADE_PUBLIC`) | Medium | Public-ification as exfil channel |
| Generic IAM | `Discovery: Service Account Self-Investigation` (`SERVICE_ACCOUNT_SELF_INVESTIGATION`) | Med/High | Same self-inspection without agent framing |

### Supporting findings (still ARTEX-relevant)

| Finding | Severity | Note |
|---|---|---|
| `Initial Access: Leaked Service Account Key Used` (`LEAKED_SA_KEY_USED`) | High | If ARTEX operators reuse stolen keys pushed to public repos |
| `Initial Access: Dormant Service Account Key Created` (`DORMANT_SERVICE_ACCOUNT_KEY_CREATED`) | High | Dormant SA is the classic target |
| `Initial Access: Excessive Permission Denied Actions` (`EXCESSIVE_FAILED_ATTEMPT`) | Medium | Non-agent variant of the spray/probe pattern |
| `Privilege Escalation: Impersonation Role Granted For Dormant Service Account` (`DORMANT_SERVICE_ACCOUNT_IMPERSONATION_ROLE_GRANTED`) | Medium | |
| `Persistence: New User Agent` (`IAM_ANOMALOUS_BEHAVIOR_USER_AGENT`) | Low | SA suddenly called from a new UA — catches Go-http-client tooling |
| `Persistence: New AI API Method` / `New Geography for AI Service` | Low | First-use signals on AI APIs |
| `Persistence: GCE Admin Added SSH Key` / `Added Startup Script` | — | FLASH-documented persistence TTPs |
| `Lateral Movement: Modified Boot Disk Attached to Instance` (Preview) | — | Lateral movement via disk swap |
| `Brute force SSH` (`BRUTE_FORCE_SSH`) | High | VM-layer brute force from runners |
| `Initial Access: Log4j Compromise Attempt` | Low | Always-on LB rule; ARTEX sprays known CVEs (Vapor Panda campaign) |

### Routing and thresholds

- Route SCC findings -> Pub/Sub -> SIEM (mirrors the Splunk/Datadog risk model in the root README).
- Page immediately (zero-tolerance): `AGENT_SERVICE_ACCOUNT_MUTATION_ATTEMPT`,
  `AI_AGENT_GRANTED_TOKEN_CREATOR_ROLE_*`, `LEAKED_SA_KEY_USED`, both CloudSQL/BQ external exfil findings.
- Batch review (24h SLA): all Preview `AGENT_ENGINE_*` Low findings — individually weak, but they
  are the only agent-specific telemetry; correlate 2+ within an hour on the same principal into a
  single high-confidence alert.
- Suppression baseline after 7 days, same as AWS: by principal, never by IP.

## 2. Cloud Audit Logs custom detections (Log Analytics / Logging queries)

SCC does not cover every ARTEX step. Add targeted Cloud Audit Logs queries (mirrors the Splunk
queries in the root README, translated to GCP log names):

| # | Detection | Log source | Filter core | Risk |
|---|---|---|---|---|
| G1 | SA key created on dormant account | Cloud Audit Logs (IAM Admin Activity) | `protoPayload.methodName="google.iam.admin.v1.CreateServiceAccountKey"` AND target SA inactive >180d | 60 |
| G2 | Bulk IAM enumeration | IAM Data Access (enable!) | `getIamPolicy` burst: >20/5min by one principal | 60 |
| G3 | Cross-project impersonation burst | IAM Data Access | `GenerateAccessToken`/`SignJwt` with `--impersonate` chain across >2 projects | 75 |
| G4 | Audit sink disabled/modified | Admin Activity | `protoPayload.methodName=~"SetIamPolicy|UpdateSink"` on logging sinks | 90 |
| G5 | SA key file uploaded (not generated) | IAM Admin Activity | `UploadServiceAccountKey` | 90 |
| G6 | BigQuery job exporting to external project | BigQueryAuditMetadata Data Access | `jobs.query`/`tabledata.list` where destination project != org | 75 |
| G7 | Compute metadata token storm | VPC Flow / Ops Agent on VMs | outbound connections to `metadata.google.internal` from non-GKE workloads >10/min | 60 |
| G8 | Firewall/org-policy weakened | Admin Activity | `compute.firewalls.patch` allowing 0.0.0.0/0 on RDP/SSH/admin ports | 75 |

Notes:
- IAM **Data Access** audit logs are OFF by default: activate for `iam.googleapis.com` and
  `resourcemanager.googleapis.com` or G2/G3 are blind.
- G4/G5 are near-zero-FP: wire straight to Pub/Sub -> incident channel.
- G1/G3/G6/G7/G8: 7-day log-review baseline, then promote (same playbook as AWS).

## 3. Cloud Armor: web-entry detections

The GCP counterpart of the AWS WAF rules. All rules deploy with `--preview` first
(MMD playbook: 7 days), then drop `--preview` for enforcement. Requires Cloud Armor
Enterprise for Threat Intelligence + named IP lists; preconfigured WAF + rate limiting work on Standard.

### 3.1 Custom expressions (agent fingerprints)

| # | Purpose | Expression | Action (start) |
|---|---|---|---|
| CA1 | Known ARTEX UAs (zero-FP set) | `request.headers['User-Agent'].contains('artex-enrich/1.0')` | deny(403) — promote fast |
| CA2 | Fork/generic UA family (log first) | `request.headers['User-Agent'].matches('(artex|ArtEx|norma/|scopeweaver|spa-api-recon|kartex|artex-ai|evil-artex|4rt3x|k1_artex|artex_verify_first|ayven|artex-ultra|antifox|diting|baize|artex-cc|codescan-artex|artext|artex-advloop|wsartex|prtseek|artex-forensics|proofline|artex-iot|ARTEX-Assessment|artex-update-check|spectrum/)')` | preview |
| CA3 | Secret-path probing | `request.path.matches('.*\\.(env|git|aws|pem|key|sql|bak)$') || request.path.matches('.*(/\\.|\\.well-known/security|wp-content|actuator|\\.env)')` | preview |
| CA4 | SQLi marker (observed ARTEX probe) | `request.query.contains("ARTEX' UNION SELECT") || request.query.contains('UNION SELECT')` | preview; then swap to `evaluatePreconfiguredWaf('sqli-v422-stable')` |

### 3.2 Rate limiting (behavioral, UA-independent)

ARTEX entry is tempo-based (spraying/IDOR/enumeration), so rate rules matter more than signatures:

| # | Purpose | Configuration |
|---|---|---|
| CA5 | Enumeration tempo ban | `rate_based_ban` on `request.path.matches('.*')` + source IP, threshold 100 req/60s, ban 600s |
| CA6 | Login-endpoint throttle | expression `request.path.matches('.*(login|signin|token|oauth).*')`, `throttle` 20 req/60s per IP, exceed_action deny(429) |
| CA7 | JA4-stable bot (advanced) | rate-limit keyed on `TLS_JA4_FINGERPRINT` — one key per tool build; catches UA-rotating forks that keep the same Go TLS stack |

gcloud sketch (deploy each with `--preview` first):

```bash
gcloud compute security-policies rules create 1000 \
  --security-policy artex-policy \
  --expression "request.headers['User-Agent'].contains('artex-enrich/1.0')" \
  --action deny-403

gcloud compute security-policies rules create 1100 \
  --security-policy artex-policy \
  --expression "request.path.matches('.*\\\\.(env|git|aws|pem|key|sql|bak)$')" \
  --action deny-403 --preview

gcloud compute security-policies rules create 2000 \
  --security-policy artex-policy \
  --src-ip-ranges "*" \
  --action rate-based-ban \
  --rate-limit-threshold-count 100 \
  --rate-limit-threshold-interval-sec 60 \
  --ban-duration-sec 600 \
  --conform-action allow \
  --exceed-action deny-429 \
  --enforce-on-key IP
```

### 3.3 Preconfigured WAF + Threat Intelligence

- `scannerdetection-v422-stable` (sensitivity 2): catches generic scanner fingerprints incl. many forks.
- `sqli-v422-stable` + `rce-v422-stable` + `lfi-v422-stable` (sensitivity 1-2, preview first): ARTEX
  sprays known CVEs; these are the generic backstop for payloads our custom rules miss.
- `evaluateThreatIntelligence('iplist-tor-exit-nodes')` → deny: ARTEX uses Tor for C2/egress per FLASH.
- `evaluateThreatIntelligence('iplist-known-malicious-ips')` → preview then deny: shared feed, watch
  for FP (same caveat as MMD's shared-proxy warning — never auto-block without 7-day review).
- `evaluateThreatIntelligence('iplist-anon-proxies')` → preview only: ARTEX hops through abused
  residential/proxy infra; higher FP risk than the Tor list.
- Do NOT enable `iplist-public-clouds-*` as deny: attacker runners legitimately live in clouds and
  so do your own integrations. If used, throttle only.

## 4. What this does NOT catch

- Non-GCP LLM staging (attacker's own API keys) — use VPC Flow Logs + egress queries.
- Agent runtimes NOT on Agent Engine (self-hosted agents on GCE/GKE) — the `AGENT_ENGINE_*` findings
  only fire for Vertex AI Agent Engine workloads; for self-hosted use the Cloud Audit Logs queries.
- ARTEX consoles outside GCP — MMD osquery/ScoutSuite scans.

## Sources

- SCC Event Threat Detection findings (incl. AI-agent categories), Google Cloud docs, retrieved 2026-12-16:
  https://docs.cloud.google.com/security-command-center/docs/concepts-event-threat-detection-overview
- Cloud Armor preconfigured WAF rules (CRS 4.22):
  https://docs.cloud.google.com/armor/docs/waf-rules
- Cloud Armor rate limiting (keys incl. TLS_JA4/JA3_FINGERPRINT, ban/throttle):
  https://docs.cloud.google.com/armor/docs/rate-limiting-overview
- Cloud Armor Google Threat Intelligence feeds:
  https://docs.cloud.google.com/armor/docs/threat-intelligence
- Cloud Armor bot management (reCAPTCHA):
  https://docs.cloud.google.com/armor/docs/configure-bot-management
- FBI FLASH-20261113-001 (ARTEX TTPs): https://www.ic3.gov/CSA/2026/261113.pdf
- MMD-072-2026 deployment playbook:
  http://blog.malwaremustdie.org/2026/11/mmd-072-2026-artex-detection-signature.html
