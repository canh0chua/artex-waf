# ARTEX detections: AWS GuardDuty + CloudTrail/EventBridge

DEFENSIVE. Maps ARTEX kill-chain stages to native AWS detections. Complements the WAF rules in
`rules/aws-waf/` — WAF sees the web entry, these see the post-compromise AWS activity
(IAM escalation, Bedrock staging, S3 exfil).

Deployment follows the MMD-072-2026 playbook: enable, monitor/count for 7 days against benign
traffic, then promote to enforcement/routing into incident response.

## 1. GuardDuty managed findings to enable

Enable the underlying data sources first — every finding below is gated on its data source:

| Data source (opt-in) | Unlocks |
|---|---|
| CloudTrail management + data events (S3) | IAM, S3, AttackSequence findings |
| AI Protection feature | Bedrock/SageMaker AI findings |
| EKS audit logs | Kubernetes findings |
| RDS Login Activity Monitoring | RDS brute-force findings |
| Runtime Monitoring (agent) | Runtime findings on EC2/ECS/EKS |
| VPC Flow Logs + DNS logs | EC2 network findings |

### ARTEX-relevant findings (by kill-chain stage)

| Stage | GuardDuty finding | Severity | Why it maps to ARTEX |
|---|---|---|---|
| Initial access (spray success) | `UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B` | Medium | Console login flagged as unusual — the end state of ARTEX password spraying (Entra/AWS hybrid estates) |
| Initial access | `InitialAccess:IAMUser/AnomalousBehavior` | Medium | ML baseline deviation from compromised identity |
| Discovery | `Discovery:IAMUser/AnomalousBehavior` | Low | ARTEX post-credential enumeration (ListUsers/ListRoles/GetAccountAuthorizationDetails) |
| Discovery | `Recon:IAMUser/MaliciousIPCaller`, `Recon:IAMUser/TorIPCaller` | Medium | ARTEX rotates C2/egress through Tor and abused infrastructure |
| Credential access | `CredentialAccess:IAMUser/AnomalousBehavior` | Medium | Key/role abuse outside baseline |
| Privilege escalation | `PrivilegeEscalation:IAMUser/AnomalousBehavior` | Medium | ARTEX privesc: new IAM policies, role-trust edits, kerberoast-adjacent API calls |
| Persistence | `Persistence:IAMUser/AnomalousBehavior` | Medium | New access keys, console profiles |
| Exfiltration | `Exfiltration:IAMUser/AnomalousBehavior` | High | Bulk S3/Bedrock reads by a hijacked identity |
| Impact (AI staging) | `Impact:IAMUser/AnomalousModelInvocation` | Low | Bedrock/SageMaker invocations from unseen IP/UA/model — ARTEX uses victim cloud LLM quota after credential theft |
| Impact (AI abuse) | `Impact:IAMUser/CostHarvesting` | Low | Token-volume anomaly — ARTEX pushing long/expensive prompts through stolen Bedrock access |
| Prompt injection | `Impact:IAMUser/PromptInjection.Direct` | Low | Bedrock Guardrails intervened — correlate: ARTEX payloads include injection chains |
| Defense evasion | `DefenseEvasion:IAMUser/BedrockLoggingDisabled` | Medium | Attacker silencing model-invocation logs (ARTEX clears trails per FLASH) |
| Defense evasion | `Stealth:IAMUser/CloudTrailLoggingDisabled` | Low | Trail teardown — page on any occurrence |
| Pen-test tooling | `PenTest:IAMUser/KaliLinux` (+Parrot/Pentoo) | Medium | Same class as ARTEX: pentest framework UA hitting the AWS API from an identity |
| S3 exfil | `Exfiltration:S3/AnomalousBehavior` | High | Anomalous S3 object pulls — ARTEX exfil stage |
| S3 exposure | `Policy:S3/BucketAnonymousAccessGranted`, `Policy:S3/BucketPublicAccessGranted` | High | ARTEX makes buckets public as exfil channel |
| Multi-signal | `AttackSequence:IAM/CompromisedCredentials` | Critical | Correlated spray -> access-key -> API-activity chain; near-exact ARTEX IAM pattern |
| Multi-signal | `AttackSequence:S3/CompromisedData` | Critical | Sensitive-bucket access sequence |
| Multi-signal | `AttackSequence:EC2/CompromisedInstanceGroup`, `AttackSequence:EKS/CompromisedCluster` | Critical | Post-entry lateral work (web shells, Chisel/SoftEther C2 per FLASH) |
| K8s secrets | `CredentialAccess:Kubernetes/AnomalousBehavior.SecretsAccessed` | Medium | Secret harvesting from EKS (ARTEX scans exposed consoles incl. K8s dashboards) |
| RDS brute force | `CredentialAccess:RDS/AnomalousBehavior.SuccessfulBruteForce` | High | RDS login spray from ARTEX runners |

### Routing and thresholds

- Route ALL findings to Security Hub -> EventBridge -> incident channel. Even Low-severity
  `AnomalousModelInvocation`/`CostHarvesting` matter: they are the only native signal that a
  stolen AWS identity is being used to stage LLM activity.
- Zero-tolerance paging list (page immediately):
  `Stealth:IAMUser/CloudTrailLoggingDisabled`, `DefenseEvasion:IAMUser/BedrockLoggingDisabled`,
  both `AttackSequence:IAM/S3` findings, `Policy:S3/BucketAnonymousAccessGranted`.
- Everything else: batch review, 24h SLA.
- Suppression baseline: after 7 days, suppress recurring benign `Discovery:IAMUser/AnomalousBehavior`
  from known automation roles only (by accessKeyId), never by IP.

## 2. CloudTrail custom detections (EventBridge rule patterns)

GuardDuty does not cover every ARTEX IAM step; add targeted CloudTrail event rules. Machine-usable
patterns live in `artex-eventbridge-patterns.json`.

| # | Detection | EventBridge pattern core | Risk rationale |
|---|---|---|---|
| A1 | New access key created by a different principal | `CreateAccessKey`, compare `requestParameters.userName` vs `userIdentity.userName` | ARTEX persistence step |
| A2 | Credential report generated | `GetCredentialReport` | Bulk-credential staging for spray/reuse |
| A3 | Bulk IAM enumeration | `ListUsers`, `ListRoles`, `ListPolicies`, `GetAccountAuthorizationDetails` >20 calls/5min by one principal | Discovery stage tempo |
| A4 | Cross-account AssumeRole burst | `AssumeRole` where `resources` account != caller home account, >5/15min | Lateral movement |
| A5 | Trail tampering | `StopLogging`, `DeleteTrail`, `UpdateTrail`, `DeleteTrailBucketPolicy` | FLASH-documented defense evasion |
| A6 | Public bucket policy write | `PutBucketPolicy`/`PutBucketAcl` containing `"Principal":"*"` or `AllUsers`/`AuthenticatedUsers` | Exfil staging |
| A7 | Console login without MFA from new context | `ConsoleLogin` + `additionalEventData.MFAUsed = "No"` + new UA/ASN | Spray success confirmation |
| A8 | Bedrock invocation from generic Go UA | `InvokeModel`/`Converse` + `userAgent` startsWith `Go-http-client` outside known pipeline roles | ARTEX is a Go toolchain; count-mode, correlate before acting |
| A9 | High-volume model enumeration | `bedrock:ListFoundationModels`, `GetFoundationModel`, `InvokeModel` spread across >3 modelIds/10min | Pre-cost-harvesting recon |
| A10 | Secrets Manager/SSM burst reads | `GetSecretValue`/`GetParameter` >15 distinct names/10min | Secret-path probing at the cloud layer |

Implementation notes:

- A1/A5/A6/A7 are near-zero-false-positive: wire them straight to SNS -> incident channel.
- A3/A4/A8/A9/A10 start as `Count`-style log review (EventBridge -> S3/SQS or CloudWatch Logs ->
  CloudWatch metric + alarm) and promote after the 7-day baseline, same as the WAF playbook.
- All EventBridge patterns should scope with `account` and use the management-event selector;
  add `errorCode != AccessDenied` filters for A4/A8 to reduce noise from legitimate tooling.

## 3. What this does NOT catch (expectation setting)

- ARTEX web entry traffic before credentials are valid -> covered by `rules/aws-waf/` (CloudFront/WAF),
  not GuardDuty.
- Non-AWS LLM staging (attacker's own DeepSeek/OpenAI keys) -> visible only as egress from EC2; use
  VPC flow logs + the Splunk/Datadog egress queries in the root README.
- Attacker-run consoles outside AWS (the 1600+ exposed ARTEX panels) -> osquery/ScoutSuite scans in
  MMD-072-2026; not an AWS-side detection.

## Sources

- GuardDuty finding types (active), AWS docs, retrieved 2026-12-16:
  https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-active.html
- GuardDuty AI Protection findings, AWS docs, retrieved 2026-12-16:
  https://docs.aws.amazon.com/guardduty/latest/ug/findings-ai-protection.html
- GuardDuty IAM finding types, AWS docs:
  https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html
- FBI FLASH-20261113-001 (ARTEX TTPs): https://www.ic3.gov/CSA/2026/261113.pdf
- MMD-072-2026 deployment playbook:
  http://blog.malwaremustdie.org/2026/11/mmd-072-2026-artex-detection-signature.html
