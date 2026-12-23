[Catalogue](../README.md) / [Detection objectives](README.md)

# Detect Shai-Hulud npm and PyPI Supply Chain Compromise Activity

*Detection objective · `objective::1.0` · version 1 · modified 2026-06-16 · TLP:CLEAR*

This Detection Objective addresses the May 2026 Shai-Hulud / mini
Shai-Hulud supply-chain campaign affecting npm and PyPI packages
including the `@tanstack/*`, `@uipath/*`, and `@mistralai/*`
namespaces and PyPI packages `guardrails-ai` and `mistralai`.

Malicious package versions execute during install lifecycle hooks,
harvest CI/CD, cloud, Vault, Kubernetes, and registry credentials,
exfiltrate over redundant channels (`git-tanstack[.]com`, Session
messenger, GitHub dead drops), and self-propagate by republishing
trojanised versions of other packages the victim maintains.

Detection coverage spans three time horizons:

- **Retrospective**: lockfile / SBOM / registry metadata proving an
  affected version was ever resolved, plus on-disk indicator files.
- **Live response**: install-time process anomalies, bulk secret-file
  access, outbound exfiltration, and `gh-token-monitor` persistence on
  developer endpoints.
- **Cloud / identity**: anomalous GitHub repository or workflow
  creation, package publishes outside baseline CI identities, and
  dead-drop repository markers in audit telemetry.

Critical priority reflects worm-like propagation, broad ecosystem
reach (TanStack Router alone ~12M weekly downloads), and destructive
token-revocation behaviour on compromised developer laptops.

| Property | Value |
| --- | --- |
| Priority | Critical |
| Type | Threat |
| Composition | Combined |
| Investment | Significant |
| Threats addressed | [Shai-Hulud npm and PyPI supply chain compromise](../threats/shai-hulud-npm-and-pypi-supply-chain-compromise.md) |
| Signals | 7 signals |
| Detection rules | 7 rules |
| Platforms | Microsoft Defender, Microsoft Sentinel |
| ATT&CK | [`T1195.001`](https://attack.mitre.org/techniques/T1195/001) Supply Chain Compromise: Compromise Software Dependencies and Development Tools<br>[`T1195.002`](https://attack.mitre.org/techniques/T1195/002) Supply Chain Compromise: Compromise Software Supply Chain<br>[`T1546.016`](https://attack.mitre.org/techniques/T1546/016) Event Triggered Execution: Installer Packages<br>[`T1059.007`](https://attack.mitre.org/techniques/T1059/007) Command and Scripting Interpreter: JavaScript<br>[`T1059.006`](https://attack.mitre.org/techniques/T1059/006) Command and Scripting Interpreter: Python<br>[`T1552.001`](https://attack.mitre.org/techniques/T1552/001) Unsecured Credentials: Credentials In Files<br>[`T1550.001`](https://attack.mitre.org/techniques/T1550/001) Use Alternate Authentication Material: Application Access Token<br>[`T1567.002`](https://attack.mitre.org/techniques/T1567/002) Exfiltration Over Web Service: Exfiltration to Cloud Storage<br>[`T1071.001`](https://attack.mitre.org/techniques/T1071/001) Application Layer Protocol: Web Protocols<br>[`T1078`](https://attack.mitre.org/techniques/T1078) Valid Accounts<br>[`T1027`](https://attack.mitre.org/techniques/T1027) Obfuscated Files or Information<br>[`T1547`](https://attack.mitre.org/techniques/T1547) Boot or Logon Autostart Execution<br>[`T1485`](https://attack.mitre.org/techniques/T1485) Data Destruction |

**On this page:** [Composition](#composition) · [Threats addressed](#threats-addressed) · [Signals](#signals) · [ATT&CK techniques](#attck-techniques) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Composition

**Combined**: All signals triggered for any entity can be grouped in a single signal. This may be extremely useful to identify pan-environment compromises.

Signals span inventory, endpoint behavioural detection, cloud audit
anomalies, and high-fidelity IOC matching. Combine per host,
repository, or CI runner entity so that multiple signals firing in
the same time window escalate to a single incident.

Operational guidance:

1. **Indicator signal** (Signal 7) and **inventory checks** against
   advisories give the fastest confirmation of exposure.
2. **Install-time child process anomaly** (Signal 1) confirms the
   lifecycle hook actually executed in a given environment.
3. **Secret-file access followed by egress** (Signal 2) and **bulk
   credential scanning** (Signal 3) confirm post-install stealer
   behaviour.
4. **GitHub repo / workflow creation** (Signal 4) and **anomalous
   publish context** (Signal 5) surface worm propagation in cloud
   audit logs even when endpoint telemetry is incomplete.
5. **Large encoded outbound HTTP** (Signal 6) provides network-
   level corroboration for exfiltration channels.

Treat any host that resolved a listed compromised version during
the exposure window as potentially compromised: rotate all
reachable credentials, remove persistence before token revocation,
and regenerate lockfiles from a clean baseline.

## Threats addressed

| Threat vector | Criticality | Kill chain |
| --- | --- | --- |
| [Shai-Hulud npm and PyPI supply chain compromise](../threats/shai-hulud-npm-and-pypi-supply-chain-compromise.md) | Severe | Delivery |

## Signals

| Signal | Severity | Methodology | Effort | Rules | Platforms and status |
| --- | --- | --- | --- | --- | --- |
| [Package Manager Install Spawning Unexpected Download or Scripting Child Processes](#package-manager-install-spawning-unexpected-download-or-scripting-child-processes) | High | Behavioural | 4 | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT` |
| [Developer Secret-File Access Followed by Outbound Network Egress](#developer-secret-file-access-followed-by-outbound-network-egress) | High | Behavioural | 5 | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT` |
| [Bulk Credential-Candidate File Access on Developer or CI Hosts](#bulk-credential-candidate-file-access-on-developer-or-ci-hosts) | Medium | Statistical | 6 | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT` |
| [Unexpected GitHub Repository or Workflow Creation from Anomalous Context](#unexpected-github-repository-or-workflow-creation-from-anomalous-context) | High | Event Search | 5 | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT` |
| [Anomalous npm Package Publish from Non-Baseline Host or Identity](#anomalous-npm-package-publish-from-non-baseline-host-or-identity) | Medium | Anomaly | 6 | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT` |
| [Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](#large-encoded-payload-in-outbound-http-from-developer-or-build-hosts) | Medium | Pattern Matching | 5 | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT` |
| [Known Shai-Hulud On-Disk and Network Indicator Match](#known-shai-hulud-on-disk-and-network-indicator-match) | Critical | Artifacts | 2 | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Defender `DEVELOPMENT`<br>Microsoft Sentinel `DEVELOPMENT` |

### Package Manager Install Spawning Unexpected Download or Scripting Child Processes

Behavioural detection of npm, pnpm, yarn, pip, or Bun install
processes spawning unexpected child processes consistent with
Shai-Hulud lifecycle-hook delivery (`preinstall`, `prepare`,
`postinstall`).

Detection criteria:

- Parent process is a package manager or Node runtime (`node`,
  `node.exe`, `npm`, `npm.cmd`, `pnpm`, `pnpm.cmd`, `yarn`,
  `yarn.cmd`, `npx`, `corepack`, `pip`, `pip3`, `python`,
  `python3`) with command line containing `install`, `ci`, `add`,
  or `update`.
- Child process within 120 seconds is one of:
    * `curl`, `wget`, `bash`, `sh`, `zsh` (download / pipe to
      shell patterns)
    * `bun`, `bun.exe` (UiPath wave downloads Bun runtime)
    * `python`, `python3` executing a remote `.pyz` (PyPI wave)
    * `powershell.exe` with hidden-window or bypass flags
- File-write from the install process tree creating
  `router_init.js`, `setup.mjs`, `router_runtime.js`, or
  `tanstack_runner.js` outside a transient cache directory.
- Command lines referencing orphan git dependency
  `github:tanstack/router#79ac49ee` or `git-tanstack`.

False positives: legitimate postinstall scripts (native module
compilation, `husky`, `esbuild` binary fetch). Tune with
allowlists for known-good packages and CI image baselines;
elevate when combined with secret-file access or IOC domains.

- **Data:** Partial. - Process execution telemetry with parent-child relationships and full command lines - File-create events attributable to initiating process - Optional: EDR network module tied to process tree Preferred log sources: - Microsoft Defender for Endpoint `DeviceProcessEvents`, `DeviceFileEvents` - Sysmon Event ID 1 and 11 (Windows) - Linux auditd / macOS Endpoint Security framework
- **Entities:** Process, Command Line, File, Hostname
- **Implemented by:** [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md), [Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md), [Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md), [Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md), [Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md), [Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md), [Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md)
- **UUID:** `a3f7d796-146c-44b0-8d22-7a08daa0d963`

### Developer Secret-File Access Followed by Outbound Network Egress

Behavioural correlation detecting a process that reads common
developer secret locations and initiates outbound network
connections within a short window — the core stealer pattern
reported across npm and PyPI variants.

Detection criteria:

- File-read or open events on paths matching (case-insensitive):
    * `.npmrc`, `.env`, `.env.local`, `.env.production`
    * `.git-credentials`, `.gitconfig` (credential helpers)
    * `id_rsa`, `id_ed25519`, `*.pem` under `~/.ssh/`
    * `.aws/credentials`, `.azure/`, `.config/gcloud/`
    * Kubernetes `serviceaccount` token paths
    * Vault token files / `~/.vault-token`
    * `~/.docker/config.json`
- Followed within 5 minutes by outbound TCP/HTTP from the same
  process or its descendants to:
    * `git-tanstack[.]com` or `83.142.209[.]194`
    * `*.getsession.org` (Session exfiltration channel)
    * `api.github.com` creating repositories (dead-drop path)
- Initiating process tree rooted in `node`, `npm`, `pnpm`,
  `python`, or `bun` during or shortly after package install.

False positives: legitimate CI secret injection, cloud SDK
tooling, and developer utilities (e.g. `gh auth login`). Scope to
developer laptops and build agents; require multiple secret paths
or IOC destination for higher fidelity.

- **Data:** Partial. - File-access telemetry with process attribution - Outbound network connections with initiating process context - Time-synchronised correlation capability (SIEM or Advanced Hunting joins) Preferred log sources: - Defender `DeviceFileEvents` + `DeviceNetworkEvents` - Sysmon Event ID 11 / 23 and Event ID 3 - EDR combined process-network correlation
- **Entities:** Process, File, IP Address, URL, Network Connection, Hostname
- **Implemented by:** [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md), [Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md), [Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md), [Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md), [Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md), [Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md), [Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md)
- **UUID:** `365e23e8-0367-4adf-b18a-f1440cc66005`

### Bulk Credential-Candidate File Access on Developer or CI Hosts

Statistical / anomaly detection of a single process recursively
or iteratively accessing many credential-candidate files within
a short interval — indicative of automated secret harvesting
rather than normal development activity.

Detection criteria:

- One process (or tight process tree) touches ≥ 15 distinct
  file paths matching secret patterns within 10 minutes:
    * filenames `.npmrc`, `.env*`, `credentials`, `token`,
      `secrets`, `id_rsa`, `id_ed25519`, `config.json`
    * directories `.ssh`, `.aws`, `.azure`, `.kube`, `.vault`,
      `serviceaccount`
- Process ancestry includes package-manager or scripting runtime
  (`node`, `python`, `bun`) without an interactive user shell
  parent (TTY / explorer / Terminal).
- Optional enrichment: same host later exhibits outbound
  connections to Shai-Hulud IOC domains.

False positives: backup tools, DLP agents, secret scanners run
deliberately by security teams, and some IDE indexing. Exclude
known inventory / backup service accounts; lower threshold on
CI runners where breadth may be lower but paths more sensitive.

- **Data:** Partial. - High-volume file-access telemetry with paths and hashes - Process attribution and parent-chain context - Aggregation / thresholding in SIEM or scheduled hunting Preferred log sources: - Defender `DeviceFileEvents` - Sysmon Event ID 11 with path filters - OSQuery file_events snapshots
- **Entities:** Process, File, Hostname
- **Implemented by:** [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md), [Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md), [Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md), [Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md), [Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md), [Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md), [Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md)
- **UUID:** `b49d0a94-ae13-49b3-8ad8-6c035fa3d681`

### Unexpected GitHub Repository or Workflow Creation from Anomalous Context

Event-search detection in GitHub audit and cloud application
logs for worm propagation artefacts: dead-drop repositories,
workflow injection, and publish activity inconsistent with
baseline maintainer behaviour.

Detection criteria:

- `repo.create` or equivalent where repository description
  contains `Shai-Hulud: Here We Go Again` or `PUSH UR T3MPRR`.
- New workflow files (`.github/workflows/*.yml`) committed or
  created by a service account / token not historically used for
  CI on that repository.
- npm package publish events (`package.publish`) from GitHub
  Actions OIDC identities outside the organisation's approved
  release workflows (compare `workflow` / `job` claims if
  present in audit metadata).
- Commit messages containing
  `IfYouRevokeThisTokenItWillWipeTheComputerOfTheOwner`.
- Burst of new repositories with Dune-themed names from a single
  actor shortly after CI compromise (dead-drop pattern).

False positives: legitimate open-source contributors creating
forks and workflows; hobby repositories with unusual names.
Correlate with endpoint install anomalies or IOC network traffic
on linked CI runners.

- **Data:** Partial. - GitHub Enterprise audit log ingestion (GitHubAuditData or equivalent connector table) - Microsoft Sentinel `CloudAppEvents` / `OfficeActivity` for GitHub application activity - Baseline of normal publish identities per critical repo Preferred log sources: - GitHub audit streaming to Sentinel - `CloudAppEvents` where `Application == "GitHub"` - npm registry audit / publish webhooks (if forwarded to SIEM)
- **Entities:** Account, User, API Call, Software
- **Implemented by:** [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md), [Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md), [Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md), [Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md), [Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md), [Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md), [Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md)
- **UUID:** `287114bd-7d58-422d-9711-f5516900b9ce`

### Anomalous npm Package Publish from Non-Baseline Host or Identity

Anomaly detection surfacing package publishes that deviate from
established maintainer workflow, provenance, or source identity
— including OIDC publishes minted outside the expected GitHub
Actions job (TanStack pattern) and republication of packages the
victim maintains (worm propagation).

Detection criteria:

- New npm version published for a package on the organisation's
  critical list where:
    * publish authentication source differs from the prior N
      versions (CLI vs OIDC, different `workflow` claim)
    * version appears without a corresponding signed git tag /
      release asset in the linked repository
    * publish timestamp clusters with other unrelated packages
      sharing the same `_npmUser` or OIDC subject
    * manifest adds `optionalDependencies` git pointer to orphan
      commit or `preinstall` invoking `setup.mjs`
- Registry metadata diff alerts from OpenSSF Malicious Packages,
  Socket, StepSecurity, or Aikido feeds for known campaign
  versions.
- Sudden maintainer-scoped search activity on
  `registry.npmjs.org/-/v1/search?text=maintainer:` from CI
  egress IPs (precursor to worm spread).

False positives: emergency hotfix publishes, migration between
publish mechanisms, and monorepo bulk releases. Require manifest
fingerprint or feed enrichment for auto-escalation.

- **Data:** Partial. - Continuous npm registry metadata monitoring for critical packages - GitHub Actions / OIDC claim logging where available - Integration with malicious-package intelligence feeds - Historical publish provenance per package version Preferred log sources: - Custom registry-watcher pipelines - GitHub Actions deployment logs - Third-party supply-chain monitoring SaaS APIs
- **Entities:** Software, User, Token, API Call
- **Implemented by:** [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md), [Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md), [Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md), [Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md), [Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md), [Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md), [Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md)
- **UUID:** `9f3abdc4-7c6e-480e-b722-6d31ddd9b2d2`

### Large Encoded Payload in Outbound HTTP from Developer or Build Hosts

Pattern-matching detection for sizeable Base64 or otherwise
encoded HTTP request bodies leaving developer laptops or CI
runners shortly after package-manager activity — consistent with
credential-blob exfiltration to `git-tanstack[.]com`, Session
file servers, or GitHub API dead drops.

Detection criteria:

- HTTP POST or PUT from processes in `node`, `python`, `bun`,
  or `curl` child trees where:
    * request body length exceeds 50 KB AND matches Base64 alphabet
      density (≥ 85% `[A-Za-z0-9+/=]`)
    * OR `Content-Type` is `application/json` with large opaque
      string fields
- Destination host in (`git-tanstack.com`, `filev2.getsession.org`,
  `api.github.com`) or IP `83.142.209.194`.
- Temporal proximity (≤ 30 min) to `npm install` / `pip install`
  on the same host.

False positives: legitimate telemetry uploads, crash dumps,
artefact uploads to internal registries. Tune minimum body size
and require IOC destination or co-occurring secret-file reads.

- **Data:** Partial. - HTTP proxy or TLS-inspection logs with request body sampling - EDR HTTP inspection (`DeviceNetworkEvents` with `HttpConnectionInspected`) - NetFlow with byte counts for coarse pre-filtering Preferred log sources: - Corporate web proxy (Zscaler, Bluecoat) with body logging - Defender `DeviceNetworkEvents` AdditionalFields user_agent / request metadata - Zeek HTTP logs on build-network egress
- **Entities:** URL, IP Address, Network Connection, Process, Hostname
- **Implemented by:** [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md), [Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md), [Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md), [Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md), [Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md), [Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md), [Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md)
- **UUID:** `21a527de-8635-4187-87d4-c9e5f5c1badc`

### Known Shai-Hulud On-Disk and Network Indicator Match

High-specificity artefact and IOC matching for publicly reported
Shai-Hulud indicators — suitable for retrospective sweeps and
live IOC gates.

Detection criteria:

### File / hash indicators
- Presence of `router_init.js`, `setup.mjs`, `router_runtime.js`,
  `tanstack_runner.js` under `node_modules/`, package roots,
  `.claude/`, or `.vscode/` (persists after uninstall).
- SHA-256 matches for published samples (e.g. `router_init.js`
  `ab4fcadaec49c03278063dd269ea5eef82d24f2124a8e15d7b90f2fa8601266c`,
  `setup.mjs`
  `2ec78d556d696e208927cc503d48e4b5eb56b31abc2870c2ed2e98d6be27fc96`).
- Persistence files: `com.user.gh-token-monitor.plist`,
  `gh-token-monitor.service`, process name `gh-token-monitor`.

### Manifest / lockfile indicators
- Lockfiles resolving known-bad versions (e.g.
  `@tanstack/react-router@1.169.5`, `guardrails-ai@0.10.1`,
  `mistralai@2.4.6`) — consult Wiz advisory tables for full list.
- `optionalDependencies` entry
  `github:tanstack/router#79ac49eedf774dd4b0cfa308722bc463cfe5885c`.

### Network indicators
- DNS or HTTP to `git-tanstack[.]com`, `83.142.209[.]194`,
  `*.getsession.org`.
- Download of `git-tanstack[.]com/tmp/transformers.pyz`.

Treat any match on a build or developer host as strong evidence
of execution, not merely dependency declaration.

- **Data:** Partial. - File inventory / hash telemetry on endpoints and CI runners - Lockfile and SBOM scanning in source control and CI - DNS and proxy logs for IOC domains - Malicious-package feed integration for version-level matches Preferred log sources: - EDR file inventory and `DeviceFileEvents` - Repository content scanning at PR time - DNS server logs and web proxy URL filtering - OpenSSF / vendor supply-chain feeds
- **Entities:** File, File Hash, Software, DNS Query, URL, Hostname
- **Implemented by:** [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md), [Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md), [Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md), [Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md), [Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md), [Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md), [Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md)
- **UUID:** `678d0786-dfd7-40fb-ba90-3c368ed00342`

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078`](https://attack.mitre.org/techniques/T1078) | Valid Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1195.001`](https://attack.mitre.org/techniques/T1195/001) | Supply Chain Compromise: Compromise Software Dependencies and Development Tools | Initial Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may manipulate software dependencies and development tools prior to receipt by a final consumer for the purpose of data or system compromise. |
| [`T1195.002`](https://attack.mitre.org/techniques/T1195/002) | Supply Chain Compromise: Compromise Software Supply Chain | Initial Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may manipulate application software prior to receipt by a final consumer for the purpose of data or system compromise. |
| [`T1059.006`](https://attack.mitre.org/techniques/T1059/006) | Command and Scripting Interpreter: Python | Execution | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may abuse Python commands and scripts for execution. |
| [`T1059.007`](https://attack.mitre.org/techniques/T1059/007) | Command and Scripting Interpreter: JavaScript | Execution | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may abuse various implementations of JavaScript for execution. |
| [`T1546.016`](https://attack.mitre.org/techniques/T1546/016) | Event Triggered Execution: Installer Packages | Persistence, Privilege Escalation | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may establish persistence and elevate privileges by using an installer to trigger the execution of malicious content. |
| [`T1547`](https://attack.mitre.org/techniques/T1547) | Boot or Logon Autostart Execution | Persistence, Privilege Escalation | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may configure system settings to automatically execute a program during system boot or logon to maintain persistence or gain higher-level privileges on compromised systems. |
| [`T1027`](https://attack.mitre.org/techniques/T1027) | Obfuscated Files or Information | Stealth | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md)<br>[Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may attempt to make an executable or file difficult to discover or analyze by encrypting, encoding, or otherwise obfuscating its contents on the system or in transit. |
| [`T1552.001`](https://attack.mitre.org/techniques/T1552/001) | Unsecured Credentials: Credentials In Files | Credential Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may search local file systems and remote file shares for files containing insecurely stored credentials. |
| [`T1550.001`](https://attack.mitre.org/techniques/T1550/001) | Use Alternate Authentication Material: Application Access Token | Lateral Movement | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may use stolen application access tokens to bypass the typical authentication process and access restricted accounts, information, or services on remote systems. |
| [`T1071.001`](https://attack.mitre.org/techniques/T1071/001) | Application Layer Protocol: Web Protocols | Command and Control | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may communicate using application layer protocols associated with web traffic to avoid detection/network filtering by blending in with existing traffic. |
| [`T1567.002`](https://attack.mitre.org/techniques/T1567/002) | Exfiltration Over Web Service: Exfiltration to Cloud Storage | Exfiltration | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may exfiltrate data to a cloud storage service rather than over their primary command and control channel. |
| [`T1485`](https://attack.mitre.org/techniques/T1485) | Data Destruction | Impact | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may destroy data and files on specific systems or in large numbers on a network to interrupt availability to systems, services, and network resources. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of Detect Shai-Hulud npm and PyPI Supply Chain Compromise Activity
    accDescr: Threat vectors on the left are detected by the objectives, signals and rules to their right.
    subgraph lane1["Threat vectors"]
        thr1{{"Shai-Hulud npm and PyPI<br>supply chain compromise"}}
    end
    subgraph lane2["Detection objectives"]
        obj1(["Detect Shai-Hulud npm and<br>PyPI Supply Chain<br>Compromise Activity"])
    end
    subgraph lane3["Signals"]
        sig1(("Package Manager Install<br>Spawning Unexpected<br>Download or Scripting<br>Child Processes"))
        sig2(("Developer Secret-File<br>Access Followed by<br>Outbound Network Egress"))
        sig3(("Bulk Credential-Candidate<br>File Access on Developer<br>or CI Hosts"))
        sig4(("Unexpected GitHub<br>Repository or Workflow<br>Creation from Anomalous<br>Context"))
        sig5(("Anomalous npm Package<br>Publish from Non-Baseline<br>Host or Identity"))
        sig6(("Large Encoded Payload in<br>Outbound HTTP from<br>Developer or Build Hosts"))
        sig7(("Known Shai-Hulud On-Disk<br>and Network Indicator<br>Match"))
    end
    subgraph lane4["Detection rules"]
        rul1["Shai-Hulud Anomalous npm<br>Package Publish from<br>Non-Baseline Identity"]
        rul2["Shai-Hulud Bulk<br>Credential-Candidate File<br>Access on Developer Hosts"]
        rul3["Shai-Hulud Developer<br>Secret-File Access<br>Followed by Outbound<br>Egress"]
        rul4["Shai-Hulud Known On-Disk<br>and Network Indicator<br>Match"]
        rul5["Shai-Hulud Large Encoded<br>Payload in Outbound HTTP<br>from Developer or Build<br>Hosts"]
        rul6["Shai-Hulud Package Manager<br>Install Spawning<br>Suspicious Child Processes"]
        rul7["Shai-Hulud Unexpected<br>GitHub Repository or<br>Workflow Creation"]
    end
    thr1 --> obj1
    obj1 --> sig1
    sig1 --> rul1
    sig1 --> rul2
    sig1 --> rul3
    sig1 --> rul4
    sig1 --> rul5
    sig1 --> rul6
    sig1 --> rul7
    obj1 --> sig2
    sig2 --> rul1
    sig2 --> rul2
    sig2 --> rul3
    sig2 --> rul4
    sig2 --> rul5
    sig2 --> rul6
    sig2 --> rul7
    obj1 --> sig3
    sig3 --> rul1
    sig3 --> rul2
    sig3 --> rul3
    sig3 --> rul4
    sig3 --> rul5
    sig3 --> rul6
    sig3 --> rul7
    obj1 --> sig4
    sig4 --> rul1
    sig4 --> rul2
    sig4 --> rul3
    sig4 --> rul4
    sig4 --> rul5
    sig4 --> rul6
    sig4 --> rul7
    obj1 --> sig5
    sig5 --> rul1
    sig5 --> rul2
    sig5 --> rul3
    sig5 --> rul4
    sig5 --> rul5
    sig5 --> rul6
    sig5 --> rul7
    obj1 --> sig6
    sig6 --> rul1
    sig6 --> rul2
    sig6 --> rul3
    sig6 --> rul4
    sig6 --> rul5
    sig6 --> rul6
    sig6 --> rul7
    obj1 --> sig7
    sig7 --> rul1
    sig7 --> rul2
    sig7 --> rul3
    sig7 --> rul4
    sig7 --> rul5
    sig7 --> rul6
    sig7 --> rul7
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef objective fill:#fff4e5,stroke:#b54708,color:#3d1d02
    classDef signal fill:#eaf2fd,stroke:#1d4ed8,color:#0b1f4d
    classDef rule fill:#e9f7ef,stroke:#067647,color:#053321
    classDef focus stroke-width:3px
    class thr1 threat
    class obj1 objective
    class sig1,sig2,sig3,sig4,sig5,sig6,sig7 signal
    class rul1,rul2,rul3,rul4,rul5,rul6,rul7 rule
    class obj1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; stadium = detection objective; circle = detection signal; rectangle = detection rule; bold outline = this page.

### Related objects

| Type | Object | Direction |
| --- | --- | --- |
| Threat | [Shai-Hulud npm and PyPI supply chain compromise](../threats/shai-hulud-npm-and-pypi-supply-chain-compromise.md) | Upstream |
| Signal | [Anomalous npm Package Publish from Non-Baseline Host or Identity](detect-shai-hulud-npm-and-pypi-supply-chain-compromise-activity.md#anomalous-npm-package-publish-from-non-baseline-host-or-identity) | Downstream |
| Signal | [Bulk Credential-Candidate File Access on Developer or CI Hosts](detect-shai-hulud-npm-and-pypi-supply-chain-compromise-activity.md#bulk-credential-candidate-file-access-on-developer-or-ci-hosts) | Downstream |
| Signal | [Developer Secret-File Access Followed by Outbound Network Egress](detect-shai-hulud-npm-and-pypi-supply-chain-compromise-activity.md#developer-secret-file-access-followed-by-outbound-network-egress) | Downstream |
| Signal | [Known Shai-Hulud On-Disk and Network Indicator Match](detect-shai-hulud-npm-and-pypi-supply-chain-compromise-activity.md#known-shai-hulud-on-disk-and-network-indicator-match) | Downstream |
| Signal | [Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](detect-shai-hulud-npm-and-pypi-supply-chain-compromise-activity.md#large-encoded-payload-in-outbound-http-from-developer-or-build-hosts) | Downstream |
| Signal | [Package Manager Install Spawning Unexpected Download or Scripting Child Processes](detect-shai-hulud-npm-and-pypi-supply-chain-compromise-activity.md#package-manager-install-spawning-unexpected-download-or-scripting-child-processes) | Downstream |
| Signal | [Unexpected GitHub Repository or Workflow Creation from Anomalous Context](detect-shai-hulud-npm-and-pypi-supply-chain-compromise-activity.md#unexpected-github-repository-or-workflow-creation-from-anomalous-context) | Downstream |
| Rule | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md) | Downstream |
| Rule | [Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md) | Downstream |
| Rule | [Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md) | Downstream |
| Rule | [Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md) | Downstream |
| Rule | [Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md) | Downstream |
| Rule | [Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md) | Downstream |
| Rule | [Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Downstream |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.wiz.io/blog/mini-shai-hulud-strikes-again-tanstack-more-npm-packages-compromised](https://www.wiz.io/blog/mini-shai-hulud-strikes-again-tanstack-more-npm-packages-compromised) |
| Public | 2 | [https://www.aikido.dev/blog/mini-shai-hulud-is-back-tanstack-compromised](https://www.aikido.dev/blog/mini-shai-hulud-is-back-tanstack-compromised) |
| Public | 3 | [https://tanstack.com/blog/npm-supply-chain-compromise-postmortem](https://tanstack.com/blog/npm-supply-chain-compromise-postmortem) |
| Public | 4 | [https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `fb62e879-9e91-4c5b-aaa7-999b2b1b3897` |
| Schema | `objective::1.0` |
| Version | `1` |
| Created | `2026-06-16` |
| Modified | `2026-06-16` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
