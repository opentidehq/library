[Catalogue](../README.md) / [Threat vectors](README.md)

# Shai-Hulud npm and PyPI supply chain compromise

*Threat vector · `threat::1.0` · version 1 · modified 2026-06-16 · TLP:CLEAR*

## Executive Summary

On 11 May 2026, a coordinated supply-chain campaign publicly tracked
as **Shai-Hulud** / **mini Shai-Hulud** compromised packages across the
npm and PyPI ecosystems. Wiz assesses with high confidence that the
activity aligns with **TeamPCP**, the cluster behind prior SAP,
Checkmarx, Bitwarden, Lightning, Intercom, and Trivy compromises.
Unlike maintainer-credential theft alone, the TanStack wave chained
GitHub Actions `pull_request_target` cache poisoning with in-memory OIDC
token extraction on release runners to publish malicious versions
without stealing npm passwords. Published packages embed lifecycle
hooks and obfuscated payloads that harvest CI/CD, cloud, Vault,
Kubernetes, and package-registry credentials, exfiltrate them over
redundant channels, and **self-propagate** by republishing poisoned
versions of other packages the victim can write to.

## Attack Timeline (UTC) — TanStack anchor incident

- **2026-05-10 17:16** — Attacker forks `TanStack/router` to
  `zblgg/configuration` (renamed to evade fork searches).
- **2026-05-10 23:29** — Malicious commit adds bundled payload under
  `packages/history/vite_setup.mjs` (cache-poisoning stage).
- **2026-05-11 ~10:49–11:29** — PR #7378 triggers
  `pull_request_target` workflows; poisoned pnpm store cached against
  `main` scope.
- **2026-05-11 19:20–19:26** — 84 malicious `@tanstack/*` versions
  (42 packages × 2) published via OIDC trusted publishing, minted
  from runner memory rather than the intended publish step.
- **2026-05-11 19:46** — External detection (StepSecurity issue
  #7383); maintainer response and deprecation begin within ~1 hour.
- **2026-05-11 22:13–23:55** — npm removes affected tarballs
  registry-side.
- **2026-05-11 onward** — Parallel waves against `@uipath/*`,
  `@mistralai/*`, and additional npm namespaces; PyPI trojans for
  `guardrails-ai` and `mistralai` observed the same week.

## Initial Access and Delivery Vectors

### TanStack — GitHub Actions cache poisoning + OIDC abuse

Three vulnerabilities chained: (1) `pull_request_target` workflow
checked out and built untrusted fork code; (2) poisoned pnpm store
written to a cache key later restored by `release.yml` on `main`;
(3) attacker binaries scraped `/proc/<pid>/mem` for lazily minted OIDC
tokens (`id-token: write`) and POSTed directly to
`registry.npmjs.org`, bypassing the workflow's publish step.

Trojanised tarballs carried:
- `optionalDependencies` pointing at orphan git commit
  `github:tanstack/router#79ac49eedf774dd4b0cfa308722bc463cfe5885c`
  with a malicious `prepare` script.
- Embedded ~2.3 MB obfuscated `router_init.js` in the package root.

### UiPath and related npm waves — preinstall + Bun

Multiple `@uipath/*` packages used `preinstall: node setup.mjs`,
downloading the Bun runtime and executing a re-obfuscated payload
(same C2 infrastructure, different campaign key). This delivery
mechanism mirrors the earlier SAP compromise pattern.

### PyPI — minimal stub, remote stage

`guardrails-ai@0.10.1` and `mistralai@2.4.6` added short bootstrap
code that downloads and executes
`https://git-tanstack[.]com/tmp/transformers.pyz` — a modular Linux-
only credential stealer (also targets 1Password / Bitwarden vaults).

## Payload Behaviour (defender-relevant)

When lifecycle hooks run during package install, the payload typically:

1. Harvests credentials from `.npmrc`, `.env`, `~/.git-credentials`,
   cloud metadata (AWS IMDSv2, GCP, Azure), Kubernetes service-account
   tokens, HashiCorp Vault, GitHub / GitLab / CircleCI tokens, and
   SSH private keys.
2. Exfiltrates via **three redundant channels**:
   - Typosquat domain `git-tanstack[.]com`
   - Session messenger network (`*.getsession.org`,
     recipient ID `05f9e609d79eed391015e11380dee4b5c9ead0b6e2e7f0134e6e51767a87323026`)
   - GitHub API dead drops (repositories with description
     `Shai-Hulud: Here We Go Again` or `PUSH UR T3MPRR`)
3. Self-propagates by searching `registry.npmjs.org/-/v1/search?text=maintainer:`
   and republishing trojanised versions of packages the victim maintains.
4. On developer hosts with high-value `ghp_` / `gho_` tokens, may
   install persistent `gh-token-monitor` daemon (macOS LaunchAgent or
   Linux systemd) that polls GitHub every 60 seconds and runs
   `rm -rf ~/` if the monitored token is revoked — remove the daemon
   **before** revoking tokens.
5. Checks for Russian locale and exits without exfiltration (noise
   reduction for the operator).

## Affected Packages and Versions (representative — not exhaustive)

### High-visibility npm namespaces

- **@tanstack/***: 42 packages, 84 versions (e.g.
  `@tanstack/react-router@1.169.5`, `@tanstack/react-router@1.169.8`).
  See TanStack GHSA-g7cv-rxg3-hmpx for the full matrix.
- **@uipath/***: dozens of packages including `@uipath/apollo-core@5.9.2`
  (payload bug rendered some variants non-functional per later analysis).
- **@mistralai/mistralai**: `2.2.2`–`2.2.4` (and related Azure/GCP
  client packages).
- Additional npm packages listed in Wiz / Aikido advisories (OpenSearch,
  Squawk, TallyUI, and others).

### PyPI

- `guardrails-ai@0.10.1`
- `mistralai@2.4.6`

## Indicators of Compromise (IOCs)

### File artefacts

- `router_init.js` (SHA-256 examples:
  `ab4fcadaec49c03278063dd269ea5eef82d24f2124a8e15d7b90f2fa8601266c`,
  `2258284d65f63829bd67eaba01ef6f1ada2f593f9bbe41678b2df360bd90d3df`)
- `setup.mjs` (SHA-256:
  `2ec78d556d696e208927cc503d48e4b5eb56b31abc2870c2ed2e98d6be27fc96`)
- `router_runtime.js`, `tanstack_runner.js` (IDE / post-uninstall
  persistence under `.claude/` or `.vscode/`)
- `gh-token-monitor` service / LaunchAgent:
  `~/Library/LaunchAgents/com.user.gh-token-monitor.plist`,
  `~/.config/systemd/user/gh-token-monitor.service`

### Manifest fingerprints

```json
"optionalDependencies": {
  "@tanstack/setup": "github:tanstack/router#79ac49eedf774dd4b0cfa308722bc463cfe5885c"
}
```

```json
"scripts": { "preinstall": "node setup.mjs" }
```

### Network indicators

- C2 domain: `git-tanstack[.]com`
- PyPI stage URL: `git-tanstack[.]com/tmp/transformers.pyz`
- C2 IP: `83.142.209[.]194`
- Session infrastructure: `seed1.getsession.org`,
  `seed2.getsession.org`, `seed3.getsession.org`,
  `filev2.getsession.org`
- Session recipient ID:
  `05f9e609d79eed391015e11380dee4b5c9ead0b6e2e7f0134e6e51767a87323026`

### GitHub dead-drop markers

- Repository description: `Shai-Hulud: Here We Go Again`
- Repository description: `PUSH UR T3MPRR` (PyPI variant)
- Commit message: `IfYouRevokeThisTokenItWillWipeTheComputerOfTheOwner`

## Impacted Telemetry / Log Sources

- Endpoint: process creation with npm/pnpm/yarn/pip parent chains;
  file reads of `.npmrc`, `.env`, cloud credential paths; outbound
  HTTP/DNS to indicator domains; persistence file creation.
- CI/CD: GitHub Actions workflow and cache audit logs; npm publish
  audit events; OIDC token minting outside expected workflow steps.
- Cloud / identity: GitHub audit logs (repo creation, workflow changes,
  package publish); cloud metadata access from build agents.
- Source control: lockfile / SBOM diffs showing affected versions;
     presence of `router_init.js` or `setup.mjs` at package roots.

## Mitigation and Hardening Recommendations

1. **Immediate**
   - Search lockfiles, SBOMs, and CI logs for affected package versions;
     pin to known-good releases and regenerate lockfiles from clean state.
   - Hunt for `router_init.js`, `setup.mjs`, `gh-token-monitor`, and
     IDE-resident `router_runtime.js` before uninstalling packages.
   - Remove `gh-token-monitor` persistence **before** revoking GitHub
     tokens to avoid the home-directory wiper.
   - Rotate every credential reachable from exposed hosts: GitHub PATs,
     npm tokens, cloud keys, Vault tokens, Kubernetes service accounts,
     SSH keys, and CI secrets.
   - Block egress to `git-tanstack[.]com` and `*.getsession.org`.
2. **Hardening**
   - Eliminate dangerous `pull_request_target` patterns; never checkout
     untrusted PR code in `pull_request_target` jobs; pin Actions to
     commit SHAs; scope caches per trust boundary.
   - Default CI to `npm ci --ignore-scripts` where feasible; gate
     installs on malicious-package feeds (Socket, StepSecurity, Aikido).
   - Monitor npm publishes for provenance regressions and anomalous
     OIDC publish paths on critical scopes.
   - Subscribe to registry change alerts for packages your organisation
     maintains or depends on critically.

## Key Takeaways for Defenders

- This campaign is **worm-capable**: compromise of one maintainer or CI
  runner can cascade into additional poisoned packages without further
  social engineering.
- TanStack demonstrated that **OIDC trusted publishing does not
  prevent publish abuse** when arbitrary code executes on the runner
  with `id-token: write`.
- Detection must span **endpoint install-time behaviour**, **secret-
  file access**, **cloud/GitHub audit telemetry**, and **indicator
  matching** — no single log source is sufficient.
- Token revocation can trigger **destructive follow-on behaviour**;
  sequence containment carefully on developer laptops.

| Property | Value |
| --- | --- |
| Criticality | Severe |
| Severity | Highly significant incident |
| Kill chain | Delivery |
| Surface | Windows::Desktop, macOS, Linux, Development::Package Management::npm, Development::Package Management::PyPI, Development::CI/CD::GitHub Actions |
| ATT&CK | [`T1195.001`](https://attack.mitre.org/techniques/T1195/001) Supply Chain Compromise: Compromise Software Dependencies and Development Tools<br>[`T1195.002`](https://attack.mitre.org/techniques/T1195/002) Supply Chain Compromise: Compromise Software Supply Chain<br>[`T1546.016`](https://attack.mitre.org/techniques/T1546/016) Event Triggered Execution: Installer Packages<br>[`T1059.007`](https://attack.mitre.org/techniques/T1059/007) Command and Scripting Interpreter: JavaScript<br>[`T1059.006`](https://attack.mitre.org/techniques/T1059/006) Command and Scripting Interpreter: Python<br>[`T1552.001`](https://attack.mitre.org/techniques/T1552/001) Unsecured Credentials: Credentials In Files<br>[`T1550.001`](https://attack.mitre.org/techniques/T1550/001) Use Alternate Authentication Material: Application Access Token<br>[`T1567.002`](https://attack.mitre.org/techniques/T1567/002) Exfiltration Over Web Service: Exfiltration to Cloud Storage<br>[`T1071.001`](https://attack.mitre.org/techniques/T1071/001) Application Layer Protocol: Web Protocols<br>[`T1078`](https://attack.mitre.org/techniques/T1078) Valid Accounts<br>[`T1027`](https://attack.mitre.org/techniques/T1027) Obfuscated Files or Information<br>[`T1547`](https://attack.mitre.org/techniques/T1547) Boot or Logon Autostart Execution<br>[`T1485`](https://attack.mitre.org/techniques/T1485) Data Destruction |
| Detection coverage | 1 objective, 7 rules |

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Severe**. A Severe priority incident is likely to result in a significant impact to public health or safety, national security, economic security, foreign relations, or civil liberties.

**Terrain:** Any organisation, developer workstation, CI/CD runner, or build pipeline
that resolved affected npm or PyPI package versions during the May 2026
exposure windows. The TanStack incident alone affected 42 `@tanstack/*`
packages (84 malicious versions published on 2026-05-11) via poisoned
GitHub Actions cache and OIDC token extraction on release runners;
parallel waves hit `@uipath/*`, `@mistralai/*`, and numerous additional
npm namespaces, plus PyPI packages `guardrails-ai@0.10.1` and
`mistralai@2.4.6`. Because payloads execute during `npm install`,
`pnpm install`, `yarn install`, or `pip install`, any host that
resolved a compromised version during the window must be treated as
potentially compromised. Self-propagation logic enumerates packages the
victim maintains and republishes trojanised versions, amplifying blast
radius beyond the initial namespace.

**Kill chain** (phase 3 of 18, stage Initial Foothold): Reconnaissance → Weaponization → **Delivery** → Social Engineering → Exploitation …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>this threat"])
        kc4(["Social Engineering"])
        kc5(["Exploitation<br>Adversary publishing<br>malicious NPM packages to<br>compromise software"])
        kc6(["Persistence"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation"])
        kc12(["Execution"])
        kc13(["Credential Access"])
        kc14(["Lateral Movement"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection"])
        kc16(["Exfiltration"])
        kc17(["Impact"])
        kc18(["Objectives"])
    end
    kc1 --> kc2
    kc2 --> kc3
    kc3 --> kc4
    kc4 --> kc5
    kc5 --> kc6
    kc6 --> kc7
    kc7 --> kc8
    kc9 --> kc10
    kc10 --> kc11
    kc11 --> kc12
    kc12 --> kc13
    kc13 --> kc14
    kc15 --> kc16
    kc16 --> kc17
    kc17 --> kc18
    lane1 --> lane2 --> lane3
    classDef phase fill:#f9fafb,stroke:#d0d5dd,color:#475467
    classDef focus stroke-width:3px
    class kc1,kc2,kc3,kc4,kc5,kc6,kc7,kc8,kc9,kc10,kc11,kc12,kc13,kc14,kc15,kc16,kc17,kc18 phase
    class kc3 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc3 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc5 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Highly significant incident | A cyber attack which has a serious impact on central government, (inter)national essential services, a large proportion of the (inter)national population, or the (inter)national economy. |
| Impact | Data Breach<br>Business disruption<br>Lose Capabilities<br>Reputational Damages<br>Operating costs | Non-public information has been accessed from the outside, and successfully extracted.<br>Business disruption<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Increased operating costs |
| Leverage | Infrastructure Compromise<br>Tampering<br>Software installation<br>Information Gathering<br>Information Disclosure | The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Software installation or code modification<br>Gathering information about the target system, network, or environment to inform subsequent attack phases.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Almost certain | Nearly certain - 95-99% |
| Kill chain | Delivery | Techniques resulting in the transmission of a weaponized object to the targeted environment. |

## Surface

| Surface | Description |
| --- | --- |
| Windows::Desktop | Microsoft Windows desktop editions |
| macOS | Apple macOS operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| Development::Package Management::npm | npm JavaScript package manager |
| Development::Package Management::PyPI | Python Package Index (pip) |
| Development::CI/CD::GitHub Actions | GitHub Actions CI/CD workflow automation |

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

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Shai-Hulud npm and PyPI supply chain compromise
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Delivery"]
        thr1{{"Shai-Hulud npm and PyPI<br>supply chain compromise"}}
    end
    subgraph lane2["Exploitation"]
        thr2{{"Adversary publishing<br>malicious NPM packages to<br>compromise software"}}
    end
    thr3{{"Legitimate software<br>dependency injected with<br>malicious code"}}
    thr2 ==>|"implemented"| thr1
    thr3 ==>|"implemented"| thr2
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* thick line = composition.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `implements` | [Adversary publishing malicious NPM packages to compromise software](adversary-publishing-malicious-npm-packages-to-compromise-software.md) | atomicity | The Shai-Hulud / mini Shai-Hulud campaign is a concrete, named instance of adversaries publishing malicious npm and PyPI packages to compromise downstream software. It implements that generic vector via trojanised maintainer releases, lifecycle-hook execution on install, and worm-like republication using stolen registry and CI publishing credentials rather than typosquatting alone. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of Shai-Hulud npm and PyPI supply chain compromise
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
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; stadium = detection objective; circle = detection signal; rectangle = detection rule; bold outline = this page.

### Related objects

| Type | Object | Direction |
| --- | --- | --- |
| Objective | [Detect Shai-Hulud npm and PyPI Supply Chain Compromise Activity](../objectives/detect-shai-hulud-npm-and-pypi-supply-chain-compromise-activity.md) | Downstream |
| Signal | [Anomalous npm Package Publish from Non-Baseline Host or Identity](../objectives/detect-shai-hulud-npm-and-pypi-supply-chain-compromise-activity.md#anomalous-npm-package-publish-from-non-baseline-host-or-identity) | Downstream |
| Signal | [Bulk Credential-Candidate File Access on Developer or CI Hosts](../objectives/detect-shai-hulud-npm-and-pypi-supply-chain-compromise-activity.md#bulk-credential-candidate-file-access-on-developer-or-ci-hosts) | Downstream |
| Signal | [Developer Secret-File Access Followed by Outbound Network Egress](../objectives/detect-shai-hulud-npm-and-pypi-supply-chain-compromise-activity.md#developer-secret-file-access-followed-by-outbound-network-egress) | Downstream |
| Signal | [Known Shai-Hulud On-Disk and Network Indicator Match](../objectives/detect-shai-hulud-npm-and-pypi-supply-chain-compromise-activity.md#known-shai-hulud-on-disk-and-network-indicator-match) | Downstream |
| Signal | [Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../objectives/detect-shai-hulud-npm-and-pypi-supply-chain-compromise-activity.md#large-encoded-payload-in-outbound-http-from-developer-or-build-hosts) | Downstream |
| Signal | [Package Manager Install Spawning Unexpected Download or Scripting Child Processes](../objectives/detect-shai-hulud-npm-and-pypi-supply-chain-compromise-activity.md#package-manager-install-spawning-unexpected-download-or-scripting-child-processes) | Downstream |
| Signal | [Unexpected GitHub Repository or Workflow Creation from Anomalous Context](../objectives/detect-shai-hulud-npm-and-pypi-supply-chain-compromise-activity.md#unexpected-github-repository-or-workflow-creation-from-anomalous-context) | Downstream |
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
| UUID | `59548b96-9b01-414c-badd-c0bf2ab40d9a` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2026-06-16` |
| Modified | `2026-06-16` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
