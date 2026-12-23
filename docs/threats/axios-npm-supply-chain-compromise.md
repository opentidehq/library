[Catalogue](../README.md) / [Threat vectors](README.md)

# Axios npm supply chain compromise

*Threat vector · `threat::1.0` · version 1 · modified 2026-04-28 · TLP:CLEAR*

## Executive Summary

On 31 March 2026, the npm account of `jasonsaayman` - the lead
maintainer of the `axios` HTTP client (~100M weekly downloads on
the 1.x branch and ~83M on the 0.x branch) - was used to publish
two malicious releases: `axios@1.14.1` (tagged `latest`) and
`axios@0.30.4` (tagged `legacy`). The compromised versions were
live for roughly three hours before being unpublished by npm.
During that window, any default `npm install axios` resolved to a
backdoored package whose only modification - a single line in
`package.json` adding `"plain-crypto-js": "^4.2.1"` - pulled in a
pre-staged dropper that, via the npm postinstall lifecycle hook,
deployed a cross-platform Remote Access Trojan (tracked by Google
GTIG and Elastic Security Labs as `WAVESHAPER.V2`) on Windows,
macOS, and Linux hosts.

Google Threat Intelligence Group attributes the activity to
`UNC1069`, a financially motivated North Korea-nexus actor active
since at least 2018, based on malware lineage and infrastructure
overlap.

## Attack Timeline (UTC)

- **2026-03-30 05:57** - Attacker-controlled npm account `nrwise`
  (`nrwise@proton.me`) publishes a clean decoy package
  `plain-crypto-js@4.2.0` to seed registry history.
- **2026-03-30 23:59** - `nrwise` publishes
  `plain-crypto-js@4.2.1` carrying the malicious `setup.js`
  dropper wired into the `postinstall` hook.
- **2026-03-31 00:21** - The `jasonsaayman` npm account, with
  its registered email silently changed to `ifstap@proton.me`,
  publishes `axios@1.14.1` directly via CLI (no GitHub Actions
  OIDC, no SLSA provenance), declaring `plain-crypto-js@^4.2.1`
  as a dependency.
- **2026-03-31 ~01:00** - Same actor publishes `axios@0.30.4`
  with the identical malicious dependency, hitting the
  legacy 0.x branch.
- **2026-03-31 ~01:00** - First external detections by
  Socket / StepSecurity / Aikido automated supply-chain
  monitoring; community alerting begins.
- **2026-03-31 ~03:20** - Both compromised axios versions and
  `plain-crypto-js@4.2.1` are unpublished from the npm registry.
- **2026-04-02** - Maintainer publishes the public post-mortem
  (axios issue #10636) describing the social-engineering chain
  that compromised his workstation.

## Initial Access: Maintainer Account Takeover via Social Engineering

The attackers gained `npm publish` rights on `axios` not by
exploiting the registry or the source code, but by compromising
the maintainer's workstation. According to the maintainer's own
post-mortem and corroborating reporting:

1. Attackers approached the maintainer pretending to be the
   founder of a (plausibly branded) company and invited him to
   a private Slack workspace populated with realistic channels,
   team members, and posts.
2. They scheduled a Microsoft Teams call with what appeared to
   be several stakeholders.
3. During the call, the attackers told the maintainer that
   "something on his system was out of date" and prompted him
   to install a fix. The "fix" was a Remote Access Trojan.
4. With full RAT-grade control of the workstation, the attackers
   extracted a long-lived classic npm access token (2FA on the
   account did not block local `npm publish` because TOTP can
   be relayed by a RAT operator), changed the registered email
   on the npm account to `ifstap@proton.me`, and published the
   two malicious releases directly from the registry CLI -
   bypassing the GitHub Actions / OIDC / SLSA Trusted Publisher
   workflow that had signed every legitimate v1.x release since
   2023.

## Delivery: Pre-staged Transitive Dependency

The only change to the axios package itself, in both compromised
versions, was a single new entry under `dependencies` in
`package.json`:

```json
"plain-crypto-js": "^4.2.1"
```

`plain-crypto-js` is never imported anywhere in the axios source.
It exists solely to execute its `postinstall` hook on every
consumer. The dependency had been pre-staged ~18 hours earlier:
a clean `4.2.0` was published first to give the package
legitimate-looking registry history, then `4.2.1` was published
with the malicious `setup.js` dropper.

Because npm's standard resolution honours `^` semver ranges,
every downstream `npm install axios` during the exposure window
transparently pulled the malicious transitive dependency,
regardless of any explicit pinning at the application level.

## Execution: setup.js Dropper and WAVESHAPER.V2 Deployment

The `postinstall` hook of `plain-crypto-js@4.2.1` runs
`node setup.js`, an obfuscated Node.js dropper using a custom
Base64 + XOR string-table scheme. After deobfuscation it:

1. Calls `os.platform()` and branches into one of three
   OS-specific delivery routines.
2. Issues an HTTP POST to `http://sfrclak[.]com:8000/6202033`
   with a platform tag in the body
   (`packages.npm.org/product0` for macOS,
   `packages.npm.org/product1` for Windows,
   `packages.npm.org/product2` for Linux). The
   `packages.npm.org/` prefix in the body is a deliberate
   attempt to make outbound traffic look like benign npm
   registry chatter in network logs.
3. Receives the platform-specific stage-2 payload from the same
   endpoint and executes it.
4. Self-deletes (`setup.js` is removed and `package.json` is
   overwritten with a clean stub) to hide on-disk evidence.

### macOS chain
- Stage-2: compiled Mach-O binary saved to
  `/Library/Caches/com.apple.act.mond` (masquerading as an
  Apple system daemon).
- Permissions set with `chmod`, launched in the background
  via `nohup` / `/bin/bash`.

### Windows chain
- The dropper locates `powershell.exe` and copies it to
  `%PROGRAMDATA%\wt.exe` (masquerading as the Windows Terminal
  binary).
- Writes a transient VBScript at `%TEMP%\6202033.vbs`, executed
  via the renamed PowerShell, which fetches a PowerShell-based
  RAT script from C2 and executes it in memory.
- Transient artefacts: `%TEMP%\6202033.vbs`,
  `%TEMP%\6202033.ps1`.

### Linux chain
- The dropper uses Node.js `execSync` to fetch a Python RAT
  script, saved to `/tmp/ld.py` and launched in the background
  via `nohup` for terminal-session-independent persistence.

All three stage-2 payloads are functionally the same RAT
(`WAVESHAPER.V2`): identical C2 protocol, command set, and
operational behaviour across implementations.

## WAVESHAPER.V2 Operational Profile

- C2 transport: HTTP POST.
- Body encoding: Base64-encoded JSON.
- User-Agent: `mozilla/4.0 (compatible; msie 8.0; windows nt 5.1; trident/4.0)`
  (deliberately anachronistic, useful as a network detection
  signal).
- Beacon interval: ~60 seconds.
- Per-execution session UID: 16-character random alphanumeric.
- Outbound message types: `FirstInfo`, `BaseInfo`, `CmdResult`.
- Inbound command types: `kill`, `peinject`, `runscript`,
  `rundir`.
- Response command types: `rsp_kill`, `rsp_peinject`,
  `rsp_runscript`, `rsp_rundir`.

Capabilities observed across the three implementations include
system reconnaissance, in-memory script execution, payload
drop-and-run from a directory, PE injection (Windows), and
process termination.

## Indicators of Compromise (IOCs)

### Malicious npm packages
- `axios@1.14.1` - shasum
  `2553649f2322049666871cea80a5d0d6adc700ca` (compromised,
  tagged `latest` at time of discovery)
- `axios@0.30.4` - shasum
  `d6f3f62fd3b9f5432f5782b62d8cfd5247d5ee71` (compromised,
  tagged `legacy` at time of discovery)
- `plain-crypto-js@4.2.1` - shasum
  `07d889e2dadce6f3910dcbc253317d28ca61c766` (malicious dropper)
- `plain-crypto-js@4.2.0` (clean decoy used to seed registry
  history)

### Network indicators
- C2 domain: `sfrclak[.]com`
- C2 IP: `142.11.206.73`
- Suspected adjacent UNC1069 IP: `23.254.167.216`
- Full C2 URL: `http://sfrclak[.]com:8000/6202033`
- Campaign ID: `6202033`
- Distinctive User-Agent:
  `mozilla/4.0 (compatible; msie 8.0; windows nt 5.1; trident/4.0)`
- Suspicious POST body markers (decoy npm-looking strings):
  `packages.npm.org/product0`, `packages.npm.org/product1`,
  `packages.npm.org/product2`

### File system indicators
- macOS: `/Library/Caches/com.apple.act.mond`
  sha256 `92ff08773995ebc8d55ec4b8e1a225d0d1e51efa4ef88b8849d0071230c9645a`
- Windows: `%PROGRAMDATA%\wt.exe`,
  `%TEMP%\6202033.vbs`, `%TEMP%\6202033.ps1`
  (PowerShell stage-2 sha256
  `617b67a8e1210e4fc87c92d1d1da45a2f311c08d26e89b12307cf583c900d101`)
- Linux: `/tmp/ld.py`
  sha256 `fcb81618bb15edfdedfb638b4c08a2af9cac9ecfa551af135a8402bf980375cf`
- Presence of `node_modules/plain-crypto-js/` in any project
  tree is, on its own, a strong indicator that the dropper ran.

### Attacker accounts
- `jasonsaayman` (compromised legitimate maintainer; registered
  email silently flipped to `ifstap@proton.me`).
- `nrwise` (`nrwise@proton.me`) - attacker-created npm account
  used to publish `plain-crypto-js`.

## Mitigation Recommendations

1. **Immediate**
   - Pin to safe versions: `axios@1.14.0` (1.x branch) and
     `axios@0.30.3` (0.x branch). Add explicit `overrides` /
     `resolutions` in manifests to prevent transitive resolution
     to compromised versions.
   - Remove `plain-crypto-js` from `node_modules` and
     regenerate lockfiles from a clean state.
   - Treat any host that ran `npm install` resolving to
     `axios@1.14.1` or `axios@0.30.4` as fully compromised.
     Rotate every credential reachable from that host: npm
     tokens, GitHub PATs, AWS / Azure / GCP keys, SSH keys,
     CI/CD secrets, and `.env` values.
   - Block egress to `sfrclak[.]com` and `142.11.206.73`.
2. **Hardening**
   - Run `npm ci --ignore-scripts` in CI/CD as a default policy
     to neutralise `postinstall`-based supply chain attacks.
   - Configure managed npm registries / proxies to enforce a
     minimum package age (e.g. `npm config set min-release-age 3`
     days) so that packages published in a narrow attacker
     window are not pulled into builds before community
     detection.
   - Enforce GitHub Actions / OIDC Trusted Publishing and
     require SLSA provenance attestations on critical packages;
     monitor for regressions where a previously-attested package
     is suddenly published from a CLI without provenance.
   - Subscribe to malicious-package feeds (OpenSSF Malicious
     Packages, Aikido Intel, Socket, StepSecurity) and integrate
     them into pre-install gating.

## Key Takeaways

- The axios source code was never modified - the attack lived
  entirely in the npm publish pipeline and a single injected
  transitive dependency.
- 2FA on the maintainer account did not stop the attack; a RAT
  with interactive control of the workstation defeats software
  TOTP just as easily as it defeats a stored token.
- The same incident chained two human-targeted techniques (fake
  Slack / fake Teams call to install a "fix") with two
  ecosystem-targeted techniques (transitive dependency staging
  + maintainer account takeover) to reach hundreds of millions
  of consumers in a 3-hour window.
- WAVESHAPER.V2 is a single RAT specification implemented in
  three languages targeting three operating systems, all
  sharing the same C2 protocol. Detection should not focus on
  a single platform.

| Property | Value |
| --- | --- |
| Criticality | Severe |
| Severity | Highly significant incident |
| Kill chain | Delivery |
| Surface | Windows, macOS, Linux, Development::Package Management::npm, Development::CI/CD |
| Actors | TraderTraitor, Lazarus Group |
| ATT&CK | [`T1195.001`](https://attack.mitre.org/techniques/T1195/001) Supply Chain Compromise: Compromise Software Dependencies and Development Tools<br>[`T1195.002`](https://attack.mitre.org/techniques/T1195/002) Supply Chain Compromise: Compromise Software Supply Chain<br>[`T1546.016`](https://attack.mitre.org/techniques/T1546/016) Event Triggered Execution: Installer Packages<br>[`T1078`](https://attack.mitre.org/techniques/T1078) Valid Accounts<br>[`T1566.004`](https://attack.mitre.org/techniques/T1566/004) Phishing: Spearphishing Voice<br>[`T1027.014`](https://attack.mitre.org/techniques/T1027/014) Obfuscated Files or Information: Polymorphic Code<br>[`T1059.001`](https://attack.mitre.org/techniques/T1059/001) Command and Scripting Interpreter: PowerShell<br>[`T1059.005`](https://attack.mitre.org/techniques/T1059/005) Command and Scripting Interpreter: Visual Basic<br>[`T1059.006`](https://attack.mitre.org/techniques/T1059/006) Command and Scripting Interpreter: Python<br>[`T1059.004`](https://attack.mitre.org/techniques/T1059/004) Command and Scripting Interpreter: Unix Shell<br>[`T1036.003`](https://attack.mitre.org/techniques/T1036/003) Masquerading: Rename Legitimate Utilities<br>[`T1036.005`](https://attack.mitre.org/techniques/T1036/005) Masquerading: Match Legitimate Resource Name or Location<br>[`T1070.004`](https://attack.mitre.org/techniques/T1070/004) Indicator Removal: File Deletion<br>[`T1071.001`](https://attack.mitre.org/techniques/T1071/001) Application Layer Protocol: Web Protocols<br>[`T1082`](https://attack.mitre.org/techniques/T1082) System Information Discovery<br>[`T1102.002`](https://attack.mitre.org/techniques/T1102/002) Web Service: Bidirectional Communication<br>[`T1219`](https://attack.mitre.org/techniques/T1219) Remote Access Tools |
| Detection coverage | 1 objective, 0 rules |

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Severe**. A Severe priority incident is likely to result in a significant impact to public health or safety, national security, economic security, foreign relations, or civil liberties.

**Terrain:** Any organisation, developer workstation, or CI/CD pipeline that
resolved axios from the public npm registry between 2026-03-31
~00:21 UTC and ~03:20 UTC, where the resolved version was either
axios@1.14.1 (tagged latest) or axios@0.30.4 (tagged legacy).
During that ~3-hour window, a default `npm install axios` (or any
transitive resolution that floated to the latest minor) pulled in
the malicious plain-crypto-js@^4.2.1 dependency, whose postinstall
hook executed automatically on Windows, macOS, and Linux build
hosts and developer laptops. Affected populations explicitly
observed in the wild include developer endpoints, build agents,
and CI runners across multiple operating systems and sectors;
Huntress alone reported at least 135 endpoints communicating with
the attacker C2 during the exposure window. The attack does not
rely on any vulnerability in axios source code - the trust
boundary between maintainer credentials and the npm publish
pipeline is the actual vulnerable surface.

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
| Windows | Microsoft Windows operating systems (all versions) |
| macOS | Apple macOS operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| Development::Package Management::npm | npm JavaScript package manager |
| Development::CI/CD | Continuous integration and continuous delivery platforms |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| TraderTraitor | `misp::825abfd9-7238-4438-a9e7-c08791f4df4e` | misp | TraderTraitor targets blockchain companies through spear-phishing messages. |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078`](https://attack.mitre.org/techniques/T1078) | Valid Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1195.001`](https://attack.mitre.org/techniques/T1195/001) | Supply Chain Compromise: Compromise Software Dependencies and Development Tools | Initial Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may manipulate software dependencies and development tools prior to receipt by a final consumer for the purpose of data or system compromise. |
| [`T1195.002`](https://attack.mitre.org/techniques/T1195/002) | Supply Chain Compromise: Compromise Software Supply Chain | Initial Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may manipulate application software prior to receipt by a final consumer for the purpose of data or system compromise. |
| [`T1566.004`](https://attack.mitre.org/techniques/T1566/004) | Phishing: Spearphishing Voice | Initial Access | *No rule* | Adversaries may use voice communications to ultimately gain access to victim systems. |
| [`T1059.001`](https://attack.mitre.org/techniques/T1059/001) | Command and Scripting Interpreter: PowerShell | Execution | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md) | Adversaries may abuse PowerShell commands and scripts for execution. |
| [`T1059.004`](https://attack.mitre.org/techniques/T1059/004) | Command and Scripting Interpreter: Unix Shell | Execution | *No rule* | Adversaries may abuse Unix shell commands and scripts for execution. |
| [`T1059.005`](https://attack.mitre.org/techniques/T1059/005) | Command and Scripting Interpreter: Visual Basic | Execution | *No rule* | Adversaries may abuse Visual Basic (VB) for execution. |
| [`T1059.006`](https://attack.mitre.org/techniques/T1059/006) | Command and Scripting Interpreter: Python | Execution | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may abuse Python commands and scripts for execution. |
| [`T1546.016`](https://attack.mitre.org/techniques/T1546/016) | Event Triggered Execution: Installer Packages | Persistence, Privilege Escalation | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may establish persistence and elevate privileges by using an installer to trigger the execution of malicious content. |
| [`T1027.014`](https://attack.mitre.org/techniques/T1027/014) | Obfuscated Files or Information: Polymorphic Code | Stealth | *No rule* | Adversaries may utilize polymorphic code (also known as metamorphic or mutating code) to evade detection. |
| [`T1036.003`](https://attack.mitre.org/techniques/T1036/003) | Masquerading: Rename Legitimate Utilities | Stealth | *No rule* | Adversaries may rename legitimate / system utilities to try to evade security mechanisms concerning the usage of those utilities. |
| [`T1036.005`](https://attack.mitre.org/techniques/T1036/005) | Masquerading: Match Legitimate Resource Name or Location | Stealth | *No rule* | Adversaries may match or approximate the name or location of legitimate files, Registry keys, or other resources when naming/placing them. |
| [`T1070.004`](https://attack.mitre.org/techniques/T1070/004) | Indicator Removal: File Deletion | Stealth | *No rule* | Adversaries may delete files left behind by the actions of their intrusion activity. |
| [`T1082`](https://attack.mitre.org/techniques/T1082) | System Information Discovery | Discovery | *No rule* | An adversary may attempt to get detailed information about the operating system and hardware, including version, patches, hotfixes, service packs, and architecture. |
| [`T1071.001`](https://attack.mitre.org/techniques/T1071/001) | Application Layer Protocol: Web Protocols | Command and Control | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may communicate using application layer protocols associated with web traffic to avoid detection/network filtering by blending in with existing traffic. |
| [`T1102.002`](https://attack.mitre.org/techniques/T1102/002) | Web Service: Bidirectional Communication | Command and Control | *No rule* | Adversaries may use an existing, legitimate external Web service as a means for sending commands to and receiving output from a compromised system over the Web service channel. |
| [`T1219`](https://attack.mitre.org/techniques/T1219) | Remote Access Tools | Command and Control | *No rule* | An adversary may use legitimate remote access tools to establish an interactive command and control channel within a network. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Axios npm supply chain compromise
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Delivery"]
        thr1{{"Axios npm supply chain<br>compromise"}}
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
| `implements` | [Adversary publishing malicious NPM packages to compromise software](adversary-publishing-malicious-npm-packages-to-compromise-software.md) | atomicity | The Axios npm supply chain compromise is a concrete, named instance of the broader pattern of adversaries publishing malicious npm packages to compromise downstream software. It implements that generic vector via maintainer account takeover (rather than typosquatting or new-package attacks) and abuses the npm postinstall lifecycle hook on a transitive dependency to deliver a cross-platform RAT. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of Axios npm supply chain compromise
    accDescr: Threat vectors on the left are detected by the objectives, signals and rules to their right.
    subgraph lane1["Threat vectors"]
        thr1{{"Axios npm supply chain<br>compromise"}}
    end
    subgraph lane2["Detection objectives"]
        obj1(["Detect Axios npm Supply<br>Chain Compromise Activity"])
    end
    subgraph lane3["Signals"]
        sig1(("Compromised Axios /<br>plain-crypto-js Versions<br>Resolved in Dependency<br>Manifests"))
        sig2(("Suspicious npm Postinstall<br>Lifecycle Execution<br>Spawning Unexpected<br>Interpreters"))
        sig3(("WAVESHAPER.V2<br>Cross-Platform RAT On-Disk<br>Artefacts"))
        sig4(("Renamed PowerShell +<br>Transient VBScript Loader<br>from Node.js Process Tree<br>(Windows)"))
        sig5(("WAVESHAPER.V2 C2<br>Communication to<br>sfrclak[.]com"))
        sig6(("NPM Publisher Email or<br>SLSA Provenance Regression<br>on Critical Packages"))
    end
    thr1 --> obj1
    obj1 --> sig1
    obj1 --> sig2
    obj1 --> sig3
    obj1 --> sig4
    obj1 --> sig5
    obj1 --> sig6
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef objective fill:#fff4e5,stroke:#b54708,color:#3d1d02
    classDef signal fill:#eaf2fd,stroke:#1d4ed8,color:#0b1f4d
    classDef focus stroke-width:3px
    class thr1 threat
    class obj1 objective
    class sig1,sig2,sig3,sig4,sig5,sig6 signal
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; stadium = detection objective; circle = detection signal; bold outline = this page.

### Related objects

| Type | Object | Direction |
| --- | --- | --- |
| Objective | [Detect Axios npm Supply Chain Compromise Activity](../objectives/detect-axios-npm-supply-chain-compromise-activity.md) | Downstream |
| Signal | [Compromised Axios / plain-crypto-js Versions Resolved in Dependency Manifests](../objectives/detect-axios-npm-supply-chain-compromise-activity.md#compromised-axios--plain-crypto-js-versions-resolved-in-dependency-manifests) | Downstream |
| Signal | [NPM Publisher Email or SLSA Provenance Regression on Critical Packages](../objectives/detect-axios-npm-supply-chain-compromise-activity.md#npm-publisher-email-or-slsa-provenance-regression-on-critical-packages) | Downstream |
| Signal | [Renamed PowerShell + Transient VBScript Loader from Node.js Process Tree (Windows)](../objectives/detect-axios-npm-supply-chain-compromise-activity.md#renamed-powershell--transient-vbscript-loader-from-nodejs-process-tree-windows) | Downstream |
| Signal | [Suspicious npm Postinstall Lifecycle Execution Spawning Unexpected Interpreters](../objectives/detect-axios-npm-supply-chain-compromise-activity.md#suspicious-npm-postinstall-lifecycle-execution-spawning-unexpected-interpreters) | Downstream |
| Signal | [WAVESHAPER.V2 C2 Communication to sfrclak\[.\]com](../objectives/detect-axios-npm-supply-chain-compromise-activity.md#waveshaperv2-c2-communication-to-sfrclakcom) | Downstream |
| Signal | [WAVESHAPER.V2 Cross-Platform RAT On-Disk Artefacts](../objectives/detect-axios-npm-supply-chain-compromise-activity.md#waveshaperv2-cross-platform-rat-on-disk-artefacts) | Downstream |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.cisa.gov/news-events/alerts/2026/04/20/supply-chain-compromise-impacts-axios-node-package-manager](https://www.cisa.gov/news-events/alerts/2026/04/20/supply-chain-compromise-impacts-axios-node-package-manager) |
| Public | 2 | [https://www.microsoft.com/en-us/security/blog/2026/04/01/mitigating-the-axios-npm-supply-chain-compromise/](https://www.microsoft.com/en-us/security/blog/2026/04/01/mitigating-the-axios-npm-supply-chain-compromise/) |
| Public | 3 | [https://cloud.google.com/blog/topics/threat-intelligence/north-korea-threat-actor-targets-axios-npm-package](https://cloud.google.com/blog/topics/threat-intelligence/north-korea-threat-actor-targets-axios-npm-package) |
| Public | 4 | [https://www.aikido.dev/blog/axios-npm-compromised-maintainer-hijacked-rat](https://www.aikido.dev/blog/axios-npm-compromised-maintainer-hijacked-rat) |
| Public | 5 | [https://socprime.com/active-threats/supply-chain-attack-on-axios-pulls-malicious-dependency-from-npm/](https://socprime.com/active-threats/supply-chain-attack-on-axios-pulls-malicious-dependency-from-npm/) |
| Public | 6 | [https://www.huntress.com/blog/axios-npm-compromise](https://www.huntress.com/blog/axios-npm-compromise) |
| Public | 7 | [https://www.elastic.co/security-labs/axios-one-rat-to-rule-them-all](https://www.elastic.co/security-labs/axios-one-rat-to-rule-them-all) |
| Public | 8 | [https://www.picussecurity.com/resource/blog/axios-npm-supply-chain-attack-cross-platform-rat-delivery-via-compromised-maintainer-credentials](https://www.picussecurity.com/resource/blog/axios-npm-supply-chain-attack-cross-platform-rat-delivery-via-compromised-maintainer-credentials) |
| Public | 9 | [https://www.stepsecurity.io/blog/axios-compromised-on-npm-malicious-versions-drop-remote-access-trojan](https://www.stepsecurity.io/blog/axios-compromised-on-npm-malicious-versions-drop-remote-access-trojan) |
| Public | 10 | [https://socket.dev/blog/axios-npm-package-compromised](https://socket.dev/blog/axios-npm-package-compromised) |
| Public | 11 | [https://github.com/axios/axios/issues/10636](https://github.com/axios/axios/issues/10636) |
| Public | 12 | [https://www.airlockdigital.com/airlock-blog/the-axios-supply-chain-attack-why-detection-wasnt-enough](https://www.airlockdigital.com/airlock-blog/the-axios-supply-chain-attack-why-detection-wasnt-enough) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `000790d9-06de-49af-893d-e4993abe6e38` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2026-04-28` |
| Modified | `2026-04-28` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
