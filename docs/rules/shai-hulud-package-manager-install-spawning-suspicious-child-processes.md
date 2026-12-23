[Catalogue](../README.md) / [Detection rules](README.md)

# Shai-Hulud Package Manager Install Spawning Suspicious Child Processes

*Detection rule · `rule::1.0` · version 1 · modified 2026-06-22 · TLP:CLEAR*

#### MDR Technical Details
Microsoft Defender for Endpoint custom detection implementing DOM signal
`a3f7d796-146c-44b0-8d22-7a08daa0d963` (Package Manager Install Spawning
Unexpected Download or Scripting Child Processes). Correlates
`DeviceProcessEvents` for package-manager install trees spawning download
utilities, shells, Bun, or hidden-window PowerShell, and `DeviceFileEvents`
for campaign artefact drops (`router_init.js`, `setup.mjs`, etc.).

#### Detection Criteria
- Parent is npm, pnpm, yarn, pip, python, or node with install/ci/add/update
  in the command line.
- Child within the engine lookback is curl, wget, bash, sh, zsh, bun,
  powershell (hidden/bypass flags), or cscript/wscript.
- OR file create of known Shai-Hulud hook files outside npm cache paths.
- Frequency: 1 hour; severity High.

#### Exclusion Criteria
- Native module builds (`node-gyp`, `esbuild`) excluded by initiating process.
- Files under npm cache / temp paths excluded for artefact drops.
- Legitimate postinstall (husky, esbuild fetch) may fire — correlate with
  secret-file access or IOC signals before escalation.

| Property | Value |
| --- | --- |
| Severity | High |
| Detection model | [Detect Shai-Hulud npm and PyPI Supply Chain Compromise Activity](../objectives/detect-shai-hulud-npm-and-pypi-supply-chain-compromise-activity.md) |
| ATT&CK | [`T1195.001`](https://attack.mitre.org/techniques/T1195/001) Supply Chain Compromise: Compromise Software Dependencies and Development Tools (inherited)<br>[`T1195.002`](https://attack.mitre.org/techniques/T1195/002) Supply Chain Compromise: Compromise Software Supply Chain (inherited)<br>[`T1546.016`](https://attack.mitre.org/techniques/T1546/016) Event Triggered Execution: Installer Packages (inherited)<br>[`T1059.007`](https://attack.mitre.org/techniques/T1059/007) Command and Scripting Interpreter: JavaScript (inherited)<br>[`T1059.006`](https://attack.mitre.org/techniques/T1059/006) Command and Scripting Interpreter: Python (inherited)<br>[`T1552.001`](https://attack.mitre.org/techniques/T1552/001) Unsecured Credentials: Credentials In Files (inherited)<br>[`T1550.001`](https://attack.mitre.org/techniques/T1550/001) Use Alternate Authentication Material: Application Access Token (inherited)<br>[`T1567.002`](https://attack.mitre.org/techniques/T1567/002) Exfiltration Over Web Service: Exfiltration to Cloud Storage (inherited)<br>[`T1071.001`](https://attack.mitre.org/techniques/T1071/001) Application Layer Protocol: Web Protocols (inherited)<br>[`T1078`](https://attack.mitre.org/techniques/T1078) Valid Accounts (inherited)<br>[`T1027`](https://attack.mitre.org/techniques/T1027) Obfuscated Files or Information (inherited)<br>[`T1547`](https://attack.mitre.org/techniques/T1547) Boot or Logon Autostart Execution (inherited)<br>[`T1485`](https://attack.mitre.org/techniques/T1485) Data Destruction (inherited) |
| Platforms | Microsoft Defender: `DEVELOPMENT` (never deployed: platform not enabled) |

**On this page:** [Deployment](#deployment) · [Platform configuration](#platform-configuration) · [Response](#response) · [ATT&CK techniques](#attck-techniques) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Deployment

What `opentide deploy` does with this rule: each platform block's status, the runs that act on it, and the tenants they reach.

| Platform | Status | Deployed by | Tenants | Block enabled |
| --- | --- | --- | --- | --- |
| Microsoft Defender | `DEVELOPMENT` | never deployed: platform not enabled | no tenant configured | yes |

- `DEVELOPMENT` (strategy `PREVIEW`): Under active technical implementation, going in exploratory rounds

> [!WARNING]
> Microsoft Defender is not enabled in this workspace: no run deploys this block.

```mermaid
flowchart LR
    accTitle: Deployment map of Shai-Hulud Package Manager Install Spawning Suspicious Child Processes
    accDescr: The platforms the rule deploys to, at their status, and the tenants each run reaches.
    subgraph lane1["Detection rule"]
        rul1["Shai-Hulud Package Manager<br>Install Spawning<br>Suspicious Child Processes"]
    end
    subgraph lane2["Platforms"]
        plt1[("Microsoft Defender<br>DEVELOPMENT")]
    end
    rul1 -.-> plt1
    classDef rule fill:#e9f7ef,stroke:#067647,color:#053321
    classDef platform fill:#f2f4f7,stroke:#475467,color:#101828
    classDef focus stroke-width:3px
    class rul1 rule
    class plt1 platform
    class rul1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* rectangle = detection rule; cylinder = platform; bold outline = this page. *Lines:* dotted line = not deployed: no run takes this status or tenant.

## Platform configuration

### Microsoft Defender

Status `DEVELOPMENT` · never deployed: platform not enabled · tenants: no tenant configured

**`query`** (KQL)

```kql
// Detection: Shai-Hulud package manager install child process anomaly
// DOM signal: a3f7d796-146c-44b0-8d22-7a08daa0d963
// MITRE ATT&CK: T1195.002, T1546.016
// Platform: DEFENDER
let PackageManagers = dynamic([
    "node", "node.exe", "npm", "npm.cmd", "pnpm", "pnpm.cmd",
    "yarn", "yarn.cmd", "npx", "corepack", "pip", "pip3",
    "python", "python3", "python.exe"
]);
let SuspiciousChildren = dynamic([
    "curl", "curl.exe", "wget", "wget.exe", "bash", "sh", "zsh",
    "bun", "bun.exe", "cscript.exe", "wscript.exe"
]);
let InstallVerbs = dynamic(["install", " ci", "add ", "update"]);
let MaliciousArtifacts = dynamic([
    "router_init.js", "setup.mjs", "router_runtime.js", "tanstack_runner.js"
]);
let ChildFromInstall =
DeviceProcessEvents
| where InitiatingProcessFileName in~ (PackageManagers)
    or FileName in~ (PackageManagers)
| where InitiatingProcessCommandLine has_any (InstallVerbs)
    or ProcessCommandLine has_any (InstallVerbs)
| where FileName in~ (SuspiciousChildren)
    or (FileName =~ "powershell.exe"
        and ProcessCommandLine has_any (
            "-w hidden", "-windowstyle hidden", "-ep bypass",
            "-executionpolicy bypass", "-EncodedCommand"))
| where not(InitiatingProcessFileName in~ ("node-gyp", "esbuild"))
| project Timestamp, DeviceId, ReportId, DeviceName, AccountName, AccountSid,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    FileName, ProcessCommandLine, DetectionPath = "child_process";
let ArtifactDrop =
DeviceFileEvents
| where ActionType == "FileCreated"
| where FileName in~ (MaliciousArtifacts)
| where not(FolderPath has_any ("\\npm\\cache\\", "/.npm/", "/tmp/npm-", "\\AppData\\Local\\npm-cache\\"))
| project Timestamp, DeviceId, ReportId, DeviceName,
    AccountName = InitiatingProcessAccountName, AccountSid = "",
    InitiatingProcessFileName, InitiatingProcessCommandLine = FolderPath,
    FileName, ProcessCommandLine = SHA256, DetectionPath = "artifact_drop";
union ChildFromInstall, ArtifactDrop
```

**`alert.recommendation`** (Text): Recommended actions text.

```text
Package installation spawned an unexpected child process consistent
with Shai-Hulud lifecycle hooks. Treat the host as potentially
compromised and inspect for stealer activity and worm propagation.
```

| Setting | Value | Description |
| --- | --- | --- |
| `name` | Shai-Hulud Package Manager Install Spawning Suspicious Child Processes | Platform-specific rule name. |
| `schedule.frequency` | `1H` | `NRT`, `<n>H`, or `<n>D`, `n` a positive integer without a leading zero. |
| `alert.title` | `Shai-Hulud install hook spawned {{FileName}} on {{DeviceName}}` | Alert title. |
| `alert.techniques` | `T1195.002`, `T1546.016`, `T1059.007`, `T1059.006` | MITRE ATT&CK technique or sub-technique ids (`T1528`, `T1059.001`). |

**`entities.hosts`**: Devices (`hosts`).

| `device_id` | `name` |
| --- | --- |
| `DeviceId` | `DeviceName` |

## Response

| Property | Value |
| --- | --- |
| Alert severity | High |

**Analysis**

1. Confirm package manager parent command line references install, ci,
   add, or update.
2. Inspect child process command line for remote fetch or pipe-to-shell.
3. Search the device for `router_init.js`, `setup.mjs`, and lockfile
   entries for `@tanstack/*` compromised versions.
4. Correlate with other Shai-Hulud DOM signals on the same host.

**Containment**

Isolate the endpoint if install-time child spawning coincides with IOC
file creation. Remove malicious packages and persistence before token
revocation.

**Search: Hunt related file and network IOC activity on the device** (microsoft_defender, KQL)

```kql
let IocFiles = dynamic(["router_init.js", "setup.mjs", "gh-token-monitor"]);
union (
    DeviceFileEvents
    | where DeviceId == "{{DeviceId}}"
    | where FileName in~ (IocFiles)
), (
    DeviceNetworkEvents
    | where DeviceId == "{{DeviceId}}"
    | where RemoteUrl has "git-tanstack"
)
```

## ATT&CK techniques

| Technique | Name | Tactics | Summary |
| --- | --- | --- | --- |
| [`T1078`](https://attack.mitre.org/techniques/T1078) | Valid Accounts *(inherited)* | Initial Access, Persistence, Privilege Escalation, Stealth | Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1195.001`](https://attack.mitre.org/techniques/T1195/001) | Supply Chain Compromise: Compromise Software Dependencies and Development Tools *(inherited)* | Initial Access | Adversaries may manipulate software dependencies and development tools prior to receipt by a final consumer for the purpose of data or system compromise. |
| [`T1195.002`](https://attack.mitre.org/techniques/T1195/002) | Supply Chain Compromise: Compromise Software Supply Chain *(inherited)* | Initial Access | Adversaries may manipulate application software prior to receipt by a final consumer for the purpose of data or system compromise. |
| [`T1059.006`](https://attack.mitre.org/techniques/T1059/006) | Command and Scripting Interpreter: Python *(inherited)* | Execution | Adversaries may abuse Python commands and scripts for execution. |
| [`T1059.007`](https://attack.mitre.org/techniques/T1059/007) | Command and Scripting Interpreter: JavaScript *(inherited)* | Execution | Adversaries may abuse various implementations of JavaScript for execution. |
| [`T1546.016`](https://attack.mitre.org/techniques/T1546/016) | Event Triggered Execution: Installer Packages *(inherited)* | Persistence, Privilege Escalation | Adversaries may establish persistence and elevate privileges by using an installer to trigger the execution of malicious content. |
| [`T1547`](https://attack.mitre.org/techniques/T1547) | Boot or Logon Autostart Execution *(inherited)* | Persistence, Privilege Escalation | Adversaries may configure system settings to automatically execute a program during system boot or logon to maintain persistence or gain higher-level privileges on compromised systems. |
| [`T1027`](https://attack.mitre.org/techniques/T1027) | Obfuscated Files or Information *(inherited)* | Stealth | Adversaries may attempt to make an executable or file difficult to discover or analyze by encrypting, encoding, or otherwise obfuscating its contents on the system or in transit. |
| [`T1552.001`](https://attack.mitre.org/techniques/T1552/001) | Unsecured Credentials: Credentials In Files *(inherited)* | Credential Access | Adversaries may search local file systems and remote file shares for files containing insecurely stored credentials. |
| [`T1550.001`](https://attack.mitre.org/techniques/T1550/001) | Use Alternate Authentication Material: Application Access Token *(inherited)* | Lateral Movement | Adversaries may use stolen application access tokens to bypass the typical authentication process and access restricted accounts, information, or services on remote systems. |
| [`T1071.001`](https://attack.mitre.org/techniques/T1071/001) | Application Layer Protocol: Web Protocols *(inherited)* | Command and Control | Adversaries may communicate using application layer protocols associated with web traffic to avoid detection/network filtering by blending in with existing traffic. |
| [`T1567.002`](https://attack.mitre.org/techniques/T1567/002) | Exfiltration Over Web Service: Exfiltration to Cloud Storage *(inherited)* | Exfiltration | Adversaries may exfiltrate data to a cloud storage service rather than over their primary command and control channel. |
| [`T1485`](https://attack.mitre.org/techniques/T1485) | Data Destruction *(inherited)* | Impact | Adversaries may destroy data and files on specific systems or in large numbers on a network to interrupt availability to systems, services, and network resources. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of Shai-Hulud Package Manager Install Spawning Suspicious Child Processes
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
        rul1["Shai-Hulud Package Manager<br>Install Spawning<br>Suspicious Child Processes"]
    end
    thr1 --> obj1
    obj1 --> sig1
    sig1 --> rul1
    obj1 --> sig2
    sig2 --> rul1
    obj1 --> sig3
    sig3 --> rul1
    obj1 --> sig4
    sig4 --> rul1
    obj1 --> sig5
    sig5 --> rul1
    obj1 --> sig6
    sig6 --> rul1
    obj1 --> sig7
    sig7 --> rul1
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef objective fill:#fff4e5,stroke:#b54708,color:#3d1d02
    classDef signal fill:#eaf2fd,stroke:#1d4ed8,color:#0b1f4d
    classDef rule fill:#e9f7ef,stroke:#067647,color:#053321
    classDef focus stroke-width:3px
    class thr1 threat
    class obj1 objective
    class sig1,sig2,sig3,sig4,sig5,sig6,sig7 signal
    class rul1 rule
    class rul1 focus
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
| Objective | [Detect Shai-Hulud npm and PyPI Supply Chain Compromise Activity](../objectives/detect-shai-hulud-npm-and-pypi-supply-chain-compromise-activity.md) | Upstream |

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
| UUID | `bfae62bb-7ce1-46cd-a131-39803832fa9d` |
| Schema | `rule::1.0` |
| Version | `1` |
| Created | `2026-06-16` |
| Modified | `2026-06-22` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
