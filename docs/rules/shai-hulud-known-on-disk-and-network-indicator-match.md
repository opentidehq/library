[Catalogue](../README.md) / [Detection rules](README.md)

# Shai-Hulud Known On-Disk and Network Indicator Match

*Detection rule · `rule::1.0` · version 2 · modified 2026-06-22 · TLP:CLEAR*

#### MDR Technical Details
Multi-platform detection rule implementing DOM signal
`678d0786-dfd7-40fb-ba90-3c368ed00342` (Known Shai-Hulud On-Disk and
Network Indicator Match). Microsoft Defender for Endpoint matches campaign
filenames, SHA-256 hashes, and package-runtime network connections in
`DeviceFileEvents` and `DeviceNetworkEvents`. Microsoft Sentinel correlates
DNS queries, proxy or firewall logs, and `ThreatIntelIndicators` for the same
campaign infrastructure and package indicators.

#### Detection Criteria
- On-disk: `router_init.js`, `setup.mjs`, `gh-token-monitor`, or published
  sample SHA-256 hashes (endpoint).
- Network: connections or DNS to `git-tanstack.com`, `*.getsession.org`, or
  `83.142.209.194` from package-runtime process trees (endpoint) or DNS,
  proxy, and threat-intel feeds (Sentinel).
- Frequency: 1 hour; severity Critical.

#### Exclusion Criteria
- None for hash and filename matches — treat as strong execution evidence.
- DNS-only matches on security-research sandboxes should be scoped to
  developer and CI network segments where possible.

| Property | Value |
| --- | --- |
| Severity | High |
| Detection model | [Detect Shai-Hulud npm and PyPI Supply Chain Compromise Activity](../objectives/detect-shai-hulud-npm-and-pypi-supply-chain-compromise-activity.md) |
| ATT&CK | [`T1195.001`](https://attack.mitre.org/techniques/T1195/001) Supply Chain Compromise: Compromise Software Dependencies and Development Tools (inherited)<br>[`T1195.002`](https://attack.mitre.org/techniques/T1195/002) Supply Chain Compromise: Compromise Software Supply Chain (inherited)<br>[`T1546.016`](https://attack.mitre.org/techniques/T1546/016) Event Triggered Execution: Installer Packages (inherited)<br>[`T1059.007`](https://attack.mitre.org/techniques/T1059/007) Command and Scripting Interpreter: JavaScript (inherited)<br>[`T1059.006`](https://attack.mitre.org/techniques/T1059/006) Command and Scripting Interpreter: Python (inherited)<br>[`T1552.001`](https://attack.mitre.org/techniques/T1552/001) Unsecured Credentials: Credentials In Files (inherited)<br>[`T1550.001`](https://attack.mitre.org/techniques/T1550/001) Use Alternate Authentication Material: Application Access Token (inherited)<br>[`T1567.002`](https://attack.mitre.org/techniques/T1567/002) Exfiltration Over Web Service: Exfiltration to Cloud Storage (inherited)<br>[`T1071.001`](https://attack.mitre.org/techniques/T1071/001) Application Layer Protocol: Web Protocols (inherited)<br>[`T1078`](https://attack.mitre.org/techniques/T1078) Valid Accounts (inherited)<br>[`T1027`](https://attack.mitre.org/techniques/T1027) Obfuscated Files or Information (inherited)<br>[`T1547`](https://attack.mitre.org/techniques/T1547) Boot or Logon Autostart Execution (inherited)<br>[`T1485`](https://attack.mitre.org/techniques/T1485) Data Destruction (inherited) |
| Platforms | Microsoft Sentinel: `DEVELOPMENT` (never deployed: platform not enabled)<br>Microsoft Defender: `DEVELOPMENT` (never deployed: platform not enabled) |

**On this page:** [Deployment](#deployment) · [Platform configuration](#platform-configuration) · [Response](#response) · [ATT&CK techniques](#attck-techniques) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Deployment

What `opentide deploy` does with this rule: each platform block's status, the runs that act on it, and the tenants they reach.

| Platform | Status | Deployed by | Tenants | Block enabled |
| --- | --- | --- | --- | --- |
| Microsoft Sentinel | `DEVELOPMENT` | never deployed: platform not enabled | no tenant configured | yes |
| Microsoft Defender | `DEVELOPMENT` | never deployed: platform not enabled | no tenant configured | yes |

- `DEVELOPMENT` (strategy `PREVIEW`): Under active technical implementation, going in exploratory rounds

> [!WARNING]
> Microsoft Sentinel is not enabled in this workspace: no run deploys this block.

> [!WARNING]
> Microsoft Defender is not enabled in this workspace: no run deploys this block.

```mermaid
flowchart LR
    accTitle: Deployment map of Shai-Hulud Known On-Disk and Network Indicator Match
    accDescr: The platforms the rule deploys to, at their status, and the tenants each run reaches.
    subgraph lane1["Detection rule"]
        rul1["Shai-Hulud Known On-Disk<br>and Network Indicator<br>Match"]
    end
    subgraph lane2["Platforms"]
        plt1[("Microsoft Sentinel<br>DEVELOPMENT")]
        plt2[("Microsoft Defender<br>DEVELOPMENT")]
    end
    rul1 -.-> plt1
    rul1 -.-> plt2
    classDef rule fill:#e9f7ef,stroke:#067647,color:#053321
    classDef platform fill:#f2f4f7,stroke:#475467,color:#101828
    classDef focus stroke-width:3px
    class rul1 rule
    class plt1,plt2 platform
    class rul1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* rectangle = detection rule; cylinder = platform; bold outline = this page. *Lines:* dotted line = not deployed: no run takes this status or tenant.

## Platform configuration

### Microsoft Sentinel

Status `DEVELOPMENT` · never deployed: platform not enabled · tenants: no tenant configured

**`query`** (KQL)

```kql
// Detection: Shai-Hulud known network and IOC indicator match
// DOM signal: 678d0786-dfd7-40fb-ba90-3c368ed00342
// MITRE ATT&CK: T1071.001, T1195.002
// Platform: SENTINEL
let IocDomains = dynamic([
    "git-tanstack.com", "getsession.org", "filev2.getsession.org",
    "seed1.getsession.org", "seed2.getsession.org", "seed3.getsession.org"
]);
let ExfilIp = "83.142.209.194";
let DnsMatch =
DnsEvents
| where TimeGenerated > ago(1h)
| where Name has_any (IocDomains)
| project TimeGenerated, ClientIP = ClientIP, IndicatorValue = Name,
    MatchSource = "DnsEvents", IndicatorType = "domain";
let ProxyMatch =
CommonSecurityLog
| where TimeGenerated > ago(1h)
| where DestinationIP == ExfilIp
    or DestinationHostName has_any (IocDomains)
| project TimeGenerated, ClientIP = SourceIP,
    IndicatorValue = coalesce(DestinationHostName, DestinationIP),
    MatchSource = "CommonSecurityLog", IndicatorType = "network";
let TiMatch =
ThreatIntelIndicators
| where TimeGenerated > ago(7d)
| where IsActive == true and ValidUntil > now()
| extend Description = tostring(Data.description)
| where Description has_any ("Shai-Hulud", "mini-shai-hulud", "git-tanstack")
    or ObservableValue has_any (IocDomains)
    or ObservableValue == ExfilIp
| extend IndicatorValue = coalesce(ObservableValue, Description)
| project TimeGenerated, ClientIP = "", IndicatorValue,
    MatchSource = "ThreatIntelIndicators", IndicatorType = ObservableKey;
union DnsMatch, ProxyMatch, TiMatch
| order by TimeGenerated desc
```

**`alert.description`** (Text): Alert description format.

```text
DNS, proxy, or threat-intelligence telemetry matches a known
Shai-Hulud campaign indicator.
```

| Setting | Value | Description |
| --- | --- | --- |
| `name` | Shai-Hulud Known On-Disk and Network Indicator Match | Platform-specific rule name. |
| `scheduling.frequency` | `1h` | Duration: ISO 8601, or shorthand converted to ISO 8601. |
| `scheduling.lookback` | `1h` | Duration: ISO 8601, or shorthand converted to ISO 8601. |
| `alert.title` | `Shai-Hulud network IOC match — {{IndicatorValue}}` | Alert display-name format. |
| `alert.suppression` | `false` | `false` disables suppression and sends a one-hour duration. |
| `alert.create_incident` | `true` | Whether a firing alert opens an incident. |
| `alert.tactics` | `CommandAndControl`, `Exfiltration` | Sentinel tactic names (the ARM `AttackTactic` enum), sent when set; an empty list counts as unset. |
| `alert.techniques` | `T1071.001`, `T1567.002`, `T1195.002` | ATT&CK v18 technique and sub-technique ids, the ATT&CK version Sentinel is aligned to. |
| `trigger.operator` | `GreaterThan` | Sentinel trigger operator. |
| `trigger.threshold` | `0` | Sentinel trigger threshold. |
| `grouping.event` | `AlertPerResult` | Sentinel `aggregationKind`. `SingleAlert` groups events into one alert. `AlertPerResult` emits one alert per row. |
| `grouping.alert.enabled` | `false` | Group alerts into one incident. |
| `entities[0].entity` | `IP` | Sentinel entity type (`Account`, `Host`, `IP`, `URL`, …). |
| `entities[1].entity` | `DNS` | Sentinel entity type (`Account`, `Host`, `IP`, `URL`, …). |

**`entities[0].mappings`**: Column bindings for that entity.

| `identifier` | `column` |
| --- | --- |
| `Address` | `ClientIP` |

**`entities[1].mappings`**: Column bindings for that entity.

| `identifier` | `column` |
| --- | --- |
| `DomainName` | `IndicatorValue` |

### Microsoft Defender

Status `DEVELOPMENT` · never deployed: platform not enabled · tenants: no tenant configured

**`query`** (KQL)

```kql
// Detection: Shai-Hulud known on-disk and network IOC match
// DOM signal: 678d0786-dfd7-40fb-ba90-3c368ed00342
// MITRE ATT&CK: T1195.002, T1547
// Platform: DEFENDER
let PackageManagers = dynamic([
    "node", "node.exe", "npm", "npm.cmd", "pnpm", "pnpm.cmd",
    "yarn", "yarn.cmd", "npx", "corepack", "pip", "pip3",
    "python", "python3", "bun", "bun.exe"
]);
let IocDomains = dynamic([
    "git-tanstack.com", "getsession.org", "filev2.getsession.org",
    "seed1.getsession.org", "seed2.getsession.org", "seed3.getsession.org"
]);
let IocFiles = dynamic([
    "router_init.js", "setup.mjs", "router_runtime.js",
    "tanstack_runner.js", "gh-token-monitor",
    "com.user.gh-token-monitor.plist", "gh-token-monitor.service",
    "transformers.pyz"
]);
let IocHashes = dynamic([
    "ab4fcadaec49c03278063dd269ea5eef82d24f2124a8e15d7b90f2fa8601266c",
    "2ec78d556d696e208927cc503d48e4b5eb56b31abc2870c2ed2e98d6be27fc96",
    "2258284d65f63829bd67eaba01ef6f1ada2f593f9bbe41678b2df360bd90d3df"
]);
let FileMatch =
DeviceFileEvents
| where FileName in~ (IocFiles) or SHA256 in (IocHashes)
| project Timestamp, DeviceId, ReportId, DeviceName,
    AccountName = InitiatingProcessAccountName, AccountSid = "",
    InitiatingProcessFileName, InitiatingProcessCommandLine = FolderPath,
    FileName, ProcessCommandLine = SHA256,
    DetectionType = "file_ioc";
let NetworkMatch =
DeviceNetworkEvents
| where ActionType == "ConnectionSuccess"
| where RemoteUrl has_any (IocDomains) or RemoteIP == "83.142.209.194"
| where InitiatingProcessFileName in~ (PackageManagers)
    or InitiatingProcessCommandLine has_any (IocFiles)
| project Timestamp, DeviceId, ReportId, DeviceName,
    AccountName = InitiatingProcessAccountName, AccountSid = "",
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    FileName = RemoteUrl, ProcessCommandLine = RemoteIP,
    DetectionType = "network_ioc";
union FileMatch, NetworkMatch
```

**`alert.recommendation`** (Text): Recommended actions text.

```text
Known Shai-Hulud file or network indicator detected. Assume the host
is compromised and begin incident response immediately.
```

| Setting | Value | Description |
| --- | --- | --- |
| `name` | Shai-Hulud Known On-Disk and Network Indicator Match | Platform-specific rule name. |
| `schedule.frequency` | `1H` | `NRT`, `<n>H`, or `<n>D`, `n` a positive integer without a leading zero. |
| `alert.title` | `Shai-Hulud IOC match on {{DeviceName}} — {{DetectionType}}` | Alert title. |
| `alert.techniques` | `T1195.002`, `T1547`, `T1071.001` | MITRE ATT&CK technique or sub-technique ids (`T1528`, `T1059.001`). |

**`entities.hosts`**: Devices (`hosts`).

| `device_id` | `name` |
| --- | --- |
| `DeviceId` | `DeviceName` |

## Response

| Property | Value |
| --- | --- |
| Alert severity | High |

**Analysis**

1. Treat any on-disk IOC match as confirmed execution, not mere dependency
   declaration.
2. Identify the source host or client IP for network IOC matches.
3. Search for `gh-token-monitor` persistence before revoking GitHub tokens.
4. Sweep lockfiles for compromised package versions and rotate credentials.

**Containment**

Isolate affected endpoints immediately. Block IOC domains and IP at DNS
and proxy layers. Remove persistence and malicious packages before token
revocation.

**Search: Hunt persistence artefacts on the alerted device** (microsoft_defender, KQL)

```kql
DeviceFileEvents
| where DeviceId == "{{DeviceId}}"
| where FileName has_any ("gh-token-monitor", "com.user.gh-token-monitor")
| project Timestamp, FolderPath, FileName, SHA256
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
    accTitle: Detection coverage of Shai-Hulud Known On-Disk and Network Indicator Match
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
        rul1["Shai-Hulud Known On-Disk<br>and Network Indicator<br>Match"]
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
| UUID | `2fe6575d-513c-4588-999f-19c13d0fa4f9` |
| Schema | `rule::1.0` |
| Version | `2` |
| Created | `2026-06-16` |
| Modified | `2026-06-22` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
