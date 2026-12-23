[Catalogue](../README.md) / [Detection rules](README.md)

# Shai-Hulud Developer Secret-File Access Followed by Outbound Egress

*Detection rule · `rule::1.0` · version 1 · modified 2026-06-22 · TLP:CLEAR*

#### MDR Technical Details
Microsoft Defender for Endpoint custom detection implementing DOM signal
`365e23e8-0367-4adf-b18a-f1440cc66005` (Developer Secret-File Access
Followed by Outbound Network Egress). Joins `DeviceFileEvents` secret-path
reads with `DeviceNetworkEvents` outbound connections to Shai-Hulud IOC
destinations within a five-minute correlation window.

#### Detection Criteria
- File access on ≥ 2 distinct secret-marker paths (`.npmrc`, `.env`,
  `.ssh`, cloud credential stores, Vault tokens, etc.).
- Outbound connection within 5 minutes to `git-tanstack.com`,
  `*.getsession.org`, or `83.142.209.194`.
- Same initiating process ID on the device.
- Frequency: 1 hour; severity High.

#### Exclusion Criteria
- Legitimate `gh auth login` and cloud SDK tooling may access secret paths —
  require IOC destination match (not secret access alone).
- CI secret-injection agents should be excluded per deployment via
  `InitiatingProcessFileName` allowlists.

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
    accTitle: Deployment map of Shai-Hulud Developer Secret-File Access Followed by Outbound Egress
    accDescr: The platforms the rule deploys to, at their status, and the tenants each run reaches.
    subgraph lane1["Detection rule"]
        rul1["Shai-Hulud Developer<br>Secret-File Access<br>Followed by Outbound<br>Egress"]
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
// Detection: Shai-Hulud secret-file access followed by outbound egress
// DOM signal: 365e23e8-0367-4adf-b18a-f1440cc66005
// MITRE ATT&CK: T1552.001, T1071.001
// Platform: DEFENDER
let SecretMarkers = dynamic([
    ".npmrc", ".env", ".git-credentials", "id_rsa", "id_ed25519",
    ".aws", "credentials", "serviceaccount", ".vault-token", ".docker"
]);
let IocDomains = dynamic([
    "git-tanstack.com", "getsession.org", "filev2.getsession.org",
    "seed1.getsession.org", "seed2.getsession.org", "seed3.getsession.org"
]);
let CorrelationWindow = 5m;
let SecretReads =
DeviceFileEvents
| where ActionType in ("FileCreated", "FileModified") or ActionType has "Read"
| where FolderPath has_any (SecretMarkers) or FileName has_any (SecretMarkers)
| summarize SecretReadTime = min(Timestamp),
    SecretPathCount = dcount(strcat(FolderPath, FileName)),
    SecretPaths = make_set(strcat(FolderPath, "\\", FileName), 10)
    by DeviceId, InitiatingProcessId, InitiatingProcessFileName;
let SecretEgress =
DeviceNetworkEvents
| where ActionType == "ConnectionSuccess"
| where RemoteUrl has_any (IocDomains) or RemoteIP == "83.142.209.194"
| project EgressTime = Timestamp, DeviceId, ReportId, DeviceName,
    InitiatingProcessId, InitiatingProcessFileName,
    RemoteUrl, RemoteIP, RemotePort;
SecretReads
| where SecretPathCount >= 2
| project DeviceId, InitiatingProcessId, InitiatingProcessFileName,
    SecretReadTime, SecretPathCount, SecretPaths
| join kind=inner SecretEgress on DeviceId, InitiatingProcessId
| where EgressTime between (SecretReadTime .. (SecretReadTime + CorrelationWindow))
| project Timestamp = EgressTime, DeviceId, ReportId, DeviceName,
    AccountName = "", AccountSid = "",
    InitiatingProcessFileName, InitiatingProcessCommandLine = strcat_array(SecretPaths, ";"),
    FileName = RemoteUrl, ProcessCommandLine = strcat(RemoteIP, ":", tostring(RemotePort)),
    SecretPathCount
```

**`alert.recommendation`** (Text): Recommended actions text.

```text
A process read developer secret files and connected to a Shai-Hulud
exfiltration destination within five minutes. Treat as confirmed
stealer behaviour.
```

| Setting | Value | Description |
| --- | --- | --- |
| `name` | Shai-Hulud Developer Secret-File Access Followed by Outbound Egress | Platform-specific rule name. |
| `schedule.frequency` | `1H` | `NRT`, `<n>H`, or `<n>D`, `n` a positive integer without a leading zero. |
| `alert.title` | `Shai-Hulud secret access and egress on {{DeviceName}}` | Alert title. |
| `alert.techniques` | `T1552.001`, `T1071.001`, `T1567.002` | MITRE ATT&CK technique or sub-technique ids (`T1528`, `T1059.001`). |

**`entities.hosts`**: Devices (`hosts`).

| `device_id` | `name` |
| --- | --- |
| `DeviceId` | `DeviceName` |

## Response

| Property | Value |
| --- | --- |
| Alert severity | High |

**Analysis**

1. Review secret paths accessed and the egress destination.
2. Trace the initiating process tree back to package-manager activity.
3. Check for worm propagation (GitHub repo creation, npm publish).
4. Rotate credentials for all accessed secret stores.

**Containment**

Isolate the host and block egress to campaign IOC domains. Rotate all
credentials reachable from accessed secret paths before rejoining the network.

**Search: Reconstruct process tree around the alert timestamp** (microsoft_defender, KQL)

```kql
DeviceProcessEvents
| where DeviceId == "{{DeviceId}}"
| where Timestamp between (todatetime("{{Timestamp}}") - 30m .. todatetime("{{Timestamp}}") + 30m)
| project Timestamp, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp asc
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
    accTitle: Detection coverage of Shai-Hulud Developer Secret-File Access Followed by Outbound Egress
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
        rul1["Shai-Hulud Developer<br>Secret-File Access<br>Followed by Outbound<br>Egress"]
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
| UUID | `ecd096d2-7fc5-45e3-803f-82d13f940210` |
| Schema | `rule::1.0` |
| Version | `1` |
| Created | `2026-06-16` |
| Modified | `2026-06-22` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
