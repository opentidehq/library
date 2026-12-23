[Catalogue](../README.md) / [Threat vectors](README.md)

# System reconnaissance via shell commands in supply chain attack

*Threat vector · `threat::1.0` · version 1 · modified 2026-02-09 · TLP:CLEAR*

## Executive Summary

In the Notepad++ supply chain attack investigation, Kaspersky's KEDR Expert detection 
system identified systematic reconnaissance activities performed by threat actors 
immediately after successful compromise. These activities consisted of chained Windows 
command-line utilities executed to gather comprehensive system information, with 
results redirected to text files for exfiltration or later analysis.

## Attack Pattern

The reconnaissance activity follows a consistent pattern across both identified 
infection chains, indicating a standardized post-exploitation playbook:

### Chain #1 Reconnaissance (July-August 2025)

**Working Directory**: `%appdata%\ProShow`

**Command Executed**:
```
cmd /c whoami&&tasklist > 1.txt
```

This command combination:
- Identifies the current user context (whoami)
- Enumerates all running processes (tasklist)
- Redirects output to `1.txt` in the ProShow directory

### Chain #2 Reconnaissance (September-October 2025)

**Working Directory**: `%APPDATA%\Adobe\Scripts`

The second chain demonstrates more comprehensive reconnaissance using two approaches:

#### Approach A - Single Chained Command:
```
cmd /c "whoami&&tasklist&&systeminfo&&netstat -ano" > a.txt
```

#### Approach B - Individual Commands:
```
cmd /c whoami > a.txt
cmd /c tasklist > a.txt
cmd /c systeminfo > a.txt
cmd /c netstat -ano > a.txt
```

Both approaches gather identical information but differ in execution methodology.

## Intelligence Gathered

The reconnaissance commands provide threat actors with critical information:

### 1. User Context (`whoami`)

**Purpose**: Determine privilege level and user identity

**Information Obtained**:
- Current username
- Domain membership (if applicable)
- Whether user has administrative privileges

**Attack Value**: Helps determine if privilege escalation is necessary and identifies 
high-value targets (e.g., administrators, domain accounts)

**MITRE ATT&CK**: T1033 - System Owner/User Discovery

### 2. Process Enumeration (`tasklist`)

**Purpose**: Identify running applications and security tools

**Information Obtained**:
- Active processes and their PIDs
- Memory usage per process
- Session identifiers

**Attack Value**: 
- Detect security software (EDR, antivirus, monitoring tools)
- Identify valuable applications (browsers, email clients, development tools)
- Find potential targets for process injection or credential harvesting

**MITRE ATT&CK**: T1057 - Process Discovery

### 3. System Information (`systeminfo`)

**Purpose**: Profile the target system's configuration

**Information Obtained**:
- Operating system version and build
- System architecture (x86/x64)
- Installed hotfixes and patches
- System boot time and uptime
- Domain information
- Network card configurations

**Attack Value**:
- Identify unpatched vulnerabilities for privilege escalation
- Determine system capabilities for payload compatibility
- Assess system criticality and potential value

**MITRE ATT&CK**: T1082 - System Information Discovery

### 4. Network Connections (`netstat -ano`)

**Purpose**: Map active network connections and listening services

**Information Obtained**:
- Active TCP/UDP connections with remote endpoints
- Listening ports and associated processes (via PID)
- Connection states (ESTABLISHED, LISTENING, TIME_WAIT, etc.)

**Attack Value**:
- Identify network communication patterns for stealth
- Discover additional attack surfaces (exposed services)
- Map internal network topology
- Identify potential lateral movement targets

**MITRE ATT&CK**: T1016 - System Network Configuration Discovery

## Technical Analysis

### Command Execution Characteristics

**Output Redirection Strategy**:
- Results written to text files rather than console display
- Enables offline analysis and reduces detection risk
- Facilitates data exfiltration via C2 channels

**File Naming Convention**:
- Simple filenames: `1.txt`, `a.txt`
- Non-descriptive to avoid raising suspicion
- Located in seemingly legitimate application directories

**Directory Selection**:
- `%appdata%\ProShow` - Legitimate media presentation software directory
- `%appdata%\Adobe\Scripts` - Legitimate Adobe application scripts directory
- Both locations appear innocuous and are unlikely to trigger alerts

### Execution Flow

```
Initial Access
     |
     v
cmd.exe spawned
     |
     v
Reconnaissance commands executed
     |
     v
Output redirected to text file
     |
     v
Results exfiltrated or parsed locally
     |
     v
Next stage of attack (lateral movement/data collection)
```

## Detection Opportunities

### 1. KEDR Expert Behavioral Detection

Kaspersky's KEDR Expert system successfully detected this activity through 
behavioral signatures:

- `system_owner_user_discovery`
- `using_whoami_to_check_that_current_user_is_admin`
- `system_information_discovery_win`
- `system_network_connections_discovery_via_standard_windows_utilities`

### 2. Command-Line Monitoring

**Detection Pattern**: Monitor for cmd.exe executing multiple reconnaissance 
commands in rapid succession, especially with output redirection.

**Indicators**:
```
Process: cmd.exe
Command Line: /c whoami&&tasklist&&systeminfo&&netstat -ano
Parent Process: [Suspicious executable or NSIS installer]
Output Redirection: > [filename].txt
Working Directory: %appdata%\[application]\
```

### 3. File System Monitoring

**Detection Pattern**: Creation of text files in AppData subdirectories containing 
system reconnaissance output.

**Indicators**:
- File creation: `%appdata%\ProShow\1.txt`
- File creation: `%appdata%\Adobe\Scripts\a.txt`
- File content contains output from whoami, tasklist, systeminfo, or netstat

### 4. Process Tree Analysis

**Detection Pattern**: Unusual parent-child process relationships

**Suspicious Chains**:
```
NSIS installer/updater.exe
  └─> cmd.exe
      └─> whoami.exe
      └─> tasklist.exe
      └─> systeminfo.exe
      └─> netstat.exe
```

### 5. Timeline Analysis

**Detection Pattern**: Rapid sequential execution of discovery commands

**Indicators**:
- Multiple discovery commands executed within seconds
- Executed from same parent process
- Consistent output redirection pattern

### 6. Behavioral Analytics

**Anomaly Detection**: Development workstations executing reconnaissance commands 
from non-administrative contexts, particularly when spawned by software installers 
or updaters.

**Baseline Deviation**:
- Discovery commands typically executed by administrators or IT staff
- Execution from updater processes is highly unusual
- Output redirection to application directories deviates from normal usage

## Detection Logic Examples

### Sigma Rule Concepts

```yaml
# Detect chained reconnaissance commands
detection:
  selection_cmd:
    Image|endswith: '\cmd.exe'
    CommandLine|contains|all:
      - 'whoami'
      - 'tasklist'
  selection_output:
    CommandLine|contains: '>'
  condition: selection_cmd and selection_output
```

### Sysmon Event Correlation

**Event ID 1 (Process Creation)**:
- Correlation of multiple EventID 1 events
- Same ParentProcessId
- Image paths: whoami.exe, tasklist.exe, systeminfo.exe, netstat.exe
- Short time window (< 60 seconds)
- Parent process: cmd.exe
- Grandparent process: suspicious installer/updater

### EDR Detection Logic

```
IF Process.Name == "cmd.exe" 
  AND CommandLine CONTAINS ("whoami" AND "tasklist")
  OR (CommandLine CONTAINS "systeminfo" AND "netstat")
  AND CommandLine CONTAINS ">"
  AND Parent.Name IN (suspicious_installers_list)
THEN
  ALERT "Potential Post-Compromise Reconnaissance"
  SEVERITY: Medium
  CONFIDENCE: High
```

## Mitigation Strategies

### 1. Application Whitelisting

Restrict execution of reconnaissance utilities:
- Implement AppLocker or Windows Defender Application Control (WDAC)
- Limit cmd.exe execution contexts
- Control access to whoami, systeminfo, netstat from non-administrative contexts

### 2. Command-Line Auditing

Enable comprehensive command-line logging:
- Enable Process Creation auditing (Event ID 4688)
- Enable PowerShell script block logging
- Deploy Sysmon with robust configuration for command-line capture

### 3. EDR Deployment

Deploy endpoint detection and response solutions capable of:
- Detecting behavior-based reconnaissance patterns
- Monitoring process chain relationships
- Alerting on suspicious parent-child process trees

### 4. Network Segmentation

Limit the value of reconnaissance:
- Segment networks to restrict lateral movement
- Implement zero-trust architecture
- Enforce least-privilege access

### 5. User Behavior Analytics

Monitor for anomalous activities:
- Baseline normal reconnaissance command usage per user/role
- Alert on deviations from established patterns
- Correlate with other suspicious indicators

## Threat Actor Objectives

The reconnaissance phase serves multiple attacker objectives:

1. **Situational Awareness**: Understanding the compromised environment
2. **Target Validation**: Confirming the value of the compromised host
3. **Attack Planning**: Determining next steps based on system capabilities
4. **Privilege Assessment**: Identifying need for escalation
5. **Defense Mapping**: Identifying security tools that must be evaded
6. **Network Mapping**: Planning lateral movement paths

## Community Intelligence

The specific command patterns and behaviors were documented by community member 
`soft-parsley` on the Notepad++ community forums, providing valuable intelligence 
that aided in the investigation and response to this supply chain compromise.

## Risk Assessment

**Criticality: Medium** - While reconnaissance itself doesn't cause immediate harm, 
it is a critical precursor to more damaging activities such as lateral movement, 
privilege escalation, and data exfiltration.

**Viability: Likely** - These reconnaissance techniques are standard practice across 
numerous threat actor groups and are observed frequently in post-compromise scenarios.

**Severity: Moderate Incident** - Detection of these activities indicates an active 
breach requiring immediate investigation and response. However, early detection at 
this stage provides opportunities to prevent more severe impacts.

## Response Actions

Upon detection of this reconnaissance pattern:

1. **Immediate Isolation**: Isolate the affected system from the network
2. **Forensic Collection**: Preserve reconnaissance output files for analysis
3. **Memory Dump**: Capture system memory for malware analysis
4. **Process Investigation**: Identify parent processes and investigate infection vector
5. **Network Analysis**: Review network connections for C2 communication
6. **Lateral Movement Check**: Investigate if attacker has moved beyond initial host
7. **Credential Reset**: Reset credentials for affected user accounts
8. **Patch Verification**: Ensure systems are patched and verify update sources

## Conclusion

System reconnaissance via shell commands represents a critical phase in the attack 
lifecycle where defenders have high-confidence detection opportunities. The specific 
patterns observed in the Notepad++ supply chain attack demonstrate that even 
sophisticated threat actors rely on standard Windows utilities for post-compromise 
reconnaissance, providing defenders with reliable behavioral indicators for detection 
and response.

The combination of command-line monitoring, behavioral analytics, and process tree 
analysis provides robust detection capabilities against this threat vector. Organizations 
should prioritize detection of these patterns as part of their broader supply chain 
risk management strategy.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Reconnaissance |
| Surface | Windows::Desktop |
| ATT&CK | [`T1082`](https://attack.mitre.org/techniques/T1082) System Information Discovery<br>[`T1016`](https://attack.mitre.org/techniques/T1016) System Network Configuration Discovery<br>[`T1033`](https://attack.mitre.org/techniques/T1033) System Owner/User Discovery<br>[`T1057`](https://attack.mitre.org/techniques/T1057) Process Discovery |
| Detection coverage | 1 objective, 0 rules |

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Following successful exploitation via a compromised software supply chain, threat 
actors execute a series of standard Windows reconnaissance commands to gather 
information about the compromised system. This activity is typically observed 
immediately after initial access is established, as attackers assess the value 
of the compromised host and determine next steps for lateral movement or data 
exfiltration. The reconnaissance commands are executed through cmd.exe with output 
redirection to text files stored in seemingly legitimate application directories.

**Kill chain** (phase 1 of 18, stage Initial Foothold): **Reconnaissance** → Weaponization → Delivery …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>this threat"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Notepad++ supply chain<br>attack"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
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
    class kc1 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc1 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc3 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Data Breach<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Business disruption |
| Leverage | Information Disclosure | Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Reconnaissance | Researching, identifying and selecting targets using active or passive reconnaissance. |

## Surface

| Surface | Description |
| --- | --- |
| Windows::Desktop | Microsoft Windows desktop editions |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1016`](https://attack.mitre.org/techniques/T1016) | System Network Configuration Discovery | Discovery | *No rule* | Adversaries may look for details about the network configuration and settings, such as IP and/or MAC addresses, of systems they access or through information discovery of remote systems. |
| [`T1033`](https://attack.mitre.org/techniques/T1033) | System Owner/User Discovery | Discovery | *No rule* | Adversaries may attempt to identify the primary user, currently logged in user, set of users that commonly uses a system, or whether a user is actively using the system. |
| [`T1057`](https://attack.mitre.org/techniques/T1057) | Process Discovery | Discovery | *No rule* | Adversaries may attempt to get information about running processes on a system. |
| [`T1082`](https://attack.mitre.org/techniques/T1082) | System Information Discovery | Discovery | *No rule* | An adversary may attempt to get detailed information about the operating system and hardware, including version, patches, hotfixes, service packs, and architecture. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of System reconnaissance via shell commands in supply chain attack
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr1{{"System reconnaissance via<br>shell commands in supply<br>chain attack"}}
    end
    subgraph lane2["Delivery"]
        thr2{{"Notepad++ supply chain<br>attack"}}
    end
    thr2 ==>|"implemented"| thr1
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* thick line = composition.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `implements` | [Notepad++ supply chain attack](notepad-supply-chain-attack.md) | atomicity | This TVM implements specific post-compromise reconnaissance activities observed in the Notepad++ supply chain attack. These commands were executed immediately after successful initial access through the compromised update mechanism. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of System reconnaissance via shell commands in supply chain attack
    accDescr: Threat vectors on the left are detected by the objectives, signals and rules to their right.
    subgraph lane1["Threat vectors"]
        thr1{{"System reconnaissance via<br>shell commands in supply<br>chain attack"}}
        thr2{{"Notepad++ supply chain<br>attack"}}
        thr3{{"Malicious NSIS installer<br>deployment"}}
        thr4{{"ProShow vulnerability<br>exploitation for payload<br>delivery"}}
        thr5{{"Lua interpreter shellcode<br>execution"}}
        thr6{{"Chrysalis backdoor<br>deployment via DLL<br>sideloading"}}
        thr7{{"Cobalt Strike Beacon<br>deployment via Metasploit<br>downloader"}}
        thr8{{"LOLC2 service abuse via<br>temp.sh"}}
        thr9{{"Registry autorun<br>persistence from temporary<br>folders"}}
    end
    subgraph lane2["Detection objectives"]
        obj1(["Detect Notepad++ Supply<br>Chain Compromise Activity"])
    end
    subgraph lane3["Signals"]
        sig1(("NSIS Installer Deployment<br>from Notepad++ Updater"))
        sig2(("System Reconnaissance<br>Commands Following<br>Software Update"))
        sig3(("Data Exfiltration to<br>temp.sh Web Service"))
        sig4(("Suspicious DLL<br>Side-Loading and<br>Exploit-Based Execution"))
        sig5(("Cobalt Strike Beacon C2<br>Communication"))
    end
    thr2 --> obj1
    thr3 --> obj1
    thr4 --> obj1
    thr5 --> obj1
    thr6 --> obj1
    thr7 --> obj1
    thr1 --> obj1
    thr8 --> obj1
    thr9 --> obj1
    obj1 --> sig1
    obj1 --> sig2
    obj1 --> sig3
    obj1 --> sig4
    obj1 --> sig5
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef objective fill:#fff4e5,stroke:#b54708,color:#3d1d02
    classDef signal fill:#eaf2fd,stroke:#1d4ed8,color:#0b1f4d
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9 threat
    class obj1 objective
    class sig1,sig2,sig3,sig4,sig5 signal
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; stadium = detection objective; circle = detection signal; bold outline = this page.

### Related objects

| Type | Object | Direction |
| --- | --- | --- |
| Objective | [Detect Notepad++ Supply Chain Compromise Activity](../objectives/detect-notepad-supply-chain-compromise-activity.md) | Downstream |
| Signal | [Cobalt Strike Beacon C2 Communication](../objectives/detect-notepad-supply-chain-compromise-activity.md#cobalt-strike-beacon-c2-communication) | Downstream |
| Signal | [Data Exfiltration to temp.sh Web Service](../objectives/detect-notepad-supply-chain-compromise-activity.md#data-exfiltration-to-tempsh-web-service) | Downstream |
| Signal | [NSIS Installer Deployment from Notepad++ Updater](../objectives/detect-notepad-supply-chain-compromise-activity.md#nsis-installer-deployment-from-notepad-updater) | Downstream |
| Signal | [Suspicious DLL Side-Loading and Exploit-Based Execution](../objectives/detect-notepad-supply-chain-compromise-activity.md#suspicious-dll-side-loading-and-exploit-based-execution) | Downstream |
| Signal | [System Reconnaissance Commands Following Software Update](../objectives/detect-notepad-supply-chain-compromise-activity.md#system-reconnaissance-commands-following-software-update) | Downstream |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://securelist.com/notepad-supply-chain-attack/115382/](https://securelist.com/notepad-supply-chain-attack/115382/) |
| Public | 2 | [https://community.notepad-plus-plus.org/user/soft-parsley](https://community.notepad-plus-plus.org/user/soft-parsley) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `bee6e973-b0d0-4735-a26a-003f39b8c08d` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2026-02-09` |
| Modified | `2026-02-09` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
