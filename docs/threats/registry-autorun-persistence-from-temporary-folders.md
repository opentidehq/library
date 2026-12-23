[Catalogue](../README.md) / [Threat vectors](README.md)

# Registry autorun persistence from temporary folders

*Threat vector · `threat::1.0` · version 1 · modified 2026-02-09 · TLP:CLEAR*

## Overview

This threat vector describes a Windows persistence technique that combines two
suspicious behaviors: dropping malicious executables into temporary/roaming 
application data folders (%appdata%) and establishing persistence through the
Windows registry autorun mechanism via Run keys. This technique ensures that
malicious programs start automatically when a user logs in, allowing attackers
to maintain access across system reboots.

## Attack Mechanism

The persistence technique follows a multi-step pattern:

1. **Payload Deployment**: Malicious files are dropped to unusual locations 
   within the user's application data directories, typically:
   - `%appdata%\ProShow\`
   - `%appdata%\Adobe\Scripts\`
   - `%appdata%\Bluetooth\`
   
2. **Registry Modification**: The attacker adds entries to the Windows Registry
   Run key at:
   - `HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
   
3. **Persistence Establishment**: The registry entries point directly to the
   malicious executables in the temporary/appdata locations, ensuring automatic
   execution at user logon.

## Why This Pattern is Suspicious

According to Kaspersky security researchers, "In this case, a clear sign of 
malicious activity is gaining persistence through the autorun mechanism via the 
Windows registry, specifically the Run key, which ensures that programs start 
automatically when the user logs in."

The combination of these behaviors is particularly suspicious because:

- **Legitimate software rarely uses %appdata% for persistence**: Well-designed
  applications typically install to Program Files and use proper installer mechanisms
- **Temporary folders indicate ephemeral content**: %appdata% subdirectories are
  generally used for user-specific configuration data, not executable programs
- **Run key pointing to temporary locations**: Legitimate autostart entries
  typically reference stable installation paths in system directories

## Detection Approach: temporary_folder_in_registry_autorun

Kaspersky KEDR Expert detection system identifies this activity through the
`temporary_folder_in_registry_autorun` rule, which specifically looks for:

1. Registry autorun entries (Run keys) being created or modified
2. The target path of these entries pointing to:
   - %appdata% subdirectories
   - Roaming profile directories
   - Other temporary/cache locations
3. Executable files residing in these non-standard locations

### Detection Logic

The detection rule triggers when:
- A new registry value is created in autorun keys (Run/RunOnce)
- The value data contains a path to %appdata% or similar temporary directories
- The referenced file is an executable (PE file, script, or DLL)

### Observed Malicious File Paths

In the Notepad++ supply chain attack, the following suspicious paths were observed:

```
%appdata%\ProShow\load
%appdata%\Adobe\Scripts\alien.ini
%appdata%\Bluetooth\BluetoothService
```

These paths exhibit clear indicators of compromise:
- **ProShow**: Not a legitimate ProShow installation directory
- **Adobe\Scripts**: Unusual location for Adobe scripting components
- **Bluetooth**: Mimics legitimate Windows Bluetooth services but resides in user profile

## Technical Details

### Registry Keys Targeted

```
HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce
```

### Typical Registry Entry Format

```
Name: <Random or legitimate-looking name>
Type: REG_SZ
Data: C:\Users\<username>\AppData\Roaming\<subfolder>\<malicious.exe>
```

### Execution Flow

1. User logs into Windows
2. Windows reads registry Run keys during logon process
3. Windows executes all programs referenced in Run keys
4. Malicious payload launches automatically with user privileges
5. Malware establishes C2 communication and executes its objectives

## Detection Opportunities

### File System Monitoring

Monitor for suspicious file creation patterns:
- Executable files dropped to %appdata% subdirectories
- Particularly focus on non-standard subdirectory names (ProShow, Adobe\Scripts, Bluetooth)
- Files with misleading names mimicking legitimate software

### Registry Monitoring

Monitor registry operations:
- Creation/modification of values under Run/RunOnce keys
- Specifically flag entries pointing to %appdata%, %temp%, or %localappdata%
- Alert on registry changes made by non-installer processes

### Behavioral Analysis

Look for behavioral chains:
- Network-downloaded file → %appdata% storage → Registry modification
- Installer execution → Suspicious subdirectory creation → Autorun registration
- Script execution → Binary deployment → Persistence establishment

## MITRE ATT&CK Mapping

**T1547.001 - Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder**

This technique directly maps to MITRE ATT&CK's description of persistence through
registry Run keys. Adversaries achieve persistence by adding programs to startup
folders or registry Run keys that execute at user logon.

**Key Characteristics**:
- **Tactic**: Persistence, Privilege Escalation
- **Privileges Required**: User (for HKCU keys)
- **Platforms**: Windows
- **Data Sources**: Command execution, file monitoring, registry monitoring, Windows registry key modification

## Mitigation Recommendations

### Detection Rules

Implement the following detection logic:

```
IF (Registry Key Modified OR Registry Value Created)
AND (Key Path CONTAINS "CurrentVersion\Run")
AND (Value Data CONTAINS "%appdata%" OR "%temp%" OR "%localappdata%")
THEN Alert: "Suspicious autorun persistence from temporary folder"
```

### Preventive Measures

1. **Registry Protection**: Enable registry protection features in EDR/EPP solutions
2. **Application Whitelisting**: Restrict execution from %appdata% locations
3. **User Education**: Train users to recognize suspicious installer behavior
4. **Monitoring**: Deploy the temporary_folder_in_registry_autorun detection rule
5. **Group Policy**: Consider restricting Run key modifications via Group Policy

### Response Actions

When this persistence technique is detected:

1. **Immediate Containment**:
   - Isolate affected endpoint from network
   - Prevent user logon to stop autorun execution
   - Create forensic disk image for analysis

2. **Investigation**:
   - Examine registry Run keys for suspicious entries
   - Check %appdata% subdirectories for malicious files
   - Review parent process that created registry entry
   - Search for lateral movement indicators
   - Check for associated C2 network connections

3. **Remediation**:
   - Delete malicious registry entries
   - Remove malicious files from %appdata% locations
   - Scan for additional persistence mechanisms
   - Reset user credentials
   - Apply security patches and updates

4. **Recovery**:
   - Monitor for re-infection attempts
   - Verify complete malware removal
   - Restore normal operations
   - Update detection rules based on IoCs

## Real-World Context: Notepad++ Supply Chain Attack

This persistence technique was actively exploited in the Notepad++ supply chain
compromise (June-December 2025), where attackers:

- Compromised legitimate Notepad++ update infrastructure
- Delivered malicious NSIS installers disguised as authentic updates
- Deployed payloads to suspicious %appdata% subdirectories
- Established persistence via registry Run keys
- Maintained access across multiple infection chains

The attack demonstrated sophisticated tradecraft by:
- Evolving payloads across three distinct infection chains
- Using legitimate-looking subdirectory names (ProShow, Adobe, Bluetooth)
- Combining multiple techniques for defense evasion
- Targeting government, financial, and IT service sectors globally

## Indicators of Compromise

### Registry IoCs

Monitor for registry values in Run keys pointing to:
```
*\AppData\Roaming\ProShow\*
*\AppData\Roaming\Adobe\Scripts\*
*\AppData\Roaming\Bluetooth\*
```

### File System IoCs

Check for suspicious files in:
```
%appdata%\ProShow\load
%appdata%\Adobe\Scripts\alien.ini
%appdata%\Bluetooth\BluetoothService
```

### Process IoCs

Watch for suspicious parent-child process relationships:
- NSIS installer → Registry modification process
- Non-installer process → Registry Run key modification
- Script interpreter → Executable creation in %appdata%

## Conclusion

Registry autorun persistence from temporary folders represents a high-confidence
indicator of malicious activity. The combination of autorun registry modifications
and temporary folder execution is rarely used by legitimate software and should
trigger immediate investigation. Organizations should implement the 
temporary_folder_in_registry_autorun detection rule and establish monitoring
for this specific behavioral pattern.

This technique's confirmation in the Notepad++ supply chain attack demonstrates
its active use by sophisticated threat actors and underscores the importance of
robust detection and response capabilities for registry-based persistence mechanisms.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Persistence |
| Surface | Windows::Desktop |
| ATT&CK | [`T1547.001`](https://attack.mitre.org/techniques/T1547/001) Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder |
| Detection coverage | 1 objective, 0 rules |

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Windows endpoints where attackers have successfully deployed malicious payloads
to temporary or roaming application data directories (%appdata%) and seek to
establish persistent execution across system reboots. This technique is particularly
effective against systems with limited security monitoring of registry autorun
mechanisms, especially when combined with execution from non-standard application
data locations that evade traditional security controls.

**Kill chain** (phase 6 of 18, stage Initial Foothold): … Social Engineering → Exploitation → **Persistence** → Defense Evasion → Command & Control …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Notepad++ supply chain<br>attack"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>this threat"])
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
    class kc6 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc6 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc3 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Business disruption<br>Data Breach<br>Impairement | Business disruption<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery. |
| Leverage | Tampering<br>Elevation of privilege<br>Infrastructure Compromise | Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed. |
| Viability | Almost certain | Nearly certain - 95-99% |
| Kill chain | Persistence | Any access, action or change to a system that gives an attacker persistent presence on the system. |

## Surface

| Surface | Description |
| --- | --- |
| Windows::Desktop | Microsoft Windows desktop editions |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1547.001`](https://attack.mitre.org/techniques/T1547/001) | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Persistence, Privilege Escalation | *No rule* | Adversaries may achieve persistence by adding a program to a startup folder or referencing it with a Registry run key. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Registry autorun persistence from temporary folders
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Delivery"]
        thr2{{"Notepad++ supply chain<br>attack"}}
    end
    subgraph lane2["Persistence"]
        thr1{{"Registry autorun<br>persistence from temporary<br>folders"}}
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
| `implements` | [Notepad++ supply chain attack](notepad-supply-chain-attack.md) | atomicity | This persistence technique was observed in the Notepad++ supply chain attack, where attackers established persistence by adding registry Run key entries pointing to malicious executables dropped in temporary %appdata% subdirectories. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of Registry autorun persistence from temporary folders
    accDescr: Threat vectors on the left are detected by the objectives, signals and rules to their right.
    subgraph lane1["Threat vectors"]
        thr1{{"Registry autorun<br>persistence from temporary<br>folders"}}
        thr2{{"Notepad++ supply chain<br>attack"}}
        thr3{{"Malicious NSIS installer<br>deployment"}}
        thr4{{"ProShow vulnerability<br>exploitation for payload<br>delivery"}}
        thr5{{"Lua interpreter shellcode<br>execution"}}
        thr6{{"Chrysalis backdoor<br>deployment via DLL<br>sideloading"}}
        thr7{{"Cobalt Strike Beacon<br>deployment via Metasploit<br>downloader"}}
        thr8{{"System reconnaissance via<br>shell commands in supply<br>chain attack"}}
        thr9{{"LOLC2 service abuse via<br>temp.sh"}}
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
    thr8 --> obj1
    thr9 --> obj1
    thr1 --> obj1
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
| Public | 2 | [https://www.rapid7.com/blog/post/2026/02/03/notepad-plus-plus-supply-chain-compromise/](https://www.rapid7.com/blog/post/2026/02/03/notepad-plus-plus-supply-chain-compromise/) |
| Public | 3 | [https://attack.mitre.org/techniques/T1547/001/](https://attack.mitre.org/techniques/T1547/001/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `55eaa437-5a25-4c29-b1fc-9c0fba4a18ad` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2026-02-09` |
| Modified | `2026-02-09` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
