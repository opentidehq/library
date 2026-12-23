[Catalogue](../README.md) / [Threat vectors](README.md)

# Notepad++ supply chain attack

*Threat vector · `threat::1.0` · version 1 · modified 2026-02-09 · TLP:CLEAR*

## Executive Summary

On February 2, 2026, Notepad++ developers disclosed a critical supply chain compromise 
affecting their update infrastructure. The attack, active from June to September 2025 
with attacker access persisting until December 2025, represents a sophisticated 
multi-stage operation targeting users across multiple countries and sectors.

## Attack Timeline

- **June-September 2025**: Active infection phase with three distinct attack chains
- **December 2025**: Attackers retained infrastructure access
- **February 2, 2026**: Public disclosure by Notepad++ developers

## Infection Chains

### Chain #1 (July-August 2025)

**Flow**: NSIS installer → ProShow vulnerability exploit → Metasploit downloader → Cobalt Strike Beacon

This chain exploited a vulnerability in the ProShow application to establish initial 
foothold, then deployed Metasploit framework components to download and execute 
Cobalt Strike Beacon for persistent command and control.

**Malicious file path**: `%appdata%\ProShow\load`

### Chain #2 (September-October 2025)

**Flow**: NSIS installer → Lua interpreter (alien.ini) → Shellcode → Cobalt Strike Beacon

This variant leveraged an embedded Lua interpreter loaded from a malicious configuration 
file to execute shellcode that deployed Cobalt Strike Beacon.

**Malicious file path**: `%appdata%\Adobe\Scripts\alien.ini`

### Chain #3 (October 2025)

**Flow**: NSIS installer → BluetoothService DLL sideloading → Chrysalis backdoor

The most recent chain utilized DLL side-loading techniques to load a sophisticated 
backdoor named Chrysalis through a malicious BluetoothService DLL.

**Malicious file path**: `%appdata%\Bluetooth\BluetoothService`

## Target Profile

**Geographic Distribution**:
- Vietnam (individuals and IT service provider)
- El Salvador (individuals and financial organization)
- Australia (individuals)
- Philippines (government organization)

**Sectors Affected**:
- Government agencies
- Financial services
- IT service providers
- Individual developers and users

## Indicators of Compromise (IOCs)

### Malicious Update URLs

```
http://45.76.155[.]202/update/update.exe
http://45.32.144[.]255/update/update.exe
http://95.179.213[.]0/update/update.exe
http://95.179.213[.]0/update/install.exe
http://95.179.213[.]0/update/AutoUpdater.exe
```

### System Information Upload URLs

```
http://45.76.155[.]202/list
https://self-dns.it[.]com/list
```

### Metasploit Downloader URLs

```
https://45.77.31[.]210/users/admin
https://cdncheck.it[.]com/users/admin
https://safe-dns.it[.]com/help/Get-Start
```

### Cobalt Strike C2 URLs

```
https://45.77.31[.]210/api/update/v1
https://cdncheck.it[.]com/api/getInfo/v1
https://safe-dns.it[.]com/resolve
https://api.wiresguard[.]com/update/v1
```

### Malicious File Hashes (SHA1)

**Malicious updater.exe**:
```
8e6e505438c21f3d281e1cc257abdbf7223b7f5a
90e677d7ff5844407b9c073e3b7e896e078e11cd
573549869e84544e3ef253bdba79851dcde4963a
13179c8f19fbf3d8473c49983a199e6cb4f318f0
4c9aac447bf732acc97992290aa7a187b967ee2c
821c0cafb2aab0f063ef7e313f64313fc81d46cd
```

**Malicious auxiliary files**:
```
06a6a5a39193075734a32e0235bde0e979c27228 (load - ProShow exploit component)
ca4b6fe0c69472cd3d63b212eb805b7f65710d33 (alien.ini - Lua interpreter config)
f7910d943a013eede24ac89d6388c1b98f8b3717 (log.dll)
7e0790226ea461bcc9ecd4be3c315ace41e1c122 (BluetoothService shellcode)
```

### Network Indicators

**Malicious IP Addresses**:
```
45.76.155.202
45.32.144.255
95.179.213.0
45.77.31.210
```

**Malicious Domains**:
```
self-dns.it[.]com
cdncheck.it[.]com
safe-dns.it[.]com
wiresguard[.]com
```

## Detection Opportunities

1. **Process Monitoring**: Monitor for suspicious NSIS installer activity and child processes
2. **File System Monitoring**: Watch for file creation in %appdata%\ProShow\, %appdata%\Adobe\Scripts\, and %appdata%\Bluetooth\ directories
3. **Network Monitoring**: Block/alert on connections to known malicious IPs and domains
4. **DLL Loading**: Monitor `BluetoothService.exe` sideloading `log.dll` from `%appdata%\Bluetooth\` (Chain #3, Chrysalis backdoor) and any executable loading DLLs from non-system paths
5. **Update Mechanism**: Verify integrity of software update processes and validate update sources
6. **Cobalt Strike Detection**: Look for Cobalt Strike Beacon behaviors and C2 communication patterns
7. **Lua Interpreter**: Detect unexpected Lua interpreter execution

## Mitigation Recommendations

1. **Immediate Actions**:
   - Update Notepad++ to the latest patched version through official channels only
   - Scan systems for IOCs listed above
   - Block network communications to identified malicious infrastructure
   - Review update logs for connections to malicious update URLs

2. **Long-term Measures**:
   - Implement application whitelisting to prevent unauthorized executables
   - Deploy EDR solutions capable of detecting Cobalt Strike and similar post-exploitation frameworks
   - Enforce code signing verification for all software updates
   - Segment networks to limit lateral movement capabilities
   - Monitor and restrict DLL loading behaviors
   - Implement behavioral detection for anomalous scripting interpreter usage

## MITRE ATT&CK Mapping

- **T1195.002** - Supply Chain Compromise: Compromise Software Supply Chain
  - Attackers compromised the legitimate Notepad++ update infrastructure

- **T1071** - Application Layer Protocol
  - Used HTTPS/HTTP for C2 communications and payload delivery

- **T1059** - Command and Scripting Interpreter
  - Leveraged Lua interpreter for malicious code execution

- **T1574** - Hijack Execution Flow (DLL Side-Loading sub-technique T1574.002)
  - Employed `BluetoothService.exe` sideloading `log.dll` to load Chrysalis backdoor

## References

- Kaspersky Securelist: "Notepad++ Supply Chain Attack" (February 2026)
- Rapid7 Research: "Notepad++ Supply Chain Compromise Analysis" (February 2026)

## Critical Risk Factors

This supply chain attack demonstrates:
- **High Sophistication**: Multiple infection chains showing evolution and adaptation
- **Extended Persistence**: Six months of active operations plus additional access retention
- **Targeted Selection**: Deliberate targeting of government and financial sectors
- **Infrastructure Control**: Complete compromise of legitimate update mechanism
- **Advanced Tradecraft**: Use of commercial-grade post-exploitation frameworks (Cobalt Strike)

Organizations using Notepad++ should treat this as a **CRITICAL** incident requiring 
immediate investigation and response actions.

| Property | Value |
| --- | --- |
| Criticality | Severe |
| Severity | Highly significant incident |
| Kill chain | Delivery |
| Surface | Windows::Desktop |
| ATT&CK | [`T1195.002`](https://attack.mitre.org/techniques/T1195/002) Supply Chain Compromise: Compromise Software Supply Chain<br>[`T1071`](https://attack.mitre.org/techniques/T1071) Application Layer Protocol<br>[`T1059`](https://attack.mitre.org/techniques/T1059) Command and Scripting Interpreter<br>[`T1574`](https://attack.mitre.org/techniques/T1574) Hijack Execution Flow |
| Detection coverage | 1 objective, 0 rules |

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Severe**. A Severe priority incident is likely to result in a significant impact to public health or safety, national security, economic security, foreign relations, or civil liberties.

**Terrain:** Organizations and individuals using Notepad++ text editor on Windows systems, 
particularly those with automatic update mechanisms enabled. The attack targeted 
the legitimate update infrastructure, delivering malicious payloads disguised 
as authentic software updates. Victims were distributed globally across multiple 
sectors including government, financial services, and IT service providers.

**Kill chain** (phase 3 of 18, stage Initial Foothold): Reconnaissance → Weaponization → **Delivery** → Social Engineering → Exploitation …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>System reconnaissance via<br>shell commands in supply<br>chain attack"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>this threat"])
        kc4(["Social Engineering"])
        kc5(["Exploitation<br>Chrysalis backdoor<br>deployment via DLL<br>sideloading +1"])
        kc6(["Persistence<br>Registry autorun<br>persistence from temporary<br>folders"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Cobalt Strike Beacon<br>deployment via Metasploit<br>downloader +1"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation"])
        kc12(["Execution<br>Lua interpreter shellcode<br>execution +1"])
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
    class kc1,kc5,kc6,kc8,kc12 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Highly significant incident | A cyber attack which has a serious impact on central government, (inter)national essential services, a large proportion of the (inter)national population, or the (inter)national economy. |
| Impact | Data Breach<br>Business disruption<br>Reputational Damages<br>Legal and regulatory<br>Monetary Loss | Non-public information has been accessed from the outside, and successfully extracted.<br>Business disruption<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Legal and regulatory costs<br>The vector will directly conduct to loss of value directly impacting the bottom line. |
| Leverage | Elevation of privilege<br>Tampering<br>Information Disclosure<br>Repudiation | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Threat action aimed at performing prohibited operations in a system that lacks the ability to trace the operations. |
| Viability | Almost certain | Nearly certain - 95-99% |
| Kill chain | Delivery | Techniques resulting in the transmission of a weaponized object to the targeted environment. |

## Surface

| Surface | Description |
| --- | --- |
| Windows::Desktop | Microsoft Windows desktop editions |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1195.002`](https://attack.mitre.org/techniques/T1195/002) | Supply Chain Compromise: Compromise Software Supply Chain | Initial Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may manipulate application software prior to receipt by a final consumer for the purpose of data or system compromise. |
| [`T1059`](https://attack.mitre.org/techniques/T1059) | Command and Scripting Interpreter | Execution | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md)<br>[Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries. |
| [`T1574`](https://attack.mitre.org/techniques/T1574) | Hijack Execution Flow | Execution, Stealth | *No rule* | Adversaries may execute their own malicious payloads by hijacking the way operating systems run programs. |
| [`T1071`](https://attack.mitre.org/techniques/T1071) | Application Layer Protocol | Command and Control | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may communicate using OSI application layer protocols to avoid detection/network filtering by blending in with existing traffic. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Notepad++ supply chain attack
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr9{{"System reconnaissance via<br>shell commands in supply<br>chain attack"}}
    end
    subgraph lane2["Delivery"]
        thr1{{"Notepad++ supply chain<br>attack"}}
    end
    subgraph lane3["Exploitation"]
        thr2{{"Chrysalis backdoor<br>deployment via DLL<br>sideloading"}}
        thr7{{"ProShow vulnerability<br>exploitation for payload<br>delivery"}}
    end
    subgraph lane4["Persistence"]
        thr8{{"Registry autorun<br>persistence from temporary<br>folders"}}
    end
    subgraph lane5["Command & Control"]
        thr3{{"Cobalt Strike Beacon<br>deployment via Metasploit<br>downloader"}}
        thr4{{"LOLC2 service abuse via<br>temp.sh"}}
    end
    subgraph lane6["Execution"]
        thr5{{"Lua interpreter shellcode<br>execution"}}
        thr6{{"Malicious NSIS installer<br>deployment"}}
    end
    thr1 ==>|"implemented"| thr2
    thr1 ==>|"implemented"| thr3
    thr1 ==>|"implemented"| thr4
    thr1 ==>|"implemented"| thr5
    thr1 ==>|"implemented"| thr6
    thr1 ==>|"implemented"| thr7
    thr1 ==>|"implemented"| thr8
    thr1 ==>|"implemented"| thr9
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane5 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane6 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* thick line = composition.

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of Notepad++ supply chain attack
    accDescr: Threat vectors on the left are detected by the objectives, signals and rules to their right.
    subgraph lane1["Threat vectors"]
        thr1{{"Notepad++ supply chain<br>attack"}}
        thr2{{"Malicious NSIS installer<br>deployment"}}
        thr3{{"ProShow vulnerability<br>exploitation for payload<br>delivery"}}
        thr4{{"Lua interpreter shellcode<br>execution"}}
        thr5{{"Chrysalis backdoor<br>deployment via DLL<br>sideloading"}}
        thr6{{"Cobalt Strike Beacon<br>deployment via Metasploit<br>downloader"}}
        thr7{{"System reconnaissance via<br>shell commands in supply<br>chain attack"}}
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
    thr1 --> obj1
    thr2 --> obj1
    thr3 --> obj1
    thr4 --> obj1
    thr5 --> obj1
    thr6 --> obj1
    thr7 --> obj1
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
| Public | 2 | [https://www.rapid7.com/blog/post/2026/02/03/notepad-plus-plus-supply-chain-compromise/](https://www.rapid7.com/blog/post/2026/02/03/notepad-plus-plus-supply-chain-compromise/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `8b7cae6f-b6cf-4414-9cdc-fe8c8ee7ee22` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2026-02-09` |
| Modified | `2026-02-09` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
