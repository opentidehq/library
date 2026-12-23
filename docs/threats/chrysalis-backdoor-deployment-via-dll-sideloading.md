[Catalogue](../README.md) / [Threat vectors](README.md)

# Chrysalis backdoor deployment via DLL sideloading

*Threat vector · `threat::1.0` · version 1 · modified 2026-02-09 · TLP:CLEAR*

## Executive Summary

The Chrysalis backdoor deployment represents the third and most recent infection 
chain (Chain #3) discovered in the Notepad++ supply chain attack of October 2025. 
This sophisticated malware deployment uses DLL sideloading techniques to establish 
persistent backdoor access on compromised Windows systems. The technique is commonly 
associated with Chinese-speaking threat actors according to Kaspersky research.

## Attack Chain Overview

**Infection Flow**: Malicious NSIS installer → DLL sideloading → Encrypted shellcode execution → Chrysalis backdoor

The attack begins with a malicious update delivered via the compromised Notepad++ 
update infrastructure, ultimately deploying the Chrysalis backdoor through a 
sophisticated DLL sideloading technique.

## Technical Analysis

### Delivery Mechanism

**Malicious Update URL**:
```
http://45.32.144[.]255/update/update.exe
```

The malicious updater drops files to the `%appdata%\Bluetooth\` directory, creating 
a folder structure that appears legitimate to casual inspection.

### Files Dropped to %appdata%\Bluetooth\

1. **BluetoothService.exe** (SHA1: 21a942273c14e4b9d3faa58e4de1fd4d5014a1ed)
   - Legitimate signed executable
   - Used as the host process for DLL sideloading
   - Loads log.dll when executed

2. **log.dll** (SHA1: f7910d943a013eede24ac89d6388c1b98f8b3717)
   - Malicious DLL that performs the sideloading attack
   - Decrypts and executes the BluetoothService shellcode
   - Acts as the loader for the Chrysalis backdoor

3. **BluetoothService** (SHA1: 7e0790226ea461bcc9ecd4be3c315ace41e1c122)
   - Encrypted shellcode containing the Chrysalis backdoor
   - Decrypted and executed by log.dll
   - No file extension to evade basic detection

### Execution Flow

```
Step 1: BluetoothService.exe is launched
   ↓
Step 2: BluetoothService.exe loads log.dll (DLL sideloading)
   ↓
Step 3: log.dll decrypts the BluetoothService file
   ↓
Step 4: log.dll executes the decrypted shellcode
   ↓
Step 5: Chrysalis backdoor is deployed and establishes C2 connection
```

### DLL Sideloading Technique

DLL sideloading (MITRE ATT&CK T1574.002) exploits the Windows DLL search order 
to load a malicious DLL instead of a legitimate one. In this attack:

- The legitimate BluetoothService.exe expects to load a legitimate log.dll
- The malicious log.dll is placed in the same directory as BluetoothService.exe
- Windows DLL search order causes BluetoothService.exe to load the malicious log.dll 
  from the current directory before searching system directories
- The malicious DLL executes while maintaining the appearance of legitimate process activity

This technique is effective because:
- It leverages a legitimate, often signed executable
- It evades application whitelisting that trusts the legitimate executable
- It appears as normal system activity to many security tools
- It's difficult to detect without detailed DLL load monitoring

### Command and Control Infrastructure

**Chrysalis C2 URLs** (identified by Rapid7):

```
https://api.skycloudcenter[.]com/a/chat/s/70521ddf-a2ef-4adf-9cf0-6d8e24aaa821
https://api.wiresguard[.]com/update/v1
https://api.wiresguard[.]com/api/FileUpload/submit
```

The C2 infrastructure uses HTTPS to blend with legitimate traffic and includes:
- Chat-like endpoints suggesting possible data exfiltration channels
- Update endpoints mimicking legitimate software update patterns
- File upload capabilities for data exfiltration

## Indicators of Compromise (IOCs)

### File Hashes (SHA1)

**Primary Attack Chain**:
```
21a942273c14e4b9d3faa58e4de1fd4d5014a1ed - BluetoothService.exe (legitimate, abused)
f7910d943a013eede24ac89d6388c1b98f8b3717 - log.dll (malicious)
7e0790226ea461bcc9ecd4be3c315ace41e1c122 - BluetoothService shellcode (malicious)
```

**Additional Malicious File Hashes** (identified by Rapid7):
```
d7ffd7b588880cf61b603346a3557e7cce648c93
94dffa9de5b665dc51bc36e2693b8a3a0a4cc6b8
73d9d0139eaf89b7df34ceeb60e5f8c7cd2463bf
bd4915b3597942d88f319740a9b803cc51585c4a
c68d09dd50e357fd3de17a70b7724f8949441d77
813ace987a61af909c053607635489ee984534f4
9fbf2195dee991b1e5a727fd51391dcc2d7a4b16
07d2a01e1dc94d59d5ca3bdf0c7848553ae91a51
3090ecf034337857f786084fb14e63354e271c5d
d0662eadbe5ba92acbd3485d8187112543bcfbf5
9c0eff4deeb626730ad6a05c85eb138df48372ce
```

### Network Indicators

**Malicious Update Server**:
```
45.32.144.255
```

**C2 Domains**:
```
api.skycloudcenter[.]com
api.wiresguard[.]com
```

### File System Indicators

**Malicious File Paths**:
```
%appdata%\Bluetooth\BluetoothService.exe
%appdata%\Bluetooth\log.dll
%appdata%\Bluetooth\BluetoothService
```

## Detection Opportunities

### 1. File System Monitoring
- Monitor for file creation in `%appdata%\Bluetooth\` directory
- Alert on creation of BluetoothService.exe, log.dll, or BluetoothService files
- Watch for files without extensions in %appdata% directories

### 2. DLL Loading Monitoring
- Monitor BluetoothService.exe for loading log.dll from non-standard locations
- Alert on DLL loading from %appdata% directories by system-like processes
- Detect DLL loads where the DLL path matches the executable directory

### 3. Process Monitoring
- Monitor for BluetoothService.exe execution from %appdata% directory
- Alert on processes loading encrypted or obfuscated content
- Detect shellcode injection or execution patterns

### 4. Network Monitoring
- Block/alert on connections to known C2 domains (skycloudcenter[.]com, wiresguard[.]com)
- Monitor for HTTPS connections to suspicious cloud-like domains
- Detect unusual outbound connections from Bluetooth-related processes

### 5. Behavioral Detection
- Monitor for legitimate executables spawning from %appdata% directories
- Alert on encryption/decryption activities in memory
- Detect process injection techniques (T1055)

### 6. Hash-Based Detection
- Scan for known malicious file hashes listed in IOCs
- Monitor file creation events and hash new files against IOC database

## Mitigation Recommendations

### Immediate Actions

1. **Hunt for Compromise**:
   - Search all endpoints for files in `%appdata%\Bluetooth\` directory
   - Scan for presence of IOC file hashes
   - Review network logs for connections to C2 infrastructure

2. **Isolate Infected Systems**:
   - Immediately isolate any systems with positive IOC hits
   - Perform full forensic imaging before remediation
   - Analyze for lateral movement and additional compromise

3. **Block Network Indicators**:
   - Block all connections to C2 domains and IPs at network perimeter
   - Block access to malicious update URL (45.32.144.255)
   - Monitor for alternate C2 infrastructure attempts

4. **Verify Notepad++ Installation**:
   - Check Notepad++ installation integrity on all systems
   - Verify update history and sources
   - Reinstall from official sources if any doubt exists

### Long-term Measures

1. **DLL Loading Protection**:
   - Enable Windows Defender Application Control (WDAC) or AppLocker
   - Configure DLL restrictions to prevent loading from user-writable directories
   - Implement DLL signature verification requirements

2. **Application Whitelisting**:
   - Deploy application control to prevent unauthorized executable execution
   - Whitelist only approved executables from %appdata% if absolutely necessary
   - Monitor and alert on whitelist exceptions

3. **Enhanced Monitoring**:
   - Deploy EDR solutions with DLL loading visibility
   - Implement memory scanning for encrypted/obfuscated payloads
   - Enable Sysmon or equivalent with DLL loading events (Event ID 7)

4. **Software Supply Chain Security**:
   - Verify digital signatures on all software updates
   - Use internal software repositories with integrity checking
   - Implement software composition analysis tools

5. **Network Segmentation**:
   - Segment networks to limit lateral movement capabilities
   - Implement zero-trust architecture where possible
   - Restrict outbound connections from workstations

## MITRE ATT&CK Mapping

### T1574.002 - Hijack Execution Flow: DLL Side-Loading
The primary technique used in this attack. The malicious log.dll is loaded by the 
legitimate BluetoothService.exe, hijacking the execution flow to load the Chrysalis 
backdoor.

**Detection**: Monitor DLL loads, particularly from user-writable directories. Use 
Sysmon Event ID 7 (Image loaded) to track DLL loading events.

### T1071 - Application Layer Protocol
The Chrysalis backdoor uses HTTPS for C2 communications, blending with legitimate 
web traffic to evade network-based detection.

**Detection**: Monitor for unusual HTTPS connections to cloud-like domains, 
particularly from system-like processes. Analyze TLS certificates and connection patterns.

### T1055 - Process Injection
The log.dll decrypts and executes shellcode, injecting the Chrysalis backdoor into 
the running process memory.

**Detection**: Monitor for suspicious memory allocation and code injection patterns. 
Use EDR tools capable of detecting memory manipulation.

### T1027 - Obfuscated Files or Information
The BluetoothService file contains encrypted shellcode, requiring decryption before 
execution to evade static analysis and detection.

**Detection**: Monitor for encryption/decryption operations in memory. Scan for 
files without extensions or with unusual entropy patterns.

## Attribution and Context

According to Kaspersky research, DLL sideloading techniques are commonly employed 
by Chinese-speaking threat actors. The sophistication of the Chrysalis backdoor, 
combined with the successful compromise of the Notepad++ supply chain, suggests 
a well-resourced threat actor with significant capabilities.

The deployment of Chrysalis as the third infection chain (October 2025) indicates 
the attackers were evolving their techniques and developing new capabilities 
throughout the six-month active operation period.

## References

- Rapid7: "Notepad++ Supply Chain Compromise Analysis" (February 2026)
- Kaspersky Securelist: "Notepad++ Supply Chain Attack" (February 2026)

## Critical Risk Factors

This threat vector demonstrates:
- **Advanced Evasion**: Use of legitimate signed executables for malicious purposes
- **Encryption**: Shellcode encryption to evade static detection
- **Persistence**: Backdoor deployment ensures long-term access
- **Attribution Markers**: Techniques consistent with known APT tradecraft
- **Supply Chain Vector**: Delivered via compromised legitimate software updates

Organizations affected by the Notepad++ supply chain attack should treat this as a 
**CRITICAL** threat requiring immediate investigation, containment, and remediation.

| Property | Value |
| --- | --- |
| Criticality | Severe |
| Severity | Highly significant incident |
| Kill chain | Exploitation |
| Surface | Windows::Desktop |
| ATT&CK | [`T1574`](https://attack.mitre.org/techniques/T1574) Hijack Execution Flow<br>[`T1071`](https://attack.mitre.org/techniques/T1071) Application Layer Protocol<br>[`T1055`](https://attack.mitre.org/techniques/T1055) Process Injection<br>[`T1027`](https://attack.mitre.org/techniques/T1027) Obfuscated Files or Information |
| Detection coverage | 1 objective, 0 rules |

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Severe**. A Severe priority incident is likely to result in a significant impact to public health or safety, national security, economic security, foreign relations, or civil liberties.

**Terrain:** Organizations and individuals who were compromised through the Notepad++ supply 
chain attack (October 2025). The attack specifically targeted victims across 
multiple countries including Vietnam, El Salvador, Australia, and Philippines, 
affecting government agencies, financial services, IT service providers, and 
individual developers. The malicious files were deployed to Windows systems via 
compromised software updates.

**Kill chain** (phase 5 of 18, stage Initial Foothold): … Delivery → Social Engineering → **Exploitation** → Persistence → Defense Evasion …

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
        kc5(["Exploitation<br>this threat"])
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
    class kc5 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc5 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc3 related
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
| Kill chain | Exploitation | Techniques to exploit vulnerabilities in systems that may, amongst others, result in code execution. |

## Surface

| Surface | Description |
| --- | --- |
| Windows::Desktop | Microsoft Windows desktop editions |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1574`](https://attack.mitre.org/techniques/T1574) | Hijack Execution Flow | Execution, Stealth | *No rule* | Adversaries may execute their own malicious payloads by hijacking the way operating systems run programs. |
| [`T1055`](https://attack.mitre.org/techniques/T1055) | Process Injection | Privilege Escalation, Stealth | *No rule* | Adversaries may inject code into processes in order to evade process-based defenses as well as possibly elevate privileges. |
| [`T1027`](https://attack.mitre.org/techniques/T1027) | Obfuscated Files or Information | Stealth | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md)<br>[Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may attempt to make an executable or file difficult to discover or analyze by encrypting, encoding, or otherwise obfuscating its contents on the system or in transit. |
| [`T1071`](https://attack.mitre.org/techniques/T1071) | Application Layer Protocol | Command and Control | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may communicate using OSI application layer protocols to avoid detection/network filtering by blending in with existing traffic. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Chrysalis backdoor deployment via DLL sideloading
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Delivery"]
        thr2{{"Notepad++ supply chain<br>attack"}}
    end
    subgraph lane2["Exploitation"]
        thr1{{"Chrysalis backdoor<br>deployment via DLL<br>sideloading"}}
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
| `implements` | [Notepad++ supply chain attack](notepad-supply-chain-attack.md) | atomicity | This threat vector represents Chain #3 of the Notepad++ supply chain attack. The Chrysalis backdoor deployment was one of three distinct infection chains used by attackers who compromised the Notepad++ update infrastructure between June and December 2025. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of Chrysalis backdoor deployment via DLL sideloading
    accDescr: Threat vectors on the left are detected by the objectives, signals and rules to their right.
    subgraph lane1["Threat vectors"]
        thr1{{"Chrysalis backdoor<br>deployment via DLL<br>sideloading"}}
        thr2{{"Notepad++ supply chain<br>attack"}}
        thr3{{"Malicious NSIS installer<br>deployment"}}
        thr4{{"ProShow vulnerability<br>exploitation for payload<br>delivery"}}
        thr5{{"Lua interpreter shellcode<br>execution"}}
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
    thr2 --> obj1
    thr3 --> obj1
    thr4 --> obj1
    thr5 --> obj1
    thr1 --> obj1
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
| Public | 1 | [https://www.rapid7.com/blog/post/2026/02/03/notepad-plus-plus-supply-chain-compromise/](https://www.rapid7.com/blog/post/2026/02/03/notepad-plus-plus-supply-chain-compromise/) |
| Public | 2 | [https://securelist.com/notepad-supply-chain-attack/115382/](https://securelist.com/notepad-supply-chain-attack/115382/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `bc95c747-ede2-4c16-a6b4-506b305e744a` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2026-02-09` |
| Modified | `2026-02-09` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
