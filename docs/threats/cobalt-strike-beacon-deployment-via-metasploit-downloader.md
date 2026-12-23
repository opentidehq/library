[Catalogue](../README.md) / [Threat vectors](README.md)

# Cobalt Strike Beacon deployment via Metasploit downloader

*Threat vector · `threat::1.0` · version 1 · modified 2026-02-09 · TLP:CLEAR*

## Executive Summary

Cobalt Strike Beacon was deployed as the final payload in all three infection chains 
of the Notepad++ supply chain attack, using Metasploit downloader shellcode as the 
delivery mechanism. This represents a sophisticated command and control (C2) 
infrastructure deployment using commercial-grade post-exploitation frameworks.

## Technical Overview

### Deployment Mechanism

Metasploit downloader shellcode is executed as a second-stage payload across multiple 
infection chains. The downloader retrieves Cobalt Strike Beacon from attacker-controlled 
URLs and establishes encrypted C2 communications.

### Beacon Configuration Characteristics

**Encryption**: All Cobalt Strike Beacon configurations are encrypted using XOR 
cipher with the key **"CRAZY"**. This consistent encryption key across multiple 
payloads suggests a common operator or shared infrastructure.

**User-Agent Strings**:
```
Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36
Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36
```

These User-Agent strings mimic legitimate Chrome browser traffic to blend with 
normal network activity.

### Deployment Location

Rapid7 researchers identified Cobalt Strike Beacon deployed to:
```
C:\ProgramData\USOShared\
```

This directory mimics Windows Update service locations (USO = Update Session Orchestrator) 
to evade detection through legitimate-appearing file paths.

## Indicators of Compromise (IOCs)

### Metasploit Downloader URLs

These URLs are used by Metasploit downloader shellcode to retrieve Cobalt Strike Beacon:

```
https://45.77.31[.]210/users/admin
https://cdncheck.it[.]com/users/admin
https://safe-dns.it[.]com/help/Get-Start
https://api.wiresguard[.]com/users/admin
```

**Pattern**: Three of four URLs follow the `/users/admin` pattern, suggesting 
automated generation or templated infrastructure setup.

### Cobalt Strike Beacon C2 URLs

Primary C2 infrastructure identified by Kaspersky:

```
https://45.77.31[.]210/api/update/v1
https://45.77.31[.]210/api/FileUpload/submit
https://cdncheck.it[.]com/api/update/v1
https://cdncheck.it[.]com/api/Metadata/submit
https://cdncheck.it[.]com/api/getInfo/v1
https://cdncheck.it[.]com/api/FileUpload/submit
https://safe-dns.it[.]com/resolve
https://safe-dns.it[.]com/dns-query
https://api.wiresguard[.]com/update/v1
https://api.wiresguard[.]com/api/FileUpload/submit
```

**Pattern Analysis**:
- Multiple C2 URLs use `/api/FileUpload/submit` endpoint
- Several use `/api/update/v1` or similar versioned API patterns
- DNS-themed C2 domains use DNS-related paths (`/resolve`, `/dns-query`)
- API versioning suggests organized infrastructure management

### Additional C2 Infrastructure (Rapid7 Findings)

```
http://59.110.7[.]32:8880/uffhxpSy
http://59.110.7[.]32:8880/api/getBasicInfo/v1
http://124.222.137[.]114:9999/3yZR31VK
http://124.222.137[.]114:9999/api/updateStatus/v1
```

**Key Observations**:
- These use HTTP instead of HTTPS, potentially indicating different operational phases
- Non-standard ports (8880, 9999) for HTTP traffic
- Random path components mixed with API-style paths
- Versioned API endpoints consistent with primary infrastructure

### Malicious Domains

```
cdncheck.it[.]com
safe-dns.it[.]com
wiresguard[.]com (typosquat of wireguard.com)
```

**Domain Strategy**:
- DNS/CDN themed domains for legitimacy
- Typosquatting of legitimate services (WireGuard VPN)
- IT-focused naming to blend with enterprise network traffic

### Malicious IP Addresses

```
45.77.31.210
59.110.7.32
124.222.137.114
```

### Cryptographic Indicators

**XOR Encryption Key**: `CRAZY`

This key is consistently used across multiple Cobalt Strike Beacon configurations, 
serving as a strong indicator of related campaigns or shared infrastructure.

## Attack Flow

1. **Initial Compromise**: Victim system compromised via Notepad++ supply chain attack
2. **Metasploit Downloader Execution**: First-stage payload executes Metasploit downloader shellcode
3. **Beacon Retrieval**: Downloader contacts URLs like `/users/admin` to fetch Cobalt Strike Beacon
4. **Beacon Deployment**: Beacon is written to disk (e.g., `C:\ProgramData\USOShared\`)
5. **C2 Establishment**: Beacon initiates encrypted C2 communications using HTTPS
6. **Persistent Access**: Attacker maintains command and control for espionage or lateral movement

## Infrastructure Commonalities

Analysis reveals consistent patterns across the infrastructure:

1. **URL Patterns**: Frequent use of `/users/admin` for payload delivery
2. **API Design**: Versioned API endpoints (e.g., `/api/update/v1`, `/api/updateStatus/v1`)
3. **File Upload Endpoints**: Multiple C2 servers expose `/api/FileUpload/submit`
4. **Encryption**: Uniform use of XOR with key "CRAZY"
5. **User-Agent**: Consistent Chrome User-Agent strings across campaigns

These similarities indicate:
- Shared infrastructure or operational templates
- Likely common threat actor or coordinated operation
- Professional infrastructure management and organization

## Detection Opportunities

### Network Detection

1. **URL Pattern Matching**:
   - Monitor for HTTP(S) requests to `/users/admin` paths
   - Alert on connections to `/api/FileUpload/submit` endpoints
   - Detect versioned API patterns (`/api/*/v1`)

2. **Domain Reputation**:
   - Block/alert on connections to IOC domains
   - Monitor for typosquat domains of legitimate services
   - Flag DNS-themed domains in non-DNS contexts

3. **SSL/TLS Inspection**:
   - Inspect HTTPS traffic for Cobalt Strike malleable C2 profiles
   - Look for consistent User-Agent patterns
   - Detect encrypted payloads with XOR patterns

4. **Port Usage**:
   - Monitor HTTP traffic on non-standard ports (8880, 9999)

### Host-Based Detection

1. **File System Monitoring**:
   - Alert on file creation in `C:\ProgramData\USOShared\` by non-system processes
   - Monitor for PE files in unusual locations with network activity

2. **Process Monitoring**:
   - Detect Metasploit downloader shellcode execution patterns
   - Monitor for process injection behaviors common to Cobalt Strike
   - Alert on unusual parent-child process relationships

3. **Memory Analysis**:
   - Scan for XOR-encrypted Cobalt Strike configurations in memory
   - Search for the XOR key "CRAZY" in process memory
   - Detect Cobalt Strike reflective DLL injection techniques

4. **Registry Monitoring**:
   - Watch for persistence mechanisms in Run keys or scheduled tasks

### Behavioral Detection

1. **Beaconing Activity**:
   - Detect periodic network connections at regular intervals
   - Monitor for consistent User-Agent strings across multiple connections
   - Identify low-volume, high-frequency HTTPS connections

2. **Data Exfiltration**:
   - Monitor POST requests to `/api/FileUpload/submit` endpoints
   - Alert on large data transfers to external IPs

3. **Lateral Movement**:
   - Detect credential theft attempts (common Cobalt Strike capability)
   - Monitor for lateral movement using SMB, WMI, or PsExec

## MITRE ATT&CK Mapping

### T1071.001 - Application Layer Protocol: Web Protocols

Cobalt Strike Beacon uses HTTPS/HTTP for C2 communications to blend with legitimate 
web traffic. The use of standard ports (443, 80) and Chrome User-Agents mimics 
normal browser behavior.

### T1573.001 - Encrypted Channel: Symmetric Cryptography

Beacon configurations are encrypted using XOR cipher with the key "CRAZY". 
Additionally, HTTPS provides transport layer encryption for C2 communications.

### T1105 - Ingress Tool Transfer

Metasploit downloader fetches Cobalt Strike Beacon from remote URLs, transferring 
the post-exploitation framework to the compromised system.

### T1059 - Command and Scripting Interpreter

Cobalt Strike Beacon provides interactive command execution capabilities, allowing 
operators to execute commands and scripts on compromised systems.

## Mitigation Recommendations

### Immediate Actions

1. **Network Blocking**:
   - Block all IOC IPs and domains at firewall/proxy level
   - Implement DNS sinkholing for malicious domains

2. **Threat Hunting**:
   - Search for files in `C:\ProgramData\USOShared\` created by non-system processes
   - Hunt for network connections to IOC infrastructure
   - Scan memory for XOR key "CRAZY" or Cobalt Strike artifacts

3. **Endpoint Isolation**:
   - Isolate systems showing signs of Cobalt Strike infection
   - Prevent lateral movement through network segmentation

### Long-Term Measures

1. **EDR Deployment**:
   - Deploy EDR solutions with Cobalt Strike detection capabilities
   - Enable memory scanning and behavioral detection

2. **Network Monitoring**:
   - Implement SSL/TLS inspection for encrypted traffic
   - Deploy IDS/IPS rules for Cobalt Strike indicators
   - Monitor for beaconing behavior patterns

3. **Application Control**:
   - Implement application whitelisting to prevent unauthorized executables
   - Block execution from non-standard directories like `C:\ProgramData\USOShared\`

4. **Supply Chain Security**:
   - Verify software update integrity through code signing
   - Restrict software installation to official channels only

5. **User Education**:
   - Train users on supply chain attack risks
   - Educate on identifying suspicious system behavior

## Threat Actor Assessment

The consistent infrastructure patterns, encryption keys, and professional operational 
security suggest a coordinated threat actor or shared infrastructure among related 
groups. The targeting of government and financial sectors across multiple countries 
indicates espionage or financial crime motivations.

**Sophistication Level**: High
- Use of commercial-grade post-exploitation framework (Cobalt Strike)
- Organized C2 infrastructure with versioned APIs
- Persistent operations across multiple months
- Supply chain compromise capabilities

**Operational Security**:
- HTTPS encryption for C2 traffic
- Legitimate-appearing domain names and URL paths
- Mimicking Windows system directories for file placement
- Use of common User-Agent strings

## Conclusion

The deployment of Cobalt Strike Beacon via Metasploit downloader represents a 
critical threat to organizations worldwide. The consistent use of specific encryption 
keys, infrastructure patterns, and professional tradecraft indicates an organized 
and persistent adversary. Organizations should prioritize detection and mitigation 
efforts focusing on the specific IOCs and behavioral patterns identified in this 
threat vector.

Immediate action is required to:
1. Detect existing infections through IOC sweeps
2. Block C2 communications through network controls
3. Hunt for artifacts in memory and on disk
4. Implement long-term defenses against post-exploitation frameworks

This threat vector should be considered **CRITICAL** priority for incident response 
and threat hunting operations.

| Property | Value |
| --- | --- |
| Criticality | Severe |
| Severity | Highly significant incident |
| Kill chain | Command & Control |
| Surface | Windows::Desktop |
| ATT&CK | [`T1071.001`](https://attack.mitre.org/techniques/T1071/001) Application Layer Protocol: Web Protocols<br>[`T1573.001`](https://attack.mitre.org/techniques/T1573/001) Encrypted Channel: Symmetric Cryptography<br>[`T1105`](https://attack.mitre.org/techniques/T1105) Ingress Tool Transfer<br>[`T1059`](https://attack.mitre.org/techniques/T1059) Command and Scripting Interpreter |
| Detection coverage | 1 objective, 0 rules |

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Severe**. A Severe priority incident is likely to result in a significant impact to public health or safety, national security, economic security, foreign relations, or civil liberties.

**Terrain:** Windows workstations and laptops, particularly developer environments, that have 
been compromised through the Notepad++ supply chain attack. The Metasploit 
downloader acts as a second-stage payload fetching mechanism, downloading and 
executing Cobalt Strike Beacon from attacker-controlled infrastructure. This 
affects organizations across government, financial services, and IT sectors 
in multiple countries including Vietnam, El Salvador, Australia, and the Philippines.

**Kill chain** (phase 8 of 18, stage Initial Foothold): … Persistence → Defense Evasion → **Command & Control** → Pivoting → Discovery …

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
        kc6(["Persistence"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>this threat"])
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
    class kc8 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc8 current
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
| Leverage | Elevation of privilege<br>Information Disclosure<br>Software installation | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Software installation or code modification |
| Viability | Almost certain | Nearly certain - 95-99% |
| Kill chain | Command & Control | Techniques that allow attackers to communicate with controlled systems within a target network. |

## Surface

| Surface | Description |
| --- | --- |
| Windows::Desktop | Microsoft Windows desktop editions |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1059`](https://attack.mitre.org/techniques/T1059) | Command and Scripting Interpreter | Execution | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md)<br>[Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries. |
| [`T1071.001`](https://attack.mitre.org/techniques/T1071/001) | Application Layer Protocol: Web Protocols | Command and Control | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may communicate using application layer protocols associated with web traffic to avoid detection/network filtering by blending in with existing traffic. |
| [`T1105`](https://attack.mitre.org/techniques/T1105) | Ingress Tool Transfer | Command and Control | *No rule* | Adversaries may transfer tools or other files from an external system into a compromised environment. |
| [`T1573.001`](https://attack.mitre.org/techniques/T1573/001) | Encrypted Channel: Symmetric Cryptography | Command and Control | *No rule* | Adversaries may employ a known symmetric encryption algorithm to conceal command and control traffic rather than relying on any inherent protections provided by a communication protocol. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Cobalt Strike Beacon deployment via Metasploit downloader
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Delivery"]
        thr2{{"Notepad++ supply chain<br>attack"}}
    end
    subgraph lane2["Command & Control"]
        thr1{{"Cobalt Strike Beacon<br>deployment via Metasploit<br>downloader"}}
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
| `implements` | [Notepad++ supply chain attack](notepad-supply-chain-attack.md) | atomicity | This threat vector represents the final stage payload deployment mechanism used across all three infection chains of the Notepad++ supply chain attack. Metasploit downloader shellcode retrieves and deploys Cobalt Strike Beacon to establish persistent command and control infrastructure. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of Cobalt Strike Beacon deployment via Metasploit downloader
    accDescr: Threat vectors on the left are detected by the objectives, signals and rules to their right.
    subgraph lane1["Threat vectors"]
        thr1{{"Cobalt Strike Beacon<br>deployment via Metasploit<br>downloader"}}
        thr2{{"Notepad++ supply chain<br>attack"}}
        thr3{{"Malicious NSIS installer<br>deployment"}}
        thr4{{"ProShow vulnerability<br>exploitation for payload<br>delivery"}}
        thr5{{"Lua interpreter shellcode<br>execution"}}
        thr6{{"Chrysalis backdoor<br>deployment via DLL<br>sideloading"}}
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
    thr6 --> obj1
    thr1 --> obj1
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
| UUID | `7c4d9a2e-8f3b-4e6a-9d1c-5a7b8e2f4d3a` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2026-02-09` |
| Modified | `2026-02-09` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
