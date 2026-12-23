[Catalogue](../README.md) / [Threat vectors](README.md)

# Lua interpreter shellcode execution

*Threat vector · `threat::1.0` · version 1 · modified 2026-02-09 · TLP:CLEAR*

## Executive Summary

Lua interpreter shellcode execution is an evasion technique that leverages legitimate 
Lua scripting interpreters to execute malicious compiled Lua scripts containing 
shellcode payloads. This technique was observed in Chain #2 of the Notepad++ supply 
chain attack (September-October 2025), where threat actors used a legitimate Lua 
interpreter (script.exe) to load compiled malicious scripts (alien.ini) that 
performed in-memory shellcode injection.

## Technical Details

### Attack Flow

1. **File Deployment**: Malicious and legitimate files dropped to %APPDATA%\Adobe\Scripts\:
   - `alien.dll` (SHA1: 6444dab57d93ce987c22da66b3706d5d7fc226da) - Legitimate library
   - `lua5.1.dll` (SHA1: 2ab0758dda4e71aee6f4c8e4c0265a796518f07d) - Legitimate Lua library
   - `script.exe` (SHA1: bf996a709835c0c16cce1015e6d44fc95e08a38a) - Legitimate Lua interpreter
   - `alien.ini` (SHA1: ca4b6fe0c69472cd3d63b212eb805b7f65710d33) - MALICIOUS compiled Lua script

2. **Execution**: Command line execution:
   ```
   %APPDATA%\Adobe\Scripts\script.exe %APPDATA%\Adobe\Scripts\alien.ini
   ```

3. **Shellcode Injection**: The malicious alien.ini file:
   - Allocates executable memory in the process space
   - Places shellcode into the allocated memory
   - Launches shellcode by abusing the Windows EnumWindowStationsW API function

4. **Payload Delivery**: Shellcode acts as a Metasploit downloader to retrieve Cobalt Strike Beacon

### Malicious File Variants

Multiple variants of the alien.ini compiled Lua script were observed:
- SHA1: ca4b6fe0c69472cd3d63b212eb805b7f65710d33
- SHA1: 0d0f315fd8cf408a483f8e2dd1e69422629ed9fd
- SHA1: 2a476cfb85fbf012fdbe63a37642c11afa5cf020

### Download URLs

Cobalt Strike Beacon downloaded from:
```
https://cdncheck.it[.]com/users/admin
https://safe-dns.it[.]com/help/Get-Start
```

### Command and Control Infrastructure

C2 server URLs:
```
https://cdncheck.it[.]com/api/getInfo/v1
https://cdncheck.it[.]com/api/FileUpload/submit
https://safe-dns.it[.]com/resolve
https://safe-dns.it[.]com/dns-query
```

## Why This Technique is Effective

1. **Living off the Land**: Uses legitimate Lua interpreter (script.exe) that may be trusted
2. **File Masquerading**: Malicious payload disguised as configuration file (alien.ini)
3. **Directory Camouflage**: Files placed in Adobe Scripts directory to appear legitimate
4. **API Abuse**: Leverages legitimate Windows API (EnumWindowStationsW) for shellcode execution
5. **Memory-Only Execution**: Shellcode runs in memory, reducing disk-based artifacts
6. **Defense Evasion**: Compiled Lua scripts are less commonly analyzed than traditional executables

## Detection Opportunities

1. **Process Monitoring**:
   - Monitor for unexpected Lua interpreter (script.exe, lua.exe, lua5.1.exe) execution
   - Look for Lua interpreters spawned from unusual parent processes
   - Alert on Lua processes loading .ini or non-standard file extensions

2. **Command Line Analysis**:
   - Detect command lines executing Lua interpreters with suspicious arguments
   - Monitor for execution from %APPDATA% directories (especially Adobe\Scripts\)

3. **File System Monitoring**:
   - Watch for creation of script.exe, lua5.1.dll, alien.dll in %APPDATA% paths
   - Alert on .ini files in scripting directories
   - Monitor for file writes to %APPDATA%\Adobe\Scripts\ directory

4. **API Call Monitoring**:
   - Detect EnumWindowStationsW API calls from scripting interpreters
   - Monitor for memory allocation patterns (VirtualAlloc, VirtualAllocEx) from Lua processes
   - Alert on WriteProcessMemory calls from script interpreters

5. **Network Monitoring**:
   - Block/alert on connections to known malicious domains (cdncheck.it[.]com, safe-dns.it[.]com)
   - Monitor for unusual HTTPS/HTTP traffic from scripting processes
   - Detect Cobalt Strike Beacon network signatures

6. **Behavioral Detection**:
   - Identify Lua interpreters making network connections
   - Detect shellcode injection patterns (allocate → write → execute)
   - Alert on processes with unusual memory protection changes

## Mitigation Recommendations

1. **Application Whitelisting**:
   - Restrict execution of scripting interpreters to approved locations
   - Block execution from %APPDATA% directories where possible
   - Implement strict execution policies for .exe files in user writable directories

2. **Script Execution Controls**:
   - Monitor and control Lua interpreter usage across the environment
   - Restrict script interpreters from making network connections
   - Implement PowerShell Constrained Language Mode and similar controls for other interpreters

3. **EDR/XDR Deployment**:
   - Deploy endpoint detection solutions capable of monitoring API calls
   - Enable memory scanning to detect shellcode patterns
   - Implement behavioral analytics for script interpreter abuse

4. **Directory Monitoring**:
   - Implement strict monitoring on %APPDATA% directories
   - Alert on creation of executable content in user data directories
   - Monitor for unusual DLL loading from user-writable paths

5. **Network Security**:
   - Block known malicious infrastructure at network perimeter
   - Implement SSL/TLS inspection for HTTPS traffic analysis
   - Deploy DNS filtering to block known C2 domains

6. **Security Awareness**:
   - Train users to recognize unusual software installations
   - Educate on supply chain attack vectors
   - Implement procedures for verifying software update authenticity

## MITRE ATT&CK Mapping

- **T1059.010** - Command and Scripting Interpreter: Lua
  - Attackers used legitimate Lua interpreter (script.exe) to execute malicious compiled Lua scripts

- **T1055.001** - Process Injection: Dynamic-link Library Injection
  - Malicious Lua script allocated memory and injected shellcode into process memory space

- **T1106** - Native API
  - Abused EnumWindowStationsW Windows API function to execute shellcode
  - Likely used VirtualAlloc/VirtualAllocEx for memory allocation

## Indicators of Compromise (IOCs)

### File Hashes (SHA1)

**Legitimate files** (used in attack but not malicious):
```
6444dab57d93ce987c22da66b3706d5d7fc226da - alien.dll
2ab0758dda4e71aee6f4c8e4c0265a796518f07d - lua5.1.dll
bf996a709835c0c16cce1015e6d44fc95e08a38a - script.exe
```

**Malicious files**:
```
ca4b6fe0c69472cd3d63b212eb805b7f65710d33 - alien.ini
0d0f315fd8cf408a483f8e2dd1e69422629ed9fd - alien.ini (variant)
2a476cfb85fbf012fdbe63a37642c11afa5cf020 - alien.ini (variant)
```

### Network Indicators

**Payload Download URLs**:
```
https://cdncheck.it[.]com/users/admin
https://safe-dns.it[.]com/help/Get-Start
```

**C2 Infrastructure**:
```
https://cdncheck.it[.]com/api/getInfo/v1
https://cdncheck.it[.]com/api/FileUpload/submit
https://safe-dns.it[.]com/resolve
https://safe-dns.it[.]com/dns-query
```

**Malicious Domains**:
```
cdncheck.it[.]com
safe-dns.it[.]com
```

### File System Indicators

**File Paths**:
```
%APPDATA%\Adobe\Scripts\alien.dll
%APPDATA%\Adobe\Scripts\lua5.1.dll
%APPDATA%\Adobe\Scripts\script.exe
%APPDATA%\Adobe\Scripts\alien.ini
```

**Execution Command**:
```
%APPDATA%\Adobe\Scripts\script.exe %APPDATA%\Adobe\Scripts\alien.ini
```

## Context within Notepad++ Supply Chain Attack

This technique represents Chain #2 of the Notepad++ supply chain compromise:
- **Timeline**: September-October 2025
- **Position in Kill Chain**: Following initial access through compromised Notepad++ updates
- **Evolution**: Represented a shift from ProShow exploit (Chain #1) to interpreter-based execution
- **Parallel Variants**: Operated alongside DLL side-loading technique (Chain #3)

## Risk Assessment

**Threat Level**: HIGH

**Key Risk Factors**:
- Confirmed real-world usage in sophisticated supply chain attack
- Effective defense evasion through legitimate tool abuse
- Multiple variants indicate active development and testing
- Integration with commercial post-exploitation frameworks (Cobalt Strike)
- Targets developer and workstation environments with elevated privileges

**Target Profile**:
- Organizations using software with embedded scripting interpreters
- Development environments with Lua-based tools
- Enterprises affected by supply chain compromises
- High-value targets in government and financial sectors

## References

- Kaspersky Securelist: "Notepad++ Supply Chain Attack" (February 2026)
- Rapid7 Research: "Notepad++ Supply Chain Compromise Analysis" (February 2026)
- MITRE ATT&CK: T1059.010 (Command and Scripting Interpreter: Lua)
- MITRE ATT&CK: T1055.001 (Process Injection: Dynamic-link Library Injection)
- MITRE ATT&CK: T1106 (Native API)

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Execution |
| Surface | Windows::Desktop |
| ATT&CK | [`T1059.010`](https://attack.mitre.org/techniques/T1059/010) Command and Scripting Interpreter: AutoHotKey & AutoIT<br>[`T1055.001`](https://attack.mitre.org/techniques/T1055/001) Process Injection: Dynamic-link Library Injection<br>[`T1106`](https://attack.mitre.org/techniques/T1106) Native API |
| Detection coverage | 1 objective, 0 rules |

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Windows endpoints where adversaries have established initial access and seek to 
execute shellcode through legitimate scripting interpreters. The technique abuses 
a legitimate Lua interpreter (script.exe) to load and execute compiled malicious 
Lua scripts that perform memory allocation and shellcode injection. Commonly seen 
in supply chain attacks where malicious files are dropped to application data 
directories (%APPDATA%) to appear as legitimate software components.

**Kill chain** (phase 12 of 18, stage Network Propagation): … Discovery → Privilege Escalation → **Execution** → Credential Access → Lateral Movement …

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
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation"])
        kc12(["Execution<br>this threat"])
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
    class kc12 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc12 current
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
| Impact | Data Breach<br>Business disruption<br>Reputational Damages<br>Monetary Loss | Non-public information has been accessed from the outside, and successfully extracted.<br>Business disruption<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>The vector will directly conduct to loss of value directly impacting the bottom line. |
| Leverage | Elevation of privilege<br>Information Disclosure<br>Tampering<br>Repudiation | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action aimed at performing prohibited operations in a system that lacks the ability to trace the operations. |
| Viability | Almost certain | Nearly certain - 95-99% |
| Kill chain | Execution | Techniques that result in execution of attacker-controlled code on a local or remote system. |

## Surface

| Surface | Description |
| --- | --- |
| Windows::Desktop | Microsoft Windows desktop editions |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1059.010`](https://attack.mitre.org/techniques/T1059/010) | Command and Scripting Interpreter: AutoHotKey & AutoIT | Execution | *No rule* | Adversaries may execute commands and perform malicious tasks using AutoIT and AutoHotKey automation scripts. |
| [`T1106`](https://attack.mitre.org/techniques/T1106) | Native API | Execution | *No rule* | Adversaries may interact with the native OS application programming interface (API) to execute behaviors. |
| [`T1055.001`](https://attack.mitre.org/techniques/T1055/001) | Process Injection: Dynamic-link Library Injection | Privilege Escalation, Stealth | *No rule* | Adversaries may inject dynamic-link libraries (DLLs) into processes in order to evade process-based defenses as well as possibly elevate privileges. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Lua interpreter shellcode execution
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Delivery"]
        thr2{{"Notepad++ supply chain<br>attack"}}
    end
    subgraph lane2["Execution"]
        thr1{{"Lua interpreter shellcode<br>execution"}}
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
| `implements` | [Notepad++ supply chain attack](notepad-supply-chain-attack.md) | atomicity | This technique was used as Chain #2 in the Notepad++ supply chain attack (September-October 2025). The Lua interpreter execution chain served as one of three distinct attack variants deployed by the threat actors. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of Lua interpreter shellcode execution
    accDescr: Threat vectors on the left are detected by the objectives, signals and rules to their right.
    subgraph lane1["Threat vectors"]
        thr1{{"Lua interpreter shellcode<br>execution"}}
        thr2{{"Notepad++ supply chain<br>attack"}}
        thr3{{"Malicious NSIS installer<br>deployment"}}
        thr4{{"ProShow vulnerability<br>exploitation for payload<br>delivery"}}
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
    thr2 --> obj1
    thr3 --> obj1
    thr4 --> obj1
    thr1 --> obj1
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
| UUID | `bc365789-bdbb-4e78-b2ae-b097a7ccd35f` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2026-02-09` |
| Modified | `2026-02-09` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
