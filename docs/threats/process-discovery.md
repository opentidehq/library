[Catalogue](../README.md) / [Threat vectors](README.md)

# Process discovery

*Threat vector · `threat::1.0` · version 1 · modified 2025-02-04 · TLP:CLEAR*

A process discovery refers to the process of identifying and analyzing
the running processes on a system or network. This involves gathering
information about the processes, such as their names, IDs, command
lines, and other relevant details ref [1].  

For example, in Windows environment, an adversary could obtain details
on running processes using the Tasklist utility via cmd or `Get-Process`
via PowerShell. Information about processes can also be extracted from
the output of Native API calls such as `CreateToolhelp32Snapshot`
ref [2].  

In Mac and Linux, this is accomplished with the ps command.
The threat actors may also opt to enumerate processes via /proc.

By analyzing the running processes on a system or network, the threat
actors can abuse process discovery functionality in some of the
following ways:  

### Living-off-the-Land (LOTL) techniques to identify potential targets 

The threat actors may abuse native tools (PowerShell, WMIC) to blend
in with normal activity, avoiding suspicion.    

### Used tools by threat actors for process discovery on a target system

#### 1. Tasklist (Windows built-in) 

This command-line tool is used to display a list of currently running
processes on a Windows system. Threat actors might use it to identify
potential targets for exploitation or to understand the system's
configuration.  

#### 2. Process Monitor (SysInternals)

Process Monitor can be used to verify if the browser or other service
is launched on a target system and with what level of privileges. This
tool can monitor what processes are running on the system.      

#### 3. PsExec (SysInternals) 

This tool allows users to execute processes remotely, but it can also
be used to list running processes on a target system. Threat actors
might use PsExec to gather information about the system's processes
without being detected.

#### 4. PowerShell (Windows built-in)

PowerShell is a powerful scripting language that can be used to
automate tasks, including process discovery. Threat actors might use
PowerShell cmdlets like Get-Process to list running processes on a
target system.  

#### 5. Windows Management Instrumentation functionality (Windows built-in)

Threat actors can abuse WMI (Windows Management Instrumentation) filters
in Windows for process discovery. Examples include running WMI queries
(e.g., WMIC) to retrieve information about running processes, Creating
WMI specific event filters to monitor process creation, modification
and other process related information. Threat actors also can utilize
WMI filters to execute queries that retrieve process information,
for example: such as `SELECT * FROM Win32_Process`.  

#### 6. ProcDump (SysInternals)

This tool is designed to capture and analyze process dumps, but it can
also be used to list running processes on a target system. Threat actors
might use ProcDump to gather information about the system's processes and
identify potential vulnerabilities.  

#### 7. Process Explorer (SysInternals)

This tool provides a detailed view of running processes, including their
memory usage, network connections, and system resources. Threat actors
might use Process Explorer to gather information about the system's
processes and identify potential targets for exploitation.  

#### 8. Cygwin or Linux tools (e.g., ps, top, htop)

If the target system has a Unix-like environment installed, threat actors
might use tools like ps, top, or htop to list running processes and gather
information about the system's configuration.  

#### 9. Meterpreter (Metasploit)

Meterpreter is a payload that can be used to exploit vulnerabilities and
gain access to a target system. It includes a range of tools, including
process discovery capabilities, that threat actors can use to gather
information about the system's processes.

#### 10. Cobalt Strike's Process List

Cobalt Strike is a commercial penetration testing tool that includes
a range of features, including process discovery. Threat actors might
use Cobalt Strike to list running processes on a target system and
identify potential targets for exploitation.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Discovery |
| Surface | Embedded, Windows, Linux, macOS, Customer Support, Windows::Desktop, Web Servers |
| ATT&CK | [`T1057`](https://attack.mitre.org/techniques/T1057) Process Discovery |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Threat actors rely on exposed / public visible processes,
they can scan and gather information for a target.

**Kill chain** (phase 10 of 18, stage Network Propagation): … Command & Control → Pivoting → **Discovery** → Privilege Escalation → Execution …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery<br>this threat"])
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
    class kc10 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc10 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Business disruption<br>Lose Capabilities<br>Nuisance<br>Operating costs<br>Reputational Damages | Business disruption<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss.<br>Small and mostly inconsequential to day to day operations, but noticed.<br>Increased operating costs<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Dwelling<br>Elevation of privilege<br>Information Disclosure<br>Infrastructure Compromise<br>Software installation<br>Tampering | Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Software installation or code modification<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Discovery | Techniques that allow an attacker to gain knowledge about a system and its network environment. |

## Surface

| Surface | Description |
| --- | --- |
| Embedded | Embedded and real-time operating systems |
| Windows | Microsoft Windows operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| macOS | Apple macOS operating systems (all versions) |
| Customer Support | Customer support and helpdesk platforms |
| Windows::Desktop | Microsoft Windows desktop editions |
| Web Servers | HTTP servers and reverse proxies |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1057`](https://attack.mitre.org/techniques/T1057) | Process Discovery | Discovery | *No rule* | Adversaries may attempt to get information about running processes on a system. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://medium.com/@stackzero/how-to-do-process-enumeration-an-alternative-way-stackzero-fad874477cda](https://medium.com/@stackzero/how-to-do-process-enumeration-an-alternative-way-stackzero-fad874477cda) |
| Public | 2 | [https://cyber-kill-chain.ch/techniques/T1057/](https://cyber-kill-chain.ch/techniques/T1057/) |
| Public | 3 | [https://infosecwriteups.com/common-tools-techniques-used-by-threat-actors-and-malware-part-i-deb05b664879](https://infosecwriteups.com/common-tools-techniques-used-by-threat-actors-and-malware-part-i-deb05b664879) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `cc7dd57f-8d9e-451f-8ec7-4bb2ad10e96c` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-02-04` |
| Modified | `2025-02-04` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
