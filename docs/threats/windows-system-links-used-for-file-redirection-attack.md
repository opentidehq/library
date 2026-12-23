[Catalogue](../README.md) / [Threat vectors](README.md)

# Windows system links used for file redirection attack

*Threat vector · `threat::1.0` · version 1 · modified 2024-06-25 · TLP:CLEAR*

By using different types of file system links, such as hard links or junctions, 
attackers can trick the privileged component into operating on files which is 
not supposed to access. The end goal for such attacks is usually to write an 
attacker-supplied executable (such as a DLL or a script) to the disk, 
and to get it executed with system permissions (ref \[1\]).  

For example, to achieve code execution as the SYSTEM user, threat actors start 
an orchestrator update service, which will result in a malicious DLL being run 
with SYSTEM privileges due to a DLL hijacking issue within the Update Session 
Orchestrator Service. (ref \[2\])  

The most common file redirection links are:

##### LNK files (shortcut files)

These are files with the .LNK extension, which are used to create shortcuts to 
other files or folders. Attackers can exploit LNK files to execute malicious 
code by creating a shortcut that points to a malicious file instead of the original 
intended target.  

##### Junction points

Junction points are special folders in Windows that link to another folder, allowing 
the operating system to treat the content of the target folder as if they were 
located in the junction point's folder. Attackers can use junction points to redirect 
file access to a different location, potentially allowing them to access or modify 
files that should not be accessible.  

Junctions are a feature of the NT file system (NTFS) that make it possible to link one 
directory into another. They are used by default, linking some directories such as 
"C:\\Documents and Settings".  

A common vulnerable pattern may exist in the hard (junction) links as follows 
(for example CVE-2020-0787):

* A privileged service exposes functionality that can be triggered through some 
interprocess communication (IPC) mechanism, such as remote procedure call (RPC). 
That functionality can be triggered by users running at lower privilege levels.  
* That functionality operates on a file (writing data into that file) that is 
located under a globally writable directory. The operation is done without 
impersonation, meaning it occurs with the permissions of that system service.  

To exploit this vulnerability in the system links a threat actor first creates a junction 
between that directory and their target, which is usually C:\\Windows or one of its 
subdirectories. Next, the attacker triggers the RPC call, which follows the junction to 
overwrite a system DLL file. Finally, that malicious DLL is loaded by some service, 
and the attacker's supplied code gets executed with system permissions (ref \[1\]).  

##### Symbolic links:

Symbolic links (also known as symlinks or soft links) are similar to junction points, 
but they can link to individual files as well as folders. Symbolic links can be used to 
redirect file access to a different file or folder, which may allow an attacker to 
execute malicious code or access sensitive information.  

##### NTFS Alternate Data Streams (ADS):

Alternate Data Streams are a feature of the NTFS file system that allows storing 
metadata within a file. Attackers can abuse ADS to hide malicious code or sensitive 
information within an innocent-looking file. When the file is accessed, the malicious 
content in the ADS is executed without the user's knowledge.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Localised incident |
| Kill chain | Defense Evasion |
| Surface | Windows, Azure::Security::Entra ID, Active Directory, Windows::Desktop, Remote Access, Microsoft::System Center |
| ATT&CK | [`T1562`](https://attack.mitre.org/techniques/T1562) Impair Defenses<br>[`T1027.012`](https://attack.mitre.org/techniques/T1027/012) Obfuscated Files or Information: LNK Icon Smuggling |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor needs an initial access to the system with 
standard user rights.

**Kill chain** (phase 7 of 18, stage Initial Foothold): … Exploitation → Persistence → **Defense Evasion** → Command & Control → Pivoting …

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
        kc7(["Defense Evasion<br>this threat"])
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
    class kc7 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc7 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Localised incident | A cyber attack on an individual, or preliminary indications of cyber activity against a small or medium-sized organisation. |
| Impact | Impairement<br>Nuisance<br>Data Breach<br>Reputational Damages | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Small and mostly inconsequential to day to day operations, but noticed.<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Infrastructure Compromise<br>Dwelling<br>Elevation of privilege<br>Tampering | The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Environment dependent | Depends |
| Kill chain | Defense Evasion | Techniques an attacker may specifically use for evading detection or avoiding other defenses. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Active Directory | Microsoft Active Directory on-premises directory services |
| Windows::Desktop | Microsoft Windows desktop editions |
| Remote Access | Remote access solutions (non-VPN) |
| Microsoft::System Center | Microsoft System Center enterprise management suite |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1027.012`](https://attack.mitre.org/techniques/T1027/012) | Obfuscated Files or Information: LNK Icon Smuggling | Stealth | *No rule* | Adversaries may smuggle commands to download malicious payloads past content filters by hiding them within otherwise seemingly benign windows shortcut files. |
| [`T1562`](https://attack.mitre.org/techniques/T1562) | Impair Defenses | Defense Evasion | *No rule* | Adversaries may maliciously modify components of a victim environment in order to hinder or disable defensive mechanisms. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://unit42.paloaltonetworks.com/junctions-windows-redirection-trust-mitigation/](https://unit42.paloaltonetworks.com/junctions-windows-redirection-trust-mitigation/) |
| Public | 2 | [https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/windows/local/cve_2020_0787_bits_arbitrary_file_move.rb](https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/windows/local/cve_2020_0787_bits_arbitrary_file_move.rb) |
| Public | 3 | [https://www.rapid7.com/db/vulnerabilities/msft-cve-2020-0787/](https://www.rapid7.com/db/vulnerabilities/msft-cve-2020-0787/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `9fc6fdcd-c06e-4f7b-8562-a6753d8be683` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2024-04-24` |
| Modified | `2024-06-25` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
