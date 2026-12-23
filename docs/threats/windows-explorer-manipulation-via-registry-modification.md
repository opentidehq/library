[Catalogue](../README.md) / [Threat vectors](README.md)

# Windows Explorer Manipulation via Registry Modification

*Threat vector · `threat::1.0` · version 1 · modified 2025-07-16 · TLP:CLEAR*

Explorer behaviour can be twisted by editing the registry keys
listed below. Changes act instantly, leave few artefacts, and
are often missed by file-centric defenses.

### Policy Edits Disable User Defenses
- HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer  
Setting `DisableTaskMgr`, `DisableRegistryTools`, `NoViewOnDrive` or
NoFind stops Task Manager, Regedit, search and drive browsing,
blinding users.
Setting `NavPaneShowAllFolders` or `NavPaneExpandToCurrentFolder` can 
modify the navigation pane.
When set to 0, this value hides certain folders in the navigation pane, 
such as system folders or folders that are not typically displayed,
making it difficult for users to detect malicious activity.
When set to 1, this value shows all folders in the navigation pane, 
including hidden and system folders, making it harder for users to 
distinguish between legitimate and malicious files or folders.

### Advanced Flags Hide Artefacts
- HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced  
Flipping Hidden, ShowSuperHidden or SuperHidden hides system
files and payloads, thwarting GUI-based hunting.

### User Shell Redirection
- HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders  
Replacing Desktop, Startup or Personal paths diverts files or
autoruns to attacker-controlled folders for theft or persistence.

### System-Wide Folder Hijack
- HKLM\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders  
System-level redirection funnels all users' documents and
shortcuts to rogue directories, enabling broad data capture.

### Global Advanced Flags Override
- HKLM\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced  
Modifying the machine hive mirrors the HKCU tweaks but forces
hidden-file suppression and other changes on every profile.

### Environment Variable Hijack
- HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders  
Altering %APPDATA%, %TEMP% or %DESKTOP% variables tricks apps
into saving data or loading DLLs from malicious locations.

### Namespace Injection
- HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace  
Creating fake CLSID subkeys inserts rogue folders in Explorer,
luring users to launch payloads masked as system objects.

### Drive AutoRun Seeds
- HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2    
Inserting AutoRun and command entries forces code execution
whenever a specific USB or network share is browsed.

### Default Shell Replacement
- HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell  
Repointing the Shell value swaps explorer.exe for a malicious
binary, gaining control each time a user signs in.

### Enabling AutoPlay for Malicious Devices
- HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers  
Changing the `DeviceType` or `Handler` settings can enable AutoPlay for specific 
devices, such as network shares, potentially executing malicious code.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Defense Evasion |
| Surface | Windows, Active Directory, Windows::Desktop, Azure::Compute::Virtual Machines, Application Layer::WMI |
| Actors | [Enterprise] Wizard Spider |
| ATT&CK | [`T1112`](https://attack.mitre.org/techniques/T1112) Modify Registry<br>[`T1547.001`](https://attack.mitre.org/techniques/T1547/001) Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversary must obtain write access to the user-hive (HKCU) or,
for broader impact, administrative rights to HKLM and the
ability to execute **reg.exe**, PowerShell, or equivalent APIs on
Windows 7 - 11 workstations joined to Active Directory.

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
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Impairement<br>Data Breach<br>Business disruption<br>Reputational Damages | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Business disruption<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Tampering<br>Modify configuration<br>Modify data<br>Elevation of privilege | Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Modify configuration or services<br>Modify stored data or content<br>Capacity to augment leverage over the target system by upgrading the compromised access rights |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Defense Evasion | Techniques an attacker may specifically use for evading detection or avoiding other defenses. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Active Directory | Microsoft Active Directory on-premises directory services |
| Windows::Desktop | Microsoft Windows desktop editions |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| Application Layer::WMI | Windows Management Instrumentation remote management protocol |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] Wizard Spider](https://attack.mitre.org/groups/G0102)<br>*also UNC1878, TEMP.MixMaster, Grim Spider, FIN12 and 6 more* | `att&ck::G0102` | att&ck | [Wizard Spider](https://attack.mitre.org/groups/G0102) is a Russia-based financially motivated threat group originally known for the creation and deployment of [TrickBot](https://attack.mitre.org/software/S0266) since at least 2016. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1112`](https://attack.mitre.org/techniques/T1112) | Modify Registry | Persistence, Defense Impairment | *No rule* | Adversaries may interact with the Windows Registry as part of a variety of other techniques to aid in defense evasion, persistence, and execution. |
| [`T1547.001`](https://attack.mitre.org/techniques/T1547/001) | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Persistence, Privilege Escalation | *No rule* | Adversaries may achieve persistence by adding a program to a startup folder or referencing it with a Registry run key. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://book.hacktricks.wiki/en/windows-hardening/windows-local-privilege-escalation/privilege-escalation-with-autorun-binaries.html](https://book.hacktricks.wiki/en/windows-hardening/windows-local-privilege-escalation/privilege-escalation-with-autorun-binaries.html) |
| Public | 2 | [https://vms.drweb.com/virus/?i=27670435](https://vms.drweb.com/virus/?i=27670435) |
| Public | 3 | [https://www.crowdstrike.com/en-us/blog/big-game-hunting-with-ryuk-another-lucrative-targeted-ransomware/](https://www.crowdstrike.com/en-us/blog/big-game-hunting-with-ryuk-another-lucrative-targeted-ransomware/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `8e5c12f1-cd48-417c-a9c9-883212bf98b6` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-07-11` |
| Modified | `2025-07-16` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
