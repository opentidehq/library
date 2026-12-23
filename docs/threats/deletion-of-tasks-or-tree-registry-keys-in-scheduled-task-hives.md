[Catalogue](../README.md) / [Threat vectors](README.md)

# Deletion of Tasks or Tree registry keys in scheduled task hives

*Threat vector · `threat::1.0` · version 4 · modified 2022-12-20 · TLP:CLEAR*

Threat actors are using deletion of tree registry keys to remove
information related to their activities, for example created previously
scheduled tasks. For the deletion of tree registry keys, the threat actors
are using reg command in command-line utility with a parameter delete,
PowerShell commands or scripts or manually delete the registry keys from
Registry Editor (regedit). In Azure cloud infrastructure threat actors use
Azure CloudShell to delete registry keys.

Example for registry keys created upon creation of a new scheduled task:

HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\TASK_NAME
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{GUID}

The registy keys above can be deleted using the "reg delete" command. The 
"reg delete" command deletes the specified registry key and all of its 
subkeys.

reg delete "HKEY_LOCAL_MACHINE\Registry_Key" /f

Examples for deleting registry keys with PowerShell commands:

Remove-Item -Path HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\TASK_NAME -Force -Verbose

or

Get-Item Remove-Item -Path HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\TASK_NAME | Remove-Item -Force -Verbose

Where Get-Item command retrieves the Key name and then Remove-Item uses the
result from Get and deletes the key registry.

To delete registry keys using Azure CloudShell threat actors are using
Remove-ItemProperty cmdlet in Windows PowerShell or the rm command in Bash.

Examples:

Remove-ItemProperty -Path "HKLM:\Software\MyKey" -Name "MyValue"

rm "HKLM:\Software\MyKey"

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Execution |
| Surface | Windows, Azure, Remote Access, Windows::Desktop, Web Servers |
| Actors | [Enterprise] HAFNIUM, HAFNIUM |
| ATT&CK | [`T1053.005`](https://attack.mitre.org/techniques/T1053/005) Scheduled Task/Job: Scheduled Task<br>[`T1564`](https://attack.mitre.org/techniques/T1564) Hide Artifacts |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Threat actor is using already compromised Windows endpoint and has the required 
privileges to delete registry keys.

**Kill chain** (phase 12 of 18, stage Network Propagation): … Discovery → Privilege Escalation → **Execution** → Credential Access → Lateral Movement …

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
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Impairement | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery. |
| Leverage | Tampering | Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Execution | Techniques that result in execution of attacker-controlled code on a local or remote system. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Azure | Microsoft Azure cloud platform |
| Remote Access | Remote access solutions (non-VPN) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Web Servers | HTTP servers and reverse proxies |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] HAFNIUM](https://attack.mitre.org/groups/G0125)<br>*also Operation Exchange Marauder, Silk Typhoon* | `att&ck::G0125` | att&ck | [HAFNIUM](https://attack.mitre.org/groups/G0125) is a likely state-sponsored cyber espionage group operating out of China that has been active since at least January 2021. |
| HAFNIUM | `misp::4f05d6c1-3fc1-4567-91cd-dd4637cc38b5` | misp | HAFNIUM primarily targets entities in the United States across a number of industry sectors, including infectious disease researchers, law firms, higher education institutions, defense contractors, policy think tanks, and NGOs. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1053.005`](https://attack.mitre.org/techniques/T1053/005) | Scheduled Task/Job: Scheduled Task | Execution, Persistence, Privilege Escalation | *No rule* | Adversaries may abuse the Windows Task Scheduler to perform task scheduling for initial or recurring execution of malicious code. |
| [`T1564`](https://attack.mitre.org/techniques/T1564) | Hide Artifacts | Stealth | *No rule* | Adversaries may attempt to hide artifacts associated with their behaviors to evade detection. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.microsoft.com/en-us/security/blog/2022/04/12/tarrask-malware-uses-scheduled-tasks-for-defense-evasion/](https://www.microsoft.com/en-us/security/blog/2022/04/12/tarrask-malware-uses-scheduled-tasks-for-defense-evasion/) |
| Public | 2 | [https://superuser.com/questions/1213206/delete-all-scheduled-tasks-with-registry-file](https://superuser.com/questions/1213206/delete-all-scheduled-tasks-with-registry-file) |
| Public | 3 | [https://stackoverflow.com/questions/2913816/how-to-find-the-location-of-the-scheduled-tasks-folder](https://stackoverflow.com/questions/2913816/how-to-find-the-location-of-the-scheduled-tasks-folder) |
| Public | 4 | [https://support.microsoft.com/en-us/topic/how-to-add-modify-or-delete-registry-subkeys-and-values-by-using-a-reg-file-9c7f37cf-a5e9-e1cd-c4fa-2a26218a1a23](https://support.microsoft.com/en-us/topic/how-to-add-modify-or-delete-registry-subkeys-and-values-by-using-a-reg-file-9c7f37cf-a5e9-e1cd-c4fa-2a26218a1a23) |
| Public | 5 | [https://answers.microsoft.com/en-us/windows/forum/all/periodically-delete-registry-keys-with-task/d726ee36-7698-4bc2-b980-fff0ecd77211](https://answers.microsoft.com/en-us/windows/forum/all/periodically-delete-registry-keys-with-task/d726ee36-7698-4bc2-b980-fff0ecd77211) |
| Public | 6 | [https://learn.microsoft.com/en-us/powershell/dsc/reference/psdscresources/resources/registry/ovekey?view=dsc-2.0](https://learn.microsoft.com/en-us/powershell/dsc/reference/psdscresources/resources/registry/ovekey?view=dsc-2.0) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `d2ca077d-6ec6-4442-bdc5-b1822e9f4ae8` |
| Schema | `threat::1.0` |
| Version | `4` |
| Created | `2022-12-19` |
| Modified | `2022-12-20` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
